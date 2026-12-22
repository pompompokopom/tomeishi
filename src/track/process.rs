// src/track/process.rs
//! 外部コマンドを、制限時間つきで実行する。シェルは通さない。

use crate::tr;
use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

/// 全体が必要な出力の上限。超えたら失敗にする。
const MAX_WHOLE: usize = 64 * 1024 * 1024;
/// 末尾だけを使う出力で、残しておく量。
const MAX_TAIL: usize = 256 * 1024;
const CHUNK: usize = 64 * 1024;

pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// 出力の残し方。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// すべて。上限を超えたら失敗にする。
    Whole,
    /// 末尾だけ。テストの長いログで、メモリを使い切らないようにする。
    Tail,
}

/// 出力を別のスレッドで読む。孫プロセスが出力を握ったままでも、待ち続けないようにする。None は上限の超過。
fn reader(stream: Option<impl Read + Send + 'static>, keep: Keep) -> Receiver<Option<Vec<u8>>> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut data: Vec<u8> = Vec::new();
        let mut chunk = vec![0; CHUNK];
        let mut over = false;
        if let Some(mut stream) = stream {
            while let Ok(size) = stream.read(&mut chunk) {
                if size == 0 {
                    break;
                }
                data.extend(&chunk[..size]);
                if keep == Keep::Tail && data.len() > 2 * MAX_TAIL {
                    data.drain(..data.len() - MAX_TAIL);
                }
                over |= keep == Keep::Whole && data.len() > MAX_WHOLE;
                if over {
                    data.clear(); // 相手が書き込みで止まらないよう、読み捨てだけは続ける
                }
            }
        }
        let _ = send.send((!over).then_some(data));
    });
    receive
}

fn wait(child: &mut Child, until: Instant) -> Option<i32> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.code().unwrap_or(-1)),
            Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(2)),
            _ => return None,
        }
    }
}

/// 自分が起動したコマンドを、その子孫ごと止める。
fn stop_tree(child: &mut Child) {
    let id = child.id().to_string();
    let quiet = |command: &mut Command| {
        let _ = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    };
    if cfg!(windows) {
        let root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        quiet(Command::new(format!(r"{root}\System32\taskkill.exe")).args(["/T", "/F", "/PID", &id]));
    } else {
        quiet(Command::new("kill").args(["-KILL", "--", &format!("-{id}")]));
    }
    let _ = child.kill();
    let _ = wait(child, Instant::now() + Duration::from_secs(2));
}

#[cfg(unix)]
fn own_group(command: &mut Command) {
    std::os::unix::process::CommandExt::process_group(command, 0);
}

#[cfg(not(unix))]
fn own_group(_: &mut Command) {}

/// 実行できない場合と時間切れは、その理由を返す。
pub fn run(program: &str, args: &[&str], cwd: &str, envs: &[(&str, &str)], limit: Duration, keep: Keep) -> Result<Output, String> {
    let until = Instant::now() + limit;
    let mut command = Command::new(program);
    command.args(args).envs(envs.iter().copied()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !cwd.is_empty() {
        command.current_dir(cwd);
    }
    own_group(&mut command);
    let mut child = command.spawn().map_err(|e| tr!("実行できません（{:?}）", "cannot run ({:?})", e.kind()))?;
    let (out, err) = (reader(child.stdout.take(), keep), reader(child.stderr.take(), keep));
    let left = || until.saturating_duration_since(Instant::now());
    let stdout = out.recv_timeout(left());
    let stderr = err.recv_timeout(left());
    let code = wait(&mut child, until);
    let (Ok(stdout), Ok(stderr), Some(code)) = (stdout, stderr, code) else {
        stop_tree(&mut child);
        return Err(tr!("時間切れ", "timed out"));
    };
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else { return Err(tr!("出力が大きすぎる", "too much output")) };
    let text = |data: Vec<u8>| String::from_utf8_lossy(&data).replace("\r\n", "\n");
    Ok(Output { code, stdout: text(stdout), stderr: text(stderr) })
}

/// PATH にあるコマンドの場所。いまのフォルダは探さない。
pub fn which(name: &str) -> Option<String> {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat"] } else { &[""] };
    let folders: Vec<PathBuf> = env::var_os("PATH").map(|p| env::split_paths(&p).collect()).unwrap_or_default();
    let mut places = folders.iter().filter(|f| f.is_absolute()).flat_map(|f| exts.iter().map(move |e| f.join(format!("{name}{e}"))));
    places.find(|p| Path::is_file(p)).map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLEEP: &str = "GATE_TEST_SLEEP";

    /// 自分自身を子として起動したときだけ、しばらく待つ。
    #[test]
    fn sleeper() {
        if env::var(SLEEP).is_ok() {
            thread::sleep(Duration::from_secs(20));
        }
    }

    #[test]
    fn stops_at_the_limit() {
        let own = env::current_exe().expect("テストの実行ファイル").to_string_lossy().into_owned();
        let args = ["--exact", "track::process::tests::sleeper"];
        let limit = Duration::from_millis(700);
        assert_eq!(run(&own, &args, "", &[], Duration::from_secs(10), Keep::Whole).map(|o| o.code), Ok(0));
        let began = Instant::now();
        assert_eq!(run(&own, &args, "", &[(SLEEP, "1")], limit, Keep::Tail).map(|o| o.code), Err("時間切れ".to_string()));
        assert!(began.elapsed() >= limit && began.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn reports_commands_that_cannot_start() {
        let failed = run("no-such-command-xyz", &[], "", &[], Duration::from_secs(1), Keep::Whole);
        assert!(failed.is_err_and(|e| e.starts_with("実行できません")));
    }

    #[test]
    fn keeps_only_the_tail_of_long_output() {
        let long = std::io::Cursor::new([vec![b'a'; 3 * MAX_TAIL], b"end".to_vec()].concat());
        let kept = reader(Some(long), Keep::Tail).recv().expect("出力").expect("上限内");
        assert!(kept.len() <= 2 * MAX_TAIL && kept.ends_with(b"end"));
    }
}
