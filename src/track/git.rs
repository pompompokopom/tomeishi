// src/track/git.rs
//! Git の状態を読む小さな関数群。書き込みはしない。

use super::process;
use crate::common::resolve_existing;
use crate::engine::expand::expand_user_and_env;
use crate::engine::fsutil;
use crate::rx;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(12);
const MAX_REFLOG: usize = 200;

rx! {
    COMMITTED_RE = r"^commit(?: \((?:initial|amend)\))?:";
    BRANCHED_RE = r"^(?:checkout: moving from \S+ to |branch: )";
}

/// リポジトリの変化。files は {照合用のパス: 相対パス}。
#[derive(Default)]
pub struct Changes {
    pub files: BTreeMap<String, String>,
    pub deleted: BTreeSet<String>,
    /// 入れ子のリポジトリ。
    pub nested: Vec<String>,
    /// 取り込みや切り替えなど、コミット以外で履歴が動いたか。
    pub moved: bool,
}

/// git を実行して (終了コード, 標準出力) を返す。ロックは取らない。
fn run_git(args: &[&str], cwd: &str) -> Result<(i32, String), String> {
    let all: Vec<&str> = ["-c", "core.quotepath=false", "-c", "core.fsmonitor=false"].iter().chain(args).copied().collect();
    let done = process::run("git", &all, cwd, &[("GIT_OPTIONAL_LOCKS", "0")], LIMIT, process::Keep::Whole).map_err(|e| format!("git {}: {e}", args.first().unwrap_or(&"")))?;
    Ok((done.code, done.stdout))
}

/// . と .. を文字の上で片付ける。
pub fn normal(path: &str) -> String {
    let text = if cfg!(windows) { path.replace('/', "\\") } else { path.to_string() };
    let sep = std::path::MAIN_SEPARATOR;
    let head: String = text.chars().take_while(|c| *c == sep).collect();
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split(sep).filter(|p| !p.is_empty() && *p != ".") {
        if part != ".." {
            parts.push(part);
        } else if parts.last().is_some_and(|p| !p.ends_with(':')) {
            parts.pop();
        }
    }
    let joined = format!("{head}{}", parts.join(&sep.to_string()));
    if joined.ends_with(':') { joined + "\\" } else { joined }
}

/// 同じファイルを同じ文字列で表す（~ とリンクと大文字小文字をそろえる）。
pub fn path_key(path: &str, cwd: &str) -> String {
    let mut full = fsutil::join(cwd, &expand_user_and_env(path));
    if !Path::new(&full).is_absolute() {
        let here = env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        full = fsutil::join(&here, &full);
    }
    let real = normal(&resolve_existing(&normal(&full)));
    if cfg!(windows) { real.to_lowercase() } else { real }
}

/// リポジトリのルート。Git 管理外なら None。
pub fn repo_root(cwd: &str) -> Result<Option<String>, String> {
    if process::which("git").is_none() || !fsutil::is_dir(cwd) {
        return Ok(None);
    }
    let (code, out) = run_git(&["rev-parse", "--show-toplevel"], cwd)?;
    Ok(Some(out.trim().to_string()).filter(|r| code == 0 && !r.is_empty()))
}

/// 未コミットの変化。
pub fn working_changes(root: &str) -> Result<Changes, String> {
    let (code, out) = run_git(&["status", "--porcelain=v1", "-z", "-uall", "--no-renames"], root)?;
    if code != 0 {
        return Err("git status".to_string());
    }
    let mut found = Changes::default();
    for entry in out.split('\0') {
        let (Some(state), Some(rel)) = (entry.get(..2), entry.get(3..).filter(|r| !r.is_empty())) else { continue };
        let full = Path::new(root).join(rel);
        if full.is_file() {
            found.files.insert(path_key(rel, root), rel.to_string());
        } else if state.contains('D') {
            found.deleted.insert(rel.to_string());
        } else if rel.ends_with('/') && full.join(".git").exists() {
            found.nested.push(normal(&full.to_string_lossy()));
        }
    }
    Ok(found)
}

/// 現在のコミット。まだ1つもなければ空文字。
pub fn head_commit(root: &str) -> Result<String, String> {
    let (code, out) = run_git(&["rev-parse", "--verify", "-q", "HEAD"], root)?;
    Ok(if code == 0 { out.trim().to_string() } else { String::new() })
}

/// 指定したコミットでの内容。存在しなければ空文字（新規ファイル扱い）。
pub fn file_at(root: &str, commit: &str, rel: &str) -> Result<String, String> {
    if commit.is_empty() {
        return Ok(String::new());
    }
    let (code, out) = run_git(&["show", &format!("{commit}:{rel}")], root)?;
    Ok(if code == 0 { out.strip_prefix('\u{feff}').unwrap_or(&out).to_string() } else { String::new() })
}

/// HEAD の移動の記録の件数。コミットして元のブランチへ戻った場合も増える。
pub fn reflog_size(root: &str) -> usize {
    let mut git = Path::new(root).join(".git");
    if let Ok(text) = fs::read_to_string(&git) {
        git = Path::new(root).join(text.split_once("gitdir:").map_or("", |p| p.1).trim());
    }
    fs::read(git.join("logs").join("HEAD")).map_or(0, |data| data.iter().filter(|b| **b == b'\n').count())
}

/// 最近の count 件の移動のうち、この場所で作られたコミットの変化。取り込みや切り替えで動いた分は含めず、moved にする。
pub fn committed_changes(root: &str, old: &str, count: usize) -> Result<Changes, String> {
    if count == 0 {
        return Ok(Changes { moved: true, ..Changes::default() });
    }
    let (code, out) = run_git(&["reflog", &format!("-{}", count.min(MAX_REFLOG)), "--format=%H%x09%gs"], root)?;
    let mut found = Changes { moved: code != 0 || count > MAX_REFLOG, ..Changes::default() };
    for line in out.lines() {
        let (commit, subject) = line.split_once('\t').unwrap_or((line, ""));
        // 切り替え先が、作業開始時点か、今回作ったコミットか（ブランチを作っただけの場合）
        let own = || commit == old || out.lines().any(|l| l.starts_with(&format!("{commit}\tcommit")));
        if COMMITTED_RE.is_match(subject) {
            add_commit(root, commit, &mut found)?;
        } else if !BRANCHED_RE.is_match(subject) || !own() {
            found.moved = true;
        }
    }
    Ok(found)
}

fn add_commit(root: &str, commit: &str, found: &mut Changes) -> Result<(), String> {
    let (code, out) = run_git(&["diff-tree", "--root", "-r", "--no-commit-id", "--name-status", "--no-renames", "-z", commit], root)?;
    if code != 0 {
        found.moved = true;
        return Ok(());
    }
    let items: Vec<&str> = out.split('\0').collect();
    for [state, rel] in items.as_chunks::<2>().0 {
        let full = Path::new(root).join(rel);
        if *state == "D" && !full.exists() {
            found.deleted.insert(rel.to_string());
        } else if full.is_file() {
            found.files.insert(path_key(rel, root), rel.to_string());
        } else if *state != "D" {
            found.moved = true; // 別のブランチだけにあり、いまのフォルダでは内容を調べられない
        }
    }
    Ok(())
}

/// 管理対象と、無視されていない未登録のファイル（相対パス）。
pub fn project_files(root: &str) -> Vec<String> {
    match run_git(&["ls-files", "-co", "--exclude-standard", "-z"], root) {
        Ok((0, out)) => out.split('\0').filter(|p| !p.is_empty()).map(String::from).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_ignore_dots_and_expand_home() {
        let here = env::temp_dir().to_string_lossy().into_owned();
        assert_eq!(path_key("a/../b.py", &here), path_key("b.py", &here));
        assert!(!path_key("~/zz/a.py", &here).contains('~'));
        let (raw, want) = if cfg!(windows) { (r"C:\a\.\..\..", "C:\\") } else { ("/a/./../..", "/") };
        assert_eq!(normal(raw), want);
    }
}
