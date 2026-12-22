// src/engine/fsutil.rs
//! Python の os.path / glob / fnmatch と同じ動きをする補助関数と、応答しないドライブの検出。

use super::tokens::unique;
use crate::track::process::{run, Keep};
use std::env;
use std::fs;
use std::path::{Path, MAIN_SEPARATOR};
use std::time::Duration;

thread_local! {
    static LOCAL: Vec<String> = local_drives();
    static REMOTE: Option<Vec<String>> = remote_drives();
}

pub fn has_drive(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// 実体を調べてよい場所か。ネットワーク先には触れない。切断中だと20秒ほど固まり、判定を打ち切っても
/// プロセスが終われないうえ、コマンドに書かれた見知らぬサーバーへ接続してしまうため。
pub fn is_reachable(path: &str) -> bool {
    let text = path.replace('/', "\\");
    let text = text.strip_prefix("\\\\?\\").filter(|t| has_drive(t)).unwrap_or(&text);
    if !has_drive(text) {
        return !text.starts_with("\\\\");
    }
    let drive = text[..2].to_ascii_uppercase();
    LOCAL.with(|l| l.contains(&drive)) || REMOTE.with(|r| r.as_ref().is_some_and(|found| !found.contains(&drive)))
}

/// 調べるまでもなく使える、OS と作業中のドライブ。
fn local_drives() -> Vec<String> {
    let here = env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let system = env::var("SystemDrive").unwrap_or_default();
    [here, system].iter().filter(|p| has_drive(p)).map(|p| p[..2].to_ascii_uppercase()).collect()
}

const DRIVES_LIMIT: Duration = Duration::from_secs(2);

/// ネットワークドライブの一覧。net use は手元の記録を表示するだけで、通信しない。取得できなければ None。
fn remote_drives() -> Option<Vec<String>> {
    let root = env::var("SystemRoot").ok()?;
    let done = run(&format!("{root}\\System32\\net.exe"), &["use"], "", &[], DRIVES_LIMIT, Keep::Whole).ok().filter(|o| o.code == 0)?;
    let text = done.stdout.to_ascii_uppercase();
    Some(text.split_whitespace().filter(|w| w.len() == 2 && has_drive(w)).map(String::from).collect())
}

/// ntpath.join。
pub fn join(base: &str, path: &str) -> String {
    if has_drive(path) {
        return path.to_string();
    }
    if path.starts_with(['/', '\\']) {
        return if has_drive(base) && !path.starts_with("//") && !path.starts_with("\\\\") { format!("{}{path}", &base[..2]) } else { path.to_string() };
    }
    if base.is_empty() || base.ends_with(['/', '\\', ':']) {
        return format!("{base}{path}");
    }
    format!("{base}{MAIN_SEPARATOR}{path}")
}

pub fn exists(path: &str) -> bool {
    is_reachable(path) && fs::symlink_metadata(path).is_ok()
}

pub fn is_file(path: &str) -> bool {
    is_reachable(path) && Path::new(path).is_file()
}

pub fn is_dir(path: &str) -> bool {
    is_reachable(path) && Path::new(path).is_dir()
}

/// フォルダの直下の名前。読めなければ空。
pub fn names_in(folder: &str) -> Vec<String> {
    if !is_reachable(folder) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
}

pub fn has_magic(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// glob.glob。* と ? は、先頭の . には一致しない。
pub fn glob(pattern: &str) -> Vec<String> {
    expand(pattern, false)
}

/// 先頭の . にも一致させる glob。
pub fn glob_hidden(pattern: &str) -> Vec<String> {
    expand(pattern, true)
}

fn expand(pattern: &str, hidden: bool) -> Vec<String> {
    let text = pattern.replace('\\', "/");
    let mut pieces = text.split('/');
    let mut found = vec![pieces.next().unwrap_or("").to_string()];
    if has_magic(&found[0]) {
        found = matching(".", &found[0], hidden);
    }
    for piece in pieces {
        found = if has_magic(piece) {
            found.iter().flat_map(|base| matching(&format!("{base}/"), piece, hidden).into_iter().map(move |n| format!("{base}/{n}"))).collect()
        } else {
            found.iter().map(|base| format!("{base}/{piece}")).collect()
        };
        found.truncate(2000);
    }
    unique(found.into_iter().filter(|p| exists(p)))
}

fn matching(folder: &str, pattern: &str, hidden: bool) -> Vec<String> {
    names_in(folder).into_iter().filter(|n| (hidden || pattern.starts_with('.') || !n.starts_with('.')) && fnmatch(n, pattern)).collect()
}

/// fnmatch（大文字と小文字を区別しない）。
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let lower = |t: &str| t.replace('/', "\\").to_lowercase().chars().collect::<Vec<char>>();
    fits(&lower(name), &lower(pattern))
}

fn fits(name: &[char], pattern: &[char]) -> bool {
    let (mut n, mut p, mut star) = (0, 0, None);
    while n < name.len() {
        let step = pattern.get(p).map(|c| (c, one(name[n], &pattern[p..])));
        match step {
            Some(('*', _)) => {
                star = Some((p, n));
                p += 1;
            }
            Some((_, Some(used))) => {
                n += 1;
                p += used;
            }
            _ => {
                let Some((at, from)) = star else { return false };
                star = Some((at, from + 1));
                (p, n) = (at + 1, from + 1);
            }
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// 1文字に一致すれば、使ったパターンの長さ。
fn one(c: char, pattern: &[char]) -> Option<usize> {
    match pattern[0] {
        '?' => Some(1),
        '[' => {
            let negative = pattern.get(1) == Some(&'!');
            let start = 1 + usize::from(negative);
            let Some(end) = pattern.iter().skip(start + 1).position(|x| *x == ']').map(|e| e + start + 1) else {
                return (c == '[').then_some(1);
            };
            let body = &pattern[start..end];
            let mut hit = false;
            let mut at = 0;
            while at < body.len() {
                if at + 2 < body.len() && body[at + 1] == '-' {
                    hit |= (body[at]..=body[at + 2]).contains(&c);
                    at += 3;
                } else {
                    hit |= body[at] == c;
                    at += 1;
                }
            }
            (hit != negative).then_some(end + 1)
        }
        other => (other == c).then_some(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_touches_unknown_hosts() {
        for path in ["//10.255.255.1/share/a", r"\\10.255.255.1\share", r"\\?\UNC\10.255.255.1\share"] {
            assert!(!is_reachable(path), "{path}");
        }
        let here = env::current_dir().expect("作業フォルダ").to_string_lossy().into_owned();
        assert!(is_reachable(&here) && is_reachable("a/b"));
        if cfg!(windows) {
            assert!(is_reachable(&format!(r"\\?\{here}")));
        }
    }

    #[test]
    fn joins_like_ntpath() {
        // 区切り文字は、動かしている OS のもの
        assert_eq!(join("D:/a", "b"), if cfg!(windows) { "D:/a\\b" } else { "D:/a/b" });
        assert_eq!(join("D:/a", "/b"), "D:/b");
        assert_eq!(join("D:/a", "c:/b"), "c:/b");
    }

    #[test]
    fn fnmatch_cases() {
        assert!(fnmatch(".ENV", ".e*"));
        assert!(fnmatch("hooks", "hoo[k]s"));
        assert!(!fnmatch("hooks", "hoo[!k]s"));
        assert!(!fnmatch("a", ""));
        assert!(fnmatch("", "*"));
    }
}
