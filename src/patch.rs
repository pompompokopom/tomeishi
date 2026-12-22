// src/patch.rs
//! apply_patch 形式のパッチを、ファイルごとの書き込みと置換に直す。

use crate::lang::pick;
use crate::tr;
use serde_json::{json, Value};

const BEGIN: &str = "*** Begin Patch";
const END: &str = "*** End Patch";
const MAX_FILES: usize = 500;

/// 1か所の置換。old が空なら、末尾への追加。
#[derive(Default, Debug)]
struct Hunk {
    old: String,
    new: String,
}

#[derive(Debug)]
enum Change {
    Add(String),
    Delete,
    Update { moved: Option<String>, hunks: Vec<Hunk> },
}

fn name(line: &str, head: &str) -> Option<String> {
    line.strip_prefix(head).map(|rest| rest.trim().to_string())
}

/// ファイルの見出し。
fn header(line: &str) -> Option<(String, Change)> {
    let update = || Change::Update { moved: None, hunks: Vec::new() };
    name(line, "*** Add File:")
        .map(|p| (p, Change::Add(String::new())))
        .or_else(|| name(line, "*** Delete File:").map(|p| (p, Change::Delete)))
        .or_else(|| name(line, "*** Update File:").map(|p| (p, update())))
}

fn push(text: &mut String, line: &str) {
    text.push_str(line);
    text.push('\n');
}

/// 見出しの後の1行を読む。読めない行は、内容を見落とさないよう失敗にする。
fn read_line(change: &mut Change, line: &str) -> Result<(), String> {
    match change {
        Change::Add(content) => {
            let rest = line.strip_prefix('+').ok_or_else(|| tr!("追加するファイルの行が + で始まらない（{line}）", "a line of an added file does not start with + ({line})"))?;
            push(content, rest);
        }
        Change::Delete if line.trim().is_empty() => {}
        Change::Delete => return Err(tr!("削除するファイルに内容がある", "a deleted file has content")),
        Change::Update { moved, hunks } => {
            if let Some(to) = name(line, "*** Move to:") {
                *moved = Some(to);
                return Ok(());
            }
            if line.starts_with("*** End of File") {
                return Ok(());
            }
            if line.starts_with("@@") || hunks.is_empty() {
                hunks.push(Hunk::default());
            }
            let Some(hunk) = hunks.last_mut().filter(|_| !line.starts_with("@@")) else { return Ok(()) };
            match line.chars().next() {
                Some('+') => push(&mut hunk.new, &line[1..]),
                Some('-') => push(&mut hunk.old, &line[1..]),
                Some(' ') | None => {
                    let rest = line.get(1..).unwrap_or("");
                    push(&mut hunk.old, rest);
                    push(&mut hunk.new, rest);
                }
                Some(_) => return Err(tr!("パッチの行を読めない（{line}）", "cannot read a patch line ({line})")),
            }
        }
    }
    Ok(())
}

fn parse(text: &str) -> Result<Vec<(String, Change)>, String> {
    let text = text.replace("\r\n", "\n");
    let mut lines = text.lines().skip_while(|l| l.trim() != BEGIN);
    lines.next().ok_or(pick("パッチの始まりがない", "the patch has no beginning"))?;
    let mut files: Vec<(String, Change)> = Vec::new();
    for line in lines {
        if line.trim() == END {
            return if files.is_empty() { Err(tr!("パッチが空", "the patch is empty")) } else { Ok(files) };
        }
        if let Some(found) = header(line) {
            if found.0.is_empty() || files.len() >= MAX_FILES {
                return Err(tr!("ファイル名がないか、ファイルが多すぎる", "a file name is missing or there are too many files"));
            }
            files.push(found);
        } else if let Some((_, change)) = files.last_mut() {
            read_line(change, line)?;
        } else if !line.trim().is_empty() {
            return Err(tr!("ファイルの見出しがない（{line}）", "a file header is missing ({line})"));
        }
    }
    Err(tr!("パッチの終わりがない", "the patch has no end"))
}

/// ファイルごとの操作の一覧。それぞれ {tool, file_path, ...} の形にする。
pub fn operations(text: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (path, change) in parse(text)? {
        match change {
            Change::Add(content) => out.push(json!({ "tool": "Write", "file_path": path, "content": content })),
            Change::Delete => out.push(json!({ "tool": "Delete", "file_path": path })),
            Change::Update { moved, hunks } => {
                let edits: Vec<Value> = hunks.iter().map(|h| json!({ "old_string": h.old, "new_string": h.new })).collect();
                out.push(json!({ "tool": "MultiEdit", "file_path": path, "edits": edits }));
                out.extend(moved.map(|to| json!({ "tool": "MultiEdit", "file_path": to, "edits": [] })));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_files_and_hunks() {
        let text = "*** Begin Patch\n*** Add File: a.py\n+x = 1\n+\n*** Update File: b.py\n*** Move to: c.py\n@@ def f():\n     a\n-    b\n+    c\n\n*** End of File\n*** Delete File: d.py\n*** End Patch\n";
        let found = operations(text).expect("読める");
        assert_eq!(found.len(), 4);
        assert_eq!(found[0]["content"], "x = 1\n\n");
        assert_eq!(found[1]["edits"][0], json!({ "old_string": "    a\n    b\n\n", "new_string": "    a\n    c\n\n" }));
        assert_eq!((found[2]["file_path"].as_str(), found[3]["tool"].as_str()), (Some("c.py"), Some("Delete")));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for text in ["", "*** Begin Patch\n*** End Patch", "*** Begin Patch\n*** Add File: a\nx\n*** End Patch", "*** Begin Patch\n*** Add File: a\n+x\n", "*** Begin Patch\n+x\n*** End Patch"] {
            assert!(operations(text).is_err(), "{text}");
        }
    }
}
