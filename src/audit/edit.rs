// src/audit/edit.rs
//! 編集系ツールの実行前監査。編集をメモリ上で適用し、編集前にはなかった指摘だけを返す。

use crate::tr;
use super::python::{audit_python, text_findings};
use super::weaken::weakened;
use super::size::{self, is_new, known_sizes};
use super::types::{new_findings, rule, Finding};
use super::{cell_findings, code_ext, collect_findings, is_python, source_text};
use crate::common::{join_cwd, Decision, GateResult};
use crate::engine::fsutil::is_reachable;
use crate::exemptions::settle;
use crate::rx;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const MAX_BLOB: u64 = 1_000_000;

rx! {
    EXEMPT_HINT_RE = r"gate:\s*allow";
}

type Input = Map<String, Value>;

/// 文字列の項目。文字列以外が入っていれば JSON の表記で調べる。
fn field(input: &Input, key: &str) -> String {
    match input.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.replace("\r\n", "\n"),
        Some(other) => other.to_string(),
    }
}

/// 編集前の内容。新規なら空文字、大きすぎる・読めない場合は None。
fn read_before(path: &str) -> Option<String> {
    if !is_reachable(path) {
        return None;
    }
    let path = Path::new(path);
    if !path.exists() {
        return Some(String::new());
    }
    if fs::metadata(path).ok()?.len() > MAX_BLOB {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    Some(text.strip_prefix('\u{feff}').unwrap_or(&text).replace("\r\n", "\n"))
}

/// 置換を順に適用する。対象が見つからなければ None。
fn apply(before: &str, edits: &[&Input]) -> Option<String> {
    edits.iter().try_fold(before.to_string(), |text, edit| {
        let (old, new) = (field(edit, "old_string"), field(edit, "new_string"));
        if old.is_empty() {
            return Some(text + &new);
        }
        let all = edit.get("replace_all").and_then(Value::as_bool).unwrap_or(false);
        text.contains(&old).then(|| if all { text.replace(&old, &new) } else { text.replacen(&old, &new, 1) })
    })
}

fn code_mark(finding: &Finding) -> &str {
    finding.mark.split_once('|').map_or(&finding.mark, |p| p.1)
}

/// (増えた指摘, 編集後のすべての指摘) を返す。
fn compare(path: &str, before: &str, after: &str, is_write: bool, pieces: &[String]) -> (Vec<Finding>, Vec<Finding>) {
    let (mut added, all) = increase(path, before, after, is_write, pieces);
    if added.iter().any(|f| f.rule == size::RULE) {
        let known = known_sizes(path, before);
        added.retain(|f| is_new(f, &known));
    }
    (added, all)
}

fn increase(path: &str, before: &str, after: &str, is_write: bool, pieces: &[String]) -> (Vec<Finding>, Vec<Finding>) {
    let (mut old, mut new) = (collect_findings(path, before, true), collect_findings(path, after, true));
    let broken = new.iter().any(|f| f.rule == "PY-SYNTAX-01");
    if !broken || is_write || !is_python(&code_ext(path, after)) {
        return (new_findings(&old, &new), new);
    }
    // 複数回に分けた編集の途中では構文が崩れる。文字列検索どうしで比べ、構文は完了前に確認する。
    // 書き足した断片だけは、構文として読めれば構文木でも調べる
    let known: HashSet<&str> = old.iter().map(code_mark).collect();
    let fresh = |f: &Finding| f.rule != "PY-EXC-01" && !known.contains(code_mark(f));
    let extra: Vec<Finding> = pieces.iter().flat_map(|p| audit_python(p, false, false)).filter(fresh).collect();
    old.retain(|f| !f.rule.starts_with("PY-"));
    old.extend(text_findings(before));
    new.retain(|f| f.rule != "PY-SYNTAX-01");
    let mut added = new_findings(&old, &new);
    added.extend(extra.iter().cloned());
    new.extend(extra);
    (added, new)
}

/// 免除を反映して、判定にまとめる。
fn conclude(path: &str, content: &str, findings: Vec<Finding>, everything: &[Finding], session: &str) -> GateResult {
    let settled = if !findings.is_empty() && EXEMPT_HINT_RE.is_match(content) { settle(session, path, content, findings, everything) } else { findings.into_iter().map(|f| (f, None)).collect() };
    let mut lines: Vec<String> = Vec::new();
    let mut numbers: Vec<&str> = Vec::new();
    for (finding, number) in &settled {
        let line = finding.describe(path);
        if !lines.contains(&line) {
            lines.push(line);
        }
        numbers.extend(number.as_deref().filter(|n| !numbers.contains(n)));
    }
    if !numbers.is_empty() {
        lines.push(tr!("免除を申請しました。ユーザーが入力欄の先頭に [Allow {}] と書いて承認した後、同じ編集をもう一度行う", "Exemption requested. Repeat the same edit after the user approves it by starting a message with [Allow {}]", numbers.join(" ")));
    }
    let text = lines.join("\n");
    if settled.is_empty() {
        GateResult::allow()
    } else if settled.iter().any(|(f, _)| rule(f.rule).decision == Decision::Deny) {
        GateResult::deny(text)
    } else {
        GateResult::ask(text)
    }
}

/// 編集前のセルの内容。見つからなければ空文字（新しいセル扱い）。
fn old_cell(path: &str, id: Option<&Value>) -> String {
    let before = read_before(path).and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or_default();
    let cells = before.get("cells").and_then(Value::as_array).cloned().unwrap_or_default();
    cells.iter().find(|c| id.is_some() && c.get("id") == id).map(|c| source_text(c.get("source"))).unwrap_or_default()
}

fn audit_cell(path: &str, input: &Input, session: &str) -> GateResult {
    let mode = field(input, "edit_mode");
    if mode == "delete" {
        return GateResult::allow();
    }
    let (source, markdown) = (field(input, "new_source"), field(input, "cell_type") == "markdown");
    let everything = cell_findings(&source, markdown);
    let old = if mode == "insert" { Vec::new() } else { cell_findings(&old_cell(path, input.get("cell_id")), markdown) };
    conclude(path, &source, new_findings(&old, &everything), &everything, session)
}

/// Edit / Write / MultiEdit / NotebookEdit を監査する。
pub fn audit_edit(tool: &str, input: &Input, cwd: &str, session: &str) -> GateResult {
    let raw = [field(input, "file_path"), field(input, "notebook_path")].into_iter().find(|p| !p.is_empty()).unwrap_or_default();
    if raw.is_empty() {
        return GateResult::allow();
    }
    let path = join_cwd(&raw, cwd);
    if tool == "NotebookEdit" {
        return audit_cell(&path, input, session);
    }
    let edits: Vec<&Input> = if tool == "MultiEdit" { input.get("edits").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_object).collect() } else { vec![input] };
    let pieces: Vec<String> = edits.iter().map(|e| field(e, "new_string")).collect();
    let is_write = tool == "Write";
    let before = read_before(&path);
    let after = if is_write { Some(field(input, "content")) } else { before.as_ref().and_then(|b| apply(b, &edits)) };
    let before = if is_write { Some(before.unwrap_or_default()) } else { before };
    let (Some(before), Some(after)) = (before, after) else {
        // 比較対象がないので、断片だけを監査する
        let found = collect_findings(&path, &pieces.join("\n"), false);
        return conclude(&path, "", found, &[], session);
    };
    let (added, everything) = compare(&path, &before, &after, is_write, &pieces);
    let found = conclude(&path, &after, added, &everything, session);
    let weaker = weakened(&path, &before, &after);
    match found.decision {
        Decision::Deny => found,
        _ if weaker.is_empty() => found,
        Decision::Allow => GateResult::ask(weaker.join("\n")),
        Decision::Ask => GateResult::ask(format!("{}\n{}", found.reason, weaker.join("\n"))),
    }
}

