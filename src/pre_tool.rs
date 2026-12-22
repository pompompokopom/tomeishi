// src/pre_tool.rs
//! PreToolUse evaluator covering Read/Grep/Glob/Write/Edit/Bash/PowerShell/WebFetch/MCP.

use crate::lang::pick;
use crate::tr;
use crate::audit::audit_edit;
use crate::audit::weaken::is_test_path;
use crate::common::{check_write_protection, is_sensitive_path, join_cwd, Decision, GateResult};
use crate::engine::budget;
use crate::engine::gate::{check_shell_command, with_fix};
use crate::engine::tools::{check_other_tool, is_targeted_glob};
use crate::engine::web::check_webfetch;
use serde_json::Value;
use std::env;
use std::path::Path;

const PATH_KEYS: &[&str] = &["file_path", "notebook_path", "path"];
fn check_read_tool(tool_input: &serde_json::Map<String, Value>, cwd: &str) -> GateResult {
    for key in PATH_KEYS {
        if let Some(val) = tool_input.get(*key).and_then(Value::as_str) {
            if !val.is_empty() {
                let full = join_cwd(val, cwd);
                if let Some(msg) = is_sensitive_path(&full, true) {
                    return with_fix(GateResult::deny(msg));
                }
            }
        }
    }
    let pattern = tool_input
        .get("glob")
        .or_else(|| tool_input.get("pattern"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if is_targeted_glob(pattern) {
        return GateResult::deny(tr!(
            "SEC-01 機密ファイルを狙う検索パターン（{pattern}） → 対象の拡張子を指定する", "SEC-01 Search pattern aimed at secret files ({pattern}) → Name the file types to search"
        ));
    }
    GateResult::allow()
}

fn check_write_tool(
    session: &str,
    tool_name: &str,
    tool_input: &serde_json::Map<String, Value>,
    cwd: &str,
) -> GateResult {
    let mut asked: Option<GateResult> = None;
    for key in PATH_KEYS {
        if let Some(val) = tool_input.get(*key).and_then(Value::as_str) {
            if !val.is_empty() {
                let full = join_cwd(val, cwd);
                let found = with_fix(check_write_protection(&full));
                if found.decision == Decision::Deny {
                    return found;
                }
                if !found.is_allow() && asked.is_none() {
                    asked = Some(found);
                }
            }
        }
    }
    if tool_name == "Delete" {
        let path = tool_input.get("file_path").and_then(Value::as_str).unwrap_or("");
        let removes_test = is_test_path(&join_cwd(path, cwd)).then(|| GateResult::ask(tr!("TEST-WEAK-01 テストファイルの削除: {path} → 消す理由を示して承認を得る", "TEST-WEAK-01 Deleting a test file: {path} → Explain why and get approval")));
        return asked.or(removes_test).unwrap_or_else(GateResult::allow);
    }
    let audited = audit_edit(tool_name, tool_input, cwd, session);
    if audited.decision == Decision::Deny {
        audited
    } else {
        asked.unwrap_or(audited)
    }
}

/// 1つの操作で複数のファイルを書くパッチ。すべて調べ、deny は ask より優先する。
fn check_patch(session: &str, input: &serde_json::Map<String, Value>, cwd: &str) -> GateResult {
    let mut results: Vec<GateResult> = Vec::new();
    for file in input.get("files").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_object) {
        let tool = file.get("tool").and_then(Value::as_str).unwrap_or("Write");
        results.push(check_write_tool(session, tool, file, cwd));
    }
    let worst = results.iter().position(|r| r.decision == Decision::Deny).or_else(|| results.iter().position(|r| !r.is_allow()));
    worst.map_or_else(GateResult::allow, |at| results.swap_remove(at))
}

/// 文字列であるはずの項目に、配列や数値が入っていれば、その名前。読み飛ばすと無検査で通るため拒否する。
fn non_text_key(tool_name: &str, input: &serde_json::Map<String, Value>) -> Option<&'static str> {
    let keys: &[&'static str] = match tool_name {
        "Bash" | "PowerShell" => &["command"],
        "Read" | "Grep" | "Glob" => &["file_path", "path", "pattern", "glob"],
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => &["file_path", "notebook_path", "path"],
        "WebFetch" => &["url"],
        _ => &[],
    };
    let odd = |key: &&&'static str| input.get(**key).is_some_and(|v| !v.is_string() && !v.is_null());
    keys.iter().find(odd).copied()
}

pub fn evaluate_pre_tool_with_session(payload: &Value, session: &str) -> GateResult {
    let tool_name = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let tool_input = match payload.get("tool_input").and_then(Value::as_object) {
        Some(obj) => obj,
        None => {
            return GateResult::deny(
                pick("GATE-01 解析できない tool_input → 引数を JSON オブジェクトで渡す", "GATE-01 Cannot parse tool_input → Pass the arguments as a JSON object"),
            )
        }
    };
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            env::current_dir()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| Path::new(".").to_string_lossy().to_string())
        });

    if let Some(key) = non_text_key(tool_name, tool_input) {
        return GateResult::deny(tr!("GATE-01 解析できない {key} → 文字列で渡す", "GATE-01 Cannot parse {key} → Pass it as a string"));
    }
    budget::start();
    match tool_name {
        "Bash" | "PowerShell" => check_shell_command(
            tool_input
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or(""),
            tool_name,
            &cwd,
        ),
        "Read" | "Grep" | "Glob" => check_read_tool(tool_input, &cwd),
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            check_write_tool(session, tool_name, tool_input, &cwd)
        }
        "ApplyPatch" => check_patch(session, tool_input, &cwd),
        "WebFetch" => check_webfetch(tool_input.get("url").and_then(Value::as_str).unwrap_or("")),
        _ => check_other_tool(tool_name, tool_input, &cwd),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_values_that_are_not_text() {
        for (tool, input) in [
            ("Bash", json!({ "command": ["rm", "-rf", "/"] })),
            ("Write", json!({ "file_path": ["a.py"], "content": "" })),
            ("Read", json!({ "file_path": 1 })),
            ("WebFetch", json!({ "url": {} })),
        ] {
            let payload = json!({ "tool_name": tool, "tool_input": input });
            assert_eq!(evaluate_pre_tool_with_session(&payload, "").decision, Decision::Deny, "{tool}");
        }
        let payload = json!({ "tool_name": "Bash", "tool_input": { "command": "ls" } });
        assert!(evaluate_pre_tool_with_session(&payload, "").is_allow());
    }
}
