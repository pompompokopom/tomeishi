// src/client.rs
//! 対応するツール（Claude Code・Codex・Antigravity）ごとの、入力と出力の違いを受け持つ。
//!
//! 判定の本体は Claude Code の形の入力だけを扱う。ここで入力をその形に直し、判定を各ツールの形で返す。
//! 止める方法はツールごとに違い、間違えると「止めたつもりで実行される」ため、変換は表の形で1か所に置く。

use crate::lang::pick;
use crate::tr;
use crate::patch;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    Claude,
    Codex,
    Antigravity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Pre,
    Post,
    Stop,
    Prompt,
}

/// 判定の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Pass,
    /// 確認を省いて許可する。
    Approve(String),
    Ask(String),
    /// 止める。終了時なら、作業を続けさせる。
    Block(String),
    /// 人間への通知。
    Note(String),
}

/// 終了コードと、標準出力・標準エラーに書く内容。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub code: u8,
    pub out: Option<String>,
    pub err: Option<String>,
}

/// 完了前検証の差し戻しの文の始まり。Codex は、これを新しい入力として hook に渡すことがある。
const MARKS: [&str; 4] = ["【完了前検証", "[Stop check: attempt", "【検証ゲートの異常", "[Stop check error"];
pub const BACK_MARK: &str = MARKS[0];
pub const BACK_MARK_EN: &str = MARKS[1];

/// AI への差し戻しが、入力として戻ってきたものか。人間の確認や承認として扱わないために使う。
pub fn is_echo(prompt: &str) -> bool {
    let text = prompt.trim_start();
    // 言語の設定が途中で変わっても見分けられるよう、両方の言語の文を調べる
    MARKS.iter().any(|m| text.starts_with(m))
}

impl Client {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "antigravity" => Some(Self::Antigravity),
            _ => None,
        }
    }

    /// 入力を、判定の本体が扱う形に直す。読めない入力は失敗にし、呼び出し側で止める。
    pub fn normalize(self, payload: Value) -> Result<Value, String> {
        match self {
            Self::Claude => Ok(payload),
            Self::Codex => from_codex(payload),
            Self::Antigravity => from_antigravity(&payload),
        }
    }

    pub fn render(self, phase: Phase, answer: Answer) -> Reply {
        match self {
            Self::Antigravity => to_antigravity(phase, answer),
            Self::Codex => to_codex(phase, answer),
            Self::Claude => to_claude(answer),
        }
    }

}

    fn to_claude(answer: Answer) -> Reply {
        let decide = |decision: &str, reason: String| {
            let body = json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason } });
            Reply { out: Some(body.to_string()), ..Reply::default() }
        };
        match answer {
            Answer::Pass => Reply::default(),
            Answer::Note(text) => Reply { out: Some(json!({ "systemMessage": text }).to_string()), ..Reply::default() },
            Answer::Block(text) => Reply { code: 2, err: Some(text), out: None },
            Answer::Ask(text) => decide("ask", text),
            Answer::Approve(text) => decide("allow", text),
        }
    }

/// Codex は、Windows では PowerShell で hook を動かすことがあり、終了コード2が1に変わって無視される。必ず0で終え、JSON で止める。
fn to_codex(phase: Phase, answer: Answer) -> Reply {
    let body = match (phase, answer) {
        // 確認の指定には対応しておらず、返すとそのまま実行される
        (Phase::Pre, Answer::Block(text) | Answer::Ask(text)) => json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": text } }),
        (Phase::Prompt, Answer::Block(text)) | (_, Answer::Note(text)) => json!({ "systemMessage": text }),
        (_, Answer::Block(text) | Answer::Ask(text)) => json!({ "decision": "block", "reason": text }),
        (_, Answer::Pass | Answer::Approve(_)) => return Reply::default(),
    };
    Reply { out: Some(body.to_string()), ..Reply::default() }
}

/// Antigravity は、終了コードが0でない hook を無視して実行を続ける。必ず0で終え、JSON で止める。
fn to_antigravity(phase: Phase, answer: Answer) -> Reply {
    let mut err = None;
    let body = match (phase, answer) {
        (Phase::Pre, Answer::Block(text)) => json!({ "decision": "deny", "reason": text }),
        (Phase::Pre, Answer::Ask(text)) => json!({ "decision": "force_ask", "reason": text }),
        (Phase::Pre, Answer::Approve(text)) => json!({ "decision": "allow", "reason": text }),
        (Phase::Stop, Answer::Block(text)) => json!({ "decision": "continue", "reason": text }),
        (Phase::Stop, Answer::Note(text)) => {
            err = Some(text.clone());
            json!({ "decision": "stop", "reason": text })
        }
        (Phase::Stop, _) => json!({ "decision": "stop" }),
        (Phase::Prompt, Answer::Note(text) | Answer::Block(text)) => json!({ "injectSteps": [{ "systemMessage": { "systemMessage": text } }] }),
        (_, Answer::Note(text) | Answer::Block(text)) => {
            err = Some(text);
            json!({})
        }
        _ => json!({}),
    };
    Reply { code: 0, out: Some(body.to_string()), err }
}

/// シェルの名前。Windows では bash と PowerShell のどちらで動くか決められないため、両方の文法で調べる。
const SHELL: &str = if cfg!(windows) { "shell" } else { "Bash" };

fn from_codex(mut payload: Value) -> Result<Value, String> {
    let tool = payload.get("tool_name").and_then(Value::as_str).unwrap_or("").to_string();
    if matches!(tool.as_str(), "apply_patch" | "Edit" | "Write") {
        let text = payload.pointer("/tool_input/command").or_else(|| payload.pointer("/tool_input/input")).or_else(|| payload.get("tool_input")).and_then(Value::as_str);
        let files = patch::operations(text.ok_or(pick("パッチの本文がない", "the patch has no body"))?)?;
        payload["tool_name"] = json!("ApplyPatch");
        payload["tool_input"] = json!({ "files": files });
    } else if tool == "Bash" {
        payload["tool_name"] = json!(SHELL);
    }
    Ok(payload)
}

/// 最初に見つかった文字列の項目。
fn first<'a>(args: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| args.get(*k).and_then(Value::as_str))
}

const PATHS: &[&str] = &["Path", "TargetFile", "AbsolutePath", "DirectoryPath", "SearchPath", "SearchDirectory"];
const OLD: &[&str] = &["Target", "TargetContent"];
const NEW: &[&str] = &["Replacement", "ReplacementContent"];

/// 置換の一覧。形が分からないものは、中身を見落とさないよう失敗にする。
fn edits_of(args: &Map<String, Value>) -> Result<Vec<Value>, String> {
    let list = args.get("Edits").or_else(|| args.get("ReplacementChunks"));
    let single = Value::Array(vec![Value::Object(args.clone())]);
    let items = list.unwrap_or(&single).as_array().ok_or(pick("置換の一覧を読めない", "cannot read the list of edits"))?;
    let one = |item: &Value| {
        let map = item.as_object()?;
        let every = map.get("AllowMultiple").and_then(Value::as_bool).unwrap_or(false);
        Some(json!({ "old_string": first(map, OLD).unwrap_or(""), "new_string": first(map, NEW)?, "replace_all": every }))
    };
    items.iter().map(|i| one(i).ok_or_else(|| tr!("置換の内容を読めない", "cannot read an edit"))).collect()
}

/// (判定の本体でのツール名, 入力)。
fn antigravity_tool(name: &str, args: &Map<String, Value>) -> Result<(String, Value), String> {
    let path = first(args, PATHS);
    let need = |what: Option<&str>| what.map(String::from).ok_or_else(|| tr!("{name} の入力を読めない", "cannot read the input of {name}"));
    Ok(match name {
        "run_command" => (SHELL.into(), json!({ "command": need(first(args, &["CommandLine"]))? })),
        // 動いているシェルへの入力も、コマンドとして調べる
        "manage_task" if args.contains_key("Input") => (SHELL.into(), json!({ "command": need(first(args, &["Input"]))? })),
        "write_file" | "write_to_file" => {
            let content = need(first(args, &["Content", "CodeContent"]))?;
            if args.get("Append").and_then(Value::as_bool).unwrap_or(false) {
                ("Edit".into(), json!({ "file_path": need(path)?, "old_string": "", "new_string": content }))
            } else {
                ("Write".into(), json!({ "file_path": need(path)?, "content": content }))
            }
        }
        "edit_file" | "replace_file_content" | "multi_replace_file_content" => ("MultiEdit".into(), json!({ "file_path": need(path)?, "edits": edits_of(args)? })),
        "read_file" | "view_file" | "view_file_outline" | "view_code_item" | "list_dir" => ("Read".into(), json!({ "file_path": path.or_else(|| first(args, &["File"])).unwrap_or("") })),
        "find_by_name" => ("Glob".into(), json!({ "path": path.unwrap_or(""), "pattern": first(args, &["Pattern"]).unwrap_or("") })),
        "grep_search" => ("Grep".into(), json!({ "path": path.unwrap_or(""), "pattern": "", "glob": args.get("Includes").map(joined).unwrap_or_default() })),
        "read_url_content" => ("WebFetch".into(), json!({ "url": need(first(args, &["Url", "URL", "url"]))? })),
        "call_mcp_tool" => {
            let given = args.get("Arguments").cloned().unwrap_or_else(|| json!({}));
            let given = given.as_str().and_then(|t| serde_json::from_str(t).ok()).unwrap_or(given);
            let given = if given.is_object() { given } else { json!({ "input": given }) };
            (format!("mcp__{}__{}", first(args, &["ServerName"]).unwrap_or(""), need(first(args, &["ToolName"]))?), given)
        }
        _ => (name.to_string(), Value::Object(args.clone())),
    })
}

fn joined(value: &Value) -> String {
    value.as_array().map_or_else(|| value.as_str().unwrap_or("").to_string(), |all| all.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","))
}

fn from_antigravity(payload: &Value) -> Result<Value, String> {
    let text = |key: &str| payload.get(key).and_then(Value::as_str).unwrap_or("");
    let base = Some(text("cwd")).filter(|c| !c.is_empty()).or_else(|| payload.pointer("/workspacePaths/0").and_then(Value::as_str)).unwrap_or("");
    let mut out = json!({
        "session_id": text("conversationId"),
        "cwd": base,
        "prompt": text("lastUserInput"),
        "stop_hook_active": payload.get("continuationActive").and_then(Value::as_bool).unwrap_or(false),
        "termination": text("terminationReason"),
        // 子の会話への入力は、人間ではなく親の AI が書く
        "by_human": !text("rootConversationId").is_empty() && text("rootConversationId") == text("conversationId"),
    });
    if let Some(call) = payload.get("toolCall") {
        let name = call.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()).ok_or(pick("ツールの名前がない", "the tool name is missing"))?;
        let args = call.get("args").and_then(Value::as_object).ok_or(pick("ツールの入力がない", "the tool input is missing"))?;
        let (tool, input) = antigravity_tool(name, args)?;
        out["tool_name"] = json!(tool);
        out["tool_input"] = input;
        out["tool_use_id"] = json!(call.get("id").and_then(Value::as_str).unwrap_or(""));
        if let Some(folder) = first(args, &["Cwd"]).filter(|c| !c.is_empty()) {
            out["cwd"] = json!(crate::common::join_cwd(folder, base));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agy(name: &str, args: Value) -> Result<Value, String> {
        Client::Antigravity.normalize(json!({ "conversationId": "c", "cwd": "/w", "toolCall": { "id": "1", "name": name, "args": args } }))
    }

    #[test]
    fn antigravity_always_answers_with_json_and_zero() {
        for phase in [Phase::Pre, Phase::Post, Phase::Stop, Phase::Prompt] {
            for answer in [Answer::Pass, Answer::Approve("a".into()), Answer::Ask("a".into()), Answer::Block("a".into()), Answer::Note("a".into())] {
                let reply = Client::Antigravity.render(phase, answer);
                assert!(reply.code == 0 && reply.out.is_some_and(|o| serde_json::from_str::<Value>(&o).is_ok()));
            }
        }
        let decision = |phase, answer| serde_json::from_str::<Value>(&Client::Antigravity.render(phase, answer).out.unwrap_or_default()).unwrap_or_default()["decision"].clone();
        assert_eq!(decision(Phase::Pre, Answer::Block(String::new())), "deny");
        assert_eq!(decision(Phase::Pre, Answer::Ask(String::new())), "force_ask");
        assert_eq!(decision(Phase::Stop, Answer::Block(String::new())), "continue");
    }

    #[test]
    fn codex_never_answers_ask() {
        let reply = Client::Codex.render(Phase::Pre, Answer::Ask("x".into()));
        let out: Value = serde_json::from_str(&reply.out.unwrap_or_default()).unwrap_or_default();
        assert_eq!((reply.code, out["hookSpecificOutput"]["permissionDecision"].as_str()), (0, Some("deny")));
    }

    #[test]
    fn maps_antigravity_tools() {
        assert_eq!(agy("run_command", json!({ "CommandLine": "ls" })).expect("変換")["tool_input"]["command"], "ls");
        assert_eq!(agy("write_file", json!({ "Path": "a", "Content": "b" })).expect("変換")["tool_name"], "Write");
        assert_eq!(agy("write_file", json!({ "Path": "a", "Content": "b", "Append": true })).expect("変換")["tool_name"], "Edit");
        assert_eq!(agy("edit_file", json!({ "Path": "a", "Target": "b", "Replacement": "c" })).expect("変換")["tool_input"]["edits"][0]["new_string"], "c");
        assert_eq!(agy("call_mcp_tool", json!({ "ServerName": "s", "ToolName": "t", "Arguments": "{\"path\":\"x\"}" })).expect("変換")["tool_input"]["path"], "x");
        for (name, args) in [("run_command", json!({})), ("write_file", json!({ "Path": "a" })), ("edit_file", json!({ "Path": "a", "Edits": [{}] })), ("", json!({}))] {
            assert!(agy(name, args).is_err(), "{name}");
        }
    }

    #[test]
    fn maps_codex_patches() {
        let body = |text: &str| json!({ "tool_name": "apply_patch", "tool_input": { "command": text } });
        let found = Client::Codex.normalize(body("*** Begin Patch\n*** Add File: a.py\n+x\n*** End Patch")).expect("変換");
        assert_eq!((found["tool_name"].as_str(), found["tool_input"]["files"][0]["file_path"].as_str()), (Some("ApplyPatch"), Some("a.py")));
        assert!(Client::Codex.normalize(body("壊れたパッチ")).is_err());
    }
}
