// src/engine/tools.rs
//! Bash・Read・Edit 以外のツール（MCP・検索）の判定。

use super::fsutil::fnmatch;
use super::gate::{check_shell_command, protected_decision, unreadable, with_fix};
use super::rx::group;
use super::tokens::expand_braces;
use crate::common::{canonicalize_text, check_write_protection, is_allowed_env_sample, is_sensitive_path, join_cwd, Decision, GateResult, SECRET_DIR_NAMES};
use crate::rx;
use serde_json::{Map, Value};
use std::collections::HashMap;

const SECRET_SAMPLES: &[&str] = &[".env", ".env.local", ".env.production", ".envrc", "prod.env", "server.key", "cert.pem", "id_rsa", "credentials.json", ".netrc"];
const NORMAL_SAMPLES: &[&str] = &["app.py", "index.ts", "README.md", "package.json", "src", "docs"];
/// コマンドかもしれない項目。
const MAYBE_SHELL_KEYS: &[&str] = &["input", "args", "argv", "arguments", "code", "stdin", "source", "line", "expression", "program", "sql"];
const FOLDER_KEYS: &[&str] = &["cwd", "workdir", "working_dir", "working_directory", "workingdirectory", "directory", "dir", "folder", "root", "base", "base_path", "parent"];
const NAME_KEYS: &[&str] = &["filename", "file_name", "file", "name", "path", "basename", "relative_path"];
const PATCH_KEYS: &[&str] = &["patch", "diff", "changes", "input"];
const TEXT_KEYS: &[&str] = &["content", "contents", "text", "body", "message", "description", "prompt", "title", "summary", "query", "old_string", "new_string"];
const READ_WORDS: &[&str] = &["read", "get", "list", "search", "find", "view", "show", "stat", "query", "describe", "info", "tree", "head", "tail", "context", "status", "logs"];
const WRITE_WORDS: &[&str] = &[
    "write", "edit", "create", "delete", "move", "copy", "set", "put", "update", "remove", "save", "append", "rename", "patch", "run", "exec", "execute", "insert", "replace", "upload", "apply", "install",
    "send", "post", "batch", "mkdir", "touch", "export", "dump", "clear", "reset", "drop", "truncate", "overwrite", "purge", "destroy", "sync", "push", "merge", "commit", "chmod", "chown", "download",
    "generate", "record", "restore", "import", "clone", "init", "screenshot", "extract", "unzip", "convert", "render", "start", "add",
];
/// ファイルを変更しない、本体のツール。
const PASSIVE_TOOLS: &[&str] = &[
    "Read", "Grep", "Glob", "WebFetch", "WebSearch", "ToolSearch", "TodoWrite", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "AskUserQuestion", "Skill", "Agent", "Task", "ExitPlanMode",
    "EnterPlanMode", "ListMcpResourcesTool", "ReadMcpResourceTool",
];
const MAX_JSON: usize = 200_000;
const MAX_DEPTH: usize = 40;

rx! {
    SHELL_KEY_RE = r"(?i)(?:^|_)(?:commands?|cmd|cmdline|shell|script|commandline|bash|powershell)(?:$|_)";
    SAVE_KEY_RE = r"(?i)(?:^|_)(?:save|out|output|dest|destination|target|to|export|download)(?:$|_)";
    PATCH_PATH_RE = r"(?m)^(?:\+\+\+|---|\*\*\* (?:Update|Add|Delete) File:)[ \t]+(?:[ab]/)?([^\t\r\n]+)";
    PATH_KEY_RE = r"(?i)(?:^|[_\-])(?:path|file|filename|url|uri|dir|directory|folder|target|source|destination|dest|src|dst|from|to)s?(?:$|[_\-])";
    PATTERN_GAP_RE = r"[\s,]+(?![^{}]*\})";
    LONE_BRACE_RE = r"\{([^{},]*)\}";
    CAMEL_RE = r"([a-z])([A-Z])";
    PATH_HEAD_RE = r"(?:[A-Za-z]:|~|\.{1,2})?[\\/]";
    PATH_SHAPE_RE = r"[/\\]|^\.";
}

/// 機密ファイルや機密フォルダを直接狙う検索パターンか。空白やカンマで並べた複数のパターンも調べる。
pub fn is_targeted_glob(pattern: &str) -> bool {
    let text = pattern.replace("[^", "[!");
    let marked = PATTERN_GAP_RE.replace(&text, |_| "\0".into());
    marked.split('\0').filter(|p| !p.is_empty()).any(is_targeted)
}

fn is_targeted(pattern: &str) -> bool {
    let Ok(text) = canonicalize_text(pattern) else { return true };
    let slashed = text.replace('\\', "/");
    let segments: Vec<&str> = slashed.split('/').filter(|s| !s.is_empty()).collect();
    segments.iter().enumerate().any(|(index, segment)| {
        let plain = LONE_BRACE_RE.replace(segment, |c| group(segment, c, 1).unwrap_or("").into());
        let Ok(options) = expand_braces(&plain) else { return true };
        options.iter().any(|alt| {
            let matches_any = |names: &[&str]| names.iter().any(|n| fnmatch(n, alt));
            if alt.chars().all(|c| matches!(c, '*' | '?')) || matches_any(NORMAL_SAMPLES) {
                return false;
            }
            matches_any(SECRET_DIR_NAMES) || index + 1 == segments.len() && matches_any(SECRET_SAMPLES) && !is_allowed_env_sample(alt)
        })
    })
}

/// camelCase を _ 区切りにする。
fn snake(name: &str) -> String {
    CAMEL_RE.replace(name, |c| format!("{}_{}", group(name, c, 1).unwrap_or(""), group(name, c, 2).unwrap_or("")))
}

/// シェルのコマンドを渡す項目名か。
pub fn runs_shell(key: &str) -> bool {
    SHELL_KEY_RE.is_match(&snake(key).replace('-', "_"))
}

fn has(list: &[&str], key: &str) -> bool {
    list.contains(&key.to_lowercase().as_str())
}

/// 入れ子の中の文字列を (項目名, 値) で集める。文字列だけの配列、フォルダと名前の組は、つないだものも加える。
pub fn strings(value: &Value, key: &str, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > MAX_DEPTH {
        out.push(("path".into(), "\0".into())); // 深すぎて調べきれない入力は、解釈できないものとして拒否する
        return;
    }
    match value {
        Value::String(text) => {
            out.push((key.into(), text.clone()));
            if has(PATCH_KEYS, key) {
                out.extend(PATCH_PATH_RE.all(text).iter().filter_map(|c| group(text, c, 1)).map(|p| ("path".into(), p.trim().into())));
            }
            if text.trim_start().starts_with(['{', '[']) && text.len() < MAX_JSON && !has(TEXT_KEYS, key) {
                if let Ok(inner) = serde_json::from_str::<Value>(text) {
                    strings(&inner, key, depth + 1, out);
                }
            }
        }
        Value::Object(map) => object_strings(map, depth, out),
        Value::Array(items) => {
            let words: Option<Vec<&str>> = items.iter().map(Value::as_str).collect();
            if let Some(words) = words.filter(|w| w.len() > 1) {
                out.push((key.into(), words.join(" ")));
            }
            items.iter().for_each(|v| strings(v, key, depth + 1, out));
        }
        _ => {}
    }
}

fn object_strings(map: &Map<String, Value>, depth: usize, out: &mut Vec<(String, String)>) {
    let low: HashMap<String, &str> = map.iter().filter_map(|(k, v)| Some((k.to_lowercase(), v.as_str()?))).collect();
    for folder in FOLDER_KEYS.iter().filter_map(|f| low.get(*f)) {
        out.extend(NAME_KEYS.iter().filter_map(|n| low.get(*n)).map(|name| ("path".into(), format!("{folder}/{name}"))));
    }
    for (key, value) in map {
        out.push((String::new(), key.clone())); // {パス: 内容} の形に備え、項目名も調べる
        strings(value, key, depth + 1, out);
    }
}

/// 名前から、読み取りだけのツールと分かるか。
pub fn is_reading_tool(tool_name: &str) -> bool {
    if PASSIVE_TOOLS.contains(&tool_name) {
        return true;
    }
    let own = snake(tool_name.rsplit("__").next().unwrap_or("")).to_lowercase();
    let words: Vec<&str> = own.split(|c: char| !c.is_ascii_lowercase()).collect();
    words.iter().any(|w| READ_WORDS.contains(w)) && !words.iter().any(|w| WRITE_WORDS.contains(w))
}

fn is_path_like(key: &str, text: &str) -> bool {
    if text.is_empty() || text.chars().count() > 4096 || text.contains('\n') {
        return false;
    }
    if PATH_KEY_RE.is_match(&snake(key)) {
        return true;
    }
    !has(TEXT_KEYS, key) && (PATH_HEAD_RE.starts(text) || !text.contains(char::is_whitespace) && PATH_SHAPE_RE.is_match(text))
}

/// MCP など。コマンドとパスらしき項目をすべて調べる。deny は ask より優先する。
pub fn check_other_tool(tool_name: &str, input: &Map<String, Value>, cwd: &str) -> GateResult {
    let folder = input.iter().filter(|(k, _)| has(&FOLDER_KEYS[..5], k)).find_map(|(_, v)| v.as_str().filter(|t| !t.is_empty()));
    let shell_cwd = folder.map_or_else(|| cwd.to_string(), |f| join_cwd(f, cwd));
    let mut items = Vec::new();
    object_strings(input, 0, &mut items);
    let mut asked: Option<GateResult> = None;
    for (key, text) in items {
        let mut found = GateResult::allow();
        if runs_shell(&key) {
            found = check_shell_command(&text, tool_name, &shell_cwd);
        } else if has(MAYBE_SHELL_KEYS, &key) {
            found = protected_decision(&text, tool_name, &shell_cwd);
        }
        if found.is_allow() && is_path_like(&key, &text) {
            found = check_path(tool_name, &key, &text, cwd);
        }
        if found.decision == Decision::Deny {
            return with_fix(found);
        }
        if !found.is_allow() && asked.is_none() {
            asked = Some(with_fix(found));
        }
    }
    asked.unwrap_or_else(GateResult::allow)
}

fn check_path(tool_name: &str, key: &str, text: &str, cwd: &str) -> GateResult {
    if text.contains('\0') {
        return unreadable("Null byte detected in input");
    }
    let path = join_cwd(text, cwd);
    let reading = is_reading_tool(tool_name) && !SAVE_KEY_RE.is_match(key);
    match is_sensitive_path(&path, reading) {
        Some(message) => GateResult::deny(message),
        None if reading => GateResult::allow(),
        None => check_write_protection(&path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targeted_globs() {
        for bad in ["**/.env*", "**/{.env,a.ts}", "secrets/**", "*.pem", "a.ts,.e?v", "**/.[^x]nv"] {
            assert!(is_targeted_glob(bad), "{bad}");
        }
        for good in ["**/*.ts", "*", ".env.example", "src/**/*.{ts,tsx}", "TODO"] {
            assert!(!is_targeted_glob(good), "{good}");
        }
    }

    #[test]
    fn tool_names() {
        assert!(is_reading_tool("mcp__fs__readFile"));
        assert!(!is_reading_tool("mcp__fs__read_and_write"));
        assert!(!is_reading_tool("mcp__x__frobnicate"));
        assert!(runs_shell("shellCommand") && !runs_shell("commander"));
    }
}
