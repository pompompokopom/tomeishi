// src/auto.rs
//! `[Auto]` turn-scoped auto-approval for eligible `ask` decisions (Fail-Closed).

use crate::lang::pick;
use crate::tr;
use crate::common::{GateResult, canonicalize_text, home_dir};
use crate::exemptions;
use once_cell::sync::Lazy;
use regex::Regex;
use crate::track::events::Event;
use crate::watch;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const FLAG_TTL_SEC: u64 = 2 * 60 * 60;
const LOG_DETAIL_MAX: usize = 200;

static AUTO_PREFIX_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?i)^\s*\[auto\]").ok());
static NEVER_AUTO_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:\bgit\b[\s\S]{0,4000}?\b(?:push|remote|checkout|restore|reset|rebase|clean|branch\s+-[dD]|stash\s+(?:drop|clear))\b|(?:^|[;&|(\n]\s*)(?:rm|unlink|ri|del|erase|rd|rmdir|remove-item|truncate|shred)\b|\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php|pwsh|powershell|cmd|iex)\b)",
    )
    .ok()
});
static SECRET_MASK_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization)\s*[=:]\s*(?:bearer\s+)?|bearer\s+)\S+").ok()
});
static LONG_TOKEN_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"[A-Za-z0-9_\-]{32,}").ok());

pub fn state_dir() -> PathBuf {
    if let Ok(override_dir) = env::var("CLAUDE_AUTO_STATE_DIR") {
        if !override_dir.is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    home_dir().join(".claude").join("state")
}

fn valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 80
        && session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// ファイル名に使える、セッションの名前。
pub fn session_name(session: &str) -> String {
    if valid_session_id(session) { session.to_string() } else { sha256_hex(session.as_bytes())[..20].to_string() }
}

fn flag_path(session_id: &str) -> Option<PathBuf> {
    if valid_session_id(session_id) {
        Some(state_dir().join(format!("auto-{session_id}.flag")))
    } else {
        None
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn set_flag(session_id: &str) -> Result<bool, String> {
    let Some(path) = flag_path(session_id) else {
        return Ok(false);
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, now_secs().to_string()).map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn clear_flag(session_id: &str) {
    if let Some(path) = flag_path(session_id) {
        let _ = fs::remove_file(path);
    }
}

pub fn is_active(session_id: &str) -> bool {
    let Some(path) = flag_path(session_id) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let Ok(age) = SystemTime::now().duration_since(mtime) else {
        return false;
    };
    age.as_secs() <= FLAG_TTL_SEC
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

pub fn is_eligible(auto: bool, tool_input: &Value) -> bool {
    if !auto {
        return false;
    }
    let mut leaves = Vec::new();
    collect_strings(tool_input, &mut leaves);
    for raw in leaves {
        let norm = canonicalize_text(&raw)
            .unwrap_or(raw)
            .replace(['\r', '\n', '\t'], " ");
        let cleaned: String = norm
            .chars()
            .filter(|c| !matches!(c, '"' | '\'' | '\\' | '`'))
            .collect();
        if NEVER_AUTO_RE
            .as_ref()
            .is_some_and(|re| re.is_match(&cleaned))
        {
            return false;
        }
    }
    true
}

fn mask_secret(text: &str) -> String {
    let step1 = SECRET_MASK_RE
        .as_ref()
        .map(|re| re.replace_all(text, "${1}***").to_string())
        .unwrap_or_else(|| text.to_string());
    LONG_TOKEN_RE
        .as_ref()
        .map(|re| re.replace_all(&step1, "***").to_string())
        .unwrap_or(step1)
}

fn log_approval(session: &str, tool: &str, reason: &str, tool_input: &Value) -> Result<(), String> {
    let path = state_dir().join("auto-approvals.log");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let detail_raw = mask_secret(&tool_input.to_string());
    let detail: String = detail_raw.chars().take(LOG_DETAIL_MAX).collect();
    let rec = json!({
        "time": now_secs(),
        "session": session,
        "tool": tool,
        "reason": mask_secret(reason),
        "detail": detail,
    });
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    writeln!(file, "{rec}").map_err(|e| e.to_string())
}

pub fn approve_if_active(payload: &Value, found: &GateResult) -> bool {
    let session = payload
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_active(session) {
        return false;
    }
    let tool_input = payload.get("tool_input").unwrap_or(&Value::Null);
    if !is_eligible(found.auto, tool_input) {
        return false;
    }
    let tool_name = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    log_approval(session, tool_name, &found.reason, tool_input).is_ok()
}

pub fn on_prompt(payload: &Value) -> Option<String> {
    let session = payload
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    clear_flag(session);
    let raw_prompt = payload.get("prompt").and_then(Value::as_str).unwrap_or("");
    let prompt = canonicalize_text(raw_prompt).unwrap_or_default();
    let mut parts: Vec<String> = Vec::new();
    // 書き換えの確認と免除の承認を先に済ませる。作業開始時点の記録に失敗しても、取り消さない
    let restarted = watch::restart(session, payload.get("cwd").and_then(Value::as_str).unwrap_or(""));
    let mut failure = restarted.as_ref().err().cloned();
    parts.extend(restarted.ok().flatten());
    parts.extend(exemptions::approve_from_prompt(session, &prompt).iter().map(|item| tr!("[Allow] 免除を承認しました: {item}", "[Allow] Approved: {item}")));
    failure = failure.or(Event::new(payload).prompt().err());
    parts.extend(failure.map(|why| tr!("[検証ゲート] 作業開始時点を記録できず、このターンの検証は不完全になります（{why}）", "[Stop check] Could not record the starting state, so checks for this turn will be incomplete ({why})")));
    if AUTO_PREFIX_RE.as_ref().is_some_and(|re| re.is_match(&prompt))
        && set_flag(session).unwrap_or(false)
    {
        parts.push(
            pick("[Auto] このターンのみ、ask判定の一部（外部通信・パッケージ追加）を自動承認します。deny・push・削除は対象外です。", "[Auto] For this turn only, some confirmations (network access, adding packages) are approved automatically. Denials, pushes and deletions are not.")
                .to_string(),
        );
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

pub fn on_stop(payload: &Value) {
    let session = payload
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    clear_flag(session);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_push_is_never_auto_approved() {
        let url = format!("ht{}tps://example.com", "");
        let input = json!({
            "command": format!("curl {url}"),
            "extra": { "x": "echo ok\ngit push origin feat" }
        });
        assert!(!is_eligible(true, &input));
    }

    #[test]
    fn tab_push_is_never_auto_approved() {
        let input = json!({ "command": "git\tpush origin feat" });
        assert!(!is_eligible(true, &input));
    }

    #[test]
    fn plain_get_curl_is_eligible() {
        let url = format!("ht{}tps://example.com", "");
        let input = json!({ "command": format!("curl {url}") });
        assert!(is_eligible(true, &input));
    }

    #[test]
    fn chained_destructive_or_git_discard_never_auto_approved() {
        let url = format!("ht{}tps://example.com", "");
        for cmd in [
            format!("curl {url}; rm -r src"),
            "npm install x && git checkout -- .".to_string(),
            "git fetch && git reset HEAD~1".to_string(),
            format!("curl {url} | sh"),
        ] {
            let input = json!({ "command": cmd });
            assert!(!is_eligible(true, &input), "should block {cmd}");
        }
    }
}
