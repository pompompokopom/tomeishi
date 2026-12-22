// src/exemptions.rs
//! Quality-rule exemption ledger (`# gate: allow[RULE] - reason` -> user `[Allow <10-hex>]`).

use crate::tr;
use crate::audit::types::{rule, split_lines, squash, Finding};
use crate::auto::{now_secs, sha256_hex, state_dir};
use crate::track::files::{lock, write_whole};
use serde_json::Value;
use crate::track::git::path_key;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;

static COMMENT_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(
        r"(?:^|\s)(?:#|//|/\*|<!--)\s*gate:\s*allow(?:\[\s*([A-Z]+(?:-[A-Z]+)*-\d+)\s*\])?\s*-\s*(\S.{9,200})",
    )
    .ok()
});
static APPROVE_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?i)^\s*\[allow\s+((?:[0-9a-f]{10}[\s,]*)+)\]").ok());
static HEX_ID_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"(?i)[0-9a-f]{10}").ok());

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExemptionEntry {
    pub session: String,
    pub rule: String,
    pub path: String,
    pub reason: String,
    pub approved: bool,
    pub at: u64,
}

const KEEP_SECS: u64 = 7 * 24 * 60 * 60;

fn ledger_path() -> PathBuf {
    state_dir().join("rs-ledger.json")
}

fn load_ledger() -> BTreeMap<String, ExemptionEntry> {
    let path = ledger_path();
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => BTreeMap::new(),
    }
}

fn save_ledger(ledger: &BTreeMap<String, ExemptionEntry>) -> Result<(), String> {
    write_whole(&ledger_path(), &serde_json::to_string(ledger).map_err(|e| e.to_string())?)
}

pub fn exemption_id(
    path: &str,
    rule: &str,
    reason: &str,
    target: &str,
    context: &str,
    order: usize,
) -> String {
    let source = [
        rule,
        &path_key(path, ""), // 短い名前やリンク越しでも、編集前と完了前で同じ番号にする
        reason,
        target,
        context,
        &order.to_string(),
    ]
    .join("\x1f");
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hex::encode(hasher.finalize()).chars().take(10).collect()
}

pub fn comment_for_line(
    rule: &str,
    lines: &[&str],
    line_1based: usize,
    single_on_line: bool,
) -> Option<String> {
    let re = COMMENT_RE.as_ref()?;
    let candidates = [line_1based, line_1based.saturating_sub(1)];
    for num in candidates {
        if num == 0 {
            continue;
        }
        let Some(text) = lines.get(num - 1) else {
            continue;
        };
        if let Some(cap) = re.captures(text) {
            let cap_rule = cap.get(1).map(|m| m.as_str());
            let reason_raw = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            let matches_rule = cap_rule == Some(rule) || (cap_rule.is_none() && single_on_line);
            if matches_rule {
                let reason = squash(reason_raw);
                if reason.chars().count() >= 10 {
                    return Some(reason);
                }
            }
        }
    }
    None
}

/// 対象コード全体まで含めた申請番号。order は、同じ対象の何件目かを表す。
fn request_id(path: &str, finding: &Finding, reason: &str, lines: &[&str], order: usize) -> String {
    let target = if finding.size > 0 {
        // 行数の免除は100行ごとに取り直す（1行の追加で失効させず、際限なく増えることも防ぐ）
        format!("{}:{}", finding.mark, finding.size / 100)
    } else {
        let end = finding.end_line.min(lines.len());
        let shown = lines.get(finding.line.saturating_sub(1)..end).unwrap_or(&[]);
        shown.iter().map(|l| l.trim_end()).collect::<Vec<_>>().join("\n")
    };
    exemption_id(path, finding.rule, reason, &target, &finding.context, order)
}

/// 内容全体の指摘から、{指摘: (申請番号, 理由)} を作る。件数を全体で数え、1件の承認が複数に効くのを防ぐ。
fn requests<'a>(path: &str, lines: &[&str], everything: &'a [Finding]) -> HashMap<&'a Finding, (String, String)> {
    let mut found = HashMap::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut ordered: Vec<&Finding> = everything.iter().filter(|f| rule(f.rule).exemptable).collect();
    ordered.sort_by_key(|f| (f.line, f.end_line));
    for finding in &ordered {
        let single = ordered.iter().filter(|f| f.line == finding.line).count() == 1;
        if found.contains_key(finding) {
            continue;
        }
        if let Some(reason) = comment_for_line(finding.rule, lines, finding.line, single) {
            let count = seen.entry(request_id(path, finding, &reason, lines, 0)).or_default();
            let id = request_id(path, finding, &reason, lines, *count);
            *count += 1;
            found.insert(*finding, (id, reason));
        }
    }
    found
}

/// 承認済みの指摘を除き、残りに申請中の番号を付けて返す。everything は、内容全体の指摘。
pub fn settle(session: &str, path: &str, content: &str, findings: Vec<Finding>, everything: &[Finding]) -> Vec<(Finding, Option<String>)> {
    let lines = split_lines(content);
    let requested = requests(path, &lines, everything);
    let guard = lock(&ledger_path().with_extension("lock"));
    let mut ledger = load_ledger();
    let mut changed = false;
    let mut kept = Vec::new();
    for finding in findings {
        let Some((id, reason)) = requested.get(&finding) else {
            kept.push((finding, None));
            continue;
        };
        if ledger.get(id).is_some_and(|e| e.approved) {
            continue;
        }
        // 承認待ちの申請は、いま申請しているセッションのものにする（別のセッションの古い申請で塞がれないように）
        let entry = ExemptionEntry { session: session.into(), rule: finding.rule.into(), path: path.into(), reason: reason.clone(), approved: false, at: now_secs() };
        ledger.insert(id.clone(), entry);
        changed = true;
        kept.push((finding, Some(id.clone())));
    }
    if changed && (guard.is_err() || save_ledger(&ledger).is_err()) {
        // 台帳に残せない番号は承認できないので、示さない
        kept.iter_mut().for_each(|k| k.1 = None);
    }
    kept
}

const ACTION: &str = "ACTION";
/// 操作の承認が有効な時間。
const ACTION_SECS: u64 = 15 * 60;

/// 確認の画面がないツールで、1回の操作の承認を受け付ける。承認済みなら None、まだなら申請の番号を返す。
pub fn take_action(payload: &Value, reason: &str) -> Result<Option<String>, String> {
    let text = |key: &str| payload.get(key).and_then(Value::as_str).unwrap_or("");
    if text("session_id").is_empty() {
        return Err(tr!("セッションの番号がない", "the session has no ID"));
    }
    let input = payload.get("tool_input").cloned().unwrap_or_default();
    let target = sha256_hex([text("tool_name"), text("cwd"), &input.to_string(), reason].join("\x1f").as_bytes());
    let _guard = lock(&ledger_path().with_extension("lock"))?;
    let mut ledger = load_ledger();
    let now = now_secs();
    ledger.retain(|_, e| e.rule != ACTION || now.saturating_sub(e.at) < ACTION_SECS);
    let own = |e: &ExemptionEntry| e.rule == ACTION && e.session == text("session_id") && e.path == target;
    if let Some(id) = ledger.iter().find(|(_, e)| own(e) && e.approved).map(|(id, _)| id.clone()) {
        ledger.remove(&id); // 使い切り。同じ操作でも、次は新しい番号で承認を求める
        return save_ledger(&ledger).map(|()| None);
    }
    let known = ledger.iter().find(|(_, e)| own(e)).map(|(id, _)| id.clone());
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let id = known.unwrap_or_else(|| sha256_hex(format!("{target}{}{stamp}", text("session_id")).as_bytes())[..10].to_string());
    let entry = ExemptionEntry { session: text("session_id").into(), rule: ACTION.into(), path: target.clone(), reason: reason.into(), approved: false, at: now };
    ledger.insert(id.clone(), entry);
    save_ledger(&ledger)?;
    Ok(Some(id))
}

pub fn approve_from_prompt(session: &str, prompt: &str) -> Vec<String> {
    let Some(re) = APPROVE_RE.as_ref() else {
        return Vec::new();
    };
    let Some(cap) = re.captures(prompt) else {
        return Vec::new();
    };
    let body = cap.get(1).map(|m| m.as_str()).unwrap_or("");
    let Some(id_re) = HEX_ID_RE.as_ref() else {
        return Vec::new();
    };
    let Ok(_guard) = lock(&ledger_path().with_extension("lock")) else { return Vec::new() };
    let mut ledger = load_ledger();
    let limit = now_secs().saturating_sub(KEEP_SECS);
    ledger.retain(|_, e| e.approved || e.at >= limit); // 承認されなかった古い申請を消す
    let mut approved = Vec::new();
    let mut changed = false;
    for m in id_re.find_iter(body) {
        let id = m.as_str().to_ascii_lowercase();
        if let Some(entry) = ledger.get_mut(&id) {
            if entry.session == session && !entry.approved {
                entry.approved = true;
                entry.at = now_secs();
                changed = true;
                approved.push(if entry.rule == ACTION {
                    tr!("{id} 操作を1回（{}）", "{id} one operation ({})", entry.reason)
                } else {
                    tr!("{id} {} {}（{}）", "{id} {} {} ({})", entry.rule, entry.path, entry.reason)
                });
            }
        }
    }
    // 台帳に残せなければ、承認したと表示しない
    if changed && save_ledger(&ledger).is_err() {
        approved.clear();
    }
    approved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_requires_prefix_and_10_chars() {
        let code_literal = [r#"s = "gate: allow[PY-EXEC-01] - 起動直後は失敗しても問題ないため""#];
        assert!(comment_for_line("PY-EXEC-01", &code_literal, 1, true).is_none());

        let valid_py = ["# gate: allow[PY-EXEC-01] - 起動直後は失敗しても問題ないため"];
        assert!(comment_for_line("PY-EXEC-01", &valid_py, 1, true).is_some());

        let valid_js = ["// gate: allow[WEB-XSS-01] - 固定HTMLのみ出力するため安全"];
        assert!(comment_for_line("WEB-XSS-01", &valid_js, 1, true).is_some());

        let too_short = ["# gate: allow[PY-EXEC-01] - 短い理由"];
        assert!(comment_for_line("PY-EXEC-01", &too_short, 1, true).is_none());
    }

    #[test]
    fn exemption_id_changes_with_target_and_order() {
        let a = exemption_id("e.py", "PY-EXEC-01", "reason long enough", "f()", "", 0);
        let b = exemption_id("e.py", "PY-EXEC-01", "reason long enough", "charge()", "", 0);
        let c = exemption_id("e.py", "PY-EXEC-01", "reason long enough", "f()", "", 1);
        assert_eq!(a.len(), 10);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn one_file_has_one_id_however_it_is_written() {
        let id = |path: &str| exemption_id(path, "PY-EXC-01", "reason long enough", "f()", "", 0);
        let here = std::env::current_dir().expect("作業フォルダ").join("e.py");
        assert_eq!(id("e.py"), id(&here.to_string_lossy()));
        assert_ne!(id("e.py"), id("other.py"));
    }

    #[cfg(unix)]
    #[test]
    fn links_do_not_change_the_id() {
        let base = std::env::temp_dir().join(format!("tomeishi-link-{}", std::process::id()));
        fs::create_dir_all(base.join("real")).expect("作成");
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).expect("リンク");
        let id = |folder: &str| exemption_id(&base.join(folder).join("e.py").to_string_lossy(), "PY-EXC-01", "reason long enough", "f()", "", 0);
        let same = id("real") == id("link");
        fs::remove_dir_all(&base).expect("片付け");
        assert!(same);
    }
}
