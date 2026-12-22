// src/common.rs
//! Fail-Closed common types, Unicode fullwidth normalization, ADS/reserved-name defense, and path checks.

use crate::tr;
use crate::engine::expand::{expand_user_and_env, from_file_uri};
use crate::engine::fsutil::is_reachable;
use crate::engine::nfkc;
use crate::engine::paths::{SELF_GATE_ASK_RE, SELF_GATE_DENY_RE};
use once_cell::sync::Lazy;
use regex::Regex;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateResult {
    pub decision: Decision,
    pub reason: String,
    /// [Auto] のターンで、確認を省いてよいか。
    pub auto: bool,
}

impl GateResult {
    pub fn allow() -> Self {
        Self {
            decision: Decision::Allow,
            reason: String::new(),
            auto: false,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Deny,
            reason: reason.into(),
            auto: false,
        }
    }

    pub fn ask(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Ask,
            reason: reason.into(),
            auto: false,
        }
    }

    pub fn is_allow(&self) -> bool {
        self.decision == Decision::Allow
    }
}

pub const ALLOWED_ENV_SUFFIXES: &[&str] = &["example", "sample", "template", "dist"];
pub const SECRET_DIR_NAMES: &[&str] = &["secrets", ".ssh", ".aws", ".gnupg", ".kube"];

static WINDOWS_RESERVED_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$").ok());

static SECRET_NAME_RES: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"(?i)^\.env([.\-_].*)?$",
        r"(?i)^\.envrc$",
        r"(?i)^.+\.env$",
        r"(?i)^.+\.(pem|key|p12|pfx|jks|keystore|kdbx)$",
        r"(?i)^id_(rsa|dsa|ecdsa|ed25519)(\..*)?$",
        r"(?i)^\.(netrc|pgpass|npmrc|pypirc|git-credentials)$",
        r"(?i)^credentials?\.(json|ya?ml|xml|ini|txt|csv)$",
    ]
    .iter()
    .filter_map(|p| Regex::new(p).ok())
    .collect()
});

static ALIAS_83_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[^/.~]{1,8}~\d+(?:\.[^/]{0,3})?$").ok());

/// Unicode の互換文字を ASCII に直す（NFKC 相当）。NULL 文字は拒否する。
pub fn canonicalize_text(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("Null byte detected in input".to_string());
    }
    Ok(nfkc::to_ascii(raw))
}

pub fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("USERPROFILE") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(".")
}

fn clean_windows_segment(seg: &str) -> Result<String, String> {
    if seg.ends_with(':') {
        return Ok(seg.to_string());
    }
    let before_ads = seg.split(':').next().unwrap_or(seg);
    let trimmed = before_ads.trim_end_matches([' ', '.']);
    let cleaned = if trimmed.is_empty() { seg } else { trimmed };
    if let Some(re) = WINDOWS_RESERVED_RE.as_ref() {
        if re.is_match(cleaned) {
            return Err(format!("Windows reserved device name blocked: {seg}"));
        }
    }
    Ok(cleaned.to_string())
}

pub fn canonicalize_path(raw_path: &str) -> Result<String, String> {
    let text = canonicalize_text(raw_path)?;
    let trimmed = text.trim().trim_matches(|c| c == '"' || c == '\'');
    let no_scheme = from_file_uri(trimmed);
    if no_scheme.is_empty() {
        return Ok(String::new());
    }
    let expanded = expand_user_and_env(&no_scheme).replace('\\', "/");
    let mut parts: Vec<String> = Vec::new();
    for seg in expanded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = parts.last() {
                if !last.ends_with(':') {
                    parts.pop();
                }
            }
            continue;
        }
        parts.push(clean_windows_segment(seg)?);
    }
    let prefix = if expanded.starts_with('/') { "/" } else { "" };
    Ok(format!("{prefix}{}", parts.join("/")).to_lowercase())
}

pub fn join_cwd(raw_path: &str, cwd: &str) -> String {
    let trimmed = raw_path.trim().trim_matches(|c| c == '"' || c == '\'');
    let no_scheme = from_file_uri(trimmed);
    let expanded = expand_user_and_env(&no_scheme);
    let is_abs = expanded.starts_with('/')
        || expanded.starts_with('\\')
        || (expanded.len() >= 2
            && expanded.as_bytes().get(1) == Some(&b':')
            && expanded
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic()));
    if cwd.is_empty() || is_abs {
        expanded
    } else {
        Path::new(cwd).join(expanded).to_string_lossy().to_string()
    }
}

/// 存在する部分のリンクと短い名前を、実体の名前に直す。
pub fn resolve_existing(path_str: &str) -> String {
    if !is_reachable(path_str) {
        return path_str.to_string();
    }
    let mut probe = PathBuf::from(path_str);
    let mut tail: Vec<String> = Vec::new();
    while !probe.as_os_str().is_empty() && !probe.exists() {
        match (probe.parent(), probe.file_name()) {
            (Some(parent), Some(name)) if parent != probe => {
                tail.push(name.to_string_lossy().to_string());
                probe = parent.to_path_buf();
            }
            _ => break,
        }
    }
    let mut resolved = fs::canonicalize(&probe)
        .map(|p| {
            let s = p.to_string_lossy().to_string();
            if let Some(share) = s.strip_prefix(r"\\?\UNC\") {
                return format!(r"\\{share}");
            }
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        })
        .unwrap_or_else(|_| probe.to_string_lossy().to_string());
    for seg in tail.into_iter().rev() {
        resolved = Path::new(&resolved).join(seg).to_string_lossy().to_string();
    }
    resolved
}

pub fn path_variants(raw_path: &str) -> Result<Vec<String>, String> {
    let lexical = canonicalize_path(raw_path)?;
    if lexical.is_empty() {
        return Ok(Vec::new());
    }
    let text = canonicalize_text(raw_path)?;
    let expanded = expand_user_and_env(text.trim().trim_matches(|c| c == '"' || c == '\''));
    let resolved = canonicalize_path(&resolve_existing(&expanded))?;
    if let Some(re) = ALIAS_83_RE.as_ref() {
        if resolved.split('/').any(|seg| re.is_match(seg)) {
            return Err(format!("Unresolvable 8.3 short-name alias blocked: {raw_path}"));
        }
    }
    if lexical == resolved {
        Ok(vec![lexical])
    } else {
        Ok(vec![lexical, resolved])
    }
}

pub fn is_allowed_env_sample(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower
        .rsplit('.')
        .next()
        .is_some_and(|ext| ALLOWED_ENV_SUFFIXES.contains(&ext))
}

fn check_canon(canon: &str, raw_path: &str, gate_read: bool) -> Option<String> {
    if canon.is_empty() {
        return None;
    }
    let norm = format!("/{}", canon.trim_start_matches('/'));
    if !gate_read && SELF_GATE_DENY_RE.is_match(&norm) {
        return Some(tr!(
            "SELF-01 ゲート本体・設定への操作: {raw_path} → 変更はユーザーに依頼する", "SELF-01 Touching the gate or its settings: {raw_path} → Ask the user to make the change"
        ));
    }
    let parts: Vec<&str> = canon.split('/').collect();
    if parts.iter().any(|p| SECRET_DIR_NAMES.contains(p)) {
        return Some(tr!(
            "SEC-01 機密フォルダ: {raw_path} → 中身は読まず、必要な項目名をユーザーに確認する", "SEC-01 Secret folder: {raw_path} → Do not read it; ask the user for the names you need"
        ));
    }
    let name = parts.last().copied().unwrap_or("");
    if name.contains(".env") && is_allowed_env_sample(name) {
        return None;
    }
    if SECRET_NAME_RES.iter().any(|re| re.is_match(name)) {
        return Some(tr!(
            "SEC-01 機密ファイル: {raw_path} → .env.example などの見本を使う", "SEC-01 Secret file: {raw_path} → Use a sample such as .env.example"
        ));
    }
    None
}

pub fn is_sensitive_path(raw_path: &str, gate_read: bool) -> Option<String> {
    let variants = match path_variants(raw_path) {
        Ok(v) => v,
        Err(msg) => return Some(msg),
    };
    for canon in variants {
        if let Some(msg) = check_canon(&canon, raw_path, gate_read) {
            return Some(msg);
        }
    }
    None
}

/// テストを変えてはいけない役割（AGENT_ROLE）で、テストのフォルダに触れるか。norm は / 区切りの小文字のパス。
pub fn check_cage(norm: &str, shown: &str) -> Option<String> {
    let role = env::var("AGENT_ROLE").unwrap_or_default().to_ascii_uppercase();
    let caged = matches!(role.as_str(), "AGENT_1" | "AGENT_2") && format!("{norm}/").contains("/tests/");
    caged.then(|| tr!("TEST-CAGE-01 この役割（{role}）ではテストを変更できない: {shown} → 実装を直す。テストの変更はユーザーに依頼する", "TEST-CAGE-01 This role ({role}) cannot change tests: {shown} → Fix the implementation. Ask the user to change tests"))
}

/// パスの最後の部分。
pub fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

pub fn check_write_protection(raw_path: &str) -> GateResult {
    if let Some(msg) = is_sensitive_path(raw_path, false) {
        return GateResult::deny(msg);
    }
    let variants = match path_variants(raw_path) {
        Ok(v) => v,
        Err(msg) => return GateResult::deny(msg),
    };
    for canon in variants {
        let norm = format!("/{}", canon.trim_start_matches('/'));
        if SELF_GATE_ASK_RE.is_match(&norm) {
            return GateResult::ask(tr!(
                "RULE-01 規約や設定ファイルへの書き込み: {raw_path} → 変更内容を示して承認を得る", "RULE-01 Writing to a rule or settings file: {raw_path} → Show the change and get approval"
            ));
        }
        if let Some(message) = check_cage(&norm, raw_path) {
            return GateResult::deny(message);
        }
    }
    GateResult::allow()
}
