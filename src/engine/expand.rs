// src/engine/expand.rs
//! パスに含まれる ~・環境変数・file: の展開。

use crate::common::home_dir;
use once_cell::sync::Lazy;
use regex::Regex;
use std::env;

static ENV_REF_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"\$\{([^{}]+)\}|\$(\w+)|%([^%]+)%").ok());

static FILE_SCHEME_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"(?i)^file:/+").ok());

/// 先頭の ~ と ~名前 を展開する（Python の ntpath.expanduser と同じ）。
pub fn expand_user(raw: &str) -> String {
    let Some(rest) = raw.strip_prefix('~') else {
        return raw.to_string();
    };
    let end = rest.find(['/', '\\']).unwrap_or(rest.len());
    let (user, tail) = rest.split_at(end);
    let home = home_dir();
    let current = env::var("USERNAME").unwrap_or_default();
    if user.is_empty() || user == current {
        return format!("{}{tail}", home.to_string_lossy());
    }
    match home.parent() {
        Some(users) if home.file_name().is_some_and(|n| n.to_string_lossy() == current) => {
            format!("{}{tail}", users.join(user).to_string_lossy())
        }
        _ => raw.to_string(),
    }
}

/// $X、${X}、%X% を展開する。知らない名前は元のまま残す。
fn expand_env(raw: &str) -> String {
    if !raw.contains(['$', '%']) {
        return raw.to_string();
    }
    let Some(re) = ENV_REF_RE.as_ref() else {
        return raw.to_string();
    };
    re.replace_all(raw, |caps: &regex::Captures| {
        let name = (1..=3).find_map(|i| caps.get(i)).map_or("", |m| m.as_str());
        let home = || (name.eq_ignore_ascii_case("HOME")).then(|| home_dir().to_string_lossy().into_owned());
        env::var(name).ok().or_else(home).unwrap_or_else(|| caps[0].to_string())
    })
    .into_owned()
}

pub fn expand_user_and_env(raw: &str) -> String {
    expand_env(&expand_user(raw))
}

/// file:///C:/%2Ea を C:/.a に直す。
pub fn from_file_uri(text: &str) -> String {
    let is_uri = text.get(..5).is_some_and(|h| h.eq_ignore_ascii_case("file:"));
    let Some(re) = FILE_SCHEME_RE.as_ref().filter(|_| is_uri) else {
        return text.to_string();
    };
    let body = re.replace(text, "").into_owned().into_bytes();
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let code = body.get(i + 1..i + 3).filter(|_| body[i] == b'%').and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(code.unwrap_or(body[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}
