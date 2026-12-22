// src/audit/secrets.rs
//! 秘密鍵・トークン・接続文字列の直書きを探す。値そのものは記録せず、ハッシュだけを残す。

use crate::lang::pick;
use super::types::Finding;
use crate::engine::rx::{group, Rx};
use crate::rx;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

rx! {
    PRIVATE_KEY_RE = r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{16,}";
    AWS_RE = r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b";
    GITHUB_RE = r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{40,}\b";
    API_KEY_RE = r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}|\bAIza[0-9A-Za-z_\-]{35}\b|\bxox[abprs]-[A-Za-z0-9\-]{20,}";
    WEBHOOK_RE = r"\bhooks\.slack\.com/services/T\w+/B\w+/(\w{16,})|\bdiscord(?:app)?\.com/api/webhooks/\d+/([\w\-]{40,})";
    PASSWORD_RE = r#"\b[a-z][a-z0-9+]{1,20}://[^\s:/@"'<>{}$]{1,100}:([^\s/@"'<>{}$%*]{6,200})@[\w.\-\[]"#;
    PLACEHOLDER_RE = r"(?i)example|sample|dummy|placeholder|change_?me|your[_\-]|^(?:pass(?:word|wd)?|secret|postgres|mysql|root|admin|test(?:ing)?|user(?:name)?)\d{0,4}$";
    KEY_HEAD_RE = r"^(?:sk|xox[abprs])-(?:ant-|proj-)?";
}


fn table() -> [(&'static str, &'static Rx); 6] {
    [
        (pick("秘密鍵", "private key"), &PRIVATE_KEY_RE),
        (pick("AWS のアクセスキー", "AWS access key"), &AWS_RE),
        (pick("GitHub のトークン", "GitHub token"), &GITHUB_RE),
        (pick("API キー", "API key"), &API_KEY_RE),
        (pick("Webhook の URL", "webhook URL"), &WEBHOOK_RE),
        (pick("接続文字列のパスワード", "password in a connection string"), &PASSWORD_RE),
    ]
}

/// 公式の見本や、同じ文字の繰り返しなど、本物ではない値か。
fn is_placeholder(value: &str) -> bool {
    let body = if value.starts_with("gh") { value.rsplit('_').next().unwrap_or(value).to_string() } else { KEY_HEAD_RE.replace(value, |_| String::new()) };
    PLACEHOLDER_RE.is_match(value) || body.chars().collect::<HashSet<_>>().len() <= 2
}

pub fn breaks(text: &str) -> usize {
    text.matches('\n').count()
}

/// 直書きされた認証情報。offset は、先頭の行番号から1を引いた値。
pub fn secret_findings(content: &str, offset: usize) -> Vec<Finding> {
    let mut found = Vec::new();
    for (order, (label, pattern)) in table().into_iter().enumerate() {
        for caps in pattern.all(content) {
            let (start, end) = caps[0].unwrap_or((0, 0));
            let value = (1..caps.len()).find_map(|i| group(content, &caps, i)).unwrap_or(&content[start..end]);
            if order > 0 && is_placeholder(value) {
                continue;
            }
            let line = breaks(&content[..start]) + 1 + offset;
            let mark = hex::encode(Sha256::digest(value.as_bytes()));
            found.push(Finding { rule: "SEC-KEY-01", detail: label.into(), line, end_line: line + breaks(&content[start..end]), mark, ..Finding::default() });
        }
    }
    found
}
