// src/audit.rs
//! コード品質の監査。Python は構文木、Web 系と共通規則は正規表現で調べ、指摘の一覧を返す。

mod edit;
mod handlers;
mod python;
mod secrets;
pub mod size;
mod skips;
pub mod types;
pub mod weaken;
mod web;

pub use edit::audit_edit;

use crate::engine::rx::group;
use crate::lang::pick;
use crate::rx;
use python::audit_python;
use secrets::secret_findings;
use serde_json::Value;
use types::{split_lines, squash, Finding};
use web::{audit_skips, audit_web, match_findings};

rx! {
    // コメント内の大文字マーカーのみ
    STUB_MARKER_RE = r"(?:#|//|/\*|<!--)\s*(?:TODO|FIXME|XXX|HACK)\b";
    URL_CONTEXT_RE = r#"(?i)https?://|(?:src|href|url|import|from)\s*[=(]?\s*["']//"#;
    EXT_URL_RE = r#"(?i)(?:https?:)?//(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:/"'\s]|$))[A-Za-z0-9\-]{1,63}\.[A-Za-z0-9.\-]+"#;
    SAFE_URL_LINE_RE = r#"(?i)rel\s*=\s*["']canonical["']|property\s*=\s*["']og:|<a\b[^<>]{0,2000}\bhref\s*=|https?://schema\.org|https?://www\.w3\.org/"#;
    COMMENT_LINE_RE = r"^\s*(?:#|//|/\*|\*|<!--)";
    SHEBANG_RE = r"^#!\s*\S+?(?:/env\s+(?:-S\s+)?|/)(python|node|deno|bun|bash|sh|zsh|dash|ruby|php)[\d.]*\b";
}

fn marker_note() -> &'static str {
    pick("TODO / FIXME など", "TODO / FIXME etc.")
}

pub fn is_python(ext: &str) -> bool {
    matches!(ext, ".py" | ".pyw" | ".pyi")
}

fn is_web(ext: &str) -> bool {
    matches!(ext, ".js" | ".mjs" | ".cjs" | ".ts" | ".mts" | ".cts" | ".jsx" | ".tsx" | ".html" | ".htm" | ".vue" | ".svelte" | ".astro" | ".css")
}

pub fn is_code_ext(ext: &str) -> bool {
    is_python(ext) || is_web(ext) || matches!(ext, ".ps1" | ".sh" | ".bat" | ".cmd" | ".go" | ".rs" | ".java" | ".kt" | ".cs" | ".php" | ".rb" | ".yml" | ".yaml")
}

/// コードか、鍵の直書きだけは調べる形式か。
pub fn is_audited_ext(ext: &str) -> bool {
    is_code_ext(ext)
        || matches!(
            ext,
            ".ipynb" | ".md" | ".txt" | ".toml" | ".json" | ".jsonc" | ".ini" | ".cfg" | ".conf" | ".xml" | ".properties" | ".sql" | ".tf" | ".example" | ".sample" | ".template"
        )
}

/// 小文字にした拡張子（. を含む）。なければ空文字。
pub fn suffix(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    let parts = name.rsplit_once('.').filter(|(stem, ext)| !ext.is_empty() && !stem.chars().all(|c| c == '.'));
    parts.map(|(_, ext)| format!(".{}", ext.to_lowercase())).unwrap_or_default()
}

/// 拡張子。なければ1行目の #! から判断する。
pub fn code_ext(path: &str, content: &str) -> String {
    let ext = suffix(path);
    if !ext.is_empty() {
        return ext;
    }
    let Some(caps) = SHEBANG_RE.matched(content) else { return String::new() };
    match group(content, &caps, 1).unwrap_or("") {
        "python" => ".py",
        "node" => ".js",
        "deno" | "bun" => ".ts",
        "ruby" => ".rb",
        "php" => ".php",
        _ => ".sh",
    }
    .to_string()
}

/// ノートブックの source。文字列か、行の配列。
pub fn source_text(source: Option<&Value>) -> String {
    let one = |v: &Value| v.as_str().map_or_else(|| v.to_string(), String::from);
    match source {
        None => String::new(),
        Some(Value::Array(lines)) => lines.iter().map(one).collect(),
        Some(other) => one(other),
    }
}

/// .ipynb のコードセルを Python として調べる。
fn notebook_findings(content: &str) -> Vec<Finding> {
    let Some(book) = serde_json::from_str::<Value>(content).ok().filter(Value::is_object) else { return cell_findings(content, false) };
    let cells = book.get("cells").and_then(Value::as_array).cloned().unwrap_or_default();
    let code = |c: &&Value| c.get("cell_type").and_then(Value::as_str) == Some("code");
    cells.iter().filter(code).flat_map(|c| cell_findings(&source_text(c.get("source")), false)).collect()
}

/// ノートブックの1セル分。文章のセルは鍵の直書きだけを調べる。% と ! で始まる行は Python ではない。
pub fn cell_findings(source: &str, markdown: bool) -> Vec<Finding> {
    let mut found = secret_findings(source, 0);
    if markdown {
        return found;
    }
    let code = split_lines(source).into_iter().map(|l| if l.trim_start().starts_with(['%', '!']) { "" } else { l }).collect::<Vec<_>>().join("\n");
    found.extend(match_findings("GEN-STUB-01", marker_note(), &STUB_MARKER_RE, &code, &code, true));
    found.extend(audit_python(&code, false, false));
    found
}

/// 1ファイルの指摘をすべて集める。免除や、編集前との比較は呼び出し側が行う。
pub fn collect_findings(path: &str, content: &str, whole_file: bool) -> Vec<Finding> {
    let ext = code_ext(path, content);
    if ext == ".ipynb" {
        return notebook_findings(content);
    }
    let mut found = secret_findings(content, 0);
    if !is_code_ext(&ext) {
        return found;
    }
    found.extend(match_findings("GEN-STUB-01", marker_note(), &STUB_MARKER_RE, content, content, true));
    if is_python(&ext) {
        found.extend(audit_python(content, whole_file, ext == ".pyi"));
        return found;
    }
    if is_web(&ext) {
        found.extend(audit_web(content, &ext));
    }
    found.extend(audit_skips(content, &ext));
    found
}

/// 外部 URL を含む行。コメントと、リンクとして表示するだけの行は除く。
fn url_findings(content: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    for (at, line) in split_lines(content).into_iter().enumerate() {
        if COMMENT_LINE_RE.is_match(line) || !URL_CONTEXT_RE.is_match(line) || SAFE_URL_LINE_RE.is_match(line) {
            continue;
        }
        for (start, end) in EXT_URL_RE.all(line).iter().filter_map(|c| c[0]) {
            found.push(Finding { rule: "NET-URL-01", detail: line[start..end].to_string(), line: at + 1, end_line: at + 1, mark: squash(line), ..Finding::default() });
        }
    }
    found
}

/// 実行前の規則に、完了前だけの規則（外部 URL）を加えたもの。
pub fn all_findings(path: &str, content: &str) -> Vec<Finding> {
    let mut found = collect_findings(path, content, true);
    if is_code_ext(&suffix(path)) {
        found.extend(url_findings(content));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_outside_urls_only() {
        let web = concat!("ht", "tps://api.example-service.com/v1");
        let hits = |line: &str| url_findings(line).len();
        assert_eq!(hits(&format!("x = \"{web}\"")), 1);
        assert_eq!(hits(&format!("# {web}")) + hits(&format!("<a href=\"{web}\">x</a>")) + hits("fetch('http://localhost:3000/a.b')"), 0);
    }

    #[test]
    fn suffix_like_python() {
        assert_eq!([suffix("a/b.PY"), suffix(".bashrc"), suffix("a.d/tool"), suffix("x.")], [".py", "", "", ""]);
    }
}
