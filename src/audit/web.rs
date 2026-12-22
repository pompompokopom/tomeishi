// src/audit/web.rs
//! Web 系コードの監査。コメントと文字列の中身に反応しないよう、先に空白へ置き換えてから照合する。

use crate::lang::pick;
use super::secrets::breaks;
use super::types::{split_lines, squash, Finding};
use crate::engine::rx::{Rx, Table};
use crate::rx;
use once_cell::sync::Lazy;

rx! {
    // 1 が文字列と正規表現、2 がコメント
    SCRIPT_TOKEN_RE = r#"(?s)('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`|[=(,:;!&|?{}][ \t]{0,20}/(?:[^/\\\n\[*]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*\])(?:[^/\\\n\[]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*\])*/)|(/\*.*?(?:\*/|\z)|//[^\n]*)"#;
    MARKUP_NOTE_RE = r"(?m)<!--[\s\S]*?(?:-->|\z)|/\*[\s\S]*?(?:\*/|\z)|^[ \t]*//[^\n]*";
    XSS_RE = r#"(?im)(?:\.|\[\s*["'`])(?:inner|outer)HTML(?:["'`]\s*\])?\s*(?:\+=|=(?!=))(?!\s*(["'`])\1\s*(?:;|$))|\[\s*["'`](?:inner|outer)["'`]\s*\+\s*["'`]HTML["'`]\s*\]\s*\+?=(?!=)|\b(?:inner|outer)HTML\s*\??:(?!\s*(?:string|any|unknown|never|boolean|TrustedHTML)\b)|\.insertAdjacentHTML\s*\(|\.setHTMLUnsafe\s*\(|\.srcdoc\s*=(?!=)|\)\s*\.html\(\s*[^)\s]|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b|\bv-html\s*="#;
    EXEC_RE = r#"(?<![\w.$])eval\s*\(|\b(?:window|globalThis|self)\s*\.\s*eval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]|child_process["']\s*\)\s*\.\s*exec(?:Sync)?\s*\("#;
    EMPTY_CATCH_RE = r"\bcatch\s*(?:\([^)]{0,300}\))?\s*\{[\s;]*\}|\.catch\s*\(\s*(?:\(\s*\w{0,100}\s*\)|\w{1,100}|function\s*\(\s*\w{0,100}\s*\))\s*(?:=>)?\s*\{[\s;]*\}\s*\)";
    JS_SKIP_RE = r#"\b(?:it|test|describe|suite|context)(?:\s*\.\s*\w{1,40}){0,3}(?:\s*\.\s*|\s*\[\s*["'])(?:skip|skipIf|only|todo|fails|failing)\b|(?<![\w.$])(?:xit|xtest|xdescribe|xcontext|fit|fdescribe|ftest)\s*\(\s*["'`]"#;
    OTHER_SKIP_RE = r"\b[tb]\.Skip(?:Now|f)?\(|#\[\s*ignore\b|@(?:Disabled|Ignore)\b|\[(?:Ignore|Skip)\b";
    STATEMENT_END_RE = r";|\n\s*\n";
}

static CDN_RE: Table = Lazy::new(|| {
    let local = r"(?!localhost\b|127\.0\.0\.1\b)";
    let quote = r#"["']?"#;
    Rx::new(&format!(
        r#"(?i)<script\b[^<>]{{0,2000}}\ssrc\s*=\s*{quote}\s*(?:https?:)?//{local}[^<>]{{0,2000}}|<link\b(?![^<>]{{0,2000}}\brel\s*=\s*{quote}(?:canonical|alternate|author|icon|me|license|preconnect|dns-prefetch)\b)[^<>]{{0,2000}}\shref\s*=\s*{quote}\s*(?:https?:)?//{local}[^<>]{{0,2000}}|@import\s+(?:url\()?\s*{quote}(?:https?:)?//[^\s;]{{1,2000}}|\b(?:import|from)\s*\(?\s*["']https?://[^"']{{1,2000}}|\bimportScripts\s*\(\s*["']https?://[^"']{{1,2000}}|\.src\s*=\s*["'](?:https?:)?//{local}[^"']{{1,2000}}\.m?js\b"#
    ))
});

fn is_markup(ext: &str) -> bool {
    matches!(ext, ".html" | ".htm" | ".vue" | ".svelte" | ".astro" | ".css")
}

/// 改行以外を、同じバイト数の空白にする。
fn blank(text: &str) -> String {
    text.chars().map(|c| if c == '\n' { "\n".to_string() } else { " ".repeat(c.len_utf8()) }).collect()
}

/// コメントを同じ長さの空白に置き換える。drop_text なら、文字列の中身も置き換える。
fn without_notes(content: &str, ext: &str, drop_text: bool) -> String {
    if is_markup(ext) {
        return MARKUP_NOTE_RE.replace(content, |c| c[0].map_or_else(String::new, |(s, e)| blank(&content[s..e])));
    }
    SCRIPT_TOKEN_RE.replace(content, |c| {
        let (start, end) = c[0].unwrap_or((0, 0));
        let whole = &content[start..end];
        if c[2].is_some() {
            blank(whole)
        } else if drop_text && !(whole.starts_with('`') && whole.contains("${")) {
            format!("{}{}{}", &whole[..1], blank(&whole[1..whole.len() - 1]), &whole[whole.len() - 1..])
        } else {
            whole.to_string()
        }
    })
}

/// コードの中の一致だけを指摘にする。始まりも終わりも文字列の中にあるもの（説明文の中の語など）は除く。
fn code_findings(rule: &'static str, detail: &str, pattern: &Rx, texts: (&str, &str, &str)) -> Vec<Finding> {
    let (content, plain, bare) = texts;
    let hidden = |at: usize| bare.as_bytes().get(at) != plain.as_bytes().get(at);
    let spoken: Vec<bool> = pattern.all(plain).iter().filter_map(|c| c[0]).map(|(from, to)| hidden(from) && hidden(to - 1)).collect();
    match_findings(rule, detail, pattern, content, plain, true).into_iter().zip(spoken).filter(|(_, spoken)| !spoken).map(|(f, _)| f).collect()
}

/// 正規表現に一致した場所を指摘にする。照合は scan、表示と比較は元の内容で行う。
pub fn match_findings(rule: &'static str, detail: &str, pattern: &Rx, content: &str, scan: &str, by_line: bool) -> Vec<Finding> {
    let lines = split_lines(content);
    let (mut position, mut first) = (0, 1);
    let mut found = Vec::new();
    for (start, end) in pattern.all(scan).iter().filter_map(|c| c[0]) {
        first += breaks(&content[position..start]);
        position = start;
        let last = first + breaks(&scan[start..end]);
        let mark = if by_line { lines.get(first - 1..last.min(lines.len())).unwrap_or(&[]).join("\n") } else { content[start..end].to_string() };
        let tail: String = content[end..].chars().take(2000).collect();
        let rest = STATEMENT_END_RE.search(&tail).and_then(|c| c[0]).map_or(tail.as_str(), |(at, _)| &tail[..at]);
        let context = squash(&format!("{}{rest}", &scan[start..end]));
        found.push(Finding { rule, detail: detail.into(), line: first, end_line: last, mark: squash(&mark), context, ..Finding::default() });
    }
    found
}

/// HTML / JavaScript / TypeScript / CSS の指摘。
pub fn audit_web(content: &str, ext: &str) -> Vec<Finding> {
    let plain = without_notes(content, ext, false);
    let mut found = match_findings("WEB-CDN-01", pick("外部のスクリプト・スタイル", "external script or stylesheet"), &CDN_RE, content, &plain, false);
    if ext == ".css" {
        return found;
    }
    let bare = without_notes(content, ext, true);
    found.extend(code_findings("WEB-XSS-01", pick("innerHTML など", "innerHTML etc."), &XSS_RE, (content, &plain, &bare)));
    found.extend(code_findings("WEB-EXEC-01", pick("eval や new Function など", "eval, new Function etc."), &EXEC_RE, (content, &plain, &bare)));
    found.extend(match_findings("WEB-EXC-01", pick("空の catch", "empty catch"), &EMPTY_CATCH_RE, content, &bare, true));
    found
}

/// Python 以外のテストのスキップ・限定実行。
pub fn audit_skips(content: &str, ext: &str) -> Vec<Finding> {
    let pattern: &Rx = if matches!(ext, ".go" | ".rs" | ".java" | ".kt" | ".cs") { &OTHER_SKIP_RE } else { &JS_SKIP_RE };
    code_findings("TEST-SKIP-01", pick("テストのスキップ", "skipped test"), pattern, (content, &without_notes(content, ext, false), &without_notes(content, ext, true)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_told_from_text() {
        let count = |code: &str| audit_web(code, ".js").len() + audit_skips(code, ".js").len();
        for code in ["const a = 'use test.only(\"x\") here';\n", "const b = 'set el.innerHTML = x to draw';\n"] {
            assert_eq!(count(code), 0, "{code}");
        }
        for code in ["require('child_process').exec(cmd);\n", "setTimeout('f()', 1);\n", "it['skip']('a', f);\n", "el['innerHTML'] = x;\n", "const c = `${el.innerHTML = x}`;\n"] {
            assert_eq!(count(code), 1, "{code}");
        }
    }
}
