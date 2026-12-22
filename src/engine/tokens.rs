// src/engine/tokens.rs
//! シェル解析の共通の型と、ブレース展開・エスケープの復元。

use crate::lang::pick;
use super::rx::group;
use crate::rx;

/// 値を決められない部分の印（私用領域の文字）。
pub const WILD: char = '\u{e000}';
pub const WILD_TEXT: &str = "\u{e000}";
pub const MAX_EXPANSIONS: usize = 64;
pub const MAX_COMMAND_CHARS: usize = 200_000;
pub const MAX_VALUE_CHARS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Bash,
    PowerShell,
}

/// Syntax は構文を確定できない入力、Limit は上限を超えた入力。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellError {
    Syntax,
    Limit(&'static str),
}

pub type Shell<T> = Result<T, ShellError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartKind {
    Lit,
    Var,
    Sub,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub kind: PartKind,
    pub text: String,
}

impl Part {
    pub fn new(kind: PartKind, text: impl Into<String>) -> Self {
        Self { kind, text: text.into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Word,
    Op,
    Redir,
    Heredoc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub parts: Vec<Part>,
}

impl Token {
    pub fn new(kind: TokenKind, text: impl Into<String>, parts: Vec<Part>) -> Self {
        Self { kind, text: text.into(), parts }
    }
}

rx! {
    BRACE_RE = r"\{([^{}]*,[^{}]*)\}";
    RANGE_RE = r"\{(-?\d{1,9}|[A-Za-z])\.\.(-?\d{1,9}|[A-Za-z])(?:\.\.-?\d+)?\}";
    ANSI_ESCAPE_RE = r"(?s)\\(?:x([0-9a-fA-F]{1,2})|(?:u(?=[0-9a-fA-F])|U0{0,4}(?=[0-9a-fA-F]))([0-9a-fA-F]{1,4})|([0-7]{1,3})|(.))";
    OTHER_FORMAT_RE = r"%(?![sd%])";
    FORMAT_RE = r"%([sd%])";
}

fn number(text: &str) -> Option<i64> {
    text.parse().ok()
}

/// {1..3} や {a..c} の中身。
fn range_items(first: &str, last: &str) -> Shell<Vec<String>> {
    let numbers = (number(first), number(last));
    let (low, high) = match numbers {
        (Some(a), Some(b)) => (a, b),
        (None, None) => (first.chars().next().map_or(0, |c| c as i64), last.chars().next().map_or(0, |c| c as i64)),
        _ => return Ok(vec![first.to_string(), last.to_string()]),
    };
    if (high - low).unsigned_abs() as usize >= MAX_EXPANSIONS {
        return Err(ShellError::Limit(pick("ブレース展開の件数が上限を超えています", "Too many brace expansions")));
    }
    let numeric = numbers.0.is_some();
    let show = |n: i64| if numeric { n.to_string() } else { char::from_u32(n as u32).map(String::from).unwrap_or_default() };
    Ok(if high >= low { (low..=high).map(show).collect() } else { (high..=low).rev().map(show).collect() })
}

/// {a,b} と {1..3} を展開する。件数が上限を超えたらエラーにする（計算量の爆発を防ぐ）。
pub fn expand_braces(pattern: &str) -> Shell<Vec<String>> {
    let mut done = Vec::new();
    let mut queue = vec![pattern.to_string()];
    while let Some(item) = queue.pop() {
        let listed = BRACE_RE.search(&item);
        let is_list = listed.is_some();
        let Some(caps) = listed.or_else(|| RANGE_RE.search(&item)) else {
            done.push(item);
            continue;
        };
        let (start, end) = caps[0].unwrap_or((0, item.len()));
        let first = group(&item, &caps, 1).unwrap_or("");
        let options = if is_list {
            first.split(',').map(String::from).collect()
        } else {
            range_items(first, group(&item, &caps, 2).unwrap_or(""))?
        };
        queue.extend(options.iter().map(|o| format!("{}{o}{}", &item[..start], &item[end..])));
        if done.len() + queue.len() > MAX_EXPANSIONS {
            return Err(ShellError::Limit(pick("ブレース展開の件数が上限を超えています", "Too many brace expansions")));
        }
    }
    Ok(done)
}

/// bash の $'...' に含まれる \x7e などを文字へ戻す。
pub fn decode_ansi(text: &str) -> String {
    let char_of = |digits: &str, radix| u32::from_str_radix(digits, radix).ok().and_then(char::from_u32).map(String::from).unwrap_or_default();
    ANSI_ESCAPE_RE.replace(text, |caps| {
        if let Some(hex) = group(text, caps, 1).or_else(|| group(text, caps, 2)) {
            return char_of(hex, 16);
        }
        if let Some(octal) = group(text, caps, 3) {
            return char_of(octal, 8);
        }
        match group(text, caps, 4).unwrap_or("") {
            "n" => "\n".into(),
            "t" => "\t".into(),
            "r" => "\r".into(),
            other => other.into(),
        }
    })
}

/// printf の結果。%s と %d だけに対応し、ほかの書式があれば None。
pub fn format_printf(template: &str, values: &[String]) -> Option<String> {
    if OTHER_FORMAT_RE.is_match(template) {
        return None;
    }
    let mut queue = values.iter();
    let filled = FORMAT_RE.replace(template, |caps| match group(template, caps, 1) {
        Some("%") => "%".into(),
        _ => queue.next().cloned().unwrap_or_default(),
    });
    Some(decode_ansi(&filled))
}

/// 順序を保って重複を除く。
pub fn unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    items.into_iter().filter(|i| seen.insert(i.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braces_and_escapes() {
        assert_eq!(expand_braces("a{b,c}").map(|mut v| { v.sort(); v }), Ok(vec!["ab".into(), "ac".into()]));
        assert_eq!(expand_braces("{s..s}"), Ok(vec!["s".into()]));
        assert!(expand_braces("{1..999}").is_err());
        assert_eq!(decode_ansi(r"\x7e\056\U0000002f"), "~./");
        assert_eq!(format_printf(".%s", &["claude".into()]), Some(".claude".into()));
        assert_eq!(format_printf("%c", &[]), None);
    }
}
