// src/engine/rx.rs
//! 正規表現の入口。ふつうは regex クレートを使い、先読み・後読み・後方参照があるものだけ自作の照合器（rx_back）で調べる。

use super::rx_back::Back;
use once_cell::sync::{Lazy, OnceCell};
use regex::Regex;

/// 一致した範囲（バイト位置）。0 番が全体。
pub type Caps = Vec<Option<(usize, usize)>>;

pub struct Rx {
    source: String,
    search: OnceCell<Kind>,
    start: OnceCell<Kind>,
    full: OnceCell<Kind>,
}

enum Kind {
    Fast(Regex),
    Back(Back, Option<Regex>),
    /// 組み立てられなかった表。何にでも一致させ、許可側へ倒さない。
    Broken,
}

impl Rx {
    pub fn new(source: &str) -> Self {
        Self {
            source: source.to_string(),
            search: OnceCell::new(),
            start: OnceCell::new(),
            full: OnceCell::new(),
        }
    }

    /// 先頭のフラグ (?ims) を外に残したまま、前後に条件を付ける。
    fn wrapped(&self, before: &str, after: &str) -> String {
        let (flags, body) = match self.source.strip_prefix("(?").and_then(|r| r.split_once(')')) {
            Some((f, rest)) if !f.is_empty() && f.chars().all(|c| "ims".contains(c)) => (format!("(?{f})"), rest),
            _ => (String::new(), self.source.as_str()),
        };
        format!("{flags}{before}(?:{body}){after}")
    }

    fn build(source: &str) -> Kind {
        match Regex::new(source) {
            Ok(re) => Kind::Fast(re),
            Err(_) => Back::new(source).map_or(Kind::Broken, |b| Kind::Back(b, loosened(source).and_then(|l| Regex::new(&l).ok()))),
        }
    }

    fn run(kind: &Kind, text: &str, from: usize) -> Option<Caps> {
        match kind {
            Kind::Fast(re) => {
                let found = re.captures_at(text, from)?;
                Some(found.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect())
            }
            Kind::Back(re, loose) => re.search(text, from, loose.as_ref()),
            Kind::Broken => Some(vec![Some((from, text.len()))]),
        }
    }

    /// Python の re.search。
    pub fn search(&self, text: &str) -> Option<Caps> {
        Self::run(self.search.get_or_init(|| Self::build(&self.source)), text, 0)
    }

    /// Python の re.match。
    pub fn matched(&self, text: &str) -> Option<Caps> {
        Self::run(self.start.get_or_init(|| Self::build(&self.wrapped(r"\A", ""))), text, 0)
    }

    /// Python の re.fullmatch。
    pub fn full(&self, text: &str) -> Option<Caps> {
        Self::run(self.full.get_or_init(|| Self::build(&self.wrapped(r"\A", r"\z"))), text, 0)
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.search(text).is_some()
    }

    pub fn starts(&self, text: &str) -> bool {
        self.matched(text).is_some()
    }

    pub fn is_full(&self, text: &str) -> bool {
        self.full(text).is_some()
    }

    /// 重ならない一致をすべて返す。
    pub fn all(&self, text: &str) -> Vec<Caps> {
        let kind = self.search.get_or_init(|| Self::build(&self.source));
        let mut found = Vec::new();
        let mut from = 0;
        while from <= text.len() {
            let Some(caps) = Self::run(kind, text, from) else { break };
            let (start, end) = caps[0].unwrap_or((from, text.len()));
            from = if end > start { end } else { next_char(text, end) };
            found.push(caps);
        }
        found
    }

    /// Python の re.sub。
    pub fn replace(&self, text: &str, mut make: impl FnMut(&Caps) -> String) -> String {
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for caps in self.all(text) {
            let (start, end) = caps[0].unwrap_or((text.len(), text.len()));
            out.push_str(&text[last..start]);
            out.push_str(&make(&caps));
            last = end;
        }
        out.push_str(&text[last..]);
        out
    }
}

fn next_char(text: &str, at: usize) -> usize {
    at + text[at..].chars().next().map_or(1, char::len_utf8)
}

/// 先読み・後読みの条件を取り除き、大きな回数の上限を外した式。元の式が一致する所には、必ず一致する。
fn loosened(source: &str) -> Option<String> {
    let s: Vec<char> = source.chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    while let Some(c) = s.get(i) {
        let end = piece_end(&s, i);
        let piece: String = s[i..end].iter().collect();
        let head: String = s[i..].iter().take(4).collect();
        let looks = ["(?=", "(?!", "(?<=", "(?<!"].iter().any(|h| head.starts_with(h));
        if *c == '\\' && s.get(i + 1).is_some_and(char::is_ascii_digit) {
            return None;
        }
        if looks {
            i = group_end(&s, i)?;
            continue;
        }
        let limit = piece.strip_prefix('{').and_then(|p| p.strip_suffix('}')).and_then(|p| p.split_once(','));
        match limit.filter(|(_, high)| high.len() > 2) {
            Some((low, _)) => out.push_str(&format!("{{{low},}}")),
            None => out.push_str(&piece),
        }
        i = end;
    }
    Some(out)
}

/// 文字クラス・エスケープ・回数・グループの始まりを、まとめて1つとして読む。
fn piece_end(s: &[char], i: usize) -> usize {
    let until = |stop: char, from: usize| s[from..].iter().position(|c| *c == stop).map_or(s.len(), |n| from + n + 1);
    match s[i] {
        '\\' => (i + 2).min(s.len()),
        '{' => until('}', i),
        '[' => {
            let mut at = i + 1 + usize::from(s.get(i + 1) == Some(&'^'));
            at += usize::from(s.get(at) == Some(&']'));
            while s.get(at).is_some_and(|c| *c != ']') {
                at += if s[at] == '\\' { 2 } else { 1 };
            }
            (at + 1).min(s.len())
        }
        _ => i + 1,
    }
}

/// 開き括弧に対応する閉じ括弧の次の位置。
fn group_end(s: &[char], start: usize) -> Option<usize> {
    let (mut depth, mut i) = (0, start);
    while i < s.len() {
        match s[i] {
            '(' => depth += 1,
            ')' => depth -= 1,
            '\\' | '[' => {
                i = piece_end(s, i);
                continue;
            }
            _ => {}
        }
        i += 1;
        if depth == 0 {
            return Some(i);
        }
    }
    None
}

/// 番号のグループの文字列。なければ None。
pub fn group<'a>(text: &'a str, caps: &Caps, index: usize) -> Option<&'a str> {
    caps.get(index).copied().flatten().map(|(s, e)| &text[s..e])
}

pub type Table = Lazy<Rx>;

/// static な正規表現の宣言を短く書く。
#[macro_export]
macro_rules! rx {
    ($($name:ident = $source:expr;)+) => {
        $(pub static $name: $crate::engine::rx::Table = once_cell::sync::Lazy::new(|| $crate::engine::rx::Rx::new($source));)+
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_lookaround_agree_with_python() {
        assert!(Rx::new(r"(?i)a(?!b)").is_match("abA"));
        assert!(!Rx::new(r"a(?!b)").is_match("ab"));
        assert!(Rx::new(r"(?<!x)y").is_match("xyy"));
        assert!(!Rx::new(r"(?<!uv\s)\bpip\b").is_match("uv pip"));
        assert!(Rx::new(r"(['\x22])a\1").is_full("'a'"));
        assert!(!Rx::new(r"(['\x22])a\1").is_match("'a\""));
    }

    #[test]
    fn loosened_patterns() {
        assert_eq!(loosened(r"(?i)a(?!(?:b|[)]))c{0,2000}(?:d)").as_deref(), Some(r"(?i)ac{0,}(?:d)"));
        assert_eq!(loosened(r"(?<![\w.])x(?=y)").as_deref(), Some("x"));
        assert_eq!(loosened(r"(?:[(]x)(?!y)").as_deref(), Some(r"(?:[(]x)"));
        assert_eq!(loosened(r"(a)\1"), None);
    }

    #[test]
    fn all_and_replace_keep_multibyte_positions() {
        let rx = Rx::new(r"(?<!\w)\.(?=e)");
        assert_eq!(rx.replace("あ .env ①", |_| "_".into()), "あ _env ①");
        assert_eq!(Rx::new("a*").all("baa").len(), 3);
    }
}
