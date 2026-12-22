// src/engine/py_lex.rs
//! Python の字句解析。字下げは Indent / Dedent、f 文字列は中の式を分けて返す。

use super::nfkc;
use super::py_text::{read_field, unescape};

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Name(String),
    /// 整数でなければ None。
    Num(Option<i64>),
    Str(String),
    /// bytes。文字列としては扱わない。空でなければ true。
    Bytes(bool),
    /// f 文字列。true は式、false は文字。
    Fmt(Vec<(bool, String)>),
    Op(&'static str),
    Newline,
    Indent,
    Dedent,
    End,
}

/// 位置つきのトークン。raw は原文。
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
    pub end: usize,
    pub raw: String,
}

const OPS: &[&str] = &[
    "**=", "//=", ">>=", "<<=", "...", "**", "//", ">>", "<<", "<=", ">=", "==", "!=", "->", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=", ":=", "(", ")", "[", "]", "{", "}", ",", ":", ".",
    ";", "@", "=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "<", ">",
];

struct Reader {
    s: Vec<char>,
    i: usize,
    out: Vec<Token>,
    indents: Vec<usize>,
    depth: usize,
    /// 改行の位置。
    breaks: Vec<usize>,
}

/// 読めなければ None。
pub fn lex(code: &str) -> Option<Vec<Token>> {
    let s: Vec<char> = code.replace("\r\n", "\n").replace('\r', "\n").chars().collect();
    let breaks = s.iter().enumerate().filter(|(_, c)| **c == '\n').map(|(i, _)| i).collect();
    let mut reader = Reader { s, i: 0, out: Vec::new(), indents: vec![0], depth: 0, breaks };
    let mut fresh = true;
    while reader.i < reader.s.len() {
        if fresh && reader.depth == 0 && !reader.line_start()? {
            continue;
        }
        fresh = reader.token()?;
    }
    if reader.depth > 0 {
        return None;
    }
    let end = reader.i;
    if !matches!(reader.out.last().map(|t| &t.tok), None | Some(Tok::Newline)) {
        reader.push(Tok::Newline, end);
    }
    for _ in 1..reader.indents.len() {
        reader.push(Tok::Dedent, end);
    }
    reader.push(Tok::End, end);
    Some(reader.out)
}

impl Reader {
    fn at(&self, offset: usize) -> Option<char> {
        self.s.get(self.i + offset).copied()
    }

    fn sees(&self, text: &str) -> bool {
        text.chars().enumerate().all(|(n, c)| self.at(n) == Some(c))
    }

    /// from から現在地までを、1つのトークンにする。
    fn push(&mut self, tok: Tok, from: usize) {
        let line = |at: usize| self.breaks.partition_point(|b| *b < at) + 1;
        let silent = matches!(tok, Tok::Newline | Tok::Indent | Tok::Dedent | Tok::End);
        let raw = if silent { String::new() } else { self.s[from..self.i].iter().collect() };
        let token = Token { tok, line: line(from), end: line(self.i.saturating_sub(1).max(from)), raw };
        self.out.push(token);
    }

    fn skip_comment(&mut self) {
        while self.at(0).is_some_and(|c| c != '\n') {
            self.i += 1;
        }
    }

    /// 行頭の字下げを読む。空行とコメントだけの行なら false。
    fn line_start(&mut self) -> Option<bool> {
        let mut width = 0;
        while let Some(c) = self.at(0).filter(|c| matches!(c, ' ' | '\t' | '\u{c}')) {
            width = match c {
                '\t' => (width / 8 + 1) * 8,
                '\u{c}' => 0,
                _ => width + 1,
            };
            self.i += 1;
        }
        if self.at(0) == Some('#') {
            self.skip_comment();
        }
        if matches!(self.at(0), None | Some('\n')) {
            self.i += 1;
            return Some(false);
        }
        let here = self.i;
        if width > *self.indents.last()? {
            self.indents.push(width);
            self.push(Tok::Indent, here);
        }
        while width < *self.indents.last()? {
            self.indents.pop();
            self.push(Tok::Dedent, here);
        }
        (width == *self.indents.last()?).then_some(true)
    }

    /// 1つ読む。行が終わったら true。
    fn token(&mut self) -> Option<bool> {
        let (c, from) = (self.at(0)?, self.i);
        if c == '\n' {
            self.i += 1;
            if self.depth == 0 {
                self.push(Tok::Newline, from);
            }
            return Some(self.depth == 0);
        }
        if c == '\\' && self.at(1) == Some('\n') {
            self.i += 2;
        } else if c == '#' {
            self.skip_comment();
        } else if matches!(c, ' ' | '\t' | '\u{c}') {
            self.i += 1;
        } else if let Some(length) = self.string_prefix() {
            let tok = self.string(length)?;
            self.push(tok, from);
        } else if c.is_alphabetic() || c == '_' {
            while self.at(0).is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '·') || is_mark(c)) {
                self.i += 1;
            }
            let name: String = self.s[from..self.i].iter().collect();
            self.push(Tok::Name(nfkc::to_ascii(&name)), from); // 全角の eval も eval として動く
        } else if c.is_ascii_digit() || c == '.' && self.at(1).is_some_and(|d| d.is_ascii_digit()) {
            let tok = self.number();
            self.push(tok, from);
        } else {
            self.operator(from)?;
        }
        Some(false)
    }

    fn operator(&mut self, from: usize) -> Option<()> {
        let op = OPS.iter().find(|o| self.sees(o))?;
        match *op {
            "(" | "[" | "{" => self.depth += 1,
            ")" | "]" | "}" => self.depth = self.depth.checked_sub(1)?,
            _ => {}
        }
        self.i += op.len();
        self.push(Tok::Op(op), from);
        Some(())
    }

    fn number(&mut self) -> Tok {
        let start = self.i;
        let based = matches!(self.at(1), Some('x' | 'X' | 'o' | 'O' | 'b' | 'B')) && self.at(0) == Some('0');
        let mut dotted = false;
        while let Some(c) = self.at(0) {
            let exponent = matches!(c, '+' | '-') && !based && self.i > start && matches!(self.s[self.i - 1], 'e' | 'E');
            let part = if based { c.is_ascii_hexdigit() || matches!(c, 'x' | 'X' | 'o' | 'O') } else { c.is_ascii_digit() || matches!(c, 'j' | 'J') || self.is_exponent(c) };
            if !(part || exponent || c == '_' || c == '.' && !dotted && !based) {
                break;
            }
            dotted |= c == '.';
            self.i += 1;
        }
        let text: String = self.s[start..self.i].iter().filter(|c| **c != '_').collect();
        Tok::Num(text.parse().ok())
    }

    /// 1e5 の e か（1else の e ではないか）。
    fn is_exponent(&self, c: char) -> bool {
        matches!(c, 'e' | 'E') && self.at(1).is_some_and(|n| n.is_ascii_digit() || matches!(n, '+' | '-') && self.at(2).is_some_and(|d| d.is_ascii_digit()))
    }

    /// 文字列の前置き（r、b、f など）の長さ。文字列でなければ None。
    fn string_prefix(&self) -> Option<usize> {
        let length = (0..3).find(|n| matches!(self.at(*n), Some('"' | '\'')))?;
        self.s[self.i..self.i + length].iter().all(|c| "rRbBfFuU".contains(*c)).then_some(length)
    }

    /// \ と次の文字。named なら、\N{名前} の閉じ括弧までを1つとして読む。
    fn escaped(&mut self, body: &mut Vec<char>, named: bool) -> Option<()> {
        body.extend(['\\', self.at(1)?]);
        self.i += 2;
        let named = named && self.s[self.i - 1] == 'N' && self.at(0) == Some('{');
        while named && *body.last()? != '}' {
            body.push(self.at(0)?);
            self.i += 1;
        }
        Some(())
    }

    fn string(&mut self, prefix: usize) -> Option<Tok> {
        let flags = self.s[self.i..self.i + prefix].iter().collect::<String>().to_lowercase();
        self.i += prefix;
        let quote = self.at(0)?;
        let triple = self.at(1) == Some(quote) && self.at(2) == Some(quote);
        let size = if triple { 3 } else { 1 };
        self.i += size;
        let (raw, is_format, is_bytes) = (flags.contains('r'), flags.contains('f'), flags.contains('b'));
        let literal = |body: &mut Vec<char>| {
            let taken = std::mem::take(body);
            if raw || is_bytes { Some(taken.into_iter().collect()) } else { unescape(&taken) }
        };
        let (mut body, mut parts) = (Vec::new(), Vec::new());
        loop {
            let c = self.at(0)?;
            let twice = self.at(1) == Some(c);
            if c == '\\' && is_format && matches!(self.at(1), Some('{' | '}')) {
                body.push(c); // f'\{x}' の { は、式の始まりのまま
                self.i += 1;
            } else if c == '\\' {
                self.escaped(&mut body, is_format && !raw)?;
            } else if c == quote && (!triple || twice && self.at(2) == Some(quote)) {
                self.i += size;
                break;
            } else if c == '\n' && !triple {
                return None;
            } else if is_format && matches!(c, '{' | '}') && twice {
                body.push(c);
                self.i += 2;
            } else if is_format && c == '{' {
                parts.push((false, literal(&mut body)?));
                self.i = read_field(&self.s, self.i + 1, &mut parts, 0)?;
            } else if is_format && c == '}' {
                return None;
            } else {
                body.push(c);
                self.i += 1;
            }
        }
        let filled = !body.is_empty();
        let text = literal(&mut body)?;
        Some(if is_bytes {
            Tok::Bytes(filled)
        } else if is_format {
            parts.push((false, text));
            Tok::Fmt(parts)
        } else {
            Tok::Str(text)
        })
    }
}

/// 識別子の途中に置ける、結合文字と異体字の指定。
fn is_mark(c: char) -> bool {
    let danda = matches!(c, '\u{964}' | '\u{965}' | '\u{970}');
    !danda && matches!(c, '\u{900}'..='\u{dff}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}' | '\u{300}'..='\u{36f}' | '\u{3099}' | '\u{309a}' | '\u{200c}' | '\u{200d}')
}
