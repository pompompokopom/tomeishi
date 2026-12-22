// src/engine/py_atom.rs
//! Python の式のうち、名前・文字列・括弧・呼び出し・添字の構文解析。

use super::py_expr::{is_keyword, Parser};
use super::py_lex::{lex, Tok};
use super::py_tree::{Expr, Kind, Pair};

impl Parser {
    pub(super) fn postfix(&mut self) -> Option<Expr> {
        let from = self.i;
        let mut left = self.atom()?;
        loop {
            let base = Box::new(left);
            let kind = if self.eat(".") {
                Kind::Attr(base, self.name()?)
            } else if self.eat("(") {
                let (args, named) = self.arguments()?;
                Kind::Call(base, args, named)
            } else if self.eat("[") {
                Kind::Index(base, Box::new(self.index()?))
            } else {
                return Some(*base);
            };
            left = self.make(from, kind);
        }
    }

    fn index(&mut self) -> Option<Expr> {
        let from = self.i;
        let mut items = vec![self.slice()?];
        let many = self.sees(",");
        while self.eat(",") && !self.sees("]") {
            items.push(self.slice()?);
        }
        let found = if many { Some(self.make(from, Kind::Tuple(items))) } else { items.pop() };
        self.want("]")?;
        found
    }

    fn slice(&mut self) -> Option<Expr> {
        let from = self.i;
        let mut parts: Vec<Option<Expr>> = vec![None];
        while !self.sees(",") && !self.sees("]") {
            if self.eat(":") {
                parts.push(None);
            } else {
                *parts.last_mut()? = Some(self.starred()?);
                if !self.sees(":") {
                    break;
                }
            }
        }
        if parts.len() == 1 {
            return parts.pop()?;
        }
        if parts.len() > 3 {
            return None;
        }
        parts.resize(3, None);
        Some(self.make(from, Kind::Slice(parts)))
    }

    /// 呼び出しの引数。開き括弧を読んだ後から、閉じ括弧までを読む。
    pub fn arguments(&mut self) -> Option<(Vec<Expr>, Vec<Pair>)> {
        let (mut args, mut named): (Vec<Expr>, Vec<Pair>) = (Vec::new(), Vec::new());
        while !self.eat(")") {
            if self.eat("**") {
                named.push((None, self.expression()?));
            } else if *self.peek_at(1) == Tok::Op("=") {
                let name = self.name()?;
                self.next();
                named.push((Some(name), self.expression()?));
            } else {
                let from = self.i;
                let value = self.starred()?;
                args.push(self.comprehension(from, vec![value])?);
            }
            if !self.eat(",") {
                self.want(")")?;
                break;
            }
        }
        Some((args, named))
    }

    /// 仮引数の既定値と型注釈。
    pub fn parameters(&mut self, end: &str, typed: bool) -> Option<Vec<Expr>> {
        let mut out = Vec::new();
        while !self.sees(end) {
            if !self.eat("/") && !(self.eat("*") && self.sees(",")) {
                self.eat("**");
                self.name()?;
                if typed && self.eat(":") {
                    out.push(self.starred()?);
                }
                if self.eat("=") {
                    out.push(self.expression()?);
                }
            }
            if !self.eat(",") {
                break;
            }
        }
        Some(out)
    }

    /// 内包表記の for 以降があれば読む。なければ items をそのまま返す。
    fn comprehension(&mut self, from: usize, mut items: Vec<Expr>) -> Option<Expr> {
        let mut loops = Vec::new();
        while matches!(self.word(), Some("for" | "async")) {
            self.eat_word("async");
            self.want_word("for")?;
            let target = self.targets()?;
            self.want_word("in")?;
            let source = self.logical()?;
            let mut tests = Vec::new();
            while self.eat_word("if") {
                tests.push(self.condition()?);
            }
            loops.push((target, source, tests));
        }
        if loops.is_empty() { items.pop() } else { Some(self.make(from, Kind::Comp(items, loops))) }
    }

    /// 内包表記の条件。(x := y) を括弧なしで書ける。
    fn condition(&mut self) -> Option<Expr> {
        let from = self.i;
        if self.word() == Some("lambda") {
            return self.expression();
        }
        let left = self.logical()?;
        if !self.eat(":=") {
            return Some(left);
        }
        let value = self.logical()?;
        Some(self.make(from, Kind::Walrus(Box::new(left), Box::new(value))))
    }

    fn atom(&mut self) -> Option<Expr> {
        let (from, token) = (self.i, self.peek().clone());
        if matches!(token, Tok::Str(_) | Tok::Fmt(_)) {
            return self.strings();
        }
        self.next();
        let kind = match token {
            Tok::Num(value) => value.map_or_else(|| Kind::Const(self.is_nonzero(from)), Kind::Int),
            Tok::Bytes(mut filled) => {
                while let Tok::Bytes(more) = *self.peek() {
                    filled |= more;
                    self.next();
                }
                Kind::Const(filled)
            }
            Tok::Op("...") => Kind::Const(true),
            Tok::Name(n) if matches!(n.as_str(), "None" | "False") => Kind::Const(false),
            Tok::Name(n) if n == "True" => Kind::Const(true),
            Tok::Name(n) if !is_keyword(&n) => Kind::Name(n),
            Tok::Op("(") => return self.parenthesized(from),
            Tok::Op("[") => return self.listed(from),
            Tok::Op("{") => return self.braced(from),
            _ => return None,
        };
        Some(self.make(from, kind))
    }

    /// 0.0 や 0x0 ではない数値か。
    fn is_nonzero(&self, at: usize) -> bool {
        self.tokens[at].raw.trim_start_matches("0x").chars().take_while(|c| !matches!(c, 'e' | 'E')).any(|c| c.is_ascii_hexdigit() && c != '0')
    }

    /// 並べて書いた文字列は1つにつなぐ。
    fn strings(&mut self) -> Option<Expr> {
        let from = self.i;
        let mut parts: Vec<Expr> = Vec::new();
        let mut plain = true;
        loop {
            match self.peek().clone() {
                Tok::Str(text) => parts.push(self.make(from, Kind::Str(text))),
                Tok::Fmt(pieces) => {
                    plain = false;
                    for (is_code, text) in pieces {
                        parts.push(if is_code { self.embedded(&text)? } else { self.make(from, Kind::Str(text)) });
                    }
                }
                Tok::Bytes(_) => return None,
                _ => break,
            }
            self.next();
        }
        if !plain {
            return Some(self.make(from, Kind::Joined(parts)));
        }
        let joined = parts.iter().filter_map(|p| if let Kind::Str(t) = &p.kind { Some(t.as_str()) } else { None }).collect();
        Some(self.make(from, Kind::Str(joined)))
    }

    /// f 文字列の中の式。トークンを末尾に足して読み、読み終えたら元の位置へ戻る。
    fn embedded(&mut self, code: &str) -> Option<Expr> {
        self.enter()?;
        let (back, line) = (self.i, self.tokens[self.i].line);
        // 中の改行は、括弧の中と同じく無視される
        let inner = lex(&format!("({code})"))?;
        self.i = self.tokens.len();
        self.tokens.extend(inner.into_iter().map(|t| super::py_lex::Token { line, end: line, ..t }));
        self.want("(")?;
        let found = self.expressions()?;
        self.want(")")?;
        self.exact(&Tok::Newline)?;
        self.i = back;
        self.leave();
        Some(found)
    }

    fn parenthesized(&mut self, from: usize) -> Option<Expr> {
        if self.eat(")") {
            return Some(self.make(from, Kind::Tuple(Vec::new())));
        }
        let first = self.expressions()?;
        let found = self.comprehension(from, vec![first])?;
        self.want(")")?;
        Some(found)
    }

    fn listed(&mut self, from: usize) -> Option<Expr> {
        if self.eat("]") {
            return Some(self.make(from, Kind::List(Vec::new())));
        }
        let first = self.starred()?;
        if matches!(self.word(), Some("for" | "async")) {
            let found = self.comprehension(from, vec![first])?;
            self.want("]")?;
            return Some(found);
        }
        let mut items = vec![first];
        while self.eat(",") && !self.sees("]") {
            items.push(self.starred()?);
        }
        self.want("]")?;
        Some(self.make(from, Kind::List(items)))
    }

    /// 辞書と集合。
    fn braced(&mut self, from: usize) -> Option<Expr> {
        let (mut pairs, mut items) = (Vec::new(), Vec::new());
        while !self.eat("}") {
            if self.eat("**") {
                pairs.push((None, self.binary(0)?));
            } else {
                let first = self.starred()?;
                if self.eat(":") {
                    pairs.push((Some(first), self.expression()?));
                } else {
                    items.push(first);
                }
            }
            if matches!(self.word(), Some("for" | "async")) {
                let parts = items.into_iter().chain(pairs.into_iter().flat_map(|(k, v)| k.into_iter().chain([v]))).collect();
                let found = self.comprehension(from, parts)?;
                self.want("}")?;
                return Some(found);
            }
            if !self.eat(",") {
                self.want("}")?;
                break;
            }
        }
        if !items.is_empty() && !pairs.is_empty() {
            return None;
        }
        Some(self.make(from, if items.is_empty() { Kind::Dict(pairs) } else { Kind::Other(items) }))
    }

    /// match 文の case の後。形だけを読み、名前と as を許す。
    pub fn pattern(&mut self) -> Option<Expr> {
        let (from, mut depth) = (self.i, 0_usize);
        while !(depth == 0 && self.sees(":")) {
            match self.peek() {
                Tok::Newline | Tok::End => return None,
                Tok::Op("(" | "[" | "{") => depth += 1,
                Tok::Op(")" | "]" | "}") => depth = depth.checked_sub(1)?,
                _ => {}
            }
            self.next();
        }
        Some(self.make(from, Kind::Const(true)))
    }
}
