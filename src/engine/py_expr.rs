// src/engine/py_expr.rs
//! Python の式の構文解析。

use super::py_lex::{Tok, Token};
use super::py_tree::{Expr, Kind, Span};

const MAX_DEPTH: usize = 1000;

pub struct Parser {
    pub(super) tokens: Vec<Token>,
    pub(super) i: usize,
    depth: usize,
}

pub(super) fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "and" | "as" | "assert" | "async" | "await" | "break" | "class" | "continue" | "def" | "del" | "elif" | "else" | "except" | "finally" | "for" | "from" | "global" | "if" | "import" | "in" | "is"
            | "lambda" | "nonlocal" | "not" | "or" | "pass" | "raise" | "return" | "try" | "while" | "with" | "yield" | "None" | "True" | "False"
    )
}

/// 2項演算子の優先順位。大きいほど強い。
fn binary_power(op: &str) -> Option<u8> {
    Some(match op {
        "|" => 1,
        "^" => 2,
        "&" => 3,
        "<<" | ">>" => 4,
        "+" | "-" => 5,
        "*" | "/" | "//" | "%" | "@" => 6,
        _ => return None,
    })
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, i: 0, depth: 0 }
    }

    pub fn peek(&self) -> &Tok {
        self.peek_at(0)
    }

    pub fn peek_at(&self, offset: usize) -> &Tok {
        self.tokens.get(self.i + offset).map_or(&Tok::End, |t| &t.tok)
    }

    pub fn next(&mut self) {
        self.i += 1;
    }

    /// from から現在地までの範囲。末尾の改行と字下げの終わりは含めない。
    pub fn span(&self, from: usize) -> Span {
        let kept = self.tokens[from..self.i].iter().rev().skip_while(|t| matches!(t.tok, Tok::Newline | Tok::Indent | Tok::Dedent)).count();
        Span { from, to: from + kept }
    }

    pub(super) fn make(&self, from: usize, kind: Kind) -> Expr {
        Expr { kind, span: Span { from, to: self.i } }
    }

    pub fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth < MAX_DEPTH).then_some(())
    }

    pub fn leave(&mut self) {
        self.depth -= 1;
    }

    pub fn word(&self) -> Option<&str> {
        if let Tok::Name(n) = self.peek() { Some(n) } else { None }
    }

    pub fn sees(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    pub fn eat(&mut self, op: &str) -> bool {
        let found = self.sees(op);
        self.i += usize::from(found);
        found
    }

    pub fn want(&mut self, op: &str) -> Option<()> {
        self.eat(op).then_some(())
    }

    pub fn eat_word(&mut self, word: &str) -> bool {
        let found = self.word() == Some(word);
        self.i += usize::from(found);
        found
    }

    pub fn want_word(&mut self, word: &str) -> Option<()> {
        self.eat_word(word).then_some(())
    }

    pub fn exact(&mut self, token: &Tok) -> Option<()> {
        let found = self.peek() == token;
        self.i += usize::from(found);
        found.then_some(())
    }

    pub fn name(&mut self) -> Option<String> {
        let found = self.word().filter(|w| !is_keyword(w))?.to_string();
        self.i += 1;
        Some(found)
    }

    pub fn ends_simple(&self) -> bool {
        matches!(self.peek(), Tok::Newline | Tok::End) || self.sees(";")
    }

    /// カンマ区切りの式。2つ以上なら組にする。
    pub fn expressions(&mut self) -> Option<Expr> {
        let from = self.i;
        let first = self.starred()?;
        if !self.sees(",") {
            return Some(first);
        }
        let mut items = vec![first];
        while self.eat(",") && !self.ends_list() {
            items.push(self.starred()?);
        }
        Some(self.make(from, Kind::Tuple(items)))
    }

    fn ends_list(&self) -> bool {
        self.ends_simple() || [")", "]", "}", "=", ":"].iter().any(|o| self.sees(o)) || self.word() == Some("in")
    }

    pub(super) fn starred(&mut self) -> Option<Expr> {
        let from = self.i;
        if self.eat("*") {
            let inner = self.expression()?;
            return Some(self.make(from, Kind::Star(Box::new(inner))));
        }
        self.named()
    }

    /// for や内包表記の変数。
    pub fn targets(&mut self) -> Option<Expr> {
        let from = self.i;
        let first = self.target()?;
        if !self.sees(",") {
            return Some(first);
        }
        let mut items = vec![first];
        while self.eat(",") && self.word() != Some("in") {
            items.push(self.target()?);
        }
        Some(self.make(from, Kind::Tuple(items)))
    }

    pub fn target(&mut self) -> Option<Expr> {
        let from = self.i;
        if self.eat("*") {
            let inner = self.postfix()?;
            return Some(self.make(from, Kind::Star(Box::new(inner))));
        }
        self.postfix()
    }

    pub fn named(&mut self) -> Option<Expr> {
        let from = self.i;
        let left = self.expression()?;
        if !matches!(left.kind, Kind::Name(_)) || !self.eat(":=") {
            return Some(left);
        }
        let value = self.expression()?;
        Some(self.make(from, Kind::Walrus(Box::new(left), Box::new(value))))
    }

    pub fn expression(&mut self) -> Option<Expr> {
        self.enter()?;
        let found = self.conditional()?;
        self.leave();
        Some(found)
    }

    fn conditional(&mut self) -> Option<Expr> {
        let from = self.i;
        if self.eat_word("lambda") {
            let mut parts = self.parameters(":", false)?;
            self.want(":")?;
            parts.push(self.expression()?);
            return Some(self.make(from, Kind::Lambda(parts)));
        }
        if self.eat_word("yield") {
            let delegates = self.eat_word("from");
            let parts = if !delegates && self.ends_list() { Vec::new() } else { vec![self.expressions()?] };
            return Some(self.make(from, Kind::Yield(parts)));
        }
        let left = self.logical()?;
        if !self.eat_word("if") {
            return Some(left);
        }
        let test = self.logical()?;
        self.want_word("else")?;
        let other = self.expression()?;
        Some(self.make(from, Kind::Other(vec![test, left, other])))
    }

    /// and / or / not / 比較。どれも、値は決められない式として扱う。
    pub(super) fn logical(&mut self) -> Option<Expr> {
        let from = self.i;
        let mut parts = Vec::new();
        let mut single = true;
        loop {
            while self.eat_word("not") {
                single = false;
            }
            parts.push(self.binary(0)?);
            if !self.eat_comparison() {
                break;
            }
            single = false;
        }
        if single { parts.pop() } else { Some(self.make(from, Kind::Other(parts))) }
    }

    fn eat_comparison(&mut self) -> bool {
        if ["<", ">", "==", ">=", "<=", "!="].iter().any(|o| self.eat(o)) || ["and", "or", "in"].iter().any(|w| self.eat_word(w)) {
            return true;
        }
        if self.eat_word("is") {
            self.eat_word("not");
            return true;
        }
        let not_in = self.word() == Some("not") && matches!(self.peek_at(1), Tok::Name(n) if n == "in");
        self.i += 2 * usize::from(not_in);
        not_in
    }

    pub(super) fn binary(&mut self, floor: u8) -> Option<Expr> {
        self.enter()?;
        let from = self.i;
        let mut left = self.unary()?;
        while let Tok::Op(op) = *self.peek() {
            let Some(power) = binary_power(op).filter(|p| *p > floor) else { break };
            self.i += 1;
            let right = self.binary(power)?;
            let kind = match op {
                "+" => Kind::Add(Box::new(left), Box::new(right)),
                "/" => Kind::Div(Box::new(left), Box::new(right)),
                _ => Kind::Other(vec![left, right]),
            };
            left = self.make(from, kind);
        }
        self.leave();
        Some(left)
    }

    fn unary(&mut self) -> Option<Expr> {
        let from = self.i;
        let negative = self.sees("-");
        if negative || self.sees("+") || self.sees("~") {
            self.i += 1;
            self.enter()?;
            let inner = self.unary()?;
            self.leave();
            return Some(self.make(from, if negative { Kind::Neg(Box::new(inner)) } else { Kind::Other(vec![inner]) }));
        }
        let awaited = self.eat_word("await");
        let mut base = self.postfix()?;
        if awaited {
            base = self.make(from, Kind::Await(Box::new(base)));
        }
        if self.eat("**") {
            let power = self.unary()?;
            return Some(self.make(from, Kind::Other(vec![base, power])));
        }
        Some(base)
    }
}
