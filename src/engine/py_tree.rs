// src/engine/py_tree.rs
//! Python の構文木。判定に使う形だけを区別し、ほかは子の並びとして持つ。

use super::py_lex::{Tok, Token};
use std::collections::HashSet;

/// トークンの範囲（末尾は含まない）。
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Span {
    pub from: usize,
    pub to: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: Kind,
    pub span: Span,
}

pub type Pair = (Option<String>, Expr);

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Str(String),
    Int(i64),
    /// 小数・None・bytes など。値は真偽だけを持つ。
    Const(bool),
    Name(String),
    Add(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Joined(Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Slice(Vec<Option<Expr>>),
    Attr(Box<Expr>, String),
    Call(Box<Expr>, Vec<Expr>, Vec<Pair>),
    List(Vec<Expr>),
    Tuple(Vec<Expr>),
    /// (キー, 値)。**x のキーは None。
    Dict(Vec<(Option<Expr>, Expr)>),
    Walrus(Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    Star(Box<Expr>),
    /// 内包表記。(要素, [(変数, 元, 条件)])。
    Comp(Vec<Expr>, Vec<(Expr, Expr, Vec<Expr>)>),
    Lambda(Vec<Expr>),
    Yield(Vec<Expr>),
    Await(Box<Expr>),
    /// 比較・条件式など、子だけを調べればよい式。
    Other(Vec<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Span,
}

/// except 節。
#[derive(Debug, Clone, PartialEq)]
pub struct Handler {
    pub types: Option<Expr>,
    pub name: Option<String>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

/// 関数とクラス。heads は、関数では既定値と型注釈、クラスでは名前付き引数。
#[derive(Debug, Clone, PartialEq)]
pub struct Def {
    pub name: String,
    pub decorators: Vec<Expr>,
    pub bases: Vec<Expr>,
    pub heads: Vec<Expr>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StmtKind {
    /// (名前, 別名)。
    Import(Vec<(String, Option<String>)>),
    From(String, usize, Vec<(String, Option<String>)>),
    Assign(Vec<Expr>, Expr),
    /// 型注釈つきの代入。
    Typed(Expr, Expr, Option<Expr>),
    /// 複合代入。true は +=。
    Aug(Expr, bool, Expr),
    For(Expr, Expr, Vec<Stmt>),
    Func(Def),
    Class(Def),
    Return(Option<Expr>),
    Raise(Vec<Expr>),
    Assert(Vec<Expr>),
    Del(Expr),
    Pass,
    /// break・continue・global など。
    Word,
    Expr(Expr),
    With(Vec<(Expr, Option<Expr>)>, Vec<Stmt>),
    /// (本文と else, except, finally)。
    Try(Vec<Stmt>, Vec<Handler>, Vec<Stmt>),
    If(Vec<Expr>, Vec<Stmt>),
    /// while と match。
    Block(Vec<Expr>, Vec<Stmt>),
}

#[derive(Clone, Copy)]
pub enum Node<'a> {
    Expr(&'a Expr),
    Stmt(&'a Stmt),
    Handler(&'a Handler),
}

pub struct Tree {
    pub body: Vec<Stmt>,
    pub tokens: Vec<Token>,
}

impl Expr {
    pub fn is_constant(&self) -> bool {
        matches!(self.kind, Kind::Str(_) | Kind::Int(_) | Kind::Const(_))
    }

    /// 定数の真偽。定数でなければ None。
    pub fn truth(&self) -> Option<bool> {
        match &self.kind {
            Kind::Str(text) => Some(!text.is_empty()),
            Kind::Int(n) => Some(*n != 0),
            Kind::Const(value) => Some(*value),
            _ => None,
        }
    }

    fn children<'a>(&'a self, out: &mut Vec<Node<'a>>) {
        match &self.kind {
            Kind::Str(_) | Kind::Int(_) | Kind::Const(_) | Kind::Name(_) => {}
            Kind::Add(a, b) | Kind::Div(a, b) | Kind::Index(a, b) | Kind::Walrus(a, b) => out.extend([Node::Expr(a), Node::Expr(b)]),
            Kind::Attr(a, _) | Kind::Neg(a) | Kind::Star(a) | Kind::Await(a) => out.push(Node::Expr(a)),
            Kind::Joined(v) | Kind::List(v) | Kind::Tuple(v) | Kind::Other(v) | Kind::Lambda(v) | Kind::Yield(v) => out.extend(v.iter().map(Node::Expr)),
            Kind::Slice(v) => out.extend(v.iter().flatten().map(Node::Expr)),
            Kind::Dict(v) => out.extend(v.iter().flat_map(|(k, v)| k.iter().chain([v])).map(Node::Expr)),
            Kind::Call(f, args, named) => {
                out.push(Node::Expr(f));
                out.extend(args.iter().chain(named.iter().map(|(_, v)| v)).map(Node::Expr));
            }
            Kind::Comp(items, loops) => {
                out.extend(items.iter().map(Node::Expr));
                for (target, source, tests) in loops {
                    out.extend([target, source].into_iter().chain(tests).map(Node::Expr));
                }
            }
        }
    }
}

impl Stmt {
    /// 関数・クラスの定義。
    pub fn def(&self) -> Option<&Def> {
        match &self.kind {
            StmtKind::Func(def) | StmtKind::Class(def) => Some(def),
            _ => None,
        }
    }

    fn children<'a>(&'a self, out: &mut Vec<Node<'a>>) {
        match &self.kind {
            StmtKind::Import(_) | StmtKind::From(..) | StmtKind::Pass | StmtKind::Word => {}
            StmtKind::Assign(targets, value) => out.extend(targets.iter().chain([value]).map(Node::Expr)),
            StmtKind::Typed(target, hint, value) => out.extend([target, hint].into_iter().chain(value).map(Node::Expr)),
            StmtKind::Aug(target, _, value) => out.extend([Node::Expr(target), Node::Expr(value)]),
            StmtKind::Return(value) => out.extend(value.iter().map(Node::Expr)),
            StmtKind::Raise(parts) | StmtKind::Assert(parts) => out.extend(parts.iter().map(Node::Expr)),
            StmtKind::Del(value) | StmtKind::Expr(value) => out.push(Node::Expr(value)),
            StmtKind::For(target, source, body) => {
                out.extend([Node::Expr(target), Node::Expr(source)]);
                out.extend(body.iter().map(Node::Stmt));
            }
            StmtKind::With(items, body) => {
                out.extend(items.iter().flat_map(|(v, name)| [v].into_iter().chain(name)).map(Node::Expr));
                out.extend(body.iter().map(Node::Stmt));
            }
            StmtKind::Func(def) | StmtKind::Class(def) => {
                out.extend(def.bases.iter().chain(&def.heads).map(Node::Expr));
                out.extend(def.body.iter().map(Node::Stmt));
                out.extend(def.decorators.iter().map(Node::Expr));
            }
            StmtKind::Try(body, handlers, last) => {
                out.extend(body.iter().map(Node::Stmt));
                out.extend(handlers.iter().map(Node::Handler));
                out.extend(last.iter().map(Node::Stmt));
            }
            StmtKind::If(heads, body) | StmtKind::Block(heads, body) => {
                out.extend(heads.iter().map(Node::Expr));
                out.extend(body.iter().map(Node::Stmt));
            }
        }
    }
}

impl<'a> Node<'a> {
    pub fn children(self) -> Vec<Node<'a>> {
        let mut out = Vec::new();
        match self {
            Node::Expr(e) => e.children(&mut out),
            Node::Stmt(s) => s.children(&mut out),
            Node::Handler(h) => {
                out.extend(h.types.iter().map(Node::Expr));
                out.extend(h.body.iter().map(Node::Stmt));
            }
        }
        out
    }
}

/// 節と、その中のすべての節を、浅いものから順に返す（Python の ast.walk と同じ順）。
pub fn walk_from(roots: Vec<Node<'_>>) -> Vec<Node<'_>> {
    let mut nodes = roots;
    let mut next = 0;
    while next < nodes.len() {
        nodes.extend(nodes[next].children());
        next += 1;
    }
    nodes
}

pub fn walk(body: &[Stmt]) -> Vec<Node<'_>> {
    walk_from(body.iter().map(Node::Stmt).collect())
}

/// 代入先・削除対象として書かれた式（値の読み取りではないもの）。
pub fn stores(nodes: &[Node]) -> HashSet<*const Expr> {
    let mut found = HashSet::new();
    let mut queue: Vec<&Expr> = Vec::new();
    for node in nodes {
        match node {
            Node::Stmt(s) => match &s.kind {
                StmtKind::Assign(targets, _) => queue.extend(targets),
                StmtKind::Typed(target, _, _) | StmtKind::Aug(target, _, _) | StmtKind::For(target, _, _) | StmtKind::Del(target) => queue.push(target),
                StmtKind::With(items, _) => queue.extend(items.iter().filter_map(|(_, name)| name.as_ref())),
                _ => {}
            },
            Node::Expr(e) => match &e.kind {
                Kind::Walrus(target, _) => queue.push(target),
                Kind::Comp(_, loops) => queue.extend(loops.iter().map(|(target, _, _)| target)),
                _ => {}
            },
            Node::Handler(_) => {}
        }
    }
    while let Some(target) = queue.pop() {
        found.insert(std::ptr::from_ref(target));
        match &target.kind {
            Kind::Tuple(items) | Kind::List(items) => queue.extend(items),
            Kind::Star(inner) => queue.push(inner),
            _ => {}
        }
    }
    found
}

fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

impl Tree {
    /// 開始行。
    pub fn line(&self, span: Span) -> usize {
        self.tokens.get(span.from).map_or(1, |t| t.line)
    }

    /// 終了行。
    pub fn end_line(&self, span: Span) -> usize {
        self.tokens.get(span.to.saturating_sub(1).max(span.from)).map_or(1, |t| t.end)
    }

    /// 空白・改行・コメントの違いを除いた原文。
    pub fn text(&self, span: Span) -> String {
        let mut out = String::new();
        for token in self.tokens.get(span.from..span.to).unwrap_or(&[]) {
            let raw = if matches!(token.tok, Tok::Newline) { ";" } else { &token.raw };
            if is_word(out.chars().next_back()) && is_word(raw.chars().next()) {
                out.push(' ');
            }
            out.push_str(raw);
        }
        out
    }
}
