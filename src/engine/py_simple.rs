// src/engine/py_simple.rs
//! Python の1行の文（代入・import・return など）の構文解析。

use super::py_expr::Parser;
use super::py_lex::Tok;
use super::py_tree::{Expr, Kind, Stmt, StmtKind};

type Imports = Vec<(String, Option<String>)>;

pub(super) fn simple_line(p: &mut Parser, out: &mut Vec<Stmt>) -> Option<()> {
    loop {
        let from = p.i;
        let kind = simple(p)?;
        out.push(Stmt { kind, span: p.span(from) });
        if !p.eat(";") || *p.peek() == Tok::Newline {
            break;
        }
    }
    p.exact(&Tok::Newline)
}

fn simple(p: &mut Parser) -> Option<StmtKind> {
    let word = p.word().unwrap_or("").to_string();
    if !matches!(word.as_str(), "pass" | "break" | "continue" | "import" | "from" | "return" | "raise" | "assert" | "del" | "global" | "nonlocal") {
        return if word == "type" && matches!(p.peek_at(1), Tok::Name(_)) { alias(p) } else { assignment(p) };
    }
    p.next();
    Some(match word.as_str() {
        "pass" => StmtKind::Pass,
        "break" | "continue" => StmtKind::Word,
        "import" => StmtKind::Import(import_names(p, true)?),
        "from" => from_import(p)?,
        "return" => StmtKind::Return(if p.ends_simple() { None } else { Some(p.expressions()?) }),
        "del" => StmtKind::Del(p.expressions()?),
        "raise" => StmtKind::Raise(parts(p, |p| p.eat_word("from"))?),
        "assert" => StmtKind::Assert(Some(parts(p, |p| p.eat(","))?).filter(|v| !v.is_empty())?),
        _ => {
            p.name()?;
            while p.eat(",") {
                p.name()?;
            }
            StmtKind::Word
        }
    })
}

/// 区切りで分けた、0〜2個の式。
fn parts(p: &mut Parser, more: impl Fn(&mut Parser) -> bool) -> Option<Vec<Expr>> {
    let mut out = Vec::new();
    if !p.ends_simple() {
        out.push(p.expression()?);
        if more(p) {
            out.push(p.expression()?);
        }
    }
    Some(out)
}

/// type X = int（Python 3.12 以降）。
fn alias(p: &mut Parser) -> Option<StmtKind> {
    p.next();
    let target = p.target()?;
    p.want("=")?;
    Some(StmtKind::Assign(vec![target], p.expression()?))
}

fn dotted(p: &mut Parser) -> Option<String> {
    let mut out = p.name()?;
    while p.eat(".") {
        out = format!("{out}.{}", p.name()?);
    }
    Some(out)
}

fn import_names(p: &mut Parser, with_dots: bool) -> Option<Imports> {
    let mut out = Vec::new();
    loop {
        let name = if with_dots { dotted(p)? } else { p.name()? };
        let alias = if p.eat_word("as") { Some(p.name()?) } else { None };
        out.push((name, alias));
        if !p.eat(",") || p.sees(")") {
            return Some(out);
        }
    }
}

fn from_import(p: &mut Parser) -> Option<StmtKind> {
    let mut level = 0;
    while p.sees(".") || p.sees("...") {
        level += if p.sees("...") { 3 } else { 1 };
        p.next();
    }
    let module = if level > 0 && p.word() == Some("import") { String::new() } else { dotted(p)? };
    p.want_word("import")?;
    if p.eat("*") {
        return Some(StmtKind::From(module, level, vec![("*".into(), None)]));
    }
    let wrapped = p.eat("(");
    let names = import_names(p, false)?;
    if wrapped {
        p.want(")")?;
    }
    Some(StmtKind::From(module, level, names))
}

/// 代入できる式か。
fn is_target(e: &Expr) -> bool {
    match &e.kind {
        Kind::Name(_) | Kind::Attr(..) | Kind::Index(..) => true,
        Kind::Star(inner) => is_target(inner),
        Kind::Tuple(items) | Kind::List(items) => items.iter().all(is_target),
        _ => false,
    }
}

fn assignment(p: &mut Parser) -> Option<StmtKind> {
    let first = p.expressions()?;
    if p.sees(":") {
        p.next();
        let hint = p.expression()?;
        let value = if p.eat("=") { Some(p.expressions()?) } else { None };
        return Some(StmtKind::Typed(Some(first).filter(is_target)?, hint, value));
    }
    if let Tok::Op(op) = *p.peek() {
        if op.ends_with('=') && !matches!(op, "=" | "==" | "!=" | "<=" | ">=" | ":=") {
            p.next();
            return Some(StmtKind::Aug(Some(first).filter(is_target)?, op == "+=", p.expressions()?));
        }
    }
    let mut chain = vec![first];
    while p.eat("=") {
        chain.push(p.expressions()?);
    }
    let value = chain.pop()?;
    if chain.is_empty() {
        return Some(StmtKind::Expr(value));
    }
    chain.iter().all(is_target).then_some(StmtKind::Assign(chain, value))
}
