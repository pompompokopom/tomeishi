// src/engine/py_parse.rs
//! Python の文の構文解析。読めない書き方があれば None を返す。

use super::py_expr::Parser;
use super::py_lex::{lex, Tok};
use super::py_simple::simple_line;
use super::py_tree::{Def, Expr, Handler, Stmt, StmtKind, Tree};

const MAX_CODE: usize = 5_000_000;

/// プログラム全体を読む。
pub fn parse(code: &str) -> Option<Tree> {
    if code.len() > MAX_CODE || code.contains('\0') {
        return None;
    }
    let mut parser = Parser::new(lex(code)?);
    let mut body = Vec::new();
    while *parser.peek() != Tok::End {
        statement(&mut parser, &mut body)?;
    }
    Some(Tree { body, tokens: parser.tokens })
}

fn block(p: &mut Parser) -> Option<Vec<Stmt>> {
    p.want(":")?;
    let mut out = Vec::new();
    if *p.peek() != Tok::Newline {
        simple_line(p, &mut out)?;
        return Some(out);
    }
    p.next();
    p.exact(&Tok::Indent)?;
    while *p.peek() != Tok::Dedent {
        statement(p, &mut out)?;
    }
    p.next();
    Some(out)
}

fn statement(p: &mut Parser, out: &mut Vec<Stmt>) -> Option<()> {
    p.enter()?;
    let from = p.i;
    match compound(p)? {
        Some((kind, from)) => out.push(Stmt { kind, span: p.span(from) }),
        None => {
            p.i = from;
            simple_line(p, out)?;
        }
    }
    p.leave();
    Some(())
}

/// 本文を持つ文なら、その内容と開始位置（デコレータは含めない）。
#[allow(clippy::option_option)]
fn compound(p: &mut Parser) -> Option<Option<(StmtKind, usize)>> {
    let decorators = decorators(p)?;
    let decorated = !decorators.is_empty();
    let from = p.i;
    let is_async = p.eat_word("async");
    let word = p.word().unwrap_or("").to_string();
    if decorated && !matches!(word.as_str(), "def" | "class") || is_async && !matches!(word.as_str(), "def" | "for" | "with") {
        return None;
    }
    if word == "match" && !is_match_block(p) || !matches!(word.as_str(), "if" | "while" | "for" | "try" | "with" | "def" | "class" | "match") {
        return Some(None);
    }
    p.next();
    let kind = match word.as_str() {
        "if" => if_block(p)?,
        "while" => {
            let test = p.named()?;
            StmtKind::Block(vec![test], body_and_else(p)?)
        }
        "for" => {
            let target = p.targets()?;
            p.want_word("in")?;
            let source = p.expressions()?;
            StmtKind::For(target, source, body_and_else(p)?)
        }
        "try" => try_block(p)?,
        "with" => with_block(p)?,
        "def" => function(p, decorators)?,
        "class" => class(p, decorators)?,
        _ => match_block(p)?,
    };
    Some(Some((kind, from)))
}

fn decorators(p: &mut Parser) -> Option<Vec<Expr>> {
    let mut found = Vec::new();
    while p.eat("@") {
        found.push(p.named()?);
        p.exact(&Tok::Newline)?;
    }
    Some(found)
}

fn body_and_else(p: &mut Parser) -> Option<Vec<Stmt>> {
    let mut body = block(p)?;
    if p.eat_word("else") {
        body.append(&mut block(p)?);
    }
    Some(body)
}

fn if_block(p: &mut Parser) -> Option<StmtKind> {
    let mut heads = vec![p.named()?];
    let mut body = block(p)?;
    while p.eat_word("elif") {
        heads.push(p.named()?);
        body.append(&mut block(p)?);
    }
    if p.eat_word("else") {
        body.append(&mut block(p)?);
    }
    Some(StmtKind::If(heads, body))
}

fn try_block(p: &mut Parser) -> Option<StmtKind> {
    let (mut body, mut handlers, mut last) = (block(p)?, Vec::new(), Vec::new());
    while p.word() == Some("except") {
        let from = p.i;
        p.next();
        p.eat("*");
        let types = if p.sees(":") { None } else { Some(p.expressions()?) };
        let name = if p.eat_word("as") { Some(p.name()?) } else { None };
        let inner = block(p)?;
        handlers.push(Handler { types, name, body: inner, span: p.span(from) });
    }
    if !handlers.is_empty() && p.eat_word("else") {
        body.append(&mut block(p)?);
    }
    if p.eat_word("finally") {
        last = block(p)?;
    } else if handlers.is_empty() {
        return None;
    }
    Some(StmtKind::Try(body, handlers, last))
}

/// 開き括弧に対応する閉じ括弧の直後が : か。
fn wraps_items(p: &Parser) -> bool {
    let mut depth = 0;
    for (at, token) in p.tokens.iter().enumerate().skip(p.i) {
        match token.tok {
            Tok::Op("(" | "[" | "{") => depth += 1,
            Tok::Op(")" | "]" | "}") => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return at > p.i && p.tokens.get(at + 1).is_some_and(|t| t.tok == Tok::Op(":"));
        }
    }
    false
}

fn with_block(p: &mut Parser) -> Option<StmtKind> {
    let wrapped = wraps_items(p) && p.eat("(");
    let mut items = Vec::new();
    loop {
        let value = if wrapped { p.named()? } else { p.expression()? };
        let name = if p.eat_word("as") { Some(p.target()?) } else { None };
        items.push((value, name));
        if !p.eat(",") || wrapped && p.sees(")") {
            break;
        }
    }
    if wrapped {
        p.want(")")?;
    }
    Some(StmtKind::With(items, block(p)?))
}

/// def f[T](x) の [T]（Python 3.12 以降）。
fn type_parameters(p: &mut Parser) -> Option<()> {
    if p.eat("[") {
        p.parameters("]", true)?;
        p.want("]")?;
    }
    Some(())
}

fn function(p: &mut Parser, decorators: Vec<Expr>) -> Option<StmtKind> {
    let name = p.name()?;
    type_parameters(p)?;
    p.want("(")?;
    let mut heads = p.parameters(")", true)?;
    p.want(")")?;
    if p.eat("->") {
        heads.push(p.expressions()?);
    }
    Some(StmtKind::Func(Def { name, decorators, bases: Vec::new(), heads, body: block(p)? }))
}

fn class(p: &mut Parser, decorators: Vec<Expr>) -> Option<StmtKind> {
    let name = p.name()?;
    type_parameters(p)?;
    let (bases, named) = if p.eat("(") { p.arguments()? } else { (Vec::new(), Vec::new()) };
    let heads = named.into_iter().map(|(_, v)| v).collect();
    Some(StmtKind::Class(Def { name, decorators, bases, heads, body: block(p)? }))
}

/// match 文か（match という名前の変数や関数ではないか）。
fn is_match_block(p: &Parser) -> bool {
    let end = p.tokens.iter().skip(p.i).position(|t| t.tok == Tok::Newline).unwrap_or(0);
    end > 1 && *p.peek_at(end - 1) == Tok::Op(":") && *p.peek_at(end + 1) == Tok::Indent && matches!(p.peek_at(end + 2), Tok::Name(n) if n == "case")
}

fn match_block(p: &mut Parser) -> Option<StmtKind> {
    let mut heads = vec![p.expressions()?];
    p.want(":")?;
    p.exact(&Tok::Newline)?;
    p.exact(&Tok::Indent)?;
    let mut body = Vec::new();
    while p.eat_word("case") {
        heads.push(p.pattern()?);
        body.append(&mut block(p)?);
    }
    p.exact(&Tok::Dedent)?;
    Some(StmtKind::Block(heads, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_common_code() {
        for code in [
            "import os, sys as s\nfrom pathlib import Path\n",
            "with open('a', 'w') as f, open('b') as g:\n    f.write(g.read())\n",
            "with (open('a') as f):\n    pass\n",
            "with (a, b) as c, (yield):\n    pass\n",
            "def f(a, *b, c=1, **d) -> int:\n    '''x'''\n    return [x for x in a if x][0]\n",
            "try:\n    x = {**a, 'b': 1}\nexcept (A, B) as e:\n    raise X(e) from e\nelse:\n    pass\nfinally:\n    del x[0]\n",
            "@d.e(1)\nasync def g():\n    await h()\n    yield\n",
            "print(f'{a!r:>{w}} {b[\"c\"]}', end='')\nx: int = 1 if a else 2; y += 3\n",
            "for i, (a, b) in enumerate(z):\n  if not a in b and c is not d: continue\n  else: print(-i ** 2, a[1:2, ...], lambda x, y=1: x)\n",
            "if (n := len(a)) > 1:\n    pass\n# end",
            "class A(B, metaclass=C):\n    x = 1\n\n    def f(self): return self.x\n",
            "match x:\n    case [1, *_] | {'a': b} if c:\n        pass\n    case _:\n        pass\n",
            "print({k: v for k, v in a.items()}, {1, 2}, (x for x in y), *z, **w)\n",
            "f(*[] or [2])\nx = fr'\\{6*7}' + f'\\{a}'\nx\u{e0100} = 4\n",
            "type X = int\ndef f[T](a: T) -> T: ...\n",
        ] {
            assert!(parse(code).is_some(), "{code}");
        }
        for code in ["def f(:\n", "x = (", "print 'a'", "'C:\\Users'", "  x = 1\n y = 2\n", "1 = x\n", "try:\n    f()\n", "x = lambda\n"] {
            assert!(parse(code).is_none(), "{code}");
        }
    }

    #[test]
    fn keeps_lines_and_text() {
        let tree = parse("x = 1\n\ndef f(a):\n    return (a +\n            1)\n\n\ny = 2\n").expect("読める");
        let def = &tree.body[1];
        assert_eq!((tree.line(def.span), tree.end_line(def.span)), (3, 5));
        assert_eq!(tree.text(def.span), "def f(a):;return(a+1)");
    }
}
