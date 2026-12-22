// src/audit/handlers.rs
//! Python の例外の握りつぶしを調べる。

use crate::lang::pick;
use crate::tr;
use super::python::{is_broad, is_note, Auditor};
use super::types::squash;
use crate::engine::py_tree::{walk_from, Expr, Handler, Kind, Node, Stmt, StmtKind};
use crate::rx;

rx! {
    REPORT_CALL_RE = r"^(?:debug|info|warning|warn|error|exception|critical|fatal|_?log|_?log_\w+|print|print_exc|fail|abort|exit|_exit|capture_exception|notify\w*|_?report\w*|showerror|showwarning|_?(?:set|mark|add|note|record|on|handle|emit)_\w*(?:fail|failed|failure|error|errors|exception)\w*)$";
    LOG_WRITE_RE = r"(?:^|\.)(?:std(?:err|out)|log\w*|fp|fh|f|file)\.write$";
}

/// 入れ子の関数・クラスの中を除いて、すべての節を返す。
fn outside_functions<'a>(body: &[&'a Stmt]) -> Vec<Node<'a>> {
    let mut stack: Vec<Node> = body.iter().map(|s| Node::Stmt(s)).collect();
    let mut found = Vec::new();
    while let Some(node) = stack.pop() {
        found.push(node);
        let closed = match node {
            Node::Stmt(s) => s.def().is_some(),
            Node::Expr(e) => matches!(e.kind, Kind::Lambda(_)),
            Node::Handler(_) => false,
        };
        if !closed {
            stack.extend(node.children());
        }
    }
    found
}

fn mentions(node: &Expr, bound: &str) -> bool {
    walk_from(vec![Node::Expr(node)]).iter().any(|n| matches!(n, Node::Expr(Expr { kind: Kind::Name(name), .. }) if name == bound))
}

impl Auditor<'_> {
    pub(super) fn check_try(&mut self, node: &Stmt, handlers: &[Handler], last: &[Stmt], scope: &str) {
        let whole = squash(&self.tree.text(node.span));
        for handler in handlers {
            if let Some(why) = self.swallows(handler) {
                self.add_at("PY-EXC-01", handler.span, scope, why.into(), &whole);
            }
        }
        for item in outside_functions(&last.iter().collect::<Vec<_>>()) {
            if let Node::Stmt(s @ Stmt { kind: StmtKind::Return(_), .. }) = item {
                self.add_at("PY-EXC-01", s.span, scope, tr!("finally の return が例外を消す", "return in finally discards the exception"), &whole);
            }
        }
    }

    /// 例外を握りつぶしていれば、その理由。
    fn swallows(&self, handler: &Handler) -> Option<&'static str> {
        let body: Vec<&Stmt> = handler.body.iter().filter(|s| !is_note(s)).collect();
        if body.iter().all(|s| matches!(s.kind, StmtKind::Pass)) {
            return Some(pick("except の中が空", "the except block is empty"));
        }
        let handled = || outside_functions(&body).into_iter().any(|n| self.handles(n, handler.name.as_deref()));
        (self.is_broad_type(handler.types.as_ref()) && !handled()).then_some(pick("広い例外を、記録も再送出もせずに処理", "broad exception handled without logging or re-raising"))
    }

    fn is_broad_type(&self, node: Option<&Expr>) -> bool {
        let Some(node) = node else { return true };
        let source = self.names.source(node).unwrap_or(node);
        match &source.kind {
            Kind::Tuple(items) => items.iter().any(|t| is_broad(&self.names.name_of(t))),
            _ => is_broad(&self.names.name_of(source)),
        }
    }

    /// 例外を再送出・記録するか、例外の値を呼び出し元や変数へ渡しているか。
    fn handles(&self, node: Node, bound: Option<&str>) -> bool {
        let used = |e: &Expr| bound.is_some_and(|b| mentions(e, b));
        match node {
            Node::Stmt(s) => match &s.kind {
                StmtKind::Raise(_) => true,
                StmtKind::Assign(targets, value) => targets.iter().any(|t| !matches!(&t.kind, Kind::Name(n) if n.starts_with('_'))) && used(value),
                StmtKind::Return(Some(value)) => used(value),
                StmtKind::If(heads, _) => heads.iter().any(used),
                StmtKind::Aug(target, _, value) => used(target) || used(value),
                _ => false,
            },
            Node::Expr(e) => match &e.kind {
                Kind::Call(func, args, named) => {
                    let name = self.tree.text(func.span);
                    let last = name.rsplit('.').next().unwrap_or("");
                    let reports = REPORT_CALL_RE.is_match(last) || LOG_WRITE_RE.is_match(&name);
                    let ignored = matches!(name.as_str(), "str" | "repr" | "type" | "id" | "bool" | "len");
                    reports || !ignored && args.iter().chain(named.iter().map(|(_, v)| v)).any(used)
                }
                Kind::Yield(parts) => parts.iter().any(used),
                Kind::Await(value) => used(value),
                _ => false,
            },
            Node::Handler(_) => false,
        }
    }
}
