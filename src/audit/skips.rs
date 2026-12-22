// src/audit/skips.rs
//! Python のテストのスキップ・無効化を、名前を解決して見つける。

use crate::lang::pick;
use super::python::is_note;
use super::types::Finding;
use crate::engine::py_names::Names;
use crate::engine::py_tree::{walk, walk_from, Def, Expr, Kind, Node, Stmt, StmtKind, Tree};
use crate::rx;
use std::collections::{HashMap, HashSet};

rx! {
    SKIP_NAME_RE = r"^(?:pytest\.mark\.(?:skip|skipif|xfail)|pytest\.(?:skip|xfail|importorskip)|unittest\.(?:skip\w*|expectedFailure|SkipTest)|unittest\.case\.SkipTest)$";
}

/// スキップの指摘。label は対象の関数名で、免除を1つの関数に限るために使う。
fn finding(line: usize, end_line: usize, label: &str, key: &str, detail: String) -> Finding {
    Finding { rule: "TEST-SKIP-01", mark: format!("{label}|{key}"), detail, line, end_line, size: 0, context: label.into() }
}

fn has_assert(body: &[Stmt]) -> bool {
    walk(body).iter().any(|n| matches!(n, Node::Stmt(Stmt { kind: StmtKind::Assert(_), .. })))
}

/// テスト関数の検証が、実際には働かない理由。
fn never_asserts(def: &Def) -> Option<&'static str> {
    let ends = |s: &Stmt| matches!(s.kind, StmtKind::Return(_) | StmtKind::Raise(_));
    if (1..def.body.len()).any(|i| ends(&def.body[i - 1]) && has_assert(&def.body[i..])) {
        return Some(pick("return の後にある、実行されない assert", "an assert after return never runs"));
    }
    let nodes = walk(&def.body);
    let asserts: Vec<&Vec<Expr>> = nodes.iter().filter_map(|n| if let Node::Stmt(Stmt { kind: StmtKind::Assert(parts), .. }) = n { Some(parts) } else { None }).collect();
    let only_asserts = def.body.iter().all(|s| matches!(s.kind, StmtKind::Assert(_) | StmtKind::Pass) || is_note(s));
    let always = |parts: &&Vec<Expr>| parts.first().and_then(Expr::truth) == Some(true);
    (!asserts.is_empty() && only_asserts && asserts.iter().all(always)).then_some(pick("常に成功する assert", "an assert that always passes"))
}

/// スキップの指定・呼び出しと、働かない検証を返す。
pub(super) fn find_skips(tree: &Tree, nodes: &[Node], names: &Names, stores: &HashSet<*const Expr>) -> Vec<Finding> {
    let key = |n: &Node| if let Node::Expr(e) = n { Some(std::ptr::from_ref::<Expr>(e)) } else { None };
    let mut owners: HashMap<*const Expr, (&str, usize)> = HashMap::new();
    for node in nodes {
        let Node::Stmt(stmt) = node else { continue };
        let Some(def) = stmt.def() else { continue };
        let parts = walk_from(def.decorators.iter().map(Node::Expr).collect());
        owners.extend(parts.iter().filter_map(key).map(|k| (k, (def.name.as_str(), tree.line(stmt.span)))));
    }
    // skipTest は同名の属性が普通のコードにもあるため、呼び出しだけを対象にする
    let called: HashSet<*const Expr> = nodes.iter().filter_map(|n| if let Node::Expr(Expr { kind: Kind::Call(func, ..), .. }) = n { Some(std::ptr::from_ref::<Expr>(func)) } else { None }).collect();
    let mut covered: HashSet<*const Expr> = HashSet::new();
    let mut found = Vec::new();
    for node in nodes {
        let expr = match node {
            Node::Stmt(stmt @ Stmt { kind: StmtKind::Func(def), .. }) if def.name.starts_with("test") => {
                let line = tree.line(stmt.span);
                found.extend(never_asserts(def).map(|why| finding(line, line, &def.name, "never", why.into())));
                continue;
            }
            Node::Expr(expr) if matches!(expr.kind, Kind::Name(_) | Kind::Attr(..)) => *expr,
            _ => continue,
        };
        let own = std::ptr::from_ref::<Expr>(expr);
        if covered.contains(&own) || stores.contains(&own) {
            continue;
        }
        let target = names.name_of(expr);
        if SKIP_NAME_RE.is_match(&target) || target.ends_with(".skipTest") && called.contains(&own) {
            covered.extend(walk_from(vec![*node]).iter().filter_map(key));
            let line = tree.line(expr.span);
            let (label, end_line) = owners.get(&own).copied().unwrap_or(("", line));
            found.push(finding(line, end_line.max(line), label, &target, target.clone()));
        }
    }
    found
}
