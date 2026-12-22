// src/engine/py_names.rs
//! Python の式が何を指すかを、別名・getattr・__import__ などを含めて解決する（実行はしない）。

use super::py_tree::{Def, Expr, Kind, Node, StmtKind};
use std::collections::HashMap;

const MAX_DEPTH: usize = 40;

/// (os.system のような名前, 動的な手段を使ったか)。分からなければ空文字。
pub type Resolved = (String, bool);

/// `from X import *` で入ってくる、監査対象の名前。
fn star_names(module: &str) -> &'static [&'static str] {
    match module {
        "os" => &["system", "popen"],
        "subprocess" => &["run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"],
        "pickle" => &["load", "loads", "Unpickler"],
        "marshal" => &["load", "loads"],
        "builtins" => &["eval", "exec"],
        "importlib" => &["import_module"],
        "yaml" => &["load", "load_all", "unsafe_load", "full_load"],
        "contextlib" => &["suppress"],
        _ => &[],
    }
}

/// 名前を渡してモジュールを読み込む関数か。
pub fn is_dynamic_import(name: &str) -> bool {
    matches!(name, "__import__" | "importlib.import_module" | "builtins.__import__" | "importlib.__import__")
}

/// 定数の連結・f 文字列・join・逆順などで組み立てた文字列を求める。決められなければ None。
pub fn constant_text(node: &Expr, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    let next = depth + 1;
    match &node.kind {
        Kind::Str(text) => Some(text.clone()),
        Kind::Add(a, b) => Some(constant_text(a, next)? + &constant_text(b, next)?),
        Kind::Joined(parts) => parts.iter().map(|p| constant_text(p, next)).collect(),
        Kind::Index(value, index) => {
            let Kind::Slice(parts) = &index.kind else { return None };
            let [None, None, Some(step)] = parts.as_slice() else { return None };
            let reversed = matches!(&step.kind, Kind::Neg(one) if one.kind == Kind::Int(1));
            constant_text(value, next).filter(|_| reversed).map(|t| t.chars().rev().collect())
        }
        Kind::Call(func, args, _) => {
            let Kind::Attr(base, method) = &func.kind else { return None };
            method_text(&constant_text(base, next)?, method, args, next)
        }
        _ => None,
    }
}

fn method_text(base: &str, method: &str, args: &[Expr], depth: usize) -> Option<String> {
    match (method, args) {
        ("join", [only]) => {
            let (Kind::List(items) | Kind::Tuple(items)) = &only.kind else { return None };
            items.iter().map(|e| constant_text(e, depth)).collect::<Option<Vec<_>>>().map(|v| v.join(base))
        }
        ("lower", []) => Some(base.to_lowercase()),
        ("strip", []) => Some(base.trim().to_string()),
        ("replace", [old, new]) => Some(base.replace(&constant_text(old, depth)?, &constant_text(new, depth)?)),
        _ => None,
    }
}

/// 代入先の名前。self.x や A.x も1つの名前として扱う。
fn target_name(node: &Expr) -> Option<String> {
    match &node.kind {
        Kind::Name(n) => Some(n.clone()),
        Kind::Attr(base, attr) => match &base.kind {
            Kind::Name(n) => Some(format!("{n}.{attr}")),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Default)]
pub struct Names {
    alias: HashMap<String, String>,
    pub texts: HashMap<String, Expr>,
    pub assigned: HashMap<String, usize>,
    returned: HashMap<String, Expr>,
}

impl Names {
    /// nodes は walk の結果（構文木全体）。
    pub fn new(nodes: &[Node]) -> Self {
        let mut names = Self::default();
        nodes.iter().for_each(|n| names.import(n));
        nodes.iter().for_each(|n| names.collect(n));
        names
    }

    fn import(&mut self, node: &Node) {
        let Node::Stmt(stmt) = node else { return };
        match &stmt.kind {
            StmtKind::Import(items) => {
                for (name, alias) in items {
                    let head = name.split('.').next().unwrap_or(name);
                    let (key, value) = alias.as_ref().map_or((head, head), |a| (a.as_str(), name.as_str()));
                    self.alias.insert(key.to_string(), value.to_string());
                }
            }
            StmtKind::From(module, 0, items) if !module.is_empty() => {
                for (name, alias) in items {
                    let one = [name.as_str()];
                    let found: &[&str] = if name == "*" { star_names(module) } else { &one };
                    for n in found {
                        self.alias.insert(alias.as_deref().unwrap_or(n).to_string(), format!("{module}.{n}"));
                    }
                }
            }
            _ => {}
        }
    }

    fn collect(&mut self, node: &Node) {
        let stmt = match node {
            Node::Stmt(stmt) => stmt,
            Node::Expr(Expr { kind: Kind::Walrus(target, value), .. }) => return self.assign(target, value),
            _ => return,
        };
        match &stmt.kind {
            StmtKind::Assign(targets, value) => targets.iter().for_each(|t| self.assign(t, value)),
            StmtKind::Typed(target, _, Some(value)) => self.assign(target, value),
            StmtKind::Aug(target, true, value) => {
                if let Some((name, old)) = target_name(target).and_then(|n| self.texts.remove(&n).map(|e| (n, e))) {
                    let kind = Kind::Add(Box::new(old), Box::new(value.clone()));
                    self.texts.insert(name, Expr { kind, span: value.span });
                }
            }
            StmtKind::Class(def) => self.collect_class(def),
            StmtKind::Func(def) => {
                let mut returns = def.body.iter().filter_map(|s| if let StmtKind::Return(Some(value)) = &s.kind { Some(value) } else { None });
                if let (Some(value), None) = (returns.next(), returns.next()) {
                    if matches!(value.kind, Kind::Name(_) | Kind::Attr(..)) {
                        self.returned.insert(def.name.clone(), value.clone());
                    }
                }
            }
            _ => {}
        }
    }

    fn collect_class(&mut self, def: &Def) {
        for item in &def.body {
            let StmtKind::Assign(targets, value) = &item.kind else { continue };
            for target in targets {
                if let Kind::Name(n) = &target.kind {
                    self.add_alias(&format!("{}.{n}", def.name), value);
                }
            }
        }
    }

    fn assign(&mut self, target: &Expr, value: &Expr) {
        if let (Kind::Tuple(targets) | Kind::List(targets), Kind::Tuple(values) | Kind::List(values)) = (&target.kind, &value.kind) {
            if targets.len() == values.len() {
                targets.iter().zip(values).for_each(|(t, v)| self.assign(t, v));
                return;
            }
        }
        if let Some(name) = target_name(target) {
            *self.assigned.entry(name.clone()).or_default() += 1;
            self.texts.insert(name.clone(), value.clone());
            self.add_alias(&name, value);
        }
    }

    fn add_alias(&mut self, name: &str, value: &Expr) {
        let target = self.name_of(value);
        if !target.is_empty() && target != name && !self.alias.contains_key(name) && matches!(value.kind, Kind::Name(_) | Kind::Attr(..) | Kind::Call(..)) {
            self.alias.insert(name.to_string(), target);
        }
    }

    /// 変数に入れた式。変数でなければ、その式自身。未知の変数なら None。
    pub fn source<'a>(&'a self, node: &'a Expr) -> Option<&'a Expr> {
        if let Kind::Name(n) = &node.kind { self.texts.get(n) } else { Some(node) }
    }

    /// 文字列定数。変数に入れた定数も1段だけたどる。
    pub fn text(&self, node: &Expr) -> Option<String> {
        constant_text(node, 0).or_else(|| match &node.kind {
            Kind::Name(n) => self.texts.get(n).and_then(|e| constant_text(e, 0)),
            _ => None,
        })
    }

    /// os.system のような名前。分からなければ空文字。
    pub fn name_of(&self, node: &Expr) -> String {
        self.resolve(node, 0).0
    }

    pub fn resolve(&self, node: &Expr, depth: usize) -> Resolved {
        if depth > MAX_DEPTH {
            return Resolved::default();
        }
        match &node.kind {
            Kind::Name(n) => (self.alias.get(n).unwrap_or(n).clone(), false),
            Kind::Walrus(_, value) => self.resolve(value, depth + 1),
            Kind::Attr(base, attr) => self.attribute(node, base, attr, depth),
            Kind::Index(value, key) => {
                let base = self.resolve(value, depth + 1).0;
                (self.text(key).map(|k| member(&base, &k)).unwrap_or_default(), true)
            }
            Kind::Call(func, args, _) => self.call(func, args, depth),
            _ => Resolved::default(),
        }
    }

    fn attribute(&self, node: &Expr, value: &Expr, attr: &str, depth: usize) -> Resolved {
        if let Some(found) = target_name(node).and_then(|n| self.alias.get(&n)) {
            return (found.clone(), false);
        }
        let (base, dynamic) = self.resolve(value, depth + 1);
        if attr == "__dict__" {
            return (base, true);
        }
        if base.is_empty() {
            return (base, dynamic);
        }
        // os.path.os のように、モジュールの中のモジュールをたどる書き方
        if matches!(attr, "os" | "sys" | "subprocess" | "builtins") && base.contains('.') {
            return (attr.to_string(), true);
        }
        (format!("{base}.{attr}"), dynamic)
    }

    fn call(&self, func: &Expr, args: &[Expr], depth: usize) -> Resolved {
        let name = self.resolve(func, depth + 1).0;
        let first = args.first();
        if let (Kind::Call(maker, keys, _), Some(first)) = (&func.kind, first) {
            // attrgetter('system')(os)
            let made = matches!(self.resolve(maker, depth + 1).0.as_str(), "operator.attrgetter" | "operator.methodcaller");
            if let Some(key) = keys.first().and_then(|k| self.text(k)).filter(|k| made && !k.is_empty()) {
                let base = self.resolve(first, depth + 1).0;
                return (if is_namespace(&base) { key } else { format!("{base}.{key}") }, true);
            }
        }
        if let Some(value) = self.returned.get(&name) {
            return self.resolve(value, depth + 1);
        }
        let key_of = |node: Option<&Expr>| node.and_then(|n| self.text(n)).unwrap_or_default();
        match name.as_str() {
            n if is_dynamic_import(n) => (key_of(first), true),
            "getattr" | "builtins.getattr" | "object.__getattribute__" | "inspect.getattr_static" if args.len() >= 2 => (member(&self.resolve(&args[0], depth + 1).0, &key_of(args.get(1))), true),
            "vars" | "globals" | "locals" => (first.map_or(name.clone(), |f| self.resolve(f, depth + 1).0), true),
            _ if first.is_some() && (name.ends_with(".__getattribute__") || name.ends_with(".get")) => {
                (member(name.rsplit_once('.').map_or("", |p| p.0), &key_of(first)), true)
            }
            _ => Resolved::default(),
        }
    }
}

fn is_namespace(base: &str) -> bool {
    matches!(base, "sys.modules" | "globals" | "locals" | "vars" | "__builtins__" | "builtins")
}

/// 対象と名前をつなぐ。どちらかが不明なら空文字。
fn member(base: &str, key: &str) -> String {
    if base.is_empty() || key.is_empty() {
        return String::new();
    }
    if is_namespace(base) { key.to_string() } else { format!("{base}.{key}") }
}
