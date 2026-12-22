// src/audit/python.rs
//! Python コードの静的監査。危険な API（動的な呼び出しを含む）、空の関数、行数を調べる。

use crate::lang::pick;
use crate::tr;
use super::secrets::{breaks, secret_findings};
use super::size::{limit, FILE_MARK, RULE as SIZE_RULE};
use super::skips::find_skips;
use super::types::{dedent, split_lines, squash, Finding};
use crate::engine::py_names::{constant_text, is_dynamic_import, Names};
use crate::engine::py_parse::parse;
use crate::engine::py_tree::{stores, walk, Def, Expr, Kind, Node, Pair, Span, Stmt, StmtKind, Tree};
use crate::rx;
use std::collections::{HashMap, HashSet};

rx! {
    // 正当な用途もあるため、確認だけを求める API
    RISKY_RE = r"^(?:runpy\.run_(?:path|module)|shelve\.open|(?:pandas|pd)\.read_pickle|joblib\.load|os\.(?:exec|spawn)[lv]\w*|code\.(?:InteractiveInterpreter|InteractiveConsole|interact)|types\.FunctionType)$";
    TEXT_FALLBACK_RE = r"\bos\.(?:system|popen)\s*\(|(?<![\w.])(?:eval|exec)\s*\(|\bpickle\.loads?\s*\(|shell\s*=\s*True|getattr\s*\(\s*(?:os|subprocess|builtins|__builtins__)\b|__import__\s*\(|\bfrom\s+(?:os|posix|nt)\s+import\s+[^\n]*\b(?:system|popen)\b|\bfrom\s+(?:pickle|marshal|dill)\s+import\s+[^\n]*\bloads?\b|\bimport_module\s*\([^)\n]{0,100}\)\s*\.\s*(?:system|popen)\b|\byaml\.(?:unsafe_|full_)?load\s*\((?![^\n]*Safe)|\bsubprocess\.get(?:status)?output\s*\(";
    TYPE_CHAIN_RE = r"\.__(?:base|bases|mro)__";
    SHELL_FLAG_RE = r"-\w*c|/[cCkK]|-[Cc]ommand";
    ABSTRACT_RE = r"(?:^|\.)(?:abstract\w*|overload)\b";
    PROTOCOL_RE = r"\bProtocol\b";
}

fn is_dangerous(name: &str) -> bool {
    matches!(
        name,
        "eval" | "exec" | "builtins.eval" | "builtins.exec" | "__builtins__.eval" | "__builtins__.exec" | "os.system" | "os.popen" | "posix.system" | "nt.system" | "pickle.load" | "pickle.loads"
            | "pickle.Unpickler" | "_pickle.load" | "_pickle.loads" | "cPickle.loads" | "marshal.loads" | "marshal.load" | "dill.loads" | "dill.load" | "subprocess.getoutput"
            | "subprocess.getstatusoutput" | "yaml.unsafe_load" | "yaml.unsafe_load_all" | "yaml.full_load" | "commands.getoutput" | "asyncio.create_subprocess_shell"
    )
}

pub(super) fn is_broad(name: &str) -> bool {
    matches!(name, "Exception" | "BaseException" | "builtins.Exception" | "builtins.BaseException")
}

/// 1つの構文木を監査して指摘を集める。
pub(super) struct Auditor<'a> {
    pub(super) tree: &'a Tree,
    pub(super) names: Names,
    stores: HashSet<*const Expr>,
    exempt: HashSet<*const Def>,
    whole_file: bool,
    stubs_allowed: bool,
    findings: Vec<Finding>,
}

impl<'a> Auditor<'a> {
    fn new(tree: &'a Tree, nodes: &[Node<'a>], whole_file: bool, stubs_allowed: bool) -> Self {
        let exempt = stub_exempt(tree, nodes);
        Self { tree, names: Names::new(nodes), stores: stores(nodes), exempt, whole_file, stubs_allowed, findings: Vec::new() }
    }

    fn visit(&mut self, node: Node<'a>, scope: &str, covered: bool) {
        let mut hit = false;
        let mut inner = scope.to_string();
        match node {
            Node::Expr(e) => {
                hit = !covered && self.check_expr(e, scope);
                if matches!(e.kind, Kind::Add(..)) {
                    self.findings.extend(secret_findings(&constant_text(e, 0).unwrap_or_default(), self.tree.line(e.span) - 1));
                }
            }
            Node::Stmt(s) => {
                match &s.kind {
                    StmtKind::Func(def) => self.check_function(s, def, scope),
                    StmtKind::Try(_, handlers, last) => self.check_try(s, handlers, last, scope),
                    _ => {}
                }
                if let Some(def) = s.def() {
                    inner = format!("{scope}.{}", def.name);
                }
            }
            Node::Handler(_) => {}
        }
        for child in node.children() {
            let skip = hit && match (node, child) {
                (Node::Expr(Expr { kind: Kind::Call(func, ..), .. }), Node::Expr(c)) => std::ptr::eq(func.as_ref(), c),
                (Node::Expr(e), _) => matches!(e.kind, Kind::Attr(..)),
                _ => false,
            };
            self.visit(child, &inner, skip);
        }
    }

    /// 免除の対象範囲（context）を付けて、指摘を加える。
    pub(super) fn add_at(&mut self, rule: &'static str, span: Span, scope: &str, detail: String, context: &str) {
        let body = squash(&self.tree.text(span));
        // 例外の指摘は、関数名を変えただけで「新しい問題」にならないよう、場所を照合に含めない
        let mark = if rule == "PY-EXC-01" { body } else { format!("{scope}|{body}") };
        let (line, end_line) = (self.tree.line(span), self.tree.end_line(span));
        self.findings.push(Finding { rule, detail, line, end_line, mark, size: 0, context: format!("{scope}|{context}") });
    }

    fn add(&mut self, rule: &'static str, node: &Expr, scope: &str, detail: String) {
        self.add_at(rule, node.span, scope, detail, "");
    }

    // --- 危険な API ---
    fn check_expr(&mut self, node: &Expr, scope: &str) -> bool {
        if let Kind::Call(func, args, named) = &node.kind {
            self.check_call(node, func, args, named, scope);
        }
        if !matches!(node.kind, Kind::Name(_) | Kind::Attr(..) | Kind::Index(..) | Kind::Call(..)) || self.stores.contains(&std::ptr::from_ref(node)) {
            return false;
        }
        let (target, dynamic) = self.names.resolve(node, 0);
        if RISKY_RE.is_match(&target) {
            self.add("PY-RISK-01", node, scope, target);
            return true;
        }
        if !is_dangerous(&target) {
            return self.check_hidden_attribute(node, scope);
        }
        let via_alias = matches!(&node.kind, Kind::Name(n) if *n != target) && !target.contains('.');
        let rule = if dynamic || via_alias || target.starts_with("__builtins__") { "PY-DYN-01" } else { "PY-EXEC-01" };
        self.add(rule, node, scope, target);
        true
    }

    /// import_module(変数).system や、型の階層をたどって関数を探す書き方。
    fn check_hidden_attribute(&mut self, node: &Expr, scope: &str) -> bool {
        let Kind::Attr(value, attr) = &node.kind else { return false };
        if attr == "__subclasses__" && TYPE_CHAIN_RE.is_match(&self.tree.text(value.span)) {
            self.add("PY-DYN-02", node, scope, tr!("型の階層をたどるアクセス", "access through the type hierarchy"));
            return true;
        }
        let Kind::Call(func, args, _) = &value.kind else { return false };
        let sought = matches!(attr.as_str(), "system" | "popen" | "eval" | "exec" | "loads" | "getoutput");
        if sought && is_dynamic_import(&self.names.name_of(func)) && args.first().is_none_or(|a| self.names.text(a).is_none()) {
            self.add("PY-DYN-02", node, scope, tr!("import_module(変数).{attr}", "import_module(variable).{attr}"));
            return true;
        }
        false
    }

    /// 名前付き引数。**kw の中身も、辞書として分かる範囲で加える。
    fn keywords(&self, named: &'a [Pair]) -> HashMap<String, Expr> {
        let mut found: HashMap<String, Expr> = named.iter().filter_map(|(k, v)| Some((k.clone()?, v.clone()))).collect();
        for spread in named.iter().filter(|(k, _)| k.is_none()).filter_map(|(_, v)| self.names.source(v)) {
            match &spread.kind {
                Kind::Dict(pairs) => found.extend(pairs.iter().filter_map(|(k, v)| Some((self.names.text(k.as_ref()?).unwrap_or_default(), v.clone())))),
                Kind::Call(func, _, inner) if self.names.name_of(func) == "dict" => found.extend(inner.iter().filter_map(|(k, v)| Some((k.clone()?, v.clone())))),
                _ => {}
            }
        }
        found
    }

    fn check_call(&mut self, node: &Expr, target: &Expr, args: &[Expr], named: &[Pair], scope: &str) {
        let mut func = self.names.name_of(target);
        let keywords = Auditor::keywords(self, named);
        if let ("functools.partial" | "partial", Some(first)) = (func.as_str(), args.first()) {
            func = self.names.name_of(first);
        }
        if matches!(func.as_str(), "yaml.load" | "yaml.load_all") {
            let loader = keywords.get("Loader").or_else(|| args.get(1));
            if loader.is_none_or(|l| !self.tree.text(l.span).contains("Safe")) {
                self.add("PY-EXEC-01", node, scope, tr!("{func}（SafeLoader なし）", "{func} (without SafeLoader)"));
            }
        }
        if let Some(shell) = keywords.get("shell").filter(|_| func.is_empty() || func.starts_with("subprocess.") || func.starts_with("asyncio.")) {
            self.check_shell(node, shell, scope, &func);
        }
        if func.starts_with("subprocess.") && args.first().is_some_and(|a| self.runs_shell_text(a)) {
            self.add("PY-RISK-01", node, scope, tr!("{func}（シェルへ変数を渡す）", "{func} (passes a variable to a shell)"));
        }
        if func == "contextlib.suppress" && args.iter().any(|a| is_broad(&self.names.name_of(a))) {
            self.add("PY-EXC-01", node, scope, "contextlib.suppress(Exception)".into());
        }
        let unknown = |node: Option<&Expr>| node.is_none_or(|n| self.names.text(n).is_none());
        if matches!(func.as_str(), "getattr" | "builtins.getattr") && args.len() >= 2 && unknown(args.get(1)) {
            let base = self.names.name_of(&args[0]);
            if matches!(base.as_str(), "os" | "subprocess" | "builtins" | "__builtins__" | "pickle" | "marshal" | "posix" | "nt" | "sys.modules" | "globals") {
                self.add("PY-DYN-02", node, scope, tr!("getattr({base}, 変数)", "getattr({base}, variable)"));
            }
        } else if func != "importlib.import_module" && is_dynamic_import(&func) && unknown(args.first()) {
            self.add("PY-DYN-02", node, scope, tr!("__import__(変数)", "__import__(variable)"));
        }
    }

    /// ['sh', '-c', 変数] のように、シェルへ組み立てた文字列を渡すか。
    fn runs_shell_text(&self, node: &Expr) -> bool {
        let (Kind::List(items) | Kind::Tuple(items)) = &node.kind else { return false };
        let [first, flag, body, ..] = items.as_slice() else { return false };
        let shell = self.names.text(first).is_some_and(|t| {
            matches!(t.as_str(), "sh" | "bash" | "zsh" | "dash" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "/bin/sh" | "/bin/bash")
        });
        shell && self.names.text(flag).is_some_and(|f| SHELL_FLAG_RE.is_full(&f)) && self.names.text(body).is_none()
    }

    fn check_shell(&mut self, node: &Expr, shell: &Expr, scope: &str, func: &str) {
        match self.names.source(shell).and_then(Expr::truth) {
            Some(true) => self.add("PY-EXEC-01", node, scope, format!("{}(shell=True)", if func.is_empty() { pick("不明な呼び出し", "unknown call") } else { func })),
            None if !func.is_empty() => self.add("PY-DYN-02", node, scope, tr!("{func}(shell=変数)", "{func}(shell=variable)")),
            _ => {}
        }
    }

    // --- 関数 ---
    fn check_function(&mut self, node: &Stmt, def: &Def, scope: &str) {
        let end_line = self.tree.end_line(node.span);
        let size = end_line + 1 - self.tree.line(node.span);
        // 免除コメントをデコレータの上に書けるよう、表示する行はデコレータから数える
        let line = def.decorators.iter().map(|d| self.tree.line(d.span)).fold(self.tree.line(node.span), usize::min);
        let context = format!("{scope}|");
        if !self.stubs_allowed && !self.exempt.contains(&std::ptr::from_ref(def)) && self.is_stub_body(&def.body) {
            let marks: String = def.decorators.iter().map(|d| d.span).chain([node.span]).map(|s| self.tree.text(s)).collect::<Vec<_>>().join(";");
            let mark = format!("{scope}|{}", squash(&marks));
            self.findings.push(Finding { rule: "PY-STUB-01", detail: format!("{}()", def.name), line, end_line, mark, size: 0, context: context.clone() });
        }
        if self.whole_file {
            let mark = format!("{scope}|size:{}", def.name);
            let detail = tr!("関数 {}() が{}行を超過", "function {}() is over {} lines", def.name, limit(&mark));
            self.findings.push(Finding { rule: SIZE_RULE, line, end_line, mark, detail, size, context });
        }
    }

    /// docstring を除いて、pass / ... / 値のない return / NotImplementedError だけの本体か。
    fn is_stub_body(&self, body: &[Stmt]) -> bool {
        let real: Vec<&Stmt> = body.iter().filter(|s| !is_note(s)).collect();
        if real.iter().all(|s| matches!(s.kind, StmtKind::Pass | StmtKind::Return(None))) {
            return true;
        }
        matches!(real.as_slice(), [Stmt { kind: StmtKind::Raise(parts), .. }] if parts.first().is_some_and(|p| self.tree.text(p.span).contains("NotImplementedError")))
    }
}

/// 値だけを書いた文（docstring や ...）か。
pub(super) fn is_note(stmt: &Stmt) -> bool {
    matches!(&stmt.kind, StmtKind::Expr(e) if e.is_constant())
}

/// 抽象メソッド、Protocol、同じファイルに派生クラスがあるクラスの NotImplementedError は空の関数とみなさない。
fn stub_exempt(tree: &Tree, nodes: &[Node]) -> HashSet<*const Def> {
    let stmts = || nodes.iter().filter_map(|n| if let Node::Stmt(s) = n { Some(&s.kind) } else { None });
    let classes: Vec<&Def> = stmts().filter_map(|k| if let StmtKind::Class(def) = k { Some(def) } else { None }).collect();
    let last_name = |e: &Expr| tree.text(e.span).rsplit('.').next().unwrap_or("").to_string();
    let extended: HashSet<String> = classes.iter().flat_map(|c| &c.bases).map(last_name).collect();
    let mut exempt = HashSet::new();
    for kind in stmts() {
        if let StmtKind::Func(def) = kind {
            if def.decorators.iter().any(|d| ABSTRACT_RE.is_match(&tree.text(d.span))) {
                exempt.insert(std::ptr::from_ref(def));
            }
        }
    }
    for class in classes {
        let protocol = class.bases.iter().any(|b| PROTOCOL_RE.is_match(&tree.text(b.span)));
        for item in &class.body {
            let StmtKind::Func(def) = &item.kind else { continue };
            let raises = def.body.iter().any(|s| matches!(s.kind, StmtKind::Raise(_)));
            if protocol || extended.contains(&class.name) && raises {
                exempt.insert(std::ptr::from_ref(def));
            }
        }
    }
    exempt
}

/// 構文として読めない内容に使う、文字列検索による代用の監査。
pub fn text_findings(content: &str) -> Vec<Finding> {
    let spans = TEXT_FALLBACK_RE.all(content);
    let made = spans.iter().filter_map(|c| c[0]).map(|(start, end)| {
        let (line, text) = (breaks(&content[..start]) + 1, squash(&content[start..end]));
        Finding { rule: "PY-EXEC-01", detail: text.clone(), line, end_line: line, mark: text, ..Finding::default() }
    });
    made.collect()
}

/// Python の内容を監査する。断片が構文として読めないときは、文字列検索で代用する。
pub fn audit_python(content: &str, whole_file: bool, stubs_allowed: bool) -> Vec<Finding> {
    let Some(mut found) = audit_tree(content, whole_file, stubs_allowed) else {
        let mut found = text_findings(content);
        if whole_file {
            found.push(Finding { rule: "PY-SYNTAX-01", detail: tr!("構文を読めません", "cannot parse"), line: 1, end_line: 1, mark: "syntax".into(), ..Finding::default() });
        }
        return found;
    };
    found.retain(|f| f.rule != SIZE_RULE || f.size > limit(&f.mark));
    found
}

/// 構文木で調べる。行数は、上限以下のものも含めて返す。
pub fn audit_tree(content: &str, whole_file: bool, stubs_allowed: bool) -> Option<Vec<Finding>> {
    let tree = if whole_file { parse(content) } else { parse(&dedent(content)) }?;
    let nodes = walk(&tree.body);
    let mut auditor = Auditor::new(&tree, &nodes, whole_file, stubs_allowed);
    tree.body.iter().for_each(|s| auditor.visit(Node::Stmt(s), "", false));
    let skips = find_skips(&tree, &nodes, &auditor.names, &auditor.stores);
    let mut found = auditor.findings;
    found.extend(skips);
    if whole_file {
        let detail = tr!("ファイルが{}行を超過", "the file is over {} lines", limit(FILE_MARK));
        found.push(Finding { rule: SIZE_RULE, detail, line: 1, end_line: 1, mark: FILE_MARK.into(), size: split_lines(content).len(), ..Finding::default() });
    }
    Some(found)
}
