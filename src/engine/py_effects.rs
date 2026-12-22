// src/engine/py_effects.rs
//! コマンドに埋め込まれた Python の本文が、どのパスを読み書きするかを調べる。

use super::py_names::{constant_text, Names};
use super::py_parse::parse;
use super::py_tree::{walk, Expr, Kind, Node, Pair, StmtKind};
use super::tokens::WILD_TEXT;
use crate::rx;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

const MAX_DEPTH: usize = 40;

rx! {
    // 渡されたパスを変更しないと分かっている関数。ほかの処理へ渡したパスは passed に残す
    HARMLESS_RE = r"^(?:print|len|str|repr|sorted|list|set|tuple|dict|zip|enumerate|isinstance|any|all|min|max|hash|format|input|compile|os\.(?:path\.\w+|fspath|listdir|scandir|stat|walk|access|environ\.get|getenv)|(?:json|re|ast|hashlib|fnmatch|glob|pathlib|sys\.path|sys\.stdout|string|shlex|csv|difflib|textwrap|itertools|collections)\.\w+(?:\.\w+)*|Path(?:\.\w+)?)$";
    PROCESS_RE = r"^(?:subprocess\.\w+|os\.(?:system|popen|exec\w+|spawn\w+|startfile))$";
    WRITE_MODE_RE = r"[wax+]";
    STAR_RE = r"[*?]+|\[[^\]]*\]";
    ABSOLUTE_RE = r"^(?:[/\\~]|[A-Za-z]:)";
}

const HARMLESS_METHODS: &[&str] = &[
    "exists", "is_file", "is_dir", "stat", "iterdir", "glob", "rglob", "resolve", "absolute", "joinpath", "startswith", "endswith", "split", "rsplit", "format", "append", "extend", "add", "join",
    "get", "relative_to", "is_relative_to", "with_name", "with_suffix", "expanduser", "replace", "strip", "lower", "upper", "count", "find", "index", "encode", "decode", "read", "write",
    "splitlines", "partition", "rpartition", "match", "search", "sub", "update", "insert", "samefile", "as_posix", "items", "keys", "values",
];

fn is_open(func: &str) -> bool {
    matches!(func, "open" | "io.open" | "io.FileIO" | "codecs.open" | "builtins.open" | "gzip.open" | "os.open" | "os.fdopen")
}

fn is_write_call(func: &str) -> bool {
    if let Some(name) = func.strip_prefix("os.") {
        return matches!(name, "remove" | "unlink" | "rename" | "renames" | "replace" | "rmdir" | "removedirs" | "makedirs" | "mkdir" | "truncate" | "chmod" | "link" | "symlink" | "utime");
    }
    matches!(func, "shutil.rmtree" | "shutil.move" | "shutil.copytree" | "shutil.unpack_archive" | "sqlite3.connect")
}

fn is_write_method(name: &str) -> bool {
    matches!(name, "write_text" | "write_bytes" | "unlink" | "rename" | "replace" | "rmdir" | "touch" | "mkdir" | "symlink_to" | "hardlink_to" | "link_to" | "chmod" | "truncate")
}

/// 本文が行う操作。値の不明な部分は WILD。
#[derive(Default, Debug)]
pub struct Effects {
    pub writes: Vec<String>,
    pub reads: Vec<String>,
    /// 起動する別のコマンド（引数の列か、1つの文字列）。
    pub commands: Vec<Vec<String>>,
    /// 内容を確定できない処理へ渡した値。
    pub passed: Vec<String>,
}

struct Inline<'a> {
    argv: &'a [String],
    names: Names,
    loops: HashMap<String, &'a Expr>,
    active: RefCell<HashSet<String>>,
}

/// 本文が行う読み書き。Python として読めなければ None。
pub fn inline_effects(code: &str, argv: &[String]) -> Option<Effects> {
    let tree = parse(code)?;
    let nodes = walk(&tree.body);
    let mut loops = HashMap::new();
    for node in &nodes {
        let pairs: Vec<(&Expr, &Expr)> = match node {
            Node::Stmt(stmt) => if let StmtKind::For(target, source, _) = &stmt.kind { vec![(target, source)] } else { Vec::new() },
            Node::Expr(expr) => if let Kind::Comp(_, found) = &expr.kind { found.iter().map(|(t, s, _)| (t, s)).collect() } else { Vec::new() },
            Node::Handler(_) => Vec::new(),
        };
        for (target, source) in pairs {
            if let Kind::Name(name) = &target.kind {
                loops.insert(name.clone(), source);
            }
        }
    }
    let inline = Inline { argv, names: Names::new(&nodes), loops, active: RefCell::default() };
    let mut found = Effects::default();
    for node in &nodes {
        if let Node::Expr(Expr { kind: Kind::Call(func, args, named), .. }) = node {
            inline.call(func, args, named, &mut found);
        }
    }
    Some(found)
}

fn wild() -> String {
    WILD_TEXT.to_string()
}

impl Inline<'_> {
    fn call(&self, target: &Expr, nodes: &[Expr], named: &[Pair], found: &mut Effects) {
        let func = self.names.name_of(target);
        let (owner, method) = if let Kind::Attr(base, name) = &target.kind { (Some(base.as_ref()), name.as_str()) } else { (None, "") };
        let args: Vec<String> = nodes.iter().map(|a| self.path(a, 0)).collect();
        let keyword = |key: &str| named.iter().find(|(k, _)| k.as_deref() == Some(key)).map(|(_, v)| v);
        let all = || args.iter().cloned().chain(named.iter().map(|(_, v)| self.path(v, 0)));
        if PROCESS_RE.starts(&func) {
            found.commands.push(nodes.first().or_else(|| keyword("args")).map_or_else(|| vec![wild()], |p| self.words(p)));
        } else if is_write_call(&func) {
            found.writes.extend(all());
        } else if matches!(func.as_str(), "shutil.copy" | "shutil.copy2" | "shutil.copyfile" | "shutil.copymode" | "shutil.copystat") {
            found.reads.extend(args.first().cloned());
            found.writes.extend(args.get(1).cloned());
            found.writes.extend(keyword("dst").map(|v| self.path(v, 0)));
        } else if is_open(&func) || method == "open" {
            let by_method = !is_open(&func);
            let path = owner.filter(|_| by_method).map_or_else(|| args.first().cloned().unwrap_or_else(wild), |o| self.path(o, 0));
            let mode = keyword("mode").or_else(|| keyword("flags")).or_else(|| nodes.get(usize::from(!by_method)));
            if self.is_reading(&func, mode) { found.reads.push(path) } else { found.writes.push(path) }
        } else if let Some(owner) = owner.filter(|_| matches!(method, "read_text" | "read_bytes")) {
            found.reads.push(self.path(owner, 0));
        } else if let Some(owner) = owner.filter(|_| is_write_method(method)) {
            // str.replace(a, b) は対象外
            if method != "replace" || args.len() == 1 {
                found.writes.push(self.path(owner, 0));
                if matches!(method, "rename" | "replace" | "hardlink_to" | "link_to") {
                    found.writes.extend(args);
                }
            }
        } else if !HARMLESS_RE.starts(&func) && !HARMLESS_METHODS.contains(&method) {
            found.passed.extend(all());
        }
    }

    fn is_reading(&self, func: &str, mode: Option<&Expr>) -> bool {
        if func == "os.open" {
            return mode.is_some_and(|m| self.names.name_of(m) == "os.O_RDONLY");
        }
        let text = mode.map_or_else(|| "r".to_string(), |m| self.path(m, 0));
        !text.contains(WILD_TEXT) && !WRITE_MODE_RE.is_match(&text)
    }

    fn words(&self, node: &Expr) -> Vec<String> {
        match &node.kind {
            Kind::List(items) | Kind::Tuple(items) => items.iter().map(|e| self.path(e, 0)).collect(),
            _ => vec![self.path(node, 0)],
        }
    }

    /// 式が表す文字列やパス。分からない部分は WILD。
    fn path(&self, node: &Expr, depth: usize) -> String {
        if depth > MAX_DEPTH {
            return wild();
        }
        if let Some(text) = constant_text(node, 0) {
            return text;
        }
        let next = depth + 1;
        match &node.kind {
            Kind::Name(name) => self.name(name, depth),
            Kind::Add(a, b) => self.path(a, next) + &self.path(b, next),
            Kind::Div(a, b) => join(&[self.path(a, next), self.path(b, next)]),
            Kind::Joined(parts) => parts.iter().map(|p| self.path(p, next)).collect(),
            Kind::Index(value, index) => self.subscript(value, index, depth),
            Kind::Attr(value, attr) if attr == "parent" => join(&[self.path(value, next), "..".into()]),
            Kind::Call(func, args, _) => self.called(func, args, depth),
            _ => wild(),
        }
    }

    fn name(&self, name: &str, depth: usize) -> String {
        let source = self.names.texts.get(name).or_else(|| self.loops.get(name).copied());
        // 何度も代入する名前は、どの値か決められない
        let many = self.names.assigned.get(name).is_some_and(|n| *n > 1);
        let Some(source) = source.filter(|_| !many && self.active.borrow_mut().insert(name.to_string())) else { return wild() };
        let found = match &source.kind {
            Kind::List(items) | Kind::Tuple(items) => {
                if let [only] = items.as_slice() { self.path(only, depth + 1) } else { wild() }
            }
            _ => self.path(source, depth + 1),
        };
        self.active.borrow_mut().remove(name);
        found
    }

    fn subscript(&self, value: &Expr, index: &Expr, depth: usize) -> String {
        match (self.names.name_of(value).as_str(), &index.kind) {
            ("os.environ", Kind::Str(key)) if is_home(key) => "~".into(),
            ("os.environ", _) => wild(),
            ("sys.argv", Kind::Int(n)) => usize::try_from(*n).ok().and_then(|n| self.argv.get(n)).cloned().unwrap_or_else(wild),
            ("sys.argv", _) | (_, Kind::Slice(_)) => wild(),
            _ => self.path(value, depth + 1),
        }
    }

    fn called(&self, target: &Expr, nodes: &[Expr], depth: usize) -> String {
        let func = self.names.name_of(target);
        let args: Vec<String> = nodes.iter().map(|a| self.path(a, depth + 1)).collect();
        let first = || args.first().cloned().unwrap_or_else(wild);
        match func.as_str() {
            "pathlib.Path" | "pathlib.PurePath" | "pathlib.WindowsPath" | "pathlib.PosixPath" | "Path" | "os.path.join" | "ntpath.join" | "posixpath.join" => {
                return if args.is_empty() { ".".into() } else { join(&args) };
            }
            "pathlib.Path.home" | "Path.home" => return "~".into(),
            "os.environ.get" | "os.getenv" => return if args.first().is_some_and(|a| is_home(a)) { "~".into() } else { wild() },
            "os.path.expanduser" | "os.path.expandvars" | "os.path.abspath" | "os.path.realpath" | "os.path.normpath" | "os.fspath" | "str" | "sorted" | "list" | "iter" | "next" | "reversed" | "set"
            | "tuple" => return first(),
            "glob.glob" | "glob.iglob" => return starred(&first()),
            _ => {}
        }
        let Kind::Attr(owner, method) = &target.kind else { return wild() };
        let base = self.path(owner, depth + 1);
        match method.as_str() {
            "joinpath" => join(&[vec![base], args].concat()),
            "resolve" | "absolute" | "expanduser" | "as_posix" | "strip" | "lower" => base,
            "glob" if !args.is_empty() => join(&[base, starred(&args[0])]),
            "rglob" if !args.is_empty() => join(&[base, wild(), starred(&args[0])]),
            "iterdir" => join(&[base, wild()]),
            _ => wild(),
        }
    }
}

fn is_home(key: &str) -> bool {
    matches!(key, "HOME" | "USERPROFILE" | "HOMEPATH")
}

fn starred(pattern: &str) -> String {
    STAR_RE.replace(pattern, |_| wild())
}

/// パスの連結。途中に絶対パスがあれば、そこから始める。
fn join(parts: &[String]) -> String {
    parts.iter().fold(String::new(), |out, part| {
        if out.is_empty() || ABSOLUTE_RE.starts(part) { part.clone() } else { format!("{}/{part}", out.trim_end_matches('/')) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writes(code: &str) -> Vec<String> {
        inline_effects(code, &["-c".into(), "arg".into()]).map(|e| e.writes).unwrap_or_default()
    }

    #[test]
    fn follows_paths() {
        assert_eq!(writes("from pathlib import Path\np = Path.home() / '.claude' / 'settings.json'\np.write_text('x')"), ["~/.claude/settings.json"]);
        assert_eq!(writes("import sys\nopen(sys.argv[1], 'w')"), ["arg"]);
        assert_eq!(writes("import os as o\no.remove('.cl' + 'aude')"), [".claude"]);
        assert!(writes("open('a').read(); 'x'.replace('a', 'b')").is_empty());
        assert_eq!(writes("p = 'a'\np = 'b'\nopen(p, 'w')"), [WILD_TEXT]);
    }
}
