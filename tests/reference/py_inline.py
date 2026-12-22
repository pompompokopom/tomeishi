# tests/reference/py_inline.py
"""python -c やヒアドキュメントの本文を構文木で読み、読み書きするパスを求める（実行はしない）。"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from py_names import Names, constant_text
from shell_tokens import WILD

MAX_DEPTH = 40
PATH_TYPES = frozenset({"pathlib.Path", "pathlib.PurePath", "pathlib.WindowsPath", "pathlib.PosixPath", "Path", "os.path.join", "ntpath.join", "posixpath.join"})
SAME_PATH = frozenset({"os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str", "sorted", "list", "iter", "next", "reversed", "set", "tuple"})
SAME_METHODS = frozenset({"resolve", "absolute", "expanduser", "as_posix", "strip", "lower", "joinpath"})
HOME_KEYS = frozenset({"HOME", "USERPROFILE", "HOMEPATH"})
WRITE_METHODS = frozenset({"write_text", "write_bytes", "unlink", "rename", "replace", "rmdir", "touch", "mkdir", "symlink_to", "hardlink_to", "link_to", "chmod", "truncate"})
READ_METHODS = frozenset({"read_text", "read_bytes"})
WRITE_CALLS = frozenset(f"os.{n}" for n in ("remove", "unlink", "rename", "renames", "replace", "rmdir", "removedirs", "makedirs", "mkdir", "truncate", "chmod", "link", "symlink", "utime")) | \
    frozenset(f"shutil.{n}" for n in ("rmtree", "move", "copytree", "unpack_archive")) | frozenset({"sqlite3.connect"})
COPY_CALLS = frozenset(f"shutil.{n}" for n in ("copy", "copy2", "copyfile", "copymode", "copystat"))
OPEN_CALLS = frozenset({"open", "io.open", "io.FileIO", "codecs.open", "builtins.open", "gzip.open", "os.open", "os.fdopen"})
# 渡されたパスを変更しないと分かっている関数とメソッド。ほかの処理へ渡したパスは passed に残す
HARMLESS_RE = re.compile(
    r"^(?:print|len|str|repr|sorted|list|set|tuple|dict|zip|enumerate|isinstance|any|all|min|max|hash|format|input|compile|os\.(?:path\.\w+|fspath|listdir|scandir|stat|walk|access|environ\.get|getenv)"
    r"|(?:json|re|ast|hashlib|fnmatch|glob|pathlib|sys\.path|sys\.stdout|string|shlex|csv|difflib|textwrap|itertools|collections)\.\w+(?:\.\w+)*|Path(?:\.\w+)?)$")
HARMLESS_METHODS = frozenset({
    "exists", "is_file", "is_dir", "stat", "iterdir", "glob", "rglob", "resolve", "absolute", "joinpath", "startswith", "endswith", "split", "rsplit", "format", "append", "extend", "add",
    "join", "get", "relative_to", "is_relative_to", "with_name", "with_suffix", "expanduser", "replace", "strip", "lower", "upper", "count", "find", "index", "encode", "decode", "read", "write",
    "splitlines", "partition", "rpartition", "match", "search", "sub", "update", "insert", "samefile", "as_posix", "items", "keys", "values",
})
PROCESS_RE =re.compile(r"^(?:subprocess\.\w+|os\.(?:system|popen|exec\w+|spawn\w+|startfile))$")


@dataclass
class Effects:
    """本文が行う操作。値の不明な部分は WILD。commands は起動する別のコマンド（引数の列か、1つの文字列）。"""

    writes: list[str] = field(default_factory=list)
    reads: list[str] = field(default_factory=list)
    commands: list[list[str]] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)


class InlineCode:
    """1つの本文を調べる。argv はコマンドラインから渡された値。"""

    def __init__(self, tree: ast.AST, argv: list[str]) -> None:
        self.tree, self.argv, self.names = tree, argv, Names(tree)
        self.loops: dict[str, ast.expr] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.target, ast.Name):
                self.loops[node.target.id] = node.iter
        self.active: set[str] = set()

    def effects(self) -> Effects:
        """本文全体の読み書きを集める。"""
        found = Effects()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self._call(node, found)
        return found

    def _call(self, node: ast.Call, found: Effects) -> None:
        func, _ = self.names.resolve(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        args = [self.path(a) for a in node.args]
        named = {k.arg or "": k.value for k in node.keywords}
        if PROCESS_RE.match(func):
            program = node.args[0] if node.args else named.get("args")
            found.commands.append(self._words(program) if program is not None else [WILD])
        elif func in WRITE_CALLS:
            found.writes += [*args, *(self.path(v) for v in named.values())]
        elif func in COPY_CALLS:
            found.reads += args[:1]
            found.writes += [*args[1:2], *(self.path(named[k]) for k in ("dst",) if k in named)]
        elif func in OPEN_CALLS or method == "open":
            self._open(node, args, func, found)
        elif method in READ_METHODS and isinstance(node.func, ast.Attribute):
            found.reads.append(self.path(node.func.value))
        elif method in WRITE_METHODS and isinstance(node.func, ast.Attribute):
            target = self.path(node.func.value)
            if method != "replace" or len(args) == 1:  # str.replace(a, b) は対象外
                found.writes += [target, *(args if method in ("rename", "replace", "hardlink_to", "link_to") else [])]
        elif not HARMLESS_RE.match(func) and method not in HARMLESS_METHODS:
            found.passed += [*args, *(self.path(v) for v in named.values())]

    def _open(self, node: ast.Call, args: list[str], func: str, found: Effects) -> None:
        by_method = func not in OPEN_CALLS and isinstance(node.func, ast.Attribute)
        target = self.path(node.func.value) if by_method and isinstance(node.func, ast.Attribute) else (args or [WILD])[0]
        position = 0 if by_method else 1
        mode = next((k.value for k in node.keywords if k.arg in ("mode", "flags")), node.args[position] if len(node.args) > position else None)
        if func == "os.open":
            reading = mode is not None and self.names.resolve(mode)[0] == "os.O_RDONLY"
        else:
            text = "r" if mode is None else self.path(mode)
            reading = WILD not in text and not re.search(r"[wax+]", text)
        (found.reads if reading else found.writes).append(target)

    def _words(self, node: ast.expr) -> list[str]:
        return [self.path(e) for e in node.elts] if isinstance(node, (ast.List, ast.Tuple)) else [self.path(node)]

    def path(self, node: ast.AST | None, depth: int = 0) -> str:
        """式が表す文字列やパス。分からない部分は WILD。"""
        if node is None or depth > MAX_DEPTH:
            return WILD
        text = constant_text(node)
        if text is not None:
            return text
        if isinstance(node, ast.Name):
            return self._name(node.id, depth)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left, right = self.path(node.left, depth + 1), self.path(node.right, depth + 1)
            return left + right if isinstance(node.op, ast.Add) else _join([left, right])
        if isinstance(node, ast.JoinedStr):
            return "".join(self.path(v.value if isinstance(v, ast.FormattedValue) else v, depth + 1) for v in node.values)
        if isinstance(node, ast.Subscript):
            return self._subscript(node, depth)
        if isinstance(node, ast.Attribute) and node.attr == "parent":
            return _join([self.path(node.value, depth + 1), ".."])
        return self._called(node, depth) if isinstance(node, ast.Call) else WILD

    def _name(self, name: str, depth: int) -> str:
        source = self.names.texts.get(name) or self.loops.get(name)
        if source is None or name in self.active or self.names.assigned[name] > 1:  # 何度も代入する名前は、どの値か決められない
            return WILD
        self.active.add(name)
        try:
            if isinstance(source, (ast.List, ast.Tuple)):
                return self.path(source.elts[0], depth + 1) if len(source.elts) == 1 else WILD
            return self.path(source, depth + 1)
        finally:
            self.active.discard(name)

    def _subscript(self, node: ast.Subscript, depth: int) -> str:
        base = self.names.resolve(node.value)[0]
        index = node.slice.value if isinstance(node.slice, ast.Constant) else None
        if base == "os.environ":
            return "~" if index in HOME_KEYS else WILD
        if base == "sys.argv":
            return self.argv[index] if isinstance(index, int) and 0 <= index < len(self.argv) else WILD
        return WILD if isinstance(node.slice, ast.Slice) else self.path(node.value, depth + 1)

    def _called(self, node: ast.Call, depth: int) -> str:
        func, _ = self.names.resolve(node.func)
        args = [self.path(a, depth + 1) for a in node.args]
        if func in PATH_TYPES:
            return _join(args or ["."])
        if func in ("pathlib.Path.home", "Path.home"):
            return "~"
        if func in ("os.environ.get", "os.getenv"):
            return "~" if args and args[0] in HOME_KEYS else WILD
        if func in SAME_PATH:
            return args[0] if args else WILD
        if func in ("glob.glob", "glob.iglob"):
            return _starred(args[0]) if args else WILD
        if isinstance(node.func, ast.Attribute):
            base, method = self.path(node.func.value, depth + 1), node.func.attr
            if method in SAME_METHODS:
                return _join([base, *args]) if method == "joinpath" else base
            if method in ("glob", "rglob") and args:
                return _join([base, *([WILD] if method == "rglob" else []), _starred(args[0])])
            if method == "iterdir":
                return _join([base, WILD])
        return WILD


def _starred(pattern: str) -> str:
    return re.sub(r"[*?]+|\[[^\]]*\]", WILD, pattern)


def _join(parts: list[str]) -> str:
    """パスの連結。途中に絶対パスがあれば、そこから始める。"""
    out = ""
    for part in parts:
        absolute = re.match(r"^(?:[/\\~]|[A-Za-z]:)", part)
        out = part if absolute or not out else f"{out.rstrip('/')}/{part}"
    return out


def inline_effects(code: str, argv: list[str]) -> Effects | None:
    """本文が行う読み書き。Python として読めなければ None。"""
    try:
        return InlineCode(ast.parse(code), argv).effects()
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
