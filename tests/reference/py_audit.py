# tests/reference/py_audit.py
"""Python コードの静的監査。危険な API（動的な呼び出しを含む）、例外の握りつぶし、空の関数、行数を調べる。"""

from __future__ import annotations

import ast
import re
import textwrap
from typing import Iterator

from audit_types import Finding, squash
from py_names import DYNAMIC_IMPORTS, Names, constant_text
from py_tests import find_skips
from secret_scan import secret_findings

MAX_FILE_LINES = 300
MAX_FUNC_LINES = 50
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
DANGEROUS: frozenset[str] = frozenset({
    "eval", "exec", "builtins.eval", "builtins.exec", "__builtins__.eval", "__builtins__.exec", "os.system", "os.popen", "posix.system", "nt.system",
    "pickle.load", "pickle.loads", "pickle.Unpickler", "_pickle.load", "_pickle.loads", "cPickle.loads", "marshal.loads",
    "marshal.load", "dill.loads", "dill.load", "subprocess.getoutput", "subprocess.getstatusoutput", "yaml.unsafe_load",
    "yaml.unsafe_load_all", "yaml.full_load", "commands.getoutput", "asyncio.create_subprocess_shell",
})
# 正当な用途もあるため、確認だけを求める API
RISKY_RE = re.compile(
    r"^(?:runpy\.run_(?:path|module)|shelve\.open|(?:pandas|pd)\.read_pickle|joblib\.load|os\.(?:exec|spawn)[lv]\w*|code\.(?:InteractiveInterpreter|InteractiveConsole|interact)|types\.FunctionType)$")
SENSITIVE_MODULES: frozenset[str] = frozenset({"os", "subprocess", "builtins", "__builtins__", "pickle", "marshal", "posix", "nt", "sys.modules", "globals"})
DANGEROUS_ATTRS: frozenset[str] = frozenset({"system", "popen", "eval", "exec", "loads", "getoutput"})
SHELL_NAMES: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "/bin/sh", "/bin/bash"})
BROAD_EXCEPTIONS: frozenset[str] = frozenset({"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"})
REPORT_CALL_RE = re.compile(
    r"^(?:debug|info|warning|warn|error|exception|critical|fatal|_?log|_?log_\w+|print|print_exc|fail|abort|exit|_exit|capture_exception|notify\w*|_?report\w*"
    r"|showerror|showwarning|_?(?:set|mark|add|note|record|on|handle|emit)_\w*(?:fail|failed|failure|error|errors|exception)\w*)$")
IGNORING_CALLS: frozenset[str] = frozenset({"str", "repr", "type", "id", "bool", "len"})
TEXT_FALLBACK_RE = re.compile(
    r"\bos\.(?:system|popen)\s*\(|(?<![\w.])(?:eval|exec)\s*\(|\bpickle\.loads?\s*\(|shell\s*=\s*True"
    r"|getattr\s*\(\s*(?:os|subprocess|builtins|__builtins__)\b|__import__\s*\("
    r"|\bfrom\s+(?:os|posix|nt)\s+import\s+[^\n]*\b(?:system|popen)\b|\bfrom\s+(?:pickle|marshal|dill)\s+import\s+[^\n]*\bloads?\b|\bimport_module\s*\([^)\n]{0,100}\)\s*\.\s*(?:system|popen)\b"
    r"|\byaml\.(?:unsafe_|full_)?load\s*\((?![^\n]*Safe)|\bsubprocess\.get(?:status)?output\s*\("
)


def _outside_functions(body: list[ast.stmt]) -> Iterator[ast.AST]:
    """入れ子の関数・クラスの中を除いて、すべての要素をたどる。"""
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (*FUNCTIONS, ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))


class PythonAuditor:
    """1つの構文木を監査して指摘を集める。"""

    def __init__(self, tree: ast.AST, stubs_allowed: bool, whole_file: bool) -> None:
        self.tree, self.whole_file, self.stubs_allowed = tree, whole_file, stubs_allowed
        self.names = Names(tree)
        self.findings: list[Finding] = []
        self.exempt = self._stub_exempt()

    def run(self) -> list[Finding]:
        """構文木全体を監査する。"""
        self._visit(self.tree, "")
        for skip in find_skips(self.tree, self.names):
            line = skip.node.lineno
            self.findings.append(Finding("TEST-SKIP-01", skip.detail, line, max(line, skip.end_line), f"{skip.label}|{skip.detail}", context=skip.label))
        return self.findings

    def _visit(self, root: ast.AST, root_scope: str) -> None:
        stack: list[tuple[ast.AST, str, bool]] = [(root, root_scope, False)]
        while stack:
            node, scope, covered = stack.pop()
            hit = self._check_expr(node, scope) if not covered and isinstance(node, ast.expr) else False
            if isinstance(node, FUNCTIONS):
                self._check_function(node, scope)
            elif isinstance(node, ast.Try):
                self._check_try(node, scope)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                self.findings += [f for f in secret_findings(constant_text(node) or "", node.lineno - 1)]
            named = isinstance(node, (*FUNCTIONS, ast.ClassDef))
            inner = f"{scope}.{node.name}" if named else scope
            for child in ast.iter_child_nodes(node):
                skip = hit and (child is getattr(node, "func", None) or isinstance(node, ast.Attribute))
                stack.append((child, inner, skip))

    def _add(self, rule: str, node: ast.AST, scope: str, detail: str, size: int = 0, context: str = "") -> None:
        body = detail if size else squash(ast.unparse(node))
        end = getattr(node, "end_lineno", None) or node.lineno
        first = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])
        # 例外の指摘は、関数名を変えただけで「新しい問題」にならないよう、場所を照合に含めない
        mark = body if rule == "PY-EXC-01" else f"{scope}|{body}"
        self.findings.append(Finding(rule, detail, first, end, mark, size, f"{scope}|{context}"))

    # --- 危険な API ---
    def _check_expr(self, node: ast.expr, scope: str) -> bool:
        if isinstance(node, ast.Call):
            self._check_call(node, scope)
        if not isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
            return False
        if not isinstance(getattr(node, "ctx", ast.Load()), ast.Load):
            return False
        target, dynamic = self.names.resolve(node)
        if RISKY_RE.match(target):
            self._add("PY-RISK-01", node, scope, target)
            return True
        if target not in DANGEROUS:
            return self._check_hidden_attribute(node, scope)
        via_alias = isinstance(node, ast.Name) and node.id != target and "." not in target
        self._add("PY-DYN-01" if dynamic or via_alias or target.startswith("__builtins__") else "PY-EXEC-01", node, scope, target)
        return True

    def _check_hidden_attribute(self, node: ast.expr, scope: str) -> bool:
        """import_module(変数).system や、型の階層をたどって関数を探す書き方。"""
        if not isinstance(node, ast.Attribute):
            return False
        if node.attr == "__subclasses__" and re.search(r"\.__(?:base|bases|mro)__", ast.unparse(node.value)):
            self._add("PY-DYN-02", node, scope, "型の階層をたどるアクセス")
            return True
        loaded = isinstance(node.value, ast.Call) and self.names.resolve(node.value.func)[0] in DYNAMIC_IMPORTS
        if loaded and node.attr in DANGEROUS_ATTRS and self.names.text(node.value.args[0] if node.value.args else None) is None:
            self._add("PY-DYN-02", node, scope, f"import_module(変数).{node.attr}")
            return True
        return False

    def _keywords(self, node: ast.Call) -> dict[str, ast.expr]:
        """名前付き引数。**kw の中身も、辞書として分かる範囲で加える。"""
        found = {k.arg: k.value for k in node.keywords if k.arg}
        for spread in (k.value for k in node.keywords if k.arg is None):
            source = self.names.texts.get(spread.id) if isinstance(spread, ast.Name) else spread
            if isinstance(source, ast.Dict):
                found.update({self.names.text(k) or "": v for k, v in zip(source.keys, source.values) if k is not None})
            elif isinstance(source, ast.Call) and self.names.resolve(source.func)[0] == "dict":
                found.update({k.arg: k.value for k in source.keywords if k.arg})
        return found

    def _check_call(self, node: ast.Call, scope: str) -> None:
        func, _ = self.names.resolve(node.func)
        keywords = self._keywords(node)
        if func in ("functools.partial", "partial") and node.args:
            func = self.names.resolve(node.args[0])[0]
        if func in ("yaml.load", "yaml.load_all"):
            loader = keywords.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in ast.unparse(loader):
                self._add("PY-EXEC-01", node, scope, f"{func}（SafeLoader なし）")
        shell = keywords.get("shell")
        if shell is not None and (func.startswith(("subprocess.", "asyncio.")) or not func):
            self._check_shell(node, shell, scope, func)
        if func.startswith("subprocess.") and node.args and self._runs_shell_text(node.args[0]):
            self._add("PY-RISK-01", node, scope, f"{func}（シェルへ変数を渡す）")
        if func == "contextlib.suppress" and any(self.names.resolve(a)[0] in BROAD_EXCEPTIONS for a in node.args):
            self._add("PY-EXC-01", node, scope, "contextlib.suppress(Exception)")
        if func in ("getattr", "builtins.getattr") and len(node.args) >= 2 and self.names.text(node.args[1]) is None:
            base, _ = self.names.resolve(node.args[0])
            if base in SENSITIVE_MODULES:
                self._add("PY-DYN-02", node, scope, f"getattr({base}, 変数)")
        if func in DYNAMIC_IMPORTS - {"importlib.import_module"} and self.names.text(node.args[0] if node.args else None) is None:
            self._add("PY-DYN-02", node, scope, "__import__(変数)")

    def _runs_shell_text(self, node: ast.expr) -> bool:
        """['sh', '-c', 変数] のように、シェルへ組み立てた文字列を渡すか。"""
        if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) < 3:
            return False
        first, flag = self.names.text(node.elts[0]), self.names.text(node.elts[1])
        return first in SHELL_NAMES and bool(flag and re.fullmatch(r"-\w*c|/[cCkK]|-[Cc]ommand", flag)) and self.names.text(node.elts[2]) is None

    def _check_shell(self, node: ast.Call, shell: ast.expr, scope: str, func: str) -> None:
        value = self.names.texts.get(shell.id) if isinstance(shell, ast.Name) else shell
        if isinstance(value, ast.Constant):
            if value.value:
                self._add("PY-EXEC-01", node, scope, f"{func or '不明な呼び出し'}(shell=True)")
        elif func:
            self._add("PY-DYN-02", node, scope, f"{func}(shell=変数)")

    # --- 例外 ---
    def _check_try(self, node: ast.Try, scope: str) -> None:
        whole = squash(ast.unparse(node))
        for handler in node.handlers:
            self._check_handler(handler, scope, whole)
        for item in _outside_functions(node.finalbody):
            if isinstance(item, ast.Return):
                self._add("PY-EXC-01", item, scope, "finally の return が例外を消す", context=whole)

    def _is_broad(self, node: ast.expr | None) -> bool:
        source = self.names.texts.get(node.id) if isinstance(node, ast.Name) and node.id in self.names.texts else node
        types = source.elts if isinstance(source, ast.Tuple) else [source]
        return any(t is None or self.names.resolve(t)[0] in BROAD_EXCEPTIONS for t in types)

    def _check_handler(self, node: ast.ExceptHandler, scope: str, whole: str) -> None:
        body = [s for s in node.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
        if not body or all(isinstance(s, ast.Pass) for s in body):
            self._add("PY-EXC-01", node, scope, "except の中が空", context=whole)
        elif self._is_broad(node.type) and not any(self._handles(s, node.name) for s in _outside_functions(body)):
            self._add("PY-EXC-01", node, scope, "広い例外を、記録も再送出もせずに処理", context=whole)

    def _handles(self, node: ast.AST, bound: str | None) -> bool:
        """例外を再送出・記録するか、例外の値を呼び出し元や変数へ渡しているか。"""
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func)
            if REPORT_CALL_RE.match(name.rsplit(".", 1)[-1]) or re.search(r"(?:^|\.)(?:std(?:err|out)|log\w*|fp|fh|f|file)\.write$", name):
                return True
        if not bound:
            return False
        if isinstance(node, ast.Assign):
            kept = any(not (isinstance(t, ast.Name) and t.id.startswith("_")) for t in node.targets)
            return kept and self._mentions(node.value, bound)
        if isinstance(node, ast.Call) and ast.unparse(node.func) not in IGNORING_CALLS:
            return any(self._mentions(a, bound) for a in [*node.args, *(k.value for k in node.keywords)])
        return isinstance(node, (ast.Return, ast.Yield, ast.If, ast.AugAssign, ast.Await)) and any(
            self._mentions(child, bound) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr))

    @staticmethod
    def _mentions(node: ast.AST, bound: str) -> bool:
        return any(isinstance(n, ast.Name) and n.id == bound for n in ast.walk(node))

    # --- 関数 ---
    def _stub_exempt(self) -> set[int]:
        """抽象メソッド、Protocol、同じファイルに派生クラスがあるクラスの NotImplementedError は空の関数とみなさない。"""
        exempt: set[int] = set()
        classes = [n for n in ast.walk(self.tree) if isinstance(n, ast.ClassDef)]
        extended = {ast.unparse(b).rsplit(".", 1)[-1] for c in classes for b in c.bases}
        for node in ast.walk(self.tree):
            if isinstance(node, FUNCTIONS) and any(re.search(r"(?:^|\.)(?:abstract\w*|overload)\b", ast.unparse(d)) for d in node.decorator_list):
                exempt.add(id(node))
        for node in classes:
            methods = [n for n in node.body if isinstance(n, FUNCTIONS)]
            if any(re.search(r"\bProtocol\b", ast.unparse(b)) for b in node.bases):
                exempt.update(id(n) for n in methods)
            elif node.name in extended:
                exempt.update(id(n) for n in methods if any(isinstance(s, ast.Raise) for s in n.body))
        return exempt

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, scope: str) -> None:
        if not self.stubs_allowed and id(node) not in self.exempt and is_stub_body(node.body):
            self._add("PY-STUB-01", node, scope, f"{node.name}()")
        length = (node.end_lineno or node.lineno) - node.lineno + 1
        if self.whole_file and length > MAX_FUNC_LINES:
            self._add("GEN-SIZE-01", node, scope, f"関数 {node.name}() が{MAX_FUNC_LINES}行を超過", length)


def is_stub_body(body: list[ast.stmt]) -> bool:
    """docstring を除いて、pass / ... / 値のない return / NotImplementedError だけの本体か。"""
    stmts = [s for s in body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    if all(isinstance(s, ast.Pass) or isinstance(s, ast.Return) and s.value is None for s in stmts):
        return True
    return len(stmts) == 1 and isinstance(stmts[0], ast.Raise) and stmts[0].exc is not None and "NotImplementedError" in ast.unparse(stmts[0].exc)


def text_findings(content: str) -> list[Finding]:
    """構文として読めない内容に使う、文字列検索による代用の監査。"""
    found: list[Finding] = []
    for m in TEXT_FALLBACK_RE.finditer(content):
        line = content.count("\n", 0, m.start()) + 1
        found.append(Finding("PY-EXEC-01", squash(m.group(0)), line, line, squash(m.group(0))))
    return found


def audit_python(content: str, whole_file: bool, stubs_allowed: bool = False) -> list[Finding]:
    """Python の内容を監査する。断片が構文として読めないときは、文字列検索で代用する。"""
    try:
        tree = ast.parse(content if whole_file else textwrap.dedent(content))
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        found = text_findings(content)
        if whole_file:
            line = getattr(exc, "lineno", None) or 1
            found.append(Finding("PY-SYNTAX-01", str(getattr(exc, "msg", exc)), line, line, "syntax"))
        return found
    found = PythonAuditor(tree, stubs_allowed, whole_file).run()
    lines = len(content.splitlines())
    if whole_file and lines > MAX_FILE_LINES:
        found.append(Finding("GEN-SIZE-01", f"ファイルが{MAX_FILE_LINES}行を超過", 1, 1, "file-size", lines))
    return found
