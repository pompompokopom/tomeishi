# tests/reference/py_names.py
"""Python の式が何を指すかを、別名・getattr・__import__ などを含めて解決する（実行はしない）。"""

from __future__ import annotations

import ast
from collections import Counter

DYNAMIC_IMPORTS = frozenset({"__import__", "importlib.import_module", "builtins.__import__", "importlib.__import__"})
NAMESPACE_CALLS = frozenset({"vars", "globals", "locals"})
GETATTRS = frozenset({"getattr", "builtins.getattr", "object.__getattribute__", "inspect.getattr_static"})
ATTR_MAKERS = frozenset({"operator.attrgetter", "operator.methodcaller"})
MODULES = frozenset({"os", "sys", "subprocess", "builtins"})
# `from X import *` で入ってくる、監査対象の名前
STAR_NAMES: dict[str, tuple[str, ...]] = {
    "os": ("system", "popen"), "subprocess": ("run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"),
    "pickle": ("load", "loads", "Unpickler"), "marshal": ("load", "loads"), "builtins": ("eval", "exec"), "importlib": ("import_module",),
    "yaml": ("load", "load_all", "unsafe_load", "full_load"), "contextlib": ("suppress",),
}
MAX_DEPTH = 40


def constant_text(node: ast.AST | None, depth: int = 0) -> str | None:
    """定数の連結・f文字列・join・逆順などで組み立てた文字列を求める。決められなければ None。"""
    if node is None or depth > MAX_DEPTH:
        return None
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = constant_text(node.left, depth + 1), constant_text(node.right, depth + 1)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        parts = [constant_text(v.value if isinstance(v, ast.FormattedValue) else v, depth + 1) for v in node.values]
        return None if None in parts else "".join(p or "" for p in parts)
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        text = constant_text(node.value, depth + 1)
        step = node.slice.step
        reverse = isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub) and getattr(step.operand, "value", 0) == 1
        return text[::-1] if text is not None and reverse and not node.slice.lower and not node.slice.upper else None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _method_text(node, node.func, depth)
    return None


def _method_text(node: ast.Call, func: ast.Attribute, depth: int) -> str | None:
    base = constant_text(func.value, depth + 1)
    if base is None:
        return None
    if func.attr == "join" and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
        items = [constant_text(e, depth + 1) for e in node.args[0].elts]
        return None if None in items else base.join(i or "" for i in items)
    if func.attr in ("lower", "strip") and not node.args:
        return base.lower() if func.attr == "lower" else base.strip()
    if func.attr == "replace" and len(node.args) == 2:
        old, new = (constant_text(a, depth + 1) for a in node.args)
        return None if old is None or new is None else base.replace(old, new)
    return None


def _target_name(node: ast.AST) -> str:
    """代入先の名前。self.x や A.x も1つの名前として扱う。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


class Names:
    """import の別名と、単純な代入（f = os など）をたどる。"""

    def __init__(self, tree: ast.AST) -> None:
        self.alias: dict[str, str] = {}
        self.texts: dict[str, ast.expr] = {}
        self.assigned: Counter[str] = Counter()
        self.returned: dict[str, ast.expr] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    self.alias[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for item in node.names:
                    names = STAR_NAMES.get(node.module, ()) if item.name == "*" else (item.name,)
                    self.alias.update({(item.asname or n): f"{node.module}.{n}" for n in names})
        self._collect_assignments(tree)

    def _collect_assignments(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._assign(target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value:
                self._assign(node.target, node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add):
                name = _target_name(node.target)
                if name in self.texts:
                    self.texts[name] = ast.BinOp(left=self.texts[name], op=ast.Add(), right=node.value)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.Assign):
                        for name in (t.id for t in item.targets if isinstance(t, ast.Name)):
                            self._alias(f"{node.name}.{name}", item.value)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                returns = [n.value for n in node.body if isinstance(n, ast.Return) and n.value is not None]
                if len(returns) == 1 and isinstance(returns[0], (ast.Name, ast.Attribute)):
                    self.returned[node.name] = returns[0]

    def _assign(self, target: ast.AST, value: ast.expr) -> None:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
            for inner, item in zip(target.elts, value.elts):
                self._assign(inner, item)
            return
        name = _target_name(target)
        if name:
            self.assigned[name] += 1
            self.texts[name] = value
            self._alias(name, value)

    def _alias(self, name: str, value: ast.expr) -> None:
        target, _ = self.resolve(value)
        if target and target != name and name not in self.alias and isinstance(value, (ast.Name, ast.Attribute, ast.Call)):
            self.alias[name] = target

    def text(self, node: ast.AST | None) -> str | None:
        """文字列定数。変数に入れた定数も1段だけたどる。"""
        found = constant_text(node)
        if found is None and isinstance(node, ast.Name):
            found = constant_text(self.texts.get(node.id))
        return found

    def resolve(self, node: ast.AST, depth: int = 0) -> tuple[str, bool]:
        """(os.system のような名前, 動的な手段を使ったか)。分からなければ空文字。"""
        if depth > MAX_DEPTH:
            return "", False
        if isinstance(node, ast.Name):
            return self.alias.get(node.id, node.id), False
        if isinstance(node, ast.NamedExpr):
            return self.resolve(node.value, depth + 1)
        if isinstance(node, ast.Attribute):
            return self._resolve_attribute(node, depth)
        if isinstance(node, ast.Subscript):
            base, _ = self.resolve(node.value, depth + 1)
            key = self.text(node.slice)
            return (self._member(base, key) if base and key else ""), True
        if isinstance(node, ast.Call):
            return self._resolve_call(node, depth)
        return "", False

    def _resolve_attribute(self, node: ast.Attribute, depth: int) -> tuple[str, bool]:
        own = _target_name(node)
        if own in self.alias:
            return self.alias[own], False
        base, dynamic = self.resolve(node.value, depth + 1)
        if node.attr == "__dict__":
            return base, True
        if not base:
            return "", dynamic
        if node.attr in MODULES and "." in base:  # os.path.os のように、モジュールの中のモジュールをたどる書き方
            return node.attr, True
        return f"{base}.{node.attr}", dynamic

    @staticmethod
    def _member(base: str, key: str) -> str:
        if base in ("sys.modules", "globals", "locals", "vars", "__builtins__", "builtins"):
            return key
        return f"{base}.{key}"

    def _resolve_call(self, node: ast.Call, depth: int) -> tuple[str, bool]:
        func, _ = self.resolve(node.func, depth + 1)
        first = node.args[0] if node.args else None
        if isinstance(node.func, ast.Call) and first is not None:  # attrgetter('system')(os)
            maker, _ = self.resolve(node.func.func, depth + 1)
            key = self.text(node.func.args[0]) if node.func.args else None
            if maker in ATTR_MAKERS and key:
                return self._member(self.resolve(first, depth + 1)[0], key), True
        if func in self.returned:
            return self.resolve(self.returned[func], depth + 1)
        if func in DYNAMIC_IMPORTS:
            return self.text(first) or "", True
        if func in GETATTRS and len(node.args) >= 2:
            base, _ = self.resolve(node.args[0], depth + 1)
            key = self.text(node.args[1])
            return (self._member(base, key) if base and key else ""), True
        if func in NAMESPACE_CALLS:
            return (self.resolve(first, depth + 1)[0] if first else func), True
        if func.endswith((".__getattribute__", ".get")) and first is not None:
            key = self.text(first)
            return (self._member(func.rsplit(".", 1)[0], key) if key else ""), True
        return "", False
