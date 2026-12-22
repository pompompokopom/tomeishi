# tests/reference/py_tests.py
"""Python のテストのスキップ・無効化を、名前を解決して見つける。"""

from __future__ import annotations

import ast
import re
from typing import Iterator, NamedTuple

from audit_types import squash
from py_names import Names

SKIP_NAME_RE = re.compile(
    r"^(?:pytest\.mark\.(?:skip|skipif|xfail)|pytest\.(?:skip|xfail|importorskip)|unittest\.(?:skip\w*|expectedFailure|SkipTest)|unittest\.case\.SkipTest)$")
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Skip(NamedTuple):
    """1件のスキップ。label は対象の関数名で、免除を1つの関数に限るために使う。"""

    node: ast.AST
    end_line: int
    label: str
    detail: str


def _decorated(tree: ast.AST) -> dict[int, ast.AST]:
    """デコレータの構成要素から、対象の関数・クラスへの対応表。"""
    found: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            found.update({id(part): node for deco in node.decorator_list for part in ast.walk(deco)})
    return found


def _never_asserts(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """テスト関数の検証が、実際には働かない理由。"""
    for index, statement in enumerate(node.body[:-1]):
        if isinstance(statement, (ast.Return, ast.Raise)) and any(isinstance(n, ast.Assert) for s in node.body[index + 1:] for n in ast.walk(s)):
            return "return の後にある、実行されない assert"
    asserts = [n for n in ast.walk(node) if isinstance(n, ast.Assert)]
    others = [s for s in node.body if not isinstance(s, (ast.Assert, ast.Pass, ast.Expr)) or isinstance(s, ast.Expr) and not isinstance(s.value, ast.Constant)]
    if asserts and not others and all(isinstance(a.test, ast.Constant) and a.test.value for a in asserts):
        return "常に成功する assert"
    return None


def find_skips(tree: ast.AST, names: Names) -> Iterator[Skip]:
    """スキップの指定・呼び出しと、働かない検証を返す。"""
    owners = _decorated(tree)
    covered: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS) and node.name.startswith("test"):
            reason = _never_asserts(node)
            if reason:
                yield Skip(node, node.lineno, node.name, reason)
        if id(node) in covered or not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(node.ctx, ast.Load):
            continue
        target = names.resolve(node)[0]
        if SKIP_NAME_RE.match(target) or target.endswith(".skipTest"):
            covered.update(id(part) for part in ast.walk(node))
            owner = owners.get(id(node))
            label = getattr(owner, "name", "")
            yield Skip(node, getattr(owner, "lineno", node.lineno), label, squash(target))
