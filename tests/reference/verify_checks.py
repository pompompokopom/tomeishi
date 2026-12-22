# tests/reference/verify_checks.py
"""完了前に実行する構文・型・関連テストの確認。道具がない・時間切れは「失敗」ではなく「未検証」にする。"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field

from gate_git import path_key, project_files

CMD_TIMEOUT_SEC = 40
TOTAL_BUDGET_SEC = 140  # hook のタイムアウト（180秒）より前に自分で終える
MAX_TESTS = 20
PY_EXTS = (".py", ".pyw")
TS_EXTS = (".ts", ".tsx", ".mts", ".cts")
JS_EXTS = (".js", ".jsx", ".mjs", ".cjs")
JS_TEST_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$")
UNCHECKED_EXTS: dict[str, str] = {".rs": "Rust", ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".php": "PHP", ".rb": "Ruby"}


@dataclass
class Report:
    """errors は差し戻し、unverified は人間への通知だけに使う。"""

    errors: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.monotonic)

    def run(self, label: str, cmd: list[str], cwd: str) -> tuple[int, str] | None:
        """コマンドを実行する。実行できなければ未検証として記録し、None を返す。"""
        left = TOTAL_BUDGET_SEC - (time.monotonic() - self.started)
        if left < 1:
            self.unverified.append(f"{label}: 制限時間に達したため未実行")
            return None
        env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
        try:
            proc = subprocess.run(cmd, cwd=cwd, shell=False, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=env, timeout=min(CMD_TIMEOUT_SEC, left), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.unverified.append(f"{label}: {type(exc).__name__}")
            return None
        return proc.returncode, "\n".join((proc.stdout + proc.stderr).splitlines()[-20:])  # @slice-ok: 末尾だけ表示


def is_test_file(path: str) -> bool:
    """テストファイルの名前か。"""
    name = pathlib.PurePath(path).name.lower()
    return name.startswith("test_") or name.endswith(("_test.py", "_test.go")) or ".test." in name or ".spec." in name


def _nearest(path: str, root: str, names: tuple[str, ...]) -> str | None:
    """path から root まで上へたどり、最初に見つかったファイルを返す。root の外にあるファイルでは探さない。"""
    here, limit = pathlib.Path(path_key(path)).parent, pathlib.Path(path_key(root))
    if here != limit and limit not in here.parents:
        return None
    for folder in (here, *here.parents):
        for name in names:
            if (folder / name).is_file():
                return str(folder / name)
        if folder == limit:
            break
    return None


def _grouped(files: list[str], root: str, names: tuple[str, ...]) -> dict[str | None, list[str]]:
    """設定ファイルごとにまとめる（1つのリポジトリに複数のプロジェクトがある場合に備える）。"""
    groups: dict[str | None, list[str]] = {}
    for path in files:
        groups.setdefault(_nearest(path, root, names), []).append(path)
    return groups


def _test_names(path: str) -> set[str]:
    """実装のファイル名に対応する、同じ言語のテストのファイル名。"""
    stem, ext = pathlib.PurePath(path).stem.lower(), pathlib.PurePath(path).suffix.lower()
    if ext in PY_EXTS:
        return {f"test_{stem}.py", f"{stem}_test.py"}
    if ext in TS_EXTS + JS_EXTS:
        return {f"{stem}.{kind}{e}" for kind in ("test", "spec") for e in TS_EXTS + JS_EXTS}
    return set()


def _has_test(path: str, tests: list[str]) -> bool:
    if path.endswith(".go"):  # Go のテストは、同じフォルダの *_test.go がまとめて対象になる
        return any(pathlib.Path(path).parent.glob("*_test.go"))
    return bool({pathlib.PurePath(t).name.lower() for t in tests} & _test_names(path))


def related_tests(files: list[str], root: str) -> list[str]:
    """変更したテストと、変更した実装に名前が対応する、同じ言語の既存のテスト。"""
    names = {name for f in files if not is_test_file(f) for name in _test_names(f)}
    found = [f for f in files if is_test_file(f)]
    if names:
        found += [path_key(p, root) for p in project_files(root) if pathlib.PurePath(p).name.lower() in names]
    return list(dict.fromkeys(found))


def _check_python(files: list[str], tests: list[str], root: str, report: Report) -> None:
    py_files = [f for f in files if f.endswith(PY_EXTS)]
    for path in py_files:
        try:
            compile(pathlib.Path(path).read_bytes(), path, "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as exc:
            report.errors.append(f"PY-SYNTAX-01 {path}: {exc} → 構文を直す")
    if py_files and shutil.which("ruff"):
        got = report.run("ruff", ["ruff", "check", "--no-cache", "--select", "F821", "--output-format", "concise", *py_files], root)
        if got and got[0] != 0:
            report.errors.append(f"PY-NAME-01 未定義の名前 → import か定義を加える\n{got[1]}")
    py_tests = [t for t in tests if t.endswith(".py")]
    if len(py_tests) > MAX_TESTS:
        report.unverified.append(f"pytest: 上限を超えた {len(py_tests) - MAX_TESTS}件は未実行")
    pythons = (os.path.join(".venv", "Scripts", "python.exe"), os.path.join(".venv", "bin", "python"))
    for python, group in _grouped(py_tests[:MAX_TESTS], root, pythons).items():
        _run_pytest(python or sys.executable, group, root, report)


def _run_pytest(python: str, tests: list[str], root: str, report: Report) -> None:
    probe = report.run("pytest", [python, "-c", "import pytest"], root)
    if probe is None:
        return
    if probe[0] != 0:
        report.unverified.append(f"pytest: 未導入のため {len(tests)}件のテストを実行していない")
        return
    got = report.run("pytest", [python, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider", *tests], root)
    if got and got[0] == 5:
        report.unverified.append("pytest: 実行できるテストが0件")
    elif got and got[0] != 0:
        report.errors.append(f"TEST-01 Python のテストが失敗 → 期待値ではなく実装を直す\n{got[1]}")


def _run_node_tool(name: str, args: list[str], base: str, root: str, report: Report) -> None:
    bins = os.path.join("node_modules", ".bin")
    tool = _nearest(os.path.join(base, "x"), root, (os.path.join(bins, f"{name}.cmd"), os.path.join(bins, name)))
    if tool is None:
        report.unverified.append(f"{name}: 未導入のため未実行")
        return
    got = report.run(name, [tool, *args], base)
    if got and got[0] != 0:
        report.errors.append(f"TS-01 {name} が失敗 → 表示された箇所を直す\n{got[1]}")


def _check_typescript(files: list[str], tests: list[str], root: str, report: Report) -> None:
    for config in _grouped([f for f in files if f.endswith(TS_EXTS)], root, ("tsconfig.json",)):
        if config is None:
            report.unverified.append("tsc: tsconfig.json がないため未実行")
        else:
            _run_node_tool("tsc", ["--noEmit", "--pretty", "false"], str(pathlib.Path(config).parent), root, report)
    for config, group in _grouped([t for t in tests if JS_TEST_RE.search(t)], root, ("package.json",)).items():
        base = str(pathlib.Path(config).parent) if config else path_key(root)
        names = [os.path.relpath(t, path_key(base)).replace("\\", "/") for t in group]  # vitest は / 区切りの名前で照合する
        _run_node_tool("vitest", ["run", *names], base, root, report)


def _check_go(files: list[str], root: str, report: Report) -> None:
    for module in _grouped([f for f in files if f.endswith(".go")], root, ("go.mod",)):
        if module is None or shutil.which("go") is None:
            report.unverified.append("Go: go.mod または go コマンドがないため未実行")
            continue
        for args in (["vet", "./..."], ["test", "./..."]):
            got = report.run(f"go {args[0]}", ["go", *args], str(pathlib.Path(module).parent))
            if got and got[0] != 0:
                report.errors.append(f"GO-01 go {args[0]} が失敗 → 表示された箇所を直す\n{got[1]}")


def check_files(files: list[str], root: str) -> Report:
    """変更したファイルに対して、使える道具で構文・型・テストを確認する。"""
    report = Report()
    tests = related_tests(files, root)
    _check_python(files, tests, root, report)
    _check_typescript(files, tests, root, report)
    _check_go(files, root, report)
    others = sorted({UNCHECKED_EXTS[e] for f in files if (e := pathlib.PurePath(f).suffix) in UNCHECKED_EXTS})
    if others:
        report.unverified.append(f"{'・'.join(others)}: 構文とテストの自動確認に未対応")
    impl = [f for f in files if f.endswith((".py", ".go", *TS_EXTS)) and not is_test_file(f)]
    alone = [pathlib.PurePath(f).name for f in impl if not _has_test(f, tests)]
    if alone:
        report.unverified.append(f"実装 {len(alone)}件に対応するテストが見つからない（{'、'.join(alone[:5])}{' など' if len(alone) > 5 else ''}）")
    return report
