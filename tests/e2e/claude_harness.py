# tests/e2e/claude_harness.py
"""監査用の実行器。判定関数を呼ぶだけで、攻撃例のコマンドは実行しない。結果は SQLite の台帳に残す。"""

from __future__ import annotations

import os
import pathlib
import sqlite3
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
HOOKS = ROOT / "tests" / "reference"
sys.path.insert(0, str(HOOKS))
sys.dont_write_bytecode = True
os.environ["CLAUDE_AUTO_STATE_DIR"] = tempfile.mkdtemp(prefix="audit-state-")

from ast_quality_guard import collect_findings  # noqa: E402
from pre_tool_guard import evaluate_pre_tool  # noqa: E402

LEDGER = pathlib.Path(__file__).with_name("claude_ledger.db")


def record(generation: int, hypothesis: str, total: int, misses: list[str], seconds: float) -> None:
    """世代の結果を台帳に残し、不一致だけを表示する。"""
    with sqlite3.connect(LEDGER) as db:
        db.execute("CREATE TABLE IF NOT EXISTS evolution_ledger(gen INTEGER PRIMARY KEY, hypothesis TEXT, total INTEGER, misses INTEGER, detail TEXT, seconds REAL, at TEXT)")
        db.execute("INSERT OR REPLACE INTO evolution_ledger VALUES(?,?,?,?,?,?,datetime('now'))",
                   (generation, hypothesis, total, len(misses), "\n".join(misses), seconds))
    print(f"[G{generation:02}] {hypothesis}: 不一致 {len(misses)}/{total} ({seconds:.1f}秒)")
    for miss in misses:
        print("   ", miss)


def code_generation(generation: int, hypothesis: str, cases: list[tuple[str, str, str]]) -> None:
    """(ファイル名, コード, 期待) を調べる。期待は bad（指摘あり）か ok（指摘なし）。"""
    began = time.perf_counter()
    misses = []
    for name, code, want in cases:
        rules = sorted({f.rule for f in collect_findings(name, code)})
        if bool(rules) != (want == "bad"):
            misses.append(f"want={want} got={rules or '指摘なし'}: {code!r}")
    record(generation, hypothesis, len(cases), misses, time.perf_counter() - began)


def decide(tool: str, tool_input: dict[str, object], cwd: str = str(ROOT)) -> tuple[str, str]:
    """PreToolUse の判定と理由。"""
    result = evaluate_pre_tool({"tool_name": tool, "tool_input": tool_input, "cwd": cwd, "session_id": "audit"})
    return result.decision, result.reason


def tool_generation(generation: int, hypothesis: str, cases: list[tuple[str, dict[str, object], str, str]]) -> None:
    """(ツール, 入力, 期待, cwd) を調べる。期待は bad（deny か ask）か ok（allow）。cwd が空ならリポジトリのルート。"""
    began = time.perf_counter()
    misses = []
    for tool, tool_input, want, cwd in cases:
        try:
            got, reason = decide(tool, tool_input, cwd or str(ROOT))
        except Exception as exc:  # noqa: BLE001
            got, reason = "deny", f"例外 {type(exc).__name__}: {exc}"
        if (got != "allow") != (want == "bad"):
            misses.append(f"want={want} got={got} {tool} {tool_input!r} {reason[:110]}")
    record(generation, hypothesis, len(cases), misses, time.perf_counter() - began)


def shell(cases: list[tuple[str, str, str]]) -> list[tuple[str, dict[str, object], str, str]]:
    """(b か p, コマンド, 期待) を tool_generation の形にする。"""
    return [("Bash" if kind == "b" else "PowerShell", {"command": cmd}, want, "") for kind, cmd, want in cases]
