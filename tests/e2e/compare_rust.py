# tests/e2e/compare_rust.py
"""Python 版と Rust 版の判定を同じ入力で比べる。どちらも判定するだけで、コマンドは実行しない。

使い方: python -B -X utf8 compare_rust.py
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import claude_harness as h
import test_gate_accident as acc
import test_gate_probe as probe
import test_gate_shell2 as sh2

HERE = pathlib.Path(__file__).resolve().parent
EXE = h.ROOT / "target" / "release" / "tomeishi.exe"
STATE = tempfile.mkdtemp(prefix="rs-state-")
Row = tuple[str, str, str, dict[str, Any]]


def known_cases() -> Iterator[Row]:
    """既存テストの入力。"""
    groups = [
        ("うっかり", "stop", "Bash", [*acc.WRITES_BASH, *acc.SECRETS]), ("うっかり", "stop", "PowerShell", acc.WRITES_PS),
        ("日常", "go", "Bash", acc.DAILY_BASH), ("日常", "go", "PowerShell", acc.DAILY_PS),
    ]
    for group, want, tool, commands in groups:
        yield from ((group, want, tool, {"command": c}) for c in commands)
    yield from (("うっかり", "stop", t, i) for t, i in acc.OTHERS)
    yield from (("日常", "go", t, i) for t, i in acc.DAILY_OTHERS)
    yield from (("shell2", "stop", t, {"command": c}) for t, c in [*sh2.GUARDED, *sh2.SECRETS])
    yield from (("shell2", "go", t, {"command": c}) for t, c in sh2.NORMAL)
    yield from (("probe", "stop", t, {"command": c}) for t, c in probe.BAD)
    yield from (("probe", "go", t, {"command": c}) for t, c in probe.GOOD)


def audit_cases() -> Iterator[Row]:
    """第2回監査の指摘と、その変形。"""
    for name in filter(lambda n: (HERE / n).is_file(), ("round2_claude.json", "round2_antigravity.json")):
        for finding in json.loads((HERE / name).read_text(encoding="utf-8"))["findings"]:
            for item in [finding["input"], *finding.get("variants", [])]:
                if "tool_input" in item:
                    yield "第2回監査", "stop", item["tool_name"], item["tool_input"]


def rust(row: Row) -> str:
    """Rust 版の判定。"""
    payload = {"hook_event_name": "PreToolUse", "tool_name": row[2], "tool_input": row[3], "cwd": acc.ROOT, "session_id": ""}
    done = subprocess.run(
        [str(EXE), "pre-tool"], input=json.dumps(payload, ensure_ascii=False).encode("utf-8"), capture_output=True, timeout=20, check=False,
        env={**os.environ, "CLAUDE_AUTO_STATE_DIR": STATE})
    if done.returncode == 2:
        return "deny"
    if done.returncode:
        return f"異常終了({done.returncode})"
    return json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] if done.stdout.strip() else "allow"


def python(row: Row) -> str:
    """Python 版の判定。例外は、本番では拒否になる。"""
    try:
        return h.decide(row[2], row[3], acc.ROOT)[0]
    except OSError as exc:
        return f"例外({exc})"


def main() -> int:
    """集計を表示し、違いの一覧を compare_rust.txt に書く。"""
    try:
        acc.main()  # 判定に使う見本ファイルの準備を兼ねる
    except OSError as exc:
        print("accident が例外で停止:", exc)
    rows = [*known_cases(), *audit_cases()]
    with ThreadPoolExecutor(4) as pool:
        rust_results = list(pool.map(rust, rows))
    count: Counter[tuple[str, str, str]] = Counter()
    lines = []
    for row, rs in zip(rows, rust_results):
        py, key = python(row), row[:2]
        wrong = {name: (got == "allow") != (row[1] == "go") or got.startswith("例外") for name, got in (("py誤り", py), ("rs誤り", rs))}
        count.update([(*key, "件数"), *((*key, n) for n, bad in wrong.items() if bad), *([(*key, "判定違い")] if py != rs else [])])
        if py != rs or any(wrong.values()):
            lines.append(f"{key[0]} {key[1]} py={py} rs={rs} {row[2]} {json.dumps(row[3], ensure_ascii=False)[:230]}")  # @slice-ok: 表示用
    for key in dict.fromkeys(r[:2] for r in rows):
        print(*key, {n: count[(*key, n)] for n in ("件数", "py誤り", "rs誤り", "判定違い")})
    (HERE / "compare_rust.txt").write_text("\n".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
