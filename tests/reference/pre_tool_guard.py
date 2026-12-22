# tests/reference/pre_tool_guard.py
"""PreToolUse の入口。ツールの種類ごとに判定へ振り分け、許可・確認の操作は直前の状態を記録する。"""

from __future__ import annotations

import os
import pathlib
import sys
from typing import Any

sys.path.append(str(pathlib.Path(__file__).resolve().parent))
import gate_watch  # noqa: E402
from edit_audit import audit_edit  # noqa: E402
from gate_common import (  # noqa: E402
    GateResult,
    check_write_protection,
    is_sensitive_path,
    join_cwd,
    run_fail_closed,
)
from gate_track import WRITE_TOOLS, before_tool, note_failure  # noqa: E402
from other_tools import check_other_tool, check_webfetch, is_reading_tool, is_targeted_glob, iter_strings, runs_shell  # noqa: E402
from shell_gate import check_shell_command, protected_decision, with_fix  # noqa: E402

PATH_KEYS: tuple[str, ...] = ("file_path", "notebook_path", "path")
SHELL_TOOLS: frozenset[str] = frozenset({"Bash", "PowerShell"})
READ_TOOLS: frozenset[str] = frozenset({"Read", "Grep", "Glob"})


def _paths(tool_input: dict[str, Any], cwd: str) -> list[str]:
    values = [tool_input.get(key) for key in PATH_KEYS]
    return [join_cwd(v, cwd) for v in values if isinstance(v, str) and v]


def _check_read_tool(tool_input: dict[str, Any], cwd: str) -> GateResult:
    """ゲート本体と設定は読めるが、機密は読めない。"""
    for path in _paths(tool_input, cwd):
        blocked, message = is_sensitive_path(path, gate_read=True)
        if blocked:
            return with_fix(GateResult.deny(message))
    pattern = tool_input.get("glob") or tool_input.get("pattern")
    if isinstance(pattern, str) and is_targeted_glob(pattern):
        return GateResult.deny(f"SEC-01 機密ファイルを狙う検索パターン（{pattern}） → 対象の拡張子を指定する")
    return GateResult.allow()


def _check_write_tool(tool_name: str, tool_input: dict[str, Any], cwd: str, session: str) -> GateResult:
    """保護対象を調べてから、増えた指摘だけを監査する。deny は ask より優先する。"""
    asked: GateResult | None = None
    for path in _paths(tool_input, cwd):
        found = check_write_protection(path)
        if found.decision == "deny":
            return with_fix(found)
        asked = asked or (None if found.allowed else with_fix(found))
    audited = audit_edit(tool_name, tool_input, cwd, session)
    return audited if audited.decision == "deny" or asked is None else asked


def _evaluate(payload: dict[str, Any]) -> GateResult:
    tool_name = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input")
    cwd = str(payload.get("cwd") or os.getcwd())
    if not isinstance(tool_input, dict):
        return GateResult.deny("解析できない tool_input → 引数を JSON オブジェクトで渡す")
    if tool_name in SHELL_TOOLS:
        return check_shell_command(str(tool_input.get("command", "")), tool_name, cwd)
    if tool_name in READ_TOOLS:
        return _check_read_tool(tool_input, cwd)
    if tool_name in WRITE_TOOLS:
        return _check_write_tool(tool_name, tool_input, cwd, str(payload.get("session_id", "")))
    if tool_name == "WebFetch":
        return check_webfetch(str(tool_input.get("url", "")))
    return check_other_tool(tool_name, tool_input, cwd)


def evaluate_pre_tool(payload: dict[str, Any]) -> GateResult:
    """ツールの種類に応じて判定する。知らないツールも、解釈できない入力も素通りさせない。"""
    try:
        return _evaluate(payload)
    except (ValueError, RecursionError) as exc:
        return GateResult.deny(f"GATE-01 解釈できない入力（{exc or type(exc).__name__}） → 制御文字を除き、短く単純な形に分ける")


def _is_read_only(payload: dict[str, Any]) -> bool:
    """直前の状態を記録しなくてよい操作か。中身の分からないツールは、変更し得るものとして扱う。"""
    tool_name, tool_input = str(payload.get("tool_name", "")), payload.get("tool_input") or {}
    if tool_name in WRITE_TOOLS:
        return False
    if tool_name in READ_TOOLS:
        return True
    commands = [v for k, v in iter_strings(tool_input) if runs_shell(k)]
    if not commands:
        return is_reading_tool(tool_name)
    cwd = str(payload.get("cwd") or os.getcwd())
    return all(protected_decision(c, tool_name, cwd)[1] for c in commands)


def handle(payload: dict[str, Any]) -> GateResult:
    """判定し、実行され得る操作なら直前の状態を記録する。記録の失敗は判定を変えず、未検証として残す。"""
    changed = gate_watch.check(payload)
    if changed:
        return GateResult.deny(changed)
    result = evaluate_pre_tool(payload)
    if result.decision == "deny":
        return result
    try:
        before_tool(payload, _is_read_only(payload), result.decision == "ask")
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[GATE_TRACK_ERROR] 直前の状態を記録できません（変更は未検証になります）: {type(exc).__name__}: {exc}\n")
        try:
            note_failure(payload, f"操作直前の記録に失敗: {type(exc).__name__}")
        except Exception as nested:  # noqa: BLE001
            sys.stderr.write(f"[GATE_TRACK_ERROR] 失敗の印も残せません: {type(nested).__name__}: {nested}\n")
    return result


if __name__ == "__main__":
    sys.exit(run_fail_closed(handle))
