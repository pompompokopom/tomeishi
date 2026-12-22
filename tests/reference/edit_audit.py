# tests/reference/edit_audit.py
"""編集系ツールの実行前監査。編集をメモリ上で適用し、編集前にはなかった指摘だけを返す。"""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

from ast_quality_guard import PY_EXTS, audit_code_content, cell_findings, code_ext, collect_findings, describe
from audit_types import RULES, Finding, new_findings
from gate_common import GateResult
from gate_exemptions import apply_exemptions
from gate_git import path_key
from gate_session import MAX_BLOB, SessionStore
from py_audit import audit_python, text_findings

EXEMPT_HINT_RE = re.compile(r"gate:\s*allow")


def _read_before(path: pathlib.Path) -> str | None:
    """編集前の内容。新規なら空文字、大きすぎる・読めない場合は None。"""
    if not path.exists():
        return ""
    try:
        if path.stat().st_size > MAX_BLOB:
            return None
        return path.read_text(encoding="utf-8-sig", errors="replace").replace("\r\n", "\n")
    except OSError:
        return None


def _apply(before: str, edits: list[dict[str, Any]]) -> str | None:
    """置換を順に適用する。対象が見つからなければ None。"""
    text = before
    for edit in edits:
        old, new = (str(edit.get(k, "")).replace("\r\n", "\n") for k in ("old_string", "new_string"))
        if old == "":
            text = new if text == "" else text + new
        elif old in text:
            text = text.replace(old, new) if edit.get("replace_all") else text.replace(old, new, 1)
        else:
            return None
    return text


def _compare(path: str, before: str, after: str, is_write: bool, pieces: list[str]) -> tuple[list[Finding], list[Finding]]:
    """(増えた指摘, 編集後のすべての指摘) を返す。"""
    old, new = collect_findings(path, before), collect_findings(path, after)
    broken = any(f.rule == "PY-SYNTAX-01" for f in new)
    if broken and not is_write and code_ext(path, after) in PY_EXTS:
        # 複数回に分けた編集の途中では構文が崩れる。文字列検索どうしで比べ、構文は完了前に確認する。
        # 書き足した断片だけは、構文として読めれば構文木でも調べる
        known = {f.fingerprint.split("|", 1)[-1] for f in old}
        extra = [f for p in pieces for f in audit_python(p, whole_file=False) if f.fingerprint.split("|", 1)[-1] not in known and f.rule != "PY-EXC-01"]
        old = [f for f in old if not f.rule.startswith("PY-")] + text_findings(before)
        new = [f for f in new if f.rule != "PY-SYNTAX-01"]
        return new_findings(old, new) + extra, new + extra
    return new_findings(old, new), new


def _result(path: str, content: str, findings: list[Finding], everything: list[Finding], session: str) -> GateResult:
    pending: dict[Finding, str] = {}
    if findings and EXEMPT_HINT_RE.search(content):
        with SessionStore(session) as store:
            findings, pending = apply_exemptions(store, path, content, findings, everything)
    if not findings:
        return GateResult.allow()
    lines = [describe(path, f) for f in dict.fromkeys(findings)]
    if pending:
        numbers = " ".join(dict.fromkeys(pending.values()))
        lines.append(f"免除を申請しました。ユーザーが入力欄の先頭に [Allow {numbers}] と書いて承認した後、同じ編集をもう一度行う")
    text = "\n".join(lines)
    return GateResult.deny(text) if any(RULES[f.rule].decision == "deny" for f in findings) else GateResult.ask(text)


def _old_cell(path: pathlib.Path, cell_id: object) -> str:
    """編集前のセルの内容。見つからなければ空文字（新しいセル扱い）。"""
    before = _read_before(path)
    try:
        cells = json.loads(before).get("cells", []) if before else []
    except (ValueError, AttributeError):
        return ""
    for cell in cells if isinstance(cells, list) else []:
        if isinstance(cell, dict) and cell_id and cell.get("id") == cell_id:
            source = cell.get("source", "")
            return "".join(map(str, source)) if isinstance(source, list) else str(source)
    return ""


def _audit_cell(path: str, tool_input: dict[str, Any], session: str) -> GateResult:
    if tool_input.get("edit_mode") == "delete":
        return GateResult.allow()
    source, markdown = str(tool_input.get("new_source", "")), tool_input.get("cell_type") == "markdown"
    everything = cell_findings(source, markdown)
    old = [] if tool_input.get("edit_mode") == "insert" else cell_findings(_old_cell(pathlib.Path(path), tool_input.get("cell_id")), markdown)
    return _result(path, source, new_findings(old, everything), everything, session)


def audit_edit(tool: str, tool_input: dict[str, Any], cwd: str, session: str) -> GateResult:
    """Edit / Write / MultiEdit / NotebookEdit を監査する。"""
    raw = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    if not raw:
        return GateResult.allow()
    path = path_key(raw, cwd)  # 完了前検証と同じ表記にして、免除の番号をそろえる
    if tool == "NotebookEdit":
        return _audit_cell(path, tool_input, session)
    before = _read_before(pathlib.Path(path))
    edits = [e for e in (tool_input.get("edits") if tool == "MultiEdit" else [tool_input]) or [] if isinstance(e, dict)]
    pieces = [str(e.get("new_string", "")) for e in edits]
    if tool == "Write":
        after: str | None = str(tool_input.get("content", "")).replace("\r\n", "\n")
        before = "" if before is None else before
    else:
        after = _apply(before, edits) if before is not None else None
    if before is None or after is None:
        return audit_code_content(path, "\n".join(pieces), is_full_file=False)
    added, everything = _compare(path, before, after, tool == "Write", pieces)
    return _result(path, after, added, everything, session)
