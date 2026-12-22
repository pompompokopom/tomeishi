# tests/reference/gate_log.py
"""ゲートの判定ログ（deny / ask / error）。誤検知を数字で見て規則を直すための記録。

- 追記のみ。1MBを超えたら `.log.old` へ退避する（世代は1つ）。
- 記録するのは tool 名・理由・操作の要約だけ。Write の本文など、中身は記録しない。
- 認証情報らしき値はマスクする。マスクは完全ではないため、コマンドに秘密を直書きしない前提は変わらない。
- 記録に失敗しても判定は変えない（呼び出し側 gate_common が stderr に理由を出す）。
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from auto_mode import state_dir

LOG_NAME = "gate-events.log"
MAX_BYTES = 1_000_000
DETAIL_MAX = 200
REASON_MAX = 200
DETAIL_KEYS = ("command", "file_path", "notebook_path", "path", "url", "pattern", "glob")
SECRET_RE = re.compile(
    r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization)\s*[=:]\s*(?:bearer\s+)?|bearer\s+)\S+"
)
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{32,}")
USER_PASS_RE = re.compile(r"(?i)((?:^|\s)(?:-u|--user|--proxy-user)[\s=]*[\"']?[^\s:\"']{1,200}:)[^\s\"']+|(://[^\s/:@]{1,200}:)[^\s/@]+(?=@)")


def mask(text: str) -> str:
    """認証情報らしき値（キー=値の値、Bearer、名前:値、32文字以上の英数字列）を *** に置き換える。"""
    named = USER_PASS_RE.sub(lambda m: (m.group(1) or m.group(2)) + "***", SECRET_RE.sub(r"\1***", text))
    return LONG_TOKEN_RE.sub("***", named)


def summarize(tool_input: Any) -> str:
    """tool_input から、判定の確認に必要な文字列項目だけを取り出して要約する。"""
    if not isinstance(tool_input, dict):
        return "(tool_input が辞書ではありません)"
    parts = [f"{key}={tool_input[key]}" for key in DETAIL_KEYS if isinstance(tool_input.get(key), str)]
    return mask(" ".join(parts).replace("\r", " ").replace("\n", " "))[:DETAIL_MAX]


def _rotate(path: Path) -> None:
    if path.exists() and path.stat().st_size > MAX_BYTES:
        path.replace(path.with_suffix(".log.old"))


def log_event(payload: dict[str, Any] | None, decision: str, reason: str) -> None:
    """判定を1行のJSONとして追記する。失敗時は例外を投げる。"""
    path = state_dir() / LOG_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    _rotate(path)
    data = payload or {}
    record = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "session": data.get("session_id"),
        "decision": decision,
        "tool": data.get("tool_name"),
        "reason": mask(reason)[:REASON_MAX],
        "detail": summarize(data.get("tool_input")),
    }
    with path.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(record, ensure_ascii=False) + "\n")
