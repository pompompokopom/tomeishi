# tests/reference/gate_lost.py
"""完了の記録が残らなかった操作の後始末。「実行中」のまま残さず、検査するか、未検証と知らせる。

記録の失敗は SQLite のロックでも起きるため、失敗の印は別のファイルに残す。
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

from auto_mode import SESSION_ID_RE, state_dir
from gate_session import SessionStore
from gate_track import FOREIGN, attribute_edit, load_marker, marker_key, sync_repo


def _lost_file(session: str) -> pathlib.Path:
    name = session if SESSION_ID_RE.match(session) else hashlib.sha256(session.encode()).hexdigest()[:20]  # @slice-ok: ファイル名に使える長さ
    return state_dir() / f"lost-{name}.jsonl"


def note_lost(payload: dict[str, Any], text: str) -> None:
    """直後の記録に失敗した操作を書き残す。"""
    path = _lost_file(str(payload.get("session_id", "")))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"marker": marker_key(payload), "text": text}, ensure_ascii=False) + "\n")


def settle_lost(store: SessionStore) -> None:
    """完了の通知がない操作を片付ける。実行が許可された操作なら、その後の変化を AI のものとして検査する。"""
    path = _lost_file(store.session)
    failed: set[str] = set()
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            item = json.loads(line)
            failed.add(str(item["marker"]))
            store.put("note:failure", str(item["text"]))
        path.unlink(missing_ok=True)
    rows = store.db.execute("SELECT key, value FROM meta WHERE session=? AND key LIKE 'open:%' ORDER BY at", (store.session,)).fetchall()
    for key, value in rows:
        marker = load_marker(value)
        refused = marker["asking"] and key not in failed  # 確認で断られた操作は、通知も変更もない
        edited = marker["path"]
        if edited and not refused:
            attribute_edit(store, edited)
        for root in marker["roots"]:
            sync_repo(store, root, FOREIGN if refused else marker["origin"])
        if not refused and key not in failed:
            store.put("note:lost", "完了の通知が来なかった操作があり、その後の変化は AI の変更として検査した")
        store.drop(key)
