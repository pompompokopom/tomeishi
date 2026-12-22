# tests/reference/track_edits.py
"""PostToolUse / PostToolUseFailure: 操作の直後の状態を記録し、AI による変更だけを積み上げる。

hook や設定が操作中に書き換わっていれば、その場で知らせる。
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

sys.path.append(str(pathlib.Path(__file__).resolve().parent))  # -I でも同じフォルダのモジュールを読む
import gate_watch  # noqa: E402
from gate_lost import note_lost  # noqa: E402
from gate_track import after_tool  # noqa: E402


def _record(payload: dict[str, Any]) -> int:
    """変更を記録する。失敗したら、完了前検証で「未検証」と表示されるように印を残す。"""
    try:
        after_tool(payload)
        return 0
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[track_edits] 変更の記録に失敗しました（未検証になります）: {type(exc).__name__}: {exc}\n")
        note_lost(payload, f"操作直後の記録に失敗したため、変更の一部は未検証（{type(exc).__name__}）")
        return 2


def main() -> int:
    """記録と書き換えの検知を行う。"""
    payload = json.loads(sys.stdin.read() or "{}")
    if not isinstance(payload, dict):
        raise ValueError("入力が JSON オブジェクトではありません")
    changed = gate_watch.check(payload)
    if changed:
        sys.stderr.write(changed + "\n")
    return max(_record(payload), 2 if changed else 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[track_edits] 変更の記録に失敗しました: {type(exc).__name__}: {exc}\n")
        sys.exit(2)
