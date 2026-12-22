# tests/reference/auto_mode.py
"""`[Auto]` ターン限定の自動承認。UserPromptSubmit / Stop / PreToolUse（gate_common 経由）から使う。

- 人間の入力（UserPromptSubmit）の先頭が `[Auto]` のときだけ、そのセッションのフラグを作る。
- 入力のたび、Stop のたびに、フラグを必ず先に消す（ターン限定）。
- 自動承認できるのは ask 判定のうち ELIGIBLE_REASONS に一致するものだけ。deny は対象外。
- 判定不能・例外・記録失敗は、常に「承認しない（ask のまま）」側へ倒す（Fail-Closed）。

使い方: python -I -X utf8 auto_mode.py prompt   （UserPromptSubmit）
        python -I -X utf8 auto_mode.py stop     （Stop）
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any, Iterator

STATE_ENV = "CLAUDE_AUTO_STATE_DIR"  # テスト用の置き換え。通常は未設定
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
AUTO_PREFIX_RE = re.compile(r"^\s*\[auto\]", re.IGNORECASE)
FLAG_TTL_SEC = 2 * 60 * 60  # 取り残し防止の上限
LOG_DETAIL_MAX = 200
QUOTE_CHARS_RE = re.compile(r"[\"'\\`]")

# 自動承認してよい ask の理由（部分一致）。ここに無いもの（削除・Git破棄・規約ファイル等）は常に人間が承認する
ELIGIBLE_REASONS: tuple[str, ...] = (
    "外部URL取得",
    "ローカル/プライベートIP",
    "外部通信",
    "パッケージの追加",
    "venvへのパッケージ追加",
)
# 対象理由に一致しても自動承認しない操作（CLAUDE.md: push は毎回承認）。判定側の漏れに備え、広めに一致させる
NEVER_AUTO_RE = re.compile(r"\bgit\b[\s\S]{0,4000}?\b(?:push|remote)\b", re.IGNORECASE)


def state_dir() -> Path:
    override = os.environ.get(STATE_ENV)
    return Path(override) if override else Path.home() / ".claude" / "state"


def _flag_path(session_id: Any) -> Path | None:
    if not isinstance(session_id, str) or not SESSION_ID_RE.match(session_id):
        return None
    return state_dir() / f"auto-{session_id}.flag"


def set_flag(session_id: Any) -> bool:
    path = _flag_path(session_id)
    if path is None:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(int(time.time())), encoding="utf-8")
    return True


def clear_flag(session_id: Any) -> None:
    path = _flag_path(session_id)
    if path is not None:
        path.unlink(missing_ok=True)


def is_active(session_id: Any) -> bool:
    path = _flag_path(session_id)
    if path is None or not path.is_file():
        return False
    return 0 <= time.time() - path.stat().st_mtime <= FLAG_TTL_SEC


def _strings(value: Any) -> Iterator[str]:
    """入れ子の中の文字列をすべて返す（まとめて文字列にすると、改行が文字に化けて検査を抜ける）。"""
    if isinstance(value, (dict, list)):
        for item in [*value.keys(), *value.values()] if isinstance(value, dict) else value:
            yield from _strings(item)
    else:
        yield str(value)


def is_eligible(reason: str, tool_input: Any) -> bool:
    """ask の理由が許可リストの語で始まり、かつ push 系でないときだけ True（ファイル名の混入では一致させない）。"""
    if not reason.startswith(ELIGIBLE_REASONS):
        return False
    texts = list(_strings(tool_input))
    return not any(NEVER_AUTO_RE.search(QUOTE_CHARS_RE.sub("", unicodedata.normalize("NFKC", t))) for t in texts)


def log_approval(session_id: str, tool_name: str, reason: str, tool_input: Any) -> None:
    """自動承認の記録（追記のみ）。失敗したら例外を投げ、承認しない側へ倒す。"""
    from gate_log import mask  # gate_log がこのモジュールを読むため、循環を避けてここで読む

    path = state_dir() / "auto-approvals.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "session": session_id,
        "tool": tool_name,
        "reason": mask(reason),
        "detail": mask(json.dumps(tool_input, ensure_ascii=False))[:LOG_DETAIL_MAX],
    }
    with path.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(record, ensure_ascii=False) + "\n")


def approve_if_active(payload: dict[str, Any], reason: str) -> bool:
    """PreToolUse の ask を自動承認してよいか判定し、よければ記録して True を返す。"""
    session_id = payload.get("session_id")
    if not is_active(session_id):
        return False
    tool_input = payload.get("tool_input")
    if not is_eligible(reason, tool_input):
        return False
    log_approval(str(session_id), str(payload.get("tool_name", "")), reason, tool_input)
    return True


def _read_payload() -> dict[str, Any]:
    data = json.loads(sys.stdin.read())
    if not isinstance(data, dict):
        raise ValueError("hook stdin must be a JSON object")
    return data


def _safe_clear(session_id: Any) -> None:
    try:
        clear_flag(session_id)
    except OSError as exc:
        sys.stderr.write(f"[AUTO_MODE_ERROR] フラグを消せませんでした（TTLで失効します）: {exc}\n")


def _start_turn(payload: dict[str, Any], prompt: str) -> list[str]:
    """免除の承認を取り込み、作業開始時点を記録する。失敗しても入力は止めない。"""
    sys.path.append(str(Path(__file__).resolve().parent))  # -I でも同じフォルダのモジュールを読む
    messages: list[str] = []
    try:
        import gate_watch
        from gate_exemptions import approve_from_prompt
        from gate_session import SessionStore
        from gate_track import on_user_prompt

        messages += filter(None, [gate_watch.restart(payload)])
        session = str(payload.get("session_id", ""))
        with SessionStore(session) as store:  # 作業開始時点の記録に失敗しても、承認は取り消さない
            approved = approve_from_prompt(store, prompt)
            store.put("stops", "0")
            store.put("digest", "")
            store.cleanup()
        with SessionStore(session) as store:
            on_user_prompt(payload, store)
        return messages + [f"[Allow] 免除を承認しました: {item}" for item in approved]
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[GATE_TRACK_ERROR] 作業開始時点を記録できません: {type(exc).__name__}: {exc}\n")
        return messages + [f"[検証ゲート] 作業開始時点を記録できず、このターンの検証は不完全になります（{type(exc).__name__}）"]


def on_prompt() -> int:
    """UserPromptSubmit: 毎回フラグを消し、先頭が [Auto] のときだけ作り直す。常に exit 0。"""
    session_id: Any = None
    try:
        payload = _read_payload()
        session_id = payload.get("session_id")
        _safe_clear(session_id)
        prompt = unicodedata.normalize("NFKC", str(payload.get("prompt", "")))
        messages = _start_turn(payload, prompt)
        if AUTO_PREFIX_RE.match(prompt) and set_flag(session_id):
            messages.append("[Auto] このターンのみ、ask判定の一部（外部通信・パッケージ追加）を自動承認します。deny・push・削除は対象外です。")
        if messages:
            sys.stdout.write(json.dumps({"systemMessage": "\n".join(messages)}, ensure_ascii=False) + "\n")
    except Exception as exc:  # noqa: BLE001  承認側へ倒さないため、理由を出して終了する
        sys.stderr.write(f"[AUTO_MODE_ERROR] prompt: {type(exc).__name__}: {exc}\n")
        _safe_clear(session_id)
    return 0


def on_stop() -> int:
    """Stop: ターン終了でフラグを消す。常に exit 0。"""
    session_id: Any = None
    try:
        session_id = _read_payload().get("session_id")
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[AUTO_MODE_ERROR] stop: {type(exc).__name__}: {exc}\n")
    _safe_clear(session_id)
    return 0


def main(argv: list[str]) -> int:
    handlers = {"prompt": on_prompt, "stop": on_stop}
    if len(argv) != 2 or argv[1] not in handlers:
        sys.stderr.write("usage: auto_mode.py prompt|stop\n")
        return 1
    return handlers[argv[1]]()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
