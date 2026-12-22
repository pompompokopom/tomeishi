# tests/reference/verify_gate.py
"""Stop: 今回 AI が変更した分だけを検証する。

- 以前からの未コミットファイルや、人間・別セッションの変更では差し戻さない（件数だけ知らせる）。
- 道具の未導入や時間切れは「未検証」として知らせ、合格とは表示しない。
- 同じ指摘が2回続くか、差し戻しが上限に達したら、AI では直せないと判断して人間へ知らせる。
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
from typing import Any

sys.path.append(str(pathlib.Path(__file__).resolve().parent))  # -I でも同じフォルダのモジュールを読む
import gate_watch  # noqa: E402
from gate_git import GitError, repo_root  # noqa: E402
from gate_session import SessionStore  # noqa: E402
from gate_lost import settle_lost  # noqa: E402
from gate_track import FOREIGN, sync_repo  # noqa: E402
from stop_audit import audit_touched  # noqa: E402
from verify_checks import check_files  # noqa: E402

MAX_BLOCKS = 3
MAX_SHOWN = 20


def _collect(store: SessionStore, cwd: str) -> tuple[list[str], list[str], list[str], str]:
    """(AI が変更したファイル, 差し戻す指摘, 人間への通知, リポジトリのルート) を集める。"""
    notes: list[str] = []
    root = None
    try:
        root = repo_root(cwd)
        settle_lost(store)
        if root is not None:
            sync_repo(store, root, FOREIGN)  # 最後の操作の後に変わった分は AI の変更に含めない
    except GitError as exc:  # 記録済みの変更の検証は続け、確認できなかったことを知らせる
        notes.append(f"Git の状態を読めず、最後の操作の後の変化は未検証（{exc}）")
    touched = store.touched()
    files = [p for p, _ in touched if os.path.isfile(p)]
    errors = audit_touched(store, files)
    notes += [f"{pathlib.PurePath(p).name}: 内容を確認できず、差分は未検査" for p, checked in touched if not checked]
    others = [p for p in store.foreign() if p not in {t for t, _ in touched}]
    if others:
        names = "、".join(pathlib.PurePath(p).name for p in others[:3])  # @slice-ok: 通知では代表の3件だけ示す
        notes.append(f"AI の操作以外で変わったファイル {len(others)}件（{names} など）は対象外")
    # 差し戻し中は消さず、終了するときに reset_turn でまとめて消す
    notes += [r[0] for r in store.db.execute("SELECT value FROM meta WHERE session=? AND key LIKE 'note:%' ORDER BY key", (store.session,))]
    if files and store.get("seen") is None:
        notes.append("作業開始時点の記録がないため、変更の一部を確認できていない可能性がある")
    return files, errors, notes, root or cwd


def _notify(title: str, lines: list[str]) -> str:
    shown = lines[:MAX_SHOWN]
    if len(lines) > MAX_SHOWN:
        shown.append(f"ほか {len(lines) - MAX_SHOWN}件")
    return json.dumps({"systemMessage": f"[検証ゲート] {title}\n" + "\n".join(f"- {s}" for s in shown)}, ensure_ascii=False)


def _conclude(store: SessionStore, errors: list[str], notes: list[str]) -> tuple[int, str]:
    """差し戻しの回数を数え、終了コードと出力を決める。"""
    digest = hashlib.sha256("\n".join(sorted(errors)).encode("utf-8", "replace")).hexdigest() if errors else ""
    count = int(store.get("stops") or 0) + 1 if errors else 0
    repeated = bool(errors) and store.get("digest") == digest
    give_up = bool(errors) and (repeated or count > MAX_BLOCKS)
    store.put("stops", "0" if give_up else str(count))
    store.put("digest", "" if give_up else digest)
    if errors and not give_up:
        text = "\n".join(errors[:MAX_SHOWN])
        rest = f"\nほか {len(errors) - MAX_SHOWN}件" if len(errors) > MAX_SHOWN else ""
        return 2, f"【完了前検証: 差し戻し {count}/{MAX_BLOCKS}】今回の変更で増えた次の問題を直してください。\n{text}{rest}\n"
    store.reset_turn()
    if give_up:
        reason = "同じ指摘が続いたため" if repeated else f"差し戻しが{MAX_BLOCKS}回を超えたため"
        return 0, _notify(f"不合格のまま終了（{reason}、人間の確認が必要）", errors + notes)
    return 0, _notify("未検証・対象外の項目があります", notes) if notes else ""


def evaluate_stop(payload: dict[str, Any]) -> tuple[int, str]:
    """(終了コード, 出力) を返す。2 は差し戻し、0 は終了を許可。"""
    session = str(payload.get("session_id", ""))
    changed = gate_watch.notices(payload)
    with SessionStore(session) as store:
        if not store.has_records():
            return 0, _notify("未検証", [*changed, "このセッションの作業記録がないため、変更を確認していない"])
        files, errors, notes, root = _collect(store, str(payload.get("cwd") or os.getcwd()))
        notes = changed + notes
    if files:  # テストの実行には時間がかかるため、記録を閉じてから行う（ほかのセッションを待たせない）
        report = check_files(files, root)
        errors += report.errors
        notes += report.unverified
    with SessionStore(session) as store:
        return _conclude(store, errors, notes)


def main() -> int:
    """入力を1度だけ解析し、判定を出力する。"""
    raw = sys.stdin.read()
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("入力が JSON オブジェクトではありません")
    try:
        code, message = evaluate_stop(payload)
    except Exception as exc:  # noqa: BLE001
        text = f"検証ゲートの異常 {type(exc).__name__}: {exc}"
        if payload.get("stop_hook_active"):  # 止め続けず、未検証として人間へ知らせる
            sys.stdout.write(_notify("未検証", [text]) + "\n")
            return 0
        sys.stderr.write(f"【{text}】変更は未検証です。\n")
        return 2
    (sys.stderr if code == 2 else sys.stdout).write(message + "\n" if message else "")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"【検証ゲートの異常】{type(exc).__name__}: {exc}\n")
        sys.exit(2)
