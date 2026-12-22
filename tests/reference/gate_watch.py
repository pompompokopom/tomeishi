# tests/reference/gate_watch.py
"""hook と設定の書き換えを、操作の前後で中身を比べて見つける。

コマンドの文字を読む検査は、書き方を変えれば抜けられる。ここでは「どう書いたか」ではなく「中身が変わったか」を見る。
- block: hook 本体と、hook・拒否一覧・環境変数の設定。変わったら次の操作を止め、人間の次の入力で解除する。
- notify: Git hook と、許可の一覧。正当に変わることがあるため、人間へ知らせるだけにする。
限界: 書き換えられた hook 自身が検査を無効にすると、この仕組みも動かない。本体を管理者だけが書ける場所に置いて補う。
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
from typing import Any

from auto_mode import SESSION_ID_RE, state_dir

HOOK_DIR = pathlib.Path(__file__).resolve().parent
# 変わると検査が弱くなり得る設定。テーマや更新の設定は対象にしない
SETTING_KEYS = ("hooks", "disableAllHooks", "allowManagedHooksOnly", "env", "statusLine", "apiKeyHelper", "enabledPlugins", "extraKnownMarketplaces")
PERMISSION_KEYS = ("deny", "ask", "defaultMode", "disableBypassPermissionsMode")
GIT_CONFIG_RE = re.compile(r"^\s*(?:\[(?:include|filter|alias)[^\]]*\]|(?:hookspath|fsmonitor|sshcommand|worktree)\s*=.*)", re.IGNORECASE | re.MULTILINE)
MANAGED_DIRS = (r"C:\Program Files\ClaudeCode", r"C:\ProgramData\ClaudeCode", "/etc/claude-code", "/Library/Application Support/ClaudeCode")
KEEP_FILES = 200
Marks = dict[str, str]


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: pathlib.Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:  # 読めないことも変化として扱う
        return f"unreadable:{type(exc).__name__}".encode()


def _add_settings(path: pathlib.Path, block: Marks, notify: Marks) -> None:
    raw = _read(path)
    if raw is None:
        return
    try:
        data = json.loads(raw.decode("utf-8-sig"))
        permissions = data.get("permissions") or {}
        strict = {**{k: data.get(k) for k in SETTING_KEYS}, "permissions": {k: permissions.get(k) for k in PERMISSION_KEYS}}
        loose = [permissions.get("allow"), permissions.get("additionalDirectories")]
    except (ValueError, AttributeError):
        block[str(path)] = _digest(raw)
        return
    if any(v not in (None, {}, []) for v in [*strict.values()][:-1]) or any(strict["permissions"].values()):
        block[str(path)] = _digest(json.dumps(strict, sort_keys=True).encode())
    if any(loose):
        notify[f"{path} の許可の一覧"] = _digest(json.dumps(loose, sort_keys=True).encode())


def _add_folder(folder: pathlib.Path, marks: Marks, suffixes: tuple[str, ...]) -> None:
    try:
        files = sorted(p for p in folder.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    except OSError:
        return
    for path in files[:2000]:  # @slice-ok: hook のフォルダとしては十分な上限
        if not suffixes or path.suffix.lower() in suffixes:
            marks[str(path)] = _digest(_read(path) or b"")


def _git_dir(cwd: str) -> pathlib.Path | None:
    here = pathlib.Path(cwd)
    for folder in (here, *here.parents):
        dot_git = folder / ".git"
        if dot_git.is_dir():
            return dot_git
        if dot_git.is_file():
            text = (_read(dot_git) or b"").decode("utf-8", "replace").strip()
            if text.startswith("gitdir:"):
                target = pathlib.Path(text.split(":", 1)[1].strip())
                return target if target.is_absolute() else (folder / target).resolve()
    return None


def scan(cwd: str) -> tuple[Marks, Marks]:
    """(変わったら止めるもの, 知らせるもの) の現在の中身。"""
    block: Marks = {}
    notify: Marks = {}
    home = pathlib.Path(os.path.expanduser("~")) / ".claude"
    for folder in {HOOK_DIR, (home / "hooks").resolve()}:
        _add_folder(folder, block, ())
    git = _git_dir(cwd)
    projects = {pathlib.Path(cwd), *([git.parent] if git else [])}
    for base in {home, *(p / ".claude" for p in projects)}:
        for name in ("settings.json", "settings.local.json"):
            _add_settings(base / name, block, notify)
    for managed in map(pathlib.Path, MANAGED_DIRS):
        _add_settings(managed / "managed-settings.json", block, notify)
        _add_folder(managed / "managed-settings.d", block, (".json",))
    if git:
        marks: Marks = {}
        _add_folder(git / "hooks", marks, ())
        notify.update({k: v for k, v in marks.items() if not k.endswith(".sample")})
        lines = GIT_CONFIG_RE.findall((_read(git / "config") or b"").decode("utf-8", "replace"))
        if lines:
            notify[str(git / "config")] = _digest("\n".join(lines).encode())
    return block, notify


def _store_path(session: str) -> pathlib.Path:
    name = session if SESSION_ID_RE.match(session) else _digest(session.encode())[:20]  # @slice-ok: ファイル名に使える長さ
    return state_dir() / f"watch-{name}.json"


def _load(session: str) -> dict[str, Any] | None:
    raw = _read(_store_path(session))
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        return {"cwd": str(data["cwd"]), "block": dict(data["block"]), "notify": dict(data["notify"]), "found": list(data["found"])}
    except (ValueError, KeyError, TypeError):
        return {"cwd": "", "block": {}, "notify": {}, "found": ["監視の記録（破損）"]}


def _save(session: str, data: dict[str, Any]) -> None:
    path = _store_path(session)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(f".{os.getpid()}.tmp")
    temp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(temp, path)


def _changes(old: Marks, new: Marks) -> list[str]:
    kinds = [("追加", new.keys() - old.keys()), ("削除", old.keys() - new.keys()), ("変更", {k for k in old.keys() & new.keys() if old[k] != new[k]})]
    return [f"{name}（{kind}）" for kind, names in kinds for name in sorted(names)]


def _message(changed: list[str]) -> str:
    shown = "、".join(changed[:5]) + (f" ほか{len(changed) - 5}件" if len(changed) > 5 else "")
    return f"WATCH-01 hook か設定が書き換わりました: {shown}"


def check(payload: dict[str, Any]) -> str:
    """書き換えがあれば、その説明を返す。なければ空文字。最初の呼び出しでは、現在の中身を基準にする。"""
    session = str(payload.get("session_id", ""))
    if not session:  # 番号がなければ、どの入力からの変化かを決められない（Claude Code は必ず番号を付ける）
        return ""
    block, notify = scan(str(payload.get("cwd") or os.getcwd()))
    data = _load(session)
    if data is None or data["cwd"] != str(payload.get("cwd") or ""):
        # 現在地が変わった場合、共通の対象は前の基準のまま比べ、新しく対象に入ったものだけを基準に加える
        old = {} if data is None else data["block"]
        merged = {**block, **{k: v for k, v in old.items() if k in block or pathlib.Path(k).is_relative_to(HOOK_DIR) or pathlib.Path(k).is_relative_to(pathlib.Path.home() / ".claude")}}
        data = {"cwd": str(payload.get("cwd") or ""), "block": merged, "notify": {**notify, **({} if data is None else {k: v for k, v in data["notify"].items() if k in notify})},
                "found": [] if data is None else data["found"]}
        _save(session, data)
    changed = _changes(data["block"], block)
    if changed and changed != data["found"]:
        _save(session, {**data, "found": changed})
    changed = changed or data["found"]  # 元に戻しても、人間が確認するまでは解除しない
    return f"{_message(changed)} → 作業を止め、変わった内容をユーザーに報告する（ユーザーの次の入力で解除）" if changed else ""


def notices(payload: dict[str, Any]) -> list[str]:
    """終了時に人間へ知らせる変化。"""
    data = _load(str(payload.get("session_id", "")))
    if data is None:
        return []
    block, notify = scan(str(payload.get("cwd") or os.getcwd()))
    if data["cwd"] != str(payload.get("cwd") or ""):
        return [_message(data["found"])] if data["found"] else []
    changed = _changes(data["block"], block) or data["found"]
    softer = _changes(data["notify"], notify)
    return ([f"{_message(changed)}。心当たりがなければ、控えから戻してください"] if changed else []) + [f"Git hook か許可の一覧が変わりました: {c}" for c in softer]


def restart(payload: dict[str, Any]) -> str:
    """人間の入力時点の中身を新しい基準にする。前回から変わっていれば、その説明を返す。"""
    session, cwd = str(payload.get("session_id", "")), str(payload.get("cwd") or "")
    data = _load(session)
    block, notify = scan(cwd or os.getcwd())
    changed = [] if data is None else data["found"] or (_changes(data["block"], block) if data["cwd"] == cwd else [])
    _save(session, {"cwd": cwd, "block": block, "notify": notify, "found": []})
    old = sorted(state_dir().glob("watch-*.json"), key=lambda p: p.stat().st_mtime)[:-KEEP_FILES]
    for path in old:
        path.unlink(missing_ok=True)
    return f"{_message(changed)}。この入力で確認済みとして扱います。心当たりがなければ、控えから戻してください" if changed else ""
