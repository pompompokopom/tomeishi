# tests/reference/gate_track.py
"""AI の操作の直前と直後の状態を記録し、変更を AI の分とそれ以外に分ける。"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from typing import Any

from ast_quality_guard import CODE_EXTS
from gate_git import Changes, committed_changes, file_at, head_commit, path_key, reflog_size, repo_root, working_changes
from gate_session import SessionStore, read_code, signature
from shell_scope import Command
from shell_tokens import BASH, POWERSHELL, ShellSyntaxError
from shell_verbs import git_global_end, git_subcommand, is_read_only
from shell_walk import CD_VERBS, walk_command

WRITE_TOOLS: frozenset[str] = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
BASELINE, FOREIGN, AI = "baseline", "foreign", "ai"
RESTORED = "restored"  # stash pop や checkout のように、既にある内容を持ってくるだけの操作
RESTORE_COMMANDS: frozenset[str] = frozenset({"stash", "checkout", "switch", "merge", "pull", "cherry-pick", "revert", "rebase", "restore", "reset", "fetch", "am"})
MAX_FILES = 300
MAX_ROOTS = 6
SAME_CONTENT = 0.6
TEST_NAME_RE = re.compile(r"(?:^|/)(?:test_[^/]*|[^/]*_test\.(?:py|go)|[^/]*\.(?:test|spec)\.[^/]*)$", re.IGNORECASE)
NOTE_HISTORY = "コミットの切り替え・取り込みで変わったファイルは未検査"
NOTE_NO_GIT = "Git 管理外のため、シェルや MCP 経由の変更は未検査"


def _known_before(store: SessionStore, path: str, root: str, commit: str, rel: str) -> str | None:
    """編集前の内容。空文字は「存在しなかった」、None は「確認できない」。"""
    known = store.known(path)
    if known is None:
        return file_at(root, commit, rel) if rel else ""
    sig, body = known
    return "" if sig == "" else body


def _renamed_from(store: SessionStore, path: str, root: str, commit: str, gone: set[str]) -> str:
    """同じ操作で消えたファイルのうち、内容が最も近いもの。改名を新規ファイルと誤らないために使う。"""
    after = read_code(path)
    if not after or not gone:
        return ""
    best, score = "", SAME_CONTENT
    for rel in sorted(gone, key=lambda r: os.path.basename(r) != os.path.basename(path))[:20]:  # @slice-ok: 照合する候補数の上限
        known = store.known(path_key(rel, root))
        body = known[1] if known and known[1] else file_at(root, commit, rel)
        matcher = difflib.SequenceMatcher(None, body.splitlines(), after.splitlines(), autojunk=False)
        # 改名してから中身を増やした場合も、元の内容の大部分が残っていれば改名とみなす
        kept = sum(b.size for b in matcher.get_matching_blocks()) / max(1, len(body.splitlines())) if matcher.real_quick_ratio() > 0.1 else 0.0
        if body and kept > score:
            best, score = body, kept
    return best


def _record(store: SessionStore, path: str, origin: str, before: str | None) -> None:
    if origin == AI:
        store.attribute(path, before)
        return
    if origin in (FOREIGN, RESTORED):
        store.mark_foreign(path)
    store.remember(path)


def _since_last(store: SessionStore, key: str, names: set[str]) -> set[str]:
    """前回の確認にはなかった名前。"""
    fresh = names - set(json.loads(store.get(key) or "[]"))
    store.put(key, json.dumps(sorted(names)[:2000]))  # @slice-ok: 記録の上限
    return fresh


def _gone_files(store: SessionStore, root: str, deleted: set[str], known: dict[str, str], origin: str) -> set[str]:
    """前回の確認より後に消えたファイル（Git に未登録のものを含む）。テストの削除は人間へ知らせる。"""
    gone = _since_last(store, f"deleted:{root}", deleted)
    tests = sorted(r for r in gone if TEST_NAME_RE.search(r))
    if origin == AI and tests:
        store.put("note:deleted", f"テストファイルの削除 {len(tests)}件（{'、'.join(tests[:3])} など）を確認してください")  # @slice-ok: 代表の3件
    base = path_key(root)
    missing = {os.path.relpath(p, base) for p, sig in known.items() if sig and p.startswith(base + os.sep) and not os.path.exists(p)}
    return gone | _since_last(store, f"missing:{root}", missing)


def _committed(store: SessionStore, root: str, origin: str, heads: tuple[str, str], first: bool) -> Changes:
    """前回の確認より後に作られたコミットの変化。元のブランチへ戻っていても、移動の記録から見つける。"""
    old, new = heads
    size, before = reflog_size(root), int(store.get(f"reflog:{root}") or 0)
    store.put(f"reflog:{root}", str(size))
    if first or old == new and size == before:
        return Changes()
    if origin != AI:
        return Changes(moved=origin == RESTORED and old != new)
    return committed_changes(root, old, size - before)


def _sync_nested(store: SessionStore, root: str, inners: list[str], origin: str, first: bool) -> None:
    """入れ子のリポジトリ。操作中に新しくできたものは、中身もすべてその操作の変更として扱う。"""
    fresh = _since_last(store, f"nested:{root}", set(inners))
    for inner in inners:
        target = repo_root(inner) or inner
        created = not first and inner in fresh
        unknown = store.get(f"head:{target}") is None and not created
        sync_repo(store, target, BASELINE if unknown else origin, False, created)


def sync_repo(store: SessionStore, root: str, origin: str, nested: bool = True, created: bool = False) -> None:
    """リポジトリ全体の変化を調べ、前回の確認時から変わったファイルを origin の変更として記録する。"""
    first = store.get(f"head:{root}") is None and not created
    old_head, new_head = store.get(f"head:{root}") or "", head_commit(root)
    now, known = working_changes(root), store.known_signatures()
    files, prefix = dict(now.files), path_key(root) + os.sep
    for path in known:
        if path.startswith(prefix):
            files.setdefault(path, "")
    made = _committed(store, root, origin, (old_head, new_head), first)
    for path, rel in made.files.items():
        files[path] = files.get(path) or rel
    gone = _gone_files(store, root, now.deleted | made.deleted, known, origin)
    changed = [(p, r) for p, r in files.items() if signature(p) not in ("", known.get(p))]
    changed.sort(key=lambda item: os.path.splitext(item[0])[1].lower() not in CODE_EXTS)  # 上限に達しても、コードは先に調べる
    if origin == AI and len(changed) > MAX_FILES:
        store.put("note:many", f"一度に {len(changed)}件のファイルが変わったため、{MAX_FILES}件を超えた分は未検査")
    for number, (path, rel) in enumerate(changed):
        actual = BASELINE if first else FOREIGN if origin == AI and number >= MAX_FILES else origin
        before = None
        if actual == AI:
            before = _known_before(store, path, root, old_head, rel)
            before = _renamed_from(store, path, root, old_head, gone) if before == "" else before
        _record(store, path, actual, before)
    if made.moved or changed and origin == RESTORED and not first:
        store.put("note:history", NOTE_HISTORY)
    store.put(f"head:{root}", new_head)
    if nested:
        _sync_nested(store, root, now.nested[:MAX_ROOTS], origin, first)


def _edited_path(payload: dict[str, Any]) -> str | None:
    tool_input = payload.get("tool_input") or {}
    raw = tool_input.get("file_path") or tool_input.get("notebook_path")
    return path_key(raw, str(payload.get("cwd") or "")) if isinstance(raw, str) and raw else None


def marker_key(payload: dict[str, Any]) -> str:
    """操作の記録の名前。番号のない操作は、入力の内容で区別する。"""
    given = payload.get("tool_use_id") or hashlib.sha256(json.dumps(payload.get("tool_input"), sort_keys=True).encode()).hexdigest()
    return f"open:{given}"


def _only_restores(cmd: Command) -> bool:
    """既にある内容を持ってくるだけの git か。別名などを定義できる -c 付きは除く。"""
    texts = [v for a in cmd.args for v in (a.values or (a.text,))]
    plain = not any(t.startswith(("-c", "--config")) for t in texts[:git_global_end(texts)])
    return cmd.verb == "git" and plain and git_subcommand(texts) in RESTORE_COMMANDS


def _command_scope(payload: dict[str, Any]) -> tuple[list[str], bool]:
    """(コマンドが作業し得るフォルダ, 既にある内容を持ってくるだけの操作か)。"""
    cwd = str(payload.get("cwd") or "")
    command = (payload.get("tool_input") or {}).get("command")
    if not isinstance(command, str):
        return [cwd], False
    try:
        commands = walk_command(command, POWERSHELL if payload.get("tool_name") == "PowerShell" else BASH, cwd)
    except (ShellSyntaxError, RecursionError):
        return [cwd], False
    folders = [cwd, *(c for cmd in commands for c in cmd.cwds)]
    acting = [c for c in commands if c.verb not in CD_VERBS and not is_read_only(c)]
    return list(dict.fromkeys(folders)), bool(acting) and all(_only_restores(c) for c in acting)


def _repo_mark(folder: str) -> str:
    """git を起動せずに求めた、リポジトリの場所。同じ場所を何度も調べないために使う。"""
    here = os.path.abspath(folder)
    while not os.path.exists(os.path.join(here, ".git")):
        parent = os.path.dirname(here)
        if parent == here:
            return ""
        here = parent
    return here


def _roots(folders: list[str]) -> tuple[list[str], bool]:
    """(操作が関わるリポジトリ, すべて調べたか)。"""
    marks = {_repo_mark(f): f for f in folders if os.path.isdir(f)}
    marks.pop("", None)
    chosen = list(marks.values())[:MAX_ROOTS]
    return list(dict.fromkeys(r for r in map(repo_root, chosen) if r)), len(marks) <= MAX_ROOTS


def before_tool(payload: dict[str, Any], read_only: bool, asking: bool = False) -> None:
    """PreToolUse で許可・確認になった操作の直前に呼ぶ。"""
    tool = str(payload.get("tool_name", ""))
    path = _edited_path(payload) if tool in WRITE_TOOLS else None
    if path is None and (read_only or tool in WRITE_TOOLS):
        return
    key = marker_key(payload)
    if path is not None:
        with SessionStore(str(payload.get("session_id", ""))) as store:
            known = store.known(path)
            if known is None or known[0] != signature(path):
                _record(store, path, BASELINE if known is None else FOREIGN, None)
            prev = load_marker(store.get(key)) if not payload.get("tool_use_id") else {"count": 0}
            store.put(key, json.dumps({"roots": [], "origin": AI, "asking": asking, "path": path, "count": prev["count"] + 1}))
        return
    folders, restoring = _command_scope(payload)
    roots, complete = _roots(folders)
    with SessionStore(str(payload.get("session_id", ""))) as store:
        busy = [m for m in map(load_marker,store.running()) if m["roots"] and not m["asking"]]
        for root in roots:
            if not any(root in m["roots"] for m in busy):  # 実行中の操作があれば、変化を人間のものと決めつけない
                sync_repo(store, root, FOREIGN)
        if not roots:
            store.put("note:nogit", NOTE_NO_GIT)
        if not complete:
            store.put("note:roots", f"1つのコマンドで {MAX_ROOTS}件を超えるリポジトリを操作したため、超えた分は未検査")
        prev = load_marker(store.get(key)) if not payload.get("tool_use_id") else {"count": 0}
        store.put(key, json.dumps({"roots": roots, "origin": RESTORED if restoring else AI, "asking": asking, "count": prev["count"] + 1}))


def load_marker(text: str | None) -> dict[str, Any]:
    """操作の記録を読む。"""
    data = json.loads(text) if text else {}
    return {
        "roots": data.get("roots", []),
        "origin": data.get("origin", AI),
        "asking": bool(data.get("asking")),
        "path": data.get("path"),
        "count": int(data.get("count", 1 if data else 0)),
    }


def attribute_edit(store: SessionStore, path: str) -> None:
    """編集ツールで変わった1ファイルを、AI の変更として記録する。"""
    known = store.known(path)
    if known is None or known[0] != signature(path):
        store.attribute(path, None if known is None else _known_before(store, path, "", "", ""))


def note_failure(payload: dict[str, Any], text: str) -> None:
    """記録できなかったことを残し、完了前検証で「未検証」と表示させる。"""
    with SessionStore(str(payload.get("session_id", ""))) as store:
        store.put("note:failure", text)


def after_tool(payload: dict[str, Any]) -> None:
    """PostToolUse / PostToolUseFailure で呼ぶ。直前の記録がある操作だけを AI の変更として扱う。"""
    key = marker_key(payload)
    with SessionStore(str(payload.get("session_id", ""))) as store:
        raw = store.get(key)
        marker = load_marker(raw)
        path = _edited_path(payload) if str(payload.get("tool_name", "")) in WRITE_TOOLS else None
        if path is not None:
            attribute_edit(store, path)
        for root in marker["roots"]:
            sync_repo(store, root, marker["origin"])
        if raw and marker["count"] > 1:
            data = json.loads(raw)
            data["count"] = marker["count"] - 1
            store.put(key, json.dumps(data))
        else:
            store.drop(key)


def on_user_prompt(payload: dict[str, Any], store: SessionStore) -> None:
    """人間の入力時点の状態を基準にする。実行中の操作があれば、そこまでの変化は AI のものとして数える。"""
    root = repo_root(str(payload.get("cwd") or ""))
    running = [m for m in map(load_marker,store.running()) if m["roots"]]
    for marker in running:
        for busy in marker["roots"]:
            sync_repo(store, busy, FOREIGN if marker["asking"] else marker["origin"])
    if root is not None and not any(root in m["roots"] for m in running):
        sync_repo(store, root, BASELINE)
    store.put("seen", "1")
