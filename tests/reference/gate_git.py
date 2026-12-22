# tests/reference/gate_git.py
"""Git の状態を読む小さな関数群。書き込みはしない。"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
from dataclasses import dataclass, field

GIT_TIMEOUT_SEC = 12
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MAX_REFLOG = 200


class GitError(Exception):
    """git の実行に失敗した。"""


@dataclass
class Changes:
    """リポジトリの変化。files は {照合用のパス: 相対パス}、deleted は消えたファイル、nested は入れ子のリポジトリ。"""

    files: dict[str, str] = field(default_factory=dict)
    deleted: set[str] = field(default_factory=set)
    nested: list[str] = field(default_factory=list)
    moved: bool = False  # 取り込みや切り替えなど、コミット以外で履歴が動いたか


def run_git(args: list[str], cwd: str) -> tuple[int, str]:
    """git を実行して (終了コード, 標準出力) を返す。ロックは取らない。"""
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "-c", "core.fsmonitor=false", *args], cwd=cwd, shell=False, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=GIT_TIMEOUT_SEC, env=env, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"git {args[0]}: {type(exc).__name__}") from exc
    return proc.returncode, proc.stdout


def path_key(path: str, cwd: str = "") -> str:
    """同じファイルを同じ文字列で表す（~ とリンクと大文字小文字をそろえる）。"""
    return os.path.normcase(os.path.realpath(os.path.join(cwd, os.path.expandvars(os.path.expanduser(path)))))


def repo_root(cwd: str) -> str | None:
    """リポジトリのルート。Git 管理外なら None。"""
    if shutil.which("git") is None or not os.path.isdir(cwd):
        return None
    code, out = run_git(["rev-parse", "--show-toplevel"], cwd)
    return out.strip() if code == 0 and out.strip() else None


def working_changes(root: str) -> Changes:
    """未コミットの変化。"""
    code, out = run_git(["status", "--porcelain=v1", "-z", "-uall", "--no-renames"], root)
    if code != 0:
        raise GitError("git status")
    found = Changes()
    for entry in out.split("\0"):
        state, rel = entry[:2], entry[3:]  # 先頭3文字は状態2文字と空白
        full = os.path.join(root, rel)
        if not rel:
            continue
        if os.path.isfile(full):
            found.files[path_key(rel, root)] = rel
        elif "D" in state:
            found.deleted.add(rel)
        elif rel.endswith("/") and os.path.exists(os.path.join(full, ".git")):
            found.nested.append(os.path.normpath(full))
    return found


def head_commit(root: str) -> str:
    """現在のコミット。まだ1つもなければ空文字。"""
    code, out = run_git(["rev-parse", "--verify", "-q", "HEAD"], root)
    return out.strip() if code == 0 else ""


def file_at(root: str, commit: str, rel: str) -> str:
    """指定したコミットでの内容。存在しなければ空文字（新規ファイル扱い）。"""
    if not commit:
        return ""
    code, out = run_git(["show", f"{commit}:{rel}"], root)
    return out.removeprefix("\ufeff") if code == 0 else ""


def reflog_size(root: str) -> int:
    """HEAD の移動の記録の件数。コミットして元のブランチへ戻った場合も増える。"""
    git = pathlib.Path(root, ".git")
    try:
        if git.is_file():
            git = pathlib.Path(root, git.read_text(encoding="utf-8").partition("gitdir:")[2].strip())
        return (git / "logs" / "HEAD").read_bytes().count(b"\n")
    except OSError:
        return 0


def committed_changes(root: str, old: str, count: int) -> Changes:
    """最近の count 件の移動のうち、この場所で作られたコミットの変化。取り込みや切り替えで動いた分は含めず、moved にする。"""
    if count <= 0:
        return Changes(moved=True)
    code, out = run_git(["reflog", f"-{min(count, MAX_REFLOG)}", "--format=%H%x09%gs"], root)
    found = Changes(moved=code != 0 or count > MAX_REFLOG)
    for line in out.splitlines():
        commit, _, subject = line.partition("\t")
        if re.match(r"commit(?: \((?:initial|amend)\))?:", subject):
            _add_commit(root, commit, found)
        elif not re.match(r"(?:checkout: moving from \S+ to |branch: )", subject) or not _is_own(root, commit, old, out):
            found.moved = True
    return found


def _is_own(root: str, commit: str, old: str, reflog: str) -> bool:
    """切り替え先が、作業開始時点か、今回作ったコミットか（ブランチを作っただけの場合）。"""
    return commit == old or any(line.startswith(f"{commit}\tcommit") for line in reflog.splitlines())


def _add_commit(root: str, commit: str, found: Changes) -> None:
    code, out = run_git(["diff-tree", "--root", "-r", "--no-commit-id", "--name-status", "--no-renames", "-z", commit], root)
    if code != 0:
        found.moved = True
        return
    items = out.split("\0")
    for state, rel in zip(items[::2], items[1::2]):
        if state == "D" and not os.path.exists(os.path.join(root, rel)):
            found.deleted.add(rel)
        elif os.path.isfile(os.path.join(root, rel)):
            found.files[path_key(rel, root)] = rel
        elif state != "D":
            found.moved = True  # 別のブランチだけにあり、いまのフォルダでは内容を調べられない


def project_files(root: str) -> list[str]:
    """管理対象と、無視されていない未登録のファイル（相対パス）。"""
    code, out = run_git(["ls-files", "-co", "--exclude-standard", "-z"], root)
    return [p for p in out.split("\0") if p] if code == 0 else []
