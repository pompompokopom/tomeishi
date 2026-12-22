# tests/reference/shell_paths.py
"""引数が指し得るパスを求め、保護対象・機密に当たるかを調べる。

不明な部分（WILD）を含む値は、保護対象に一致し得るときだけ「可能性あり」とする。
"$X" のように手掛かりが何もない値は対象にしない（普段の操作をすべて確認にしないため）。
"""

from __future__ import annotations

import fnmatch
import glob
import os
import re
from functools import lru_cache

from gate_common import CLAUDE_DIR_RE, SELF_GATE_DENY_RE, canonicalize_path, canonicalize_text, is_sensitive_path, path_variants
from gate_drive import is_reachable
from shell_scope import Arg, native_path
from shell_tokens import WILD, Budget

MAX_GLOB_HITS = 200
MAX_LISTED = 2000
ALIAS_HINT_RE = re.compile(r"(?:claude|git|githoo|settin|manage)~\d", re.IGNORECASE)
WORD_CHAR_RE = re.compile(r"[^\W_]")


def _spellings(value: str) -> list[str]:
    """-ofile、--opt=path、key=path、PowerShell の a,b から、パスになり得る部分を取り出す。"""
    out = [value]
    if "=" in value:
        out.append(value.split("=", 1)[1])
    if value.startswith("-") and len(value) > 2:
        out.append(value[2:])
        out.append(value.split(":", 1)[-1])
    if "," in value:
        out.extend(value.split(","))
    return [v.strip("\"'") for v in out if v and len(v) < 4096 and "\n" not in v]


@lru_cache(maxsize=8192)
def _folder_forms(folder: str) -> tuple[str, ...]:
    return tuple(_safe_variants(folder))


@lru_cache(maxsize=8192)
def _forms(path: str) -> tuple[str, ...]:
    """1つのパスの表記をそろえる。実在しないファイルは、フォルダの分だけを調べて使い回す。"""
    Budget.check()
    folder, name = os.path.split(path)
    plain = name and name not in (".", "..") and re.fullmatch(r"[\w\-][\w.\-]*\w|\w", name, re.ASCII)
    if not plain or is_reachable(path) and os.path.lexists(path):
        return tuple(_safe_variants(path))
    return tuple(f"{base.rstrip('/')}/{name.lower()}" for base in _folder_forms(folder)) or tuple(_safe_variants(path))


def _safe_variants(path: str) -> list[str]:
    try:
        return path_variants(path)
    except ValueError:
        # HEAD~1 や aux のような、パスではない引数もここに来る。保護対象の短縮名に見えるものだけ拒否側へ倒す
        return ["/.claude/hooks/"] if ALIAS_HINT_RE.search(path) else []


@lru_cache(maxsize=8192)
def canonical_paths(value: str, cwds: tuple[str, ...]) -> tuple[str, ...]:
    """値を、取り得るすべての現在地を基準に正規化する。先頭に / を付けて返す。"""
    found: list[str] = []
    for item in dict.fromkeys(_spellings(value)):
        path = native_path(canonicalize_text(item)).replace("[^", "[!")  # Bash の [^x] は、Python の glob では [!x]
        for cwd in cwds:
            joined = os.path.join(cwd, path)
            hits = glob.glob(joined)[:MAX_GLOB_HITS] if re.search(r"[*?\[]", path) and is_reachable(joined) else []  # @slice-ok: 展開数の上限
            for candidate in [joined, *hits]:
                found.extend(_forms(candidate))
    return tuple(dict.fromkeys("/" + p.lstrip("/") for p in found))


def is_protected(arg: Arg, cwds: tuple[str, ...], ancestors: bool = False, claude_dir: bool = False) -> bool:
    """確定した値が保護対象か。"""
    for value in arg.values or ():
        for path in canonical_paths(value, cwds):
            if SELF_GATE_DENY_RE.search(path) or (claude_dir and CLAUDE_DIR_RE.search(path)):
                return True
            if ancestors and _is_ancestor(path, cwds):
                return True
    return False


def _is_ancestor(path: str, cwds: tuple[str, ...]) -> bool:
    """保護対象を含むフォルダ（ホーム、.claude、.git など）か。"""
    if CLAUDE_DIR_RE.search(path) or path.endswith("/.git"):
        return True
    return any(root.startswith(path.rstrip("/") + "/") for root in _gate_roots(cwds))


@lru_cache(maxsize=512)
def _gate_roots(cwds: tuple[str, ...]) -> tuple[str, ...]:
    roots = [os.path.join(os.path.expanduser("~"), ".claude", "hooks")]
    roots += [os.path.join(c, sub) for c in cwds for sub in (".claude", os.path.join(".git", "hooks"))]
    return tuple("/" + canonicalize_path(r).lstrip("/") for r in roots if os.path.isdir(r))


def covers_home_gate(arg: Arg, cwds: tuple[str, ...]) -> bool:
    """ホームか、その上のフォルダか。"""
    home = _slashed(os.path.expanduser("~")) + "/"
    return any(home.startswith(p.rstrip("/") + "/") for v in arg.values or () for p in canonical_paths(v, cwds))


def _slashed(path: str) -> str:
    return "/" + canonicalize_path(path).lstrip("/")


@lru_cache(maxsize=512)
def _gate_samples(cwds: tuple[str, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(保護されたフォルダ, 保護されたファイル)。"""
    bases = [os.path.expanduser("~"), *cwds]
    folders = [f"{b}/{sub}" for b in bases for sub in (".claude", ".claude/hooks", ".claude/state")]
    folders += [f"{c}/{sub}" for c in cwds for sub in (".git/hooks", ".githooks")]
    files = [f"{b}/.claude/settings{suffix}.json" for b in bases for suffix in ("", ".local")]
    return tuple(_slashed(p) for p in folders), tuple(_slashed(p) for p in files)


@lru_cache(maxsize=4096)
def _shape_may_touch(shape: str, cwds: tuple[str, ...]) -> bool:
    text = native_path(canonicalize_text(shape)).replace("\\", "/")
    home = os.path.expanduser("~").replace("\\", "/").lower()
    rooted = text.lower().startswith(home + "/")
    folders, files = _gate_samples(cwds)
    for base in ([""] if text.startswith(WILD) else list(cwds)):
        try:
            full = "/" + canonicalize_path(os.path.join(base, text) if base else text).lstrip("/")
        except ValueError:
            return True
        known = "" if os.path.isabs(text) or not base else _slashed(base)
        segments = full.split("/")
        for end in range(2, len(segments) + 1):
            prefix = "/".join(segments[:end])
            if WILD not in prefix or not (rooted or WORD_CHAR_RE.search(prefix.removeprefix(known).replace(WILD, ""))):
                continue
            pattern = re.compile(".*".join(re.escape(piece) for piece in re.split(f"{WILD}+", prefix)))
            if any(pattern.fullmatch(p) for p in folders) or (end == len(segments) and any(pattern.fullmatch(p) for p in files)):
                return True
    return False


def may_touch_gate(arg: Arg, cwds: tuple[str, ...]) -> bool:
    """不明な部分を含む値が、保護対象に一致し得るか。"""
    return any(_shape_may_touch(piece, cwds) for shape in arg.patterns if len(shape) < 4096 for piece in _spellings(shape) if WILD in piece)


@lru_cache(maxsize=8192)
def secret_target(value: str, cwds: tuple[str, ...]) -> bool:
    """確定した値が、実在する機密ファイルを指すか。"""
    for path in canonical_paths(value, cwds):
        real = path[1:] if re.match(r"^/[a-z]:", path) else path
        if is_reachable(real) and os.path.isfile(real) and is_sensitive_path(real, gate_read=True)[0]:
            return True
    return False


@lru_cache(maxsize=256)
def secrets_in(folder: str) -> tuple[str, ...]:
    """フォルダの直下にある機密ファイルの名前。"""
    if not is_reachable(folder):
        return ()
    try:
        names = sorted(e.name for e in os.scandir(folder) if e.is_file())[:MAX_LISTED]  # @slice-ok: 調べる件数の上限
    except OSError:
        return ()
    return tuple(n for n in names if is_sensitive_path(os.path.join(folder, n), gate_read=True)[0])


def may_be_secret(arg: Arg, cwds: tuple[str, ...]) -> bool:
    """不明な部分を含む値が、実在する機密ファイルに一致し得るか。名前に手掛かりがあるときだけ調べる。"""
    for shape in arg.patterns:
        if len(shape) >= 4096 or "\n" in shape:
            continue
        folder, name = os.path.split(native_path(canonicalize_text(shape)).replace("\\", "/"))
        if WILD in folder or WILD not in name or not (name.startswith(".") or WORD_CHAR_RE.search(name)):
            continue
        pattern = re.sub(f"{WILD}+", "*", re.sub(r"([*?\[])", r"[\1]", name)).lower()
        if any(fnmatch.fnmatchcase(n.lower(), pattern) for cwd in cwds for n in secrets_in(os.path.join(cwd, folder))):
            return True
    return False
