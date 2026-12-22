# tests/reference/gate_common.py
"""Fail-Closed common utilities, NFKC/ADS path canonicalization, and Claude Code hook I/O."""

from __future__ import annotations

import faulthandler
import json
import os
import re
import sys
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import unquote

from gate_drive import is_reachable

WINDOWS_RESERVED_RE = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.IGNORECASE)
ALLOWED_ENV_SUFFIXES: frozenset[str] = frozenset({"example", "sample", "template", "dist"})
SECRET_DIR_NAMES: frozenset[str] = frozenset({"secrets", ".ssh", ".aws", ".gnupg", ".kube"})

SECRET_NAME_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\.env([.\-_].*)?$", re.IGNORECASE),
    re.compile(r"^\.envrc$", re.IGNORECASE),
    re.compile(r"^.+\.env$", re.IGNORECASE),
    re.compile(r"^.+\.(pem|key|p12|pfx|jks|keystore|kdbx)$", re.IGNORECASE),
    re.compile(r"^id_(rsa|dsa|ecdsa|ed25519)(\..*)?$", re.IGNORECASE),
    re.compile(r"^\.(netrc|pgpass|npmrc|pypirc|git-credentials)$", re.IGNORECASE),
    re.compile(r"^credentials?\.(json|ya?ml|xml|ini|txt|csv)$", re.IGNORECASE),
)

SELF_GATE_DENY_RE = re.compile(
    r"/\.claude/hooks(?:/|$)|/\.claude/settings[^/]*\.json$|/claude-?code/managed-settings(?:\.json$|\.d(?:/|$))"
    r"|/\.git/(?:(?:modules|worktrees)/(?:[^/]+/)+)?hooks(?:/|$)|/\.githooks(?:/|$)|/\.claude/state(?:/|$)",
    re.IGNORECASE,
)
ALIAS_83_RE = re.compile(r"^[^/.~]{1,8}~\d+(?:\.[^/]{0,3})?$")
# 規約のほか、hook の無効化や変更の隠蔽に使える Git の設定・Claude の設定・husky
SELF_GATE_ASK_RE = re.compile(
    r"/\.claude/(?:claude\.md|rules(?:_ondemand)?(?:/|$))|/\.git/(?:(?:modules|worktrees)/(?:[^/]+/)+)?(?:config(?:\.worktree)?|info/[^/]+)$|/\.gitconfig$|/\.config/git/|/\.claude\.json$|/\.husky(?:/|$)",
    re.IGNORECASE)
CLAUDE_DIR_RE = re.compile(r"/\.claude/?$", re.IGNORECASE)
GATE_TIMEOUT_SEC = 12.0  # settings.json の hook の制限時間（15秒）より前に、自分で拒否する


@dataclass(frozen=True)
class GateResult:
    """Immutable decision from a Claude Code physical gate (allow, ask, or deny)."""

    allowed: bool
    reason: str = ""
    decision: str = "allow"  # "allow" | "ask" | "deny"

    def __post_init__(self) -> None:
        if not self.allowed and self.decision == "allow":
            raise ValueError("Invalid GateResult: allowed=False requires decision='ask' or 'deny'")

    @classmethod
    def allow(cls) -> GateResult:
        """Construct an allow decision."""
        return cls(allowed=True, reason="", decision="allow")

    @classmethod
    def deny(cls, reason: str) -> GateResult:
        """Construct a hard-block deny decision (exit code 2 in PreToolUse)."""
        return cls(allowed=False, reason=reason, decision="deny")

    @classmethod
    def ask(cls, reason: str) -> GateResult:
        """Construct a user-confirmation ask decision for risky but legitimate actions."""
        return cls(allowed=False, reason=reason, decision="ask")


def canonicalize_text(raw: str) -> str:
    """Normalize Unicode NFKC and reject null bytes before any security check.

    @rag-ref: rules/security_defense.md#Canonicalize-then-Validate
    @why: Block fullwidth homoglyphs (e.g. '．ｅｎｖ') or null-byte smuggling.
    """
    if "\x00" in raw:
        raise ValueError("Null byte detected in input")
    return unicodedata.normalize("NFKC", raw)


def from_file_uri(text: str) -> str:
    """file:///C:/%2Ea を C:/.a に直す。"""
    return unquote(re.sub(r"^file:/+", "", text, flags=re.IGNORECASE)) if text[:5].lower() == "file:" else text


def _clean_windows_segment(seg: str) -> str:
    """Strip NTFS ADS (:$DATA) and trailing spaces/dots that Windows ignores."""
    if seg.endswith(":"):
        return seg
    cleaned = seg.split(":", 1)[0].rstrip(" .") or seg
    if WINDOWS_RESERVED_RE.match(cleaned):
        raise ValueError(f"Windows reserved device name blocked: {seg}")
    return cleaned


def canonicalize_path(raw_path: str) -> str:
    """Expand user/env vars, resolve '..', strip ADS, and return lowercase POSIX path.

    @rag-ref: rules/security_defense.md#Canonicalize-then-Validate
    @why: Close '../', NTFS ADS ':$DATA', backslash, and case-variation bypasses.
    """
    cleaned = canonicalize_text(raw_path).strip().strip("\"'")
    cleaned = from_file_uri(cleaned)
    if not cleaned:
        return ""
    expanded = os.path.expandvars(os.path.expanduser(cleaned)).replace("\\", "/")
    parts: list[str] = []
    for seg in expanded.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts and not parts[-1].endswith(":"):
                parts.pop()
            continue
        parts.append(_clean_windows_segment(seg))
    prefix = "/" if expanded.startswith("/") else ""
    return (prefix + "/".join(parts)).lower()


def _long_path_name(path: str) -> str:
    """Expand Windows 8.3 short names (e.g. CLAUDE~1) with GetLongPathNameW."""
    if os.name != "nt":
        return path
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    size = ctypes.windll.kernel32.GetLongPathNameW(path, buf, len(buf))
    return buf.value if 0 < size < len(buf) else path


def _resolve_existing(path: str) -> str:
    """Resolve junctions, symlinks and 8.3 names for the longest existing ancestor of path."""
    if not is_reachable(path):
        return path
    probe, tail = path, []
    while probe and not os.path.exists(probe):
        parent, name = os.path.split(probe)
        if parent == probe or not name:
            break
        tail.append(name)
        probe = parent
    try:
        resolved = _long_path_name(os.path.realpath(probe)) if probe else probe
    except OSError:  # 調べている間に切断された場合など
        return path
    return os.path.join(resolved, *reversed(tail)) if tail else resolved


def path_variants(raw_path: str) -> list[str]:
    """Return the lexical and the filesystem-resolved canonical forms of a path.

    Raises ValueError when an 8.3 short-name alias cannot be resolved (Fail-Closed).
    """
    lexical = canonicalize_path(raw_path)
    if not lexical:
        return []
    expanded = os.path.expandvars(os.path.expanduser(canonicalize_text(raw_path).strip().strip("\"'")))
    resolved = canonicalize_path(_resolve_existing(expanded))
    if any(ALIAS_83_RE.match(seg) for seg in resolved.split("/")):
        raise ValueError(f"Unresolvable 8.3 short-name alias blocked: {raw_path}")
    return list(dict.fromkeys([lexical, resolved]))


def join_cwd(raw_path: str, cwd: str) -> str:
    """相対パスを、hook 自身の現在地ではなく、ツールの現在地を基準にする。"""
    path = os.path.expandvars(os.path.expanduser(from_file_uri(raw_path.strip().strip("\"'"))))
    return path if not cwd or re.match(r"^(?:[A-Za-z]:|[\\/])", path) else os.path.join(cwd, path)


def is_allowed_env_sample(name: str) -> bool:
    """Return True if filename is a non-secret .env template/example."""
    return name.lower().rsplit(".", 1)[-1] in ALLOWED_ENV_SUFFIXES


def is_sensitive_path(raw_path: str, gate_read: bool = False) -> tuple[bool, str]:
    """Check whether a path (lexical or resolved) points to secrets, keys, or self-gate internals.

    gate_read=True のときは、ゲート本体と設定の読み取りだけを許す（機密ファイルは許さない）。
    """
    try:
        variants = path_variants(raw_path)
    except ValueError as exc:
        return True, str(exc)
    for canon in variants:
        blocked, msg = _check_canon(canon, raw_path, gate_read)
        if blocked:
            return True, msg
    return False, ""


def _check_canon(canon: str, raw_path: str, gate_read: bool) -> tuple[bool, str]:
    """Check one canonical path form against the secret and self-gate tables."""
    if not canon:
        return False, ""
    if not gate_read and SELF_GATE_DENY_RE.search("/" + canon.lstrip("/")):
        return True, f"SELF-01 ゲート本体・設定への操作: {raw_path} → 変更はユーザーに依頼する"
    parts = canon.split("/")
    if any(p in SECRET_DIR_NAMES for p in parts):
        return True, f"SEC-01 機密フォルダ: {raw_path} → 中身は読まず、必要な項目名をユーザーに確認する"
    name = parts[-1]
    if ".env" in name and is_allowed_env_sample(name):
        return False, ""
    if any(pat.search(name) for pat in SECRET_NAME_RES):
        return True, f"SEC-01 機密ファイル: {raw_path} → .env.example などの見本を使う"
    return False, ""


def check_write_protection(raw_path: str) -> GateResult:
    """Enforce read-only cages for secrets, gate configs, rules, and tests (all path forms)."""
    sensitive, msg = is_sensitive_path(raw_path)
    if sensitive:
        return GateResult.deny(msg)
    role = os.environ.get("AGENT_ROLE", "SOLO").upper()
    for canon in path_variants(raw_path):
        norm = "/" + canon.lstrip("/")
        if SELF_GATE_ASK_RE.search(norm):
            return GateResult.ask(f"RULE-01 規約や設定ファイルへの書き込み: {raw_path} → 変更内容を示して承認を得る")
        if role in {"AGENT_1", "AGENT_2"} and "/tests/" in f"{norm}/":
            return GateResult.deny(f"Trap-04 Read-Only Test Cage ({role}): {raw_path}")
    return GateResult.allow()


def read_hook_payload() -> dict[str, Any]:
    """Read and parse Claude Code stdin JSON payload safely.

    @rag-ref: rules/security_defense.md#Single-Boundary-Validation
    @why: Parse untrusted hook stdin once at boundary; fail closed on empty/invalid JSON.
    """
    raw = sys.stdin.read()
    if not raw.strip():
        raise ValueError("Empty hook stdin payload (Fail-Closed)")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Hook stdin payload must be a JSON object")
    return data


def _log_event(payload: dict[str, Any] | None, decision: str, reason: str) -> None:
    """判定ログを残す。記録に失敗しても判定は変えず、理由を stderr に出す。"""
    try:
        import gate_log

        gate_log.log_event(payload, decision, reason)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[GATE_LOG_ERROR] 判定ログを記録できませんでした: {type(exc).__name__}: {exc}\n")


def _auto_approved(payload: dict[str, Any], reason: str) -> bool:
    """[Auto] ターンで自動承認してよい ask かを判定する。失敗時は False（ask のまま）。"""
    try:
        import auto_mode

        return auto_mode.approve_if_active(payload, reason)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[AUTO_MODE_ERROR] 自動承認を見送ります（askのまま）: {type(exc).__name__}: {exc}\n")
        return False


def _write_decision(decision: str, reason: str) -> None:
    """Claude Code へ渡す判定を JSON で出力する。"""
    body = {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}
    sys.stdout.write(json.dumps({"hookSpecificOutput": body}, ensure_ascii=False) + "\n")


def run_fail_closed(handler: Callable[[dict[str, Any]], GateResult]) -> int:
    """Execute PreToolUse handler with exit 2 on deny/error and JSON ask on ask.

    @rag-ref: rules/security_defense.md#Fail-Closed
    @why: Claude Code treats exit 1 as non-blocking; exit 2 enforces hard deny.
    """
    payload: dict[str, Any] | None = None
    # 正規表現などが終わらないときも、別スレッドから必ず終了させる（終了値は1。settings.json の `|| exit 2` で拒否になる）
    faulthandler.dump_traceback_later(float(os.environ.get("CLAUDE_GATE_TIMEOUT") or GATE_TIMEOUT_SEC), exit=True)
    try:
        payload = read_hook_payload()
        if payload.get("hook_event_name", "PreToolUse") != "PreToolUse":
            return 0
        result = handler(payload)
        if result.decision != "allow":
            _log_event(payload, result.decision, result.reason)
        if result.decision == "deny":
            sys.stderr.write(f"[CLAUDE_GATE_DENY] {result.reason}\n")
            return 2
        if result.decision == "ask":
            auto = _auto_approved(payload, result.reason)
            _write_decision("allow" if auto else "ask", ("[Auto] 自動承認: " if auto else "[要承認] ") + result.reason)
        return 0
    except Exception as exc:  # noqa: BLE001
        _log_event(payload, "error", f"{type(exc).__name__}: {exc}")
        sys.stderr.write(f"[CLAUDE_GATE_FAIL_CLOSED] 判定中のエラー（{exc}） → 操作を短く分けるか、内容をユーザーに示して相談する\n")
        return 2
    finally:
        faulthandler.cancel_dump_traceback_later()
