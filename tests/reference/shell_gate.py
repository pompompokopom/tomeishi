# tests/reference/shell_gate.py
"""シェルコマンドの総合判定。機密の読み取り、保護対象への書き込み、危険な操作の順に調べる。"""

from __future__ import annotations

import glob as globlib
import os
import pathlib
import re
import sys
from dataclasses import dataclass
from functools import lru_cache

from auto_mode import ELIGIBLE_REASONS
from gate_common import GateResult, canonicalize_text, is_allowed_env_sample, is_sensitive_path
from gate_drive import is_reachable
from gate_patterns import (
    ASK_PATTERNS,
    BACKTICK_RE,
    BASH_NUL_RE,
    COMMIT_MSG_RE,
    DENY_PATTERNS,
    DOT_GLOB_RE,
    DYNAMIC_READ_RE,
    ESCAPE_RE,
    GATE_NAME_RE,
    HOME_HINT_RE,
    OBFUSCATION_RE,
    PIP_INSTALL_RE,
    PROTECTED_MENTION_RE,
    PS_RECURSE_RE,
    READONLY_VERBS,
    RULES_PATH_RE,
    STRONG_TOKEN_RE,
    VENV_PIP_RE,
    WEAK_TOKEN_RE,
    WORD_RE,
    WRITE_HINT_RE,
)
from shell_protect import protected_shell_decision
from shell_text import folded_code, shows_listed_secrets, visible_text, without_speech
from shell_tokens import BASH, POWERSHELL, ShellLimitError, ShellSyntaxError
from shell_verbs import is_read_only

FIXES: tuple[tuple[str, str], ...] = (
    ("難読化", "コマンドを平文で直接書く"),
    ("文字列連結", "パスを組み立てず、そのまま書く"),
    ("機密ファイル", "値は読まず、.env.example などの見本を使う"),
    ("不正または危険なワイルドカード", "ファイル名を1つずつ指定する"),
    ("環境変数の一括出力", "必要な変数を1つだけ名前で指定する"),
    ("危険な強制再帰削除", "対象をユーザーに示し、削除を依頼する"),
    ("Gitの強制push", "通常の push をユーザーに依頼する"),
    ("既定ブランチへの直接push", "作業ブランチを作り、push はユーザーに依頼する"),
    ("git reset --hard", "git stash か、別ブランチでの作り直しを提案する"),
    ("グローバル環境", "プロジェクト内の .venv や node_modules に入れる"),
    ("永続的な環境変数", "そのコマンドの中だけで変数を設定する"),
    ("リンク", "実体のパスを直接使う"),
    ("ディスク初期化", "対象をユーザーに示し、操作を依頼する"),
    ("取得した内容の実行", "いったん保存し、中身を確認してから実行する"),
    ("データの送信", "送り先と内容を示して承認を得る"),
    ("Git のリモート変更", "送り先と内容を示し、ユーザーに依頼する"),
    ("外部", "取得元と理由を示して承認を得る"),
    ("パッケージの追加", "名前・理由・公式リポジトリを示して承認を得る"),
    ("venvへのパッケージ追加", "名前・理由・公式リポジトリを示して承認を得る"),
    ("Gitの変更破棄", "消える内容を示して承認を得る"),
    ("ファイル・フォルダ削除", "対象の一覧と復元方法を示して承認を得る"),
)


@dataclass(frozen=True)
class Analysis:
    """1つのコマンドの解析結果。text は実際に使われる文字列、folded は分割をつないだプログラム本文。"""

    decision: GateResult | None
    read_only: bool
    text: str
    folded: str
    lists_secrets: bool
    actions: str  # 文章と検索語を除いた、危険な操作の検査用の文字列


def with_fix(result: GateResult) -> GateResult:
    """修正案がない理由に、対応する修正案を1つ付ける。"""
    if result.decision == "allow" or "→" in result.reason:
        return result
    fix = next((text for label, text in FIXES if result.reason.startswith(label)), "理由をユーザーに示し、別の方法を相談する")
    return GateResult(False, f"{result.reason} → {fix}", result.decision)


def _decode_escapes(command: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        hex2, octal, uni = m.groups()
        return chr(int(hex2, 16) if hex2 else int(octal, 8) if octal else int(uni, 16))
    return ESCAPE_RE.sub(_repl, command)


def _shell_views(raw_cmd: str) -> tuple[str, str]:
    """NFKC で正規化したものと、引用符・エスケープを外したもの。"""
    canon = canonicalize_text(raw_cmd)
    return canon, re.sub(r"[\"'\\`]", "", _decode_escapes(canon))


def _weak_token_exists(text: str, pos: int, cwd: str) -> bool:
    start = max((text.rfind(c, 0, pos) for c in " \t\n;&|<>()"), default=-1) + 1
    m = WORD_RE.match(text, start)
    word = m.group(0) if m else ""
    if re.search(r"[$%`\x01]", word):
        return True
    target = pathlib.Path(cwd, os.path.expanduser(word))
    return is_reachable(str(target)) and target.exists()


def _named_secret(text: str, cwd: str) -> str | None:
    """機密ファイルの名前が含まれていれば、その名前。"""
    for m in STRONG_TOKEN_RE.finditer(text):
        if not (".env" in m.group(1).lower() and is_allowed_env_sample(m.group(1))):
            return m.group(1)
    return next((m.group(1) for m in WEAK_TOKEN_RE.finditer(text) if _weak_token_exists(text, m.start(1), cwd)), None)


def _secret_reason(views: tuple[str, str], cwd: str, parsed: bool) -> str | None:
    for text in views:
        if OBFUSCATION_RE.search(text) or not parsed and BACKTICK_RE.search(text):
            return "難読化・動的実行（base64 -d / eval / iex など）"
        if DYNAMIC_READ_RE.search(text):
            return "文字列連結による動的な機密読み取り"
        name = _named_secret(text, cwd)
        if name:
            return f"機密ファイル（{name}）へのアクセス"
    for m in DOT_GLOB_RE.finditer(views[1]):
        try:
            kw = {"root_dir": cwd, "include_hidden": True} if sys.version_info >= (3, 11) else {"root_dir": cwd}
            hits = globlib.glob(os.path.expanduser(m.group(1)), **kw)
        except (OSError, ValueError, re.error):
            return f"不正または危険なワイルドカード（{m.group(1)}）"
        if any(is_sensitive_path(h, gate_read=True)[0] for h in hits):
            return f"機密ファイルに一致するワイルドカード指定（{m.group(1)}）"
    return None


@lru_cache(maxsize=32)
def analyze(raw_cmd: str, dialect: str, cwd: str) -> Analysis | None:
    """解析結果。構文を解釈できなければ None。上限を超えた入力は、確認が必要な判定にする。"""
    try:
        result, commands = protected_shell_decision(raw_cmd, dialect, cwd)
    except ShellLimitError as exc:
        found = _legacy_protected_decision(_shell_views(raw_cmd), cwd)
        return Analysis(found or GateResult.ask(f"SELF-03 {exc} → 短いコマンドに分ける"), False, raw_cmd, "", False, raw_cmd)
    except (ShellSyntaxError, RecursionError):
        return None
    read_only = all(is_read_only(c) and not c.writes for c in commands)
    folded = folded_code(commands, raw_cmd if dialect == POWERSHELL else "")
    return Analysis(result, read_only, visible_text(commands), folded, shows_listed_secrets(commands), without_speech(raw_cmd, commands))


def _dialects(tool_name: str) -> tuple[str, ...]:
    """MCP のシェルは種類が分からないため、両方の文法で調べる。"""
    return {"Bash": (BASH,), "PowerShell": (POWERSHELL,)}.get(tool_name, (BASH, POWERSHELL))


def protected_decision(raw_cmd: str, tool_name: str, cwd: str) -> tuple[GateResult | None, bool]:
    """(保護対象の判定, 読み取り専用か)。"""
    found: list[GateResult] = []
    read_only = True
    for dialect in _dialects(tool_name):
        seen = analyze(raw_cmd, dialect, cwd)
        result = seen.decision if seen else _legacy_protected_decision(_shell_views(raw_cmd), cwd)
        read_only = read_only and seen is not None and seen.read_only
        if result is not None:
            found.append(result)
    return next((r for r in found if r.decision == "deny"), found[0] if found else None), read_only


def _legacy_protected_decision(views: tuple[str, str], cwd: str) -> GateResult | None:
    """構文を解釈できないコマンドにだけ使う、名前ベースの厳しい判定。"""
    slash_cwd = cwd.replace("\\", "/").lower()
    in_gate_dir = "/.claude" in slash_cwd or "/.git/hooks" in slash_cwd or "/.githooks" in slash_cwd
    text = views[1].replace("\\", "/")
    scan = re.sub(r"\d?>>?\s*/dev/null|\d?>&\d", "", text)
    indirect = bool(GATE_NAME_RE.search(text) and HOME_HINT_RE.search(text) and WRITE_HINT_RE.search(scan))
    if PROTECTED_MENTION_RE.search(text) or in_gate_dir or indirect:
        segments = [s.strip() for s in re.split(r"&&|\|\||;|\|", scan) if s.strip()]
        verbs_ok = bool(segments) and all(s.split()[0].lower() in READONLY_VERBS for s in segments)
        if verbs_ok and not WRITE_HINT_RE.search(scan):
            return None
        return GateResult.deny("SELF-03 構文を解釈できず、ゲート・設定に触れる可能性があるコマンド → 引用符を閉じ、短いコマンドに分ける")
    if RULES_PATH_RE.search(text) and WRITE_HINT_RE.search(scan):
        return GateResult.ask("RULE-01 規約ファイル（CLAUDE.md / rules）への書き込み → 変更内容を示して承認を得る")
    return None


def _deny_reason(view: str, tool_name: str, venv_ok: bool) -> str | None:
    for label, pat in DENY_PATTERNS:
        if pat.search(view):
            return label
    if (tool_name != "Bash" or re.search(r"\b(?:powershell|pwsh)\b", view, re.I)) and PS_RECURSE_RE.search(view):
        return "危険な強制再帰削除（PowerShell）"
    if tool_name == "Bash" and "<<" not in view and BASH_NUL_RE.search(view):
        return "Bashでの > nul 出力 → /dev/null を使う"
    if PIP_INSTALL_RE.search(view) and not venv_ok:
        return "venvを経由しない pip install → .venv\\Scripts\\python.exe -m pip install を使う"
    return None


def _ask_reason(views: tuple[str, str]) -> str | None:
    """確認が必要な理由をすべて集め、自動承認できない理由を先に示す（通信の陰に削除を隠さない）。"""
    found: list[str] = []
    for view in views:
        if PIP_INSTALL_RE.search(view):
            found.append("venvへのパッケージ追加")
        cleaned = COMMIT_MSG_RE.sub(r"\1''", view)
        found += [label for label, pat in ASK_PATTERNS if pat.search(cleaned)]
    labels = list(dict.fromkeys(found))
    return next((label for label in labels if not label.startswith(ELIGIBLE_REASONS)), labels[0] if labels else None)


def _secret_decision(raw_cmd: str, tool_name: str, cwd: str) -> GateResult | None:
    """機密の読み取りと難読化。解析できたコマンドは、実際に使われる文字列だけを調べる。"""
    asked: GateResult | None = None
    for dialect in _dialects(tool_name):
        seen = analyze(raw_cmd, dialect, cwd)
        reason = _secret_reason(_shell_views(seen.text if seen else raw_cmd), cwd, seen is not None)
        name = _named_secret(canonicalize_text(seen.folded), cwd) if seen and not reason else None
        if reason or name:
            result = with_fix(GateResult.deny(reason or f"機密ファイル（{name}）へのアクセス"))
            return GateResult.deny(f"SEC-01 {result.reason}")
        if seen and seen.lists_secrets:
            asked = GateResult.ask("SEC-02 一覧したファイルをまとめて表示すると、機密ファイルの中身も出る → 表示するファイル名を指定する")
    return asked


def check_shell_command(raw_cmd: str, tool_name: str, cwd: str) -> GateResult:
    """すべての deny を ask より先に調べる（ask の陰に deny を隠さない）。"""
    dialects = _dialects(tool_name)
    seen = analyze(raw_cmd, dialects[0], cwd) if len(dialects) == 1 else None
    views = _shell_views(seen.actions if seen else raw_cmd)
    secret = _secret_decision(raw_cmd, tool_name, cwd)
    if secret and secret.decision == "deny":
        return secret
    prot, _ = protected_decision(raw_cmd, tool_name, cwd)
    if prot and prot.decision == "deny":
        return prot
    venv_ok = any(VENV_PIP_RE.search(v) for v in views)  # 引用符除去ビューでは.venv判定が壊れるため全ビューで見る
    for view in views:
        reason = _deny_reason(view, tool_name, venv_ok)
        if reason:
            return with_fix(GateResult.deny(reason))
    if prot or secret:
        return prot or secret or GateResult.allow()
    asked = _ask_reason(views)
    return with_fix(GateResult.ask(asked)) if asked else GateResult.allow()
