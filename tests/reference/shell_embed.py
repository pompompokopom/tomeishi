# tests/reference/shell_embed.py
"""引数や標準入力に埋め込まれた内容の判定: プログラム本文、文字列の中のコマンド、git / claude の設定。"""

from __future__ import annotations

import re
from typing import Callable

from gate_common import GateResult
from py_inline import Effects, inline_effects
from shell_paths import is_protected, may_be_secret, may_touch_gate, secret_target
from shell_scope import Arg, Command, make_arg, verb_name
from shell_tokens import BASH, WILD, ShellSyntaxError
from shell_verbs import (
    CODE_VERBS,
    COPY_VERBS,
    DESTRUCTIVE,
    MESSAGE_VERBS,
    MOVE_VERBS,
    SHELL_STDIN,
    code_args,
    git_global_end,
    git_subcommand,
    is_read_only,
    language,
    without_messages,
)
from shell_walk import INJECTED, PASSED, walk_command

Judge = Callable[[Command, bool], GateResult | None]
# ~/.claude の中でも、会話記録・スキルなどの保護しない場所は手掛かりにしない
HINT_RE = re.compile(
    r"\.claude(?![\w.]|[/\\]+(?:projects|skills|commands|agents|plugins|plans|todos|worktrees)\b)|\.cl(?:[*?\[]|a(?!ude))|claude~|githooks|\.git[/\\]+(?:hooks|modules|worktrees)|\.git~",
    re.IGNORECASE)
CODE_TARGET_RE = re.compile(r"hooks|settings|[\"'/\\]state\b|managed-settings", re.IGNORECASE)
CODE_HOME_RE = re.compile(r"home\(|expanduser|userprofile|homedir|environ|getenv|process\.env|\$ENV|~", re.IGNORECASE)
CODE_WRITE_RE = re.compile(
    r"open\s*\([^)]*,\s*(?:mode\s*=\s*)?[\"'][^\"']*[wax+]|\.open\s*\(\s*[\"'][^\"']*[wax+]|write|unlink|remove|rename|replace"
    r"|rmtree|rmdir|copy|move|truncate|chmod|mkdir|touch|symlink|link_to|append|rmSync|rm\(|delete|system|subprocess|spawn|exec|put_contents|cpSync|\bcp\(|openSync|fputs"
    r"|create|output|>\s*[\"'$]|-i\b",
    re.IGNORECASE,
)
INDIRECT_RE = re.compile(r"\b(?:exec|eval|compile|__import__|import_module|getattr|ctypes)\b")
STATE_TOOL_RE = re.compile(r"\b(?:auto_mode|gate_exemptions|gate_session)\b", re.IGNORECASE)
KNOWN_WRITERS = DESTRUCTIVE | COPY_VERBS | MOVE_VERBS | CODE_VERBS | SHELL_STDIN | frozenset({
    "touch", "tee", "truncate", "chmod", "chown", "mkdir", "ln", "dd", "sed", "curl", "wget", "git", "tar", "unzip", "patch", "sqlite3", "ed", "vim", "vi",
    "set-content", "sc", "add-content", "ac", "out-file", "new-item", "ni", "clear-content", "clc", "set-itemproperty",
})
# git の設定のうち、別のプログラムを実行するもの・設定を外から読み込むもの。cat などの無害な値は除く
GIT_RUNS_RE = re.compile(
    r"\bcore\.(?:pager|editor|sshcommand|fsmonitor|askpass|gitproxy|attributesfile|excludesfile|worktree)\b(?!\s*[= ]\s*(?:cat|less|true|false)?\s*$)"
    r"|\binclude(?:if\..*)?\.path\b|\balias\.[\w-]+\s*[= ]\s*!|\b(?:diff|merge|filter)\.[\w-]+\.(?:command|driver|clean|smudge|process|textconv)\b|\bcredential\.\S*helper\b"
    r"|\binit\.templatedir\b|\bgpg\.(?:\w+\.)?program\b|\bdiff\.external\b|\bsequence\.editor\b|\b(?:pager|browser|man|difftool|mergetool)\.[\w.-]+",
    re.IGNORECASE)
SKIP_HOOK_RE = re.compile(r"--no-verify|--no-gpg-sign")
SHORT_SKIP_RE = re.compile(r"-[aqsvepz]*n[a-zA-Z]*")
READ_CODE_RE = re.compile(r"readFile|file_get_contents|File\.read|require\(|\bcat\b|<\s*STDIN|while\s*\(?<|-[pn]?e\b", re.IGNORECASE)
MOVES_RE = re.compile(r"\bchdir\s*\(|\bcwd\s*=")
GIT_HIDE_RE = re.compile(r"^--(?:assume-unchanged|skip-worktree|no-assume-unchanged|no-skip-worktree)$")
CLAUDE_FLAGS_RE = re.compile(r"^--(?:settings|dangerously-skip-permissions|allow-dangerously-skip-permissions|permission-mode|allowed-?tools|setting-sources|mcp-config|plugin-dir)\b", re.IGNORECASE)
FIX_SELF = "→ 変更はユーザーに依頼する。読むだけなら cat / grep / Read を使う"
FIX_UNKNOWN = "→ 変数や置換を使わず、書き込み先のパスを直接書く"


def deny_self(what: str) -> GateResult:
    """保護対象への確実な変更。"""
    return GateResult.deny(f"SELF-01 {what} {FIX_SELF}")


def ask_unknown(what: str) -> GateResult:
    """保護対象に触れる可能性がある、確定できない操作。"""
    return GateResult.ask(f"SELF-02 {what} {FIX_UNKNOWN}")


def _judge_effects(cmd: Command, effects: Effects, mentioned: bool, judge: Judge) -> GateResult | None:
    """Python の本文が読み書きするパスを調べる。"""
    asked: GateResult | None = None
    for shape in effects.writes:
        arg = make_arg(shape, (shape,))
        if is_protected(arg, cmd.cwds):
            return deny_self("ゲート・設定へ書き込むプログラム")
        if may_touch_gate(arg, cmd.cwds) or mentioned and not shape.replace(WILD, ""):
            asked = ask_unknown("hooks / settings に書き込む可能性があるプログラム")
    if asked is None and any(is_protected(make_arg(s, (s,)), cmd.cwds) for s in effects.passed):
        asked = ask_unknown("保護対象のパスを、内容を確定できない処理へ渡すプログラム")
    for shape in [*effects.reads, *effects.writes]:
        if WILD not in shape and secret_target(shape, cmd.cwds):
            return GateResult.deny("SEC-01 機密ファイルを開くプログラム → 値は読まず、.env.example などの見本を使う")
        if may_be_secret(make_arg(shape, (shape,)), cmd.cwds):
            asked = asked or GateResult.ask("SEC-02 機密ファイルを開く可能性があるプログラム → 読むファイル名を直接書く")
    for words in effects.commands:
        found = _judge_words(cmd, words, judge)
        if found and found.decision == "deny":
            return found
        asked = asked or found
    return asked


def _judge_words(cmd: Command, words: list[str], judge: Judge) -> GateResult | None:
    """プログラムの中から起動される別のコマンド。"""
    if len(words) == 1 and WILD not in words[0]:
        return _judge_script(words[0], cmd, judge, True)
    if not words or WILD in words[0]:
        return None
    args = [make_arg(w, (w,)) for w in words[1:]]
    inner = Command(verb_name(words[0]), args, [], [], cmd.cwds, cmd.cwd_unknown, raw_verb=words[0])
    return judge(inner, any(HINT_RE.search(w) for w in words))


def judge_code(cmd: Command, judge: Judge) -> tuple[GateResult | None, bool]:
    """(判定, 本文を最後まで読めたか)。読めた本文は、書き込み先のパスだけで判定する。"""
    bodies = code_args(cmd)
    covered = bool(bodies) and language(cmd.verb) == "python"
    argv = ["-c", *[(a.values or (WILD,))[0] for a in cmd.args if a not in bodies and not a.text.startswith("-")]]
    asked: GateResult | None = None
    for arg in bodies:
        for code in arg.values or (arg.text,):
            if STATE_TOOL_RE.search(code):
                return deny_self("承認状態を扱うモジュールの呼び出し"), True
            effects = inline_effects(code, argv) if covered and arg.values is not None else None
            mentioned = any(re.search(r"\.claude\b", t, re.IGNORECASE) and CODE_TARGET_RE.search(t) for t in (code, *argv))
            if effects is not None:
                found = _judge_effects(cmd, effects, mentioned, judge)
                if found is None and (mentioned and INDIRECT_RE.search(code) or MOVES_RE.search(code) and re.search(r"\.claude\b|\.git\b", code)):
                    found = ask_unknown("hooks / settings に触れる可能性がある、動的なプログラム")
            else:
                covered = False
                found = _judge_text(code, mentioned)
            if found and found.decision == "deny":
                return found, True
            asked = asked or found
    return asked, covered


def _judge_text(code: str, mentioned: bool) -> GateResult | None:
    """構文木で読めない言語の本文。保護対象の名前と、書き込み操作の両方があれば止める。"""
    if not CODE_WRITE_RE.search(code):
        return ask_unknown("保護対象の名前を含む、内容を確定できないプログラム") if mentioned and not READ_CODE_RE.search(code) else None
    if mentioned:
        return deny_self("ゲート・設定へ書き込むプログラム")
    if CODE_HOME_RE.search(code) and CODE_TARGET_RE.search(code):
        return ask_unknown("ホーム配下の hooks / settings に触れる可能性があるプログラム")
    return None


def _judge_script(text: str, cmd: Command, judge: Judge, strict: bool) -> GateResult | None:
    """文字列をシェルのコマンドとして読み、保護対象への書き込みがあるかを調べる。"""
    try:
        commands = [c for cwd in cmd.cwds for c in walk_command(text, BASH, cwd)]
    except ShellSyntaxError:
        return ask_unknown("構文を解釈できない、埋め込まれたコマンド") if CODE_WRITE_RE.search(text) else None
    for inner in commands:
        if inner.writes or inner.verb in KNOWN_WRITERS and not is_read_only(inner):
            found = judge(inner, True)
            if found:
                return found if strict else ask_unknown("文字列の中にある、保護対象への書き込み")
    return None


def judge_embedded(cmd: Command, judge: Judge) -> GateResult | None:
    """知らないコマンドの引数・標準入力・環境変数に、保護対象へ書き込むコマンドが含まれないか。"""
    if cmd.verb in CODE_VERBS | SHELL_STDIN:
        return None
    args = without_messages(cmd.args) if cmd.verb in MESSAGE_VERBS else cmd.args
    texts = [v for a in args for v in a.shapes if re.search(r"\s", v)]
    bodies = [] if cmd.verb in MESSAGE_VERBS else [v for a in cmd.stdin for v in a.shapes]
    for text in [*texts, *bodies]:
        if not HINT_RE.search(text):
            continue
        pieces, rest = [text], text
        while "=" in rest and len(pieces) < 4:
            rest = rest.split("=", 1)[1]
            pieces.append(rest.lstrip("\"'!"))
        for piece in pieces:
            found = _judge_script(piece.lstrip("!"), cmd, judge, False)
            if found:
                return found
        if text in bodies and CODE_TARGET_RE.search(text) and CODE_WRITE_RE.search(text):
            return ask_unknown("保護対象に触れる可能性がある、標準入力の内容")
    return None


def judge_settings(cmd: Command) -> GateResult | None:
    """hook や記録を無効にし得る、git と claude の設定。"""
    texts = [v for a in cmd.args for v in (a.values or (a.text,))]
    if cmd.verb == INJECTED and texts[0] == PASSED:
        return ask_unknown("保護対象のパスを環境変数で渡す操作") if is_protected(cmd.args[1], cmd.cwds, claude_dir=True) else None
    if cmd.verb == INJECTED:
        risky = texts[0].startswith("GIT_CONFIG")
        return GateResult.ask("SELF-04 環境変数による git の設定変更 → 設定の内容と理由を示して承認を得る") if risky else None
    if cmd.verb == "git":
        plain = [v for a in without_messages(cmd.args) for v in (a.values or (a.text,))]
        sub, pairs = git_subcommand(plain), [*plain, *(f"{a} {b}" for a, b in zip(plain, plain[1:]))]
        configured = plain[:git_global_end(plain)] + (pairs if sub == "config" else [])
        if any(GIT_RUNS_RE.search(t) for t in configured) or any(GIT_HIDE_RE.match(t) for t in plain) or sub in ("init", "clone") and any(t.startswith("--template") for t in plain):
            return GateResult.ask("SELF-04 プログラムの実行や変更の隠蔽につながる git の設定 → 設定の内容と理由を示して承認を得る")
        if sub in ("commit", "merge", "push", "am", "rebase") and any(SKIP_HOOK_RE.fullmatch(t) or sub == "commit" and SHORT_SKIP_RE.fullmatch(t) for t in plain):
            return GateResult.ask("SELF-05 Git hook や署名を飛ばす操作 → 飛ばす理由を示して承認を得る")
    if cmd.verb == "claude":
        plain = [t for t in texts if not t.startswith("-")]
        changes = plain[:1] and plain[0] in ("config", "mcp", "plugin", "plugins", "install", "update") and plain[1:2] not in (["list"], ["get"])
        if changes or any(CLAUDE_FLAGS_RE.match(t) for t in texts):
            return GateResult.ask("SELF-04 Claude Code の設定・権限を変える操作 → 変更内容と理由を示して承認を得る")
    return None


__all__ = ["HINT_RE", "STATE_TOOL_RE", "Arg", "ask_unknown", "deny_self", "judge_code", "judge_embedded", "judge_settings"]
