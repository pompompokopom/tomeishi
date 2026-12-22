# tests/reference/shell_protect.py
"""ゲート本体・設定・状態への書き込みを、名前ではなく「解決した後のパス」で判定する。

- 読み取りと、別の場所にある開発用コピーへの操作は通す。
- 保護対象への確実な書き込みは deny、保護対象に関わる可能性がある未確定の書き込みは ask。
- 静的解析には限界がある。許可済みのスクリプトが内部で行う書き込みは見えないため、
  本体と設定を管理者だけが書ける場所に置く運用と組み合わせること。
"""

from __future__ import annotations

import re

from gate_common import SELF_GATE_ASK_RE, GateResult, canonicalize_text
from shell_embed import HINT_RE, STATE_TOOL_RE, ask_unknown, deny_self, judge_code, judge_embedded, judge_settings
from shell_mention import is_git_folder, judge_extract, judge_mention
from shell_nested import is_encoded_flag, xargs_inner
from shell_paths import canonical_paths, covers_home_gate, is_protected, may_be_secret, may_touch_gate, secret_target
from shell_scope import Arg, Command, verb_name
from shell_text import mark_spoken
from shell_tokens import POWERSHELL, Budget
from shell_verbs import (
    AWK_VERBS,
    CODE_VERBS,
    DESTRUCTIVE,
    MESSAGE_VERBS,
    MOVE_VERBS,
    SHELL_STDIN,
    copy_sources,
    is_read_only,
    language,
    merges_contents,
    reads_stdin_program,
    without_messages,
    write_targets,
)
from shell_walk import INJECTED, walk_command

BYPASS_TEXT_RE = re.compile(r"disableallhooks|core\.hookspath|\[\s*core\s*\][^\[]*\bhookspath", re.IGNORECASE)
PS_METHOD_WRITE_RE = re.compile(r"^\.(?:delete|move|copy|write|create|replace|set|append|open)", re.IGNORECASE)
PS_PIPE_WRITERS = frozenset({"remove-item", "ri", "rm", "del", "erase", "rd", "rmdir", "move-item", "mi", "mv",
                             "rename-item", "rni", "ren", "set-itemproperty", "clear-content", "clc", "set-content", "out-file", "sc", "ac", "add-content", "clear-item", "cli", "foreach-object", "%"})
PS_CONTENT_WRITERS = frozenset({"set-content", "add-content", "out-file", "sc", "ac"})
NAME_CHANGERS =frozenset({"alias", "hash", "enable", "set-alias", "sal", "new-alias", "nal"})


def _judge_script_run(cmd: Command) -> tuple[GateResult | None, bool]:
    """(判定, 許可済みか)。保護対象にあるスクリプトの実行は、集計用の gate_stats.py だけを許す。"""
    names = [v.replace("\\", "/").rsplit("/", 1)[-1].lower() for a in cmd.args for v in (a.values or ())]
    if any(STATE_TOOL_RE.match(n) for n in names):
        return deny_self("承認状態を扱うスクリプトの実行"), False
    protected = [a for a in cmd.args if is_protected(a, cmd.cwds)]
    first = next((a for a in cmd.args if not a.text.startswith("-") and a.text != "utf8"), None)
    statistics = language(cmd.verb) == "python" and protected == [first] and first is not None and first.text.endswith("gate_stats.py")
    return None, statistics


def _names_target(cmd: Command) -> bool:
    """Set-Content b.txt のように、書き込み先が引数で決まり、パイプの内容は中身として使われるだけか。"""
    pairs = zip(["", *(a.text.lower() for a in cmd.args)], cmd.args)
    return cmd.verb in PS_CONTENT_WRITERS and any(not a.text.startswith("-") and not re.match(r"-(?:value|enc|width|stream)", before) for before, a in pairs)


def _judge_pipeline(cmd: Command, hint: bool) -> GateResult | None:
    sources = [a for prev in cmd.piped for a in prev.args]
    if not sources:
        return None
    protected = any(is_protected(a, cmd.cwds, claude_dir=True) for a in sources)
    verb = cmd.verb or ""
    writes = verb in PS_PIPE_WRITERS and not is_read_only(cmd) and not _names_target(cmd)
    if protected and (verb == "xargs" or writes or PS_METHOD_WRITE_RE.match(cmd.raw_verb)):
        given = xargs_inner(cmd) if verb == "xargs" else []
        inner = Command(verb_name(given[0].text) if given else "", given[1:], [], [], cmd.cwds, False)
        if verb != "xargs" or not is_read_only(inner):
            return deny_self("パイプで渡した保護対象への変更")
    if hint and not cmd.delegated and reads_stdin_program(cmd):
        return ask_unknown("パイプで渡した内容の実行")
    return None


def _judge_writes(cmd: Command, hint: bool) -> GateResult | None:
    """リダイレクト先。読み取り専用のコマンドでも調べる。"""
    for arg in cmd.writes:
        if is_protected(arg, cmd.cwds):
            return deny_self(f"保護対象への書き込み（{arg.text}）")
        if may_touch_gate(arg, cmd.cwds) or hint and (arg.values is None or cmd.cwd_unknown):
            return ask_unknown(f"書き込み先を確定できないリダイレクト（{arg.text}）")
    return None


def _judge_targets(cmd: Command, hint: bool) -> GateResult | None:
    destructive = cmd.verb in DESTRUCTIVE
    targets, sources = write_targets(cmd), copy_sources(cmd)
    if cmd.verb in MOVE_VERBS and any(is_protected(a, cmd.cwds, ancestors=True, claude_dir=True) for a in sources):
        return deny_self(f"保護対象の移動（{cmd.verb}）")
    if merges_contents(cmd) and any(is_protected(a, cmd.cwds, claude_dir=True) or covers_home_gate(a, cmd.cwds) or is_git_folder(a, cmd.cwds) for a in targets):
        return ask_unknown("保護対象を含むフォルダへ中身を混ぜるコピー")
    for arg in targets:
        if is_protected(arg, cmd.cwds, ancestors=destructive, claude_dir=destructive or cmd.verb == "find"):
            return deny_self(f"保護対象の変更（{cmd.verb} {arg.text}）")
        if arg.values is None and (hint or may_touch_gate(arg, cmd.cwds)):
            return ask_unknown(f"対象を確定できない変更（{cmd.verb} {arg.text}）")
        if is_protected(arg, cmd.cwds, claude_dir=True) and cmd.verb not in SHELL_STDIN and not sources:
            return ask_unknown(f".claude フォルダを対象にした変更の可能性（{cmd.verb}）")
    return _judge_copied_names(cmd, sources, targets)


def _judge_copied_names(cmd: Command, sources: list[Arg], targets: list[Arg]) -> GateResult | None:
    """コピー先のフォルダの中に、保護対象と同じ名前ができないか。"""
    if any(s.values is None for s in sources) and any(is_protected(a, cmd.cwds, claude_dir=True) for a in targets):
        return ask_unknown(f".claude フォルダへの、名前を確定できないコピー（{cmd.verb}）")
    for source in sources:
        for value in source.values or ():
            base = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            for arg in targets:
                joined = Arg(arg.text, tuple(f"{v}/{base}" for v in arg.values or ()))
                if is_protected(joined, cmd.cwds, claude_dir=True):
                    return deny_self(f"保護対象の上書き（{cmd.verb} {source.text}）")
    return None


def _judge_secret(cmd: Command) -> GateResult | None:
    """変数・ワイルドカード・ブレースを展開した後の引数が、実在する機密ファイルを指すか。"""
    asked: GateResult | None = None
    spoken = {id(a) for a in cmd.spoken}
    for arg in [*(a for a in cmd.args if id(a) not in spoken), *cmd.reads, *cmd.writes]:
        if any(secret_target(v, cmd.cwds) for v in arg.values or ()):
            return GateResult.deny(f"SEC-01 機密ファイルへのアクセス（{arg.text}） → 値は読まず、.env.example などの見本を使う")
        if asked is None and may_be_secret(arg, cmd.cwds):
            asked = GateResult.ask(f"SEC-02 機密ファイルに一致し得る指定（{arg.text}） → ファイル名を直接書く")
    return asked


def _worst(*results: GateResult | None) -> GateResult | None:
    """deny を優先し、なければ最初の ask を返す。"""
    found = [r for r in results if r is not None and r.decision != "allow"]
    return next((r for r in found if r.decision == "deny"), found[0] if found else None)


def judge(cmd: Command, hint: bool) -> GateResult | None:
    """1つのコマンドを判定する。問題がなければ None。"""
    if cmd.verb == INJECTED:
        return _worst(judge_settings(cmd), judge_embedded(cmd, judge))
    found = _worst(_judge_secret(cmd), _judge_writes(cmd, hint), _judge_pipeline(cmd, hint), judge_settings(cmd))
    if found or is_read_only(cmd):
        return found
    if cmd.verb is None:
        return ask_unknown("実行内容を確定できないコマンド") if hint else None
    if cmd.verb in ("pwsh", "powershell") and any(is_encoded_flag(a) for a in cmd.args):
        return GateResult.deny("SHELL-01 符号化された PowerShell の実行 → -Command に平文で書く")
    if is_protected(Arg(cmd.raw_verb, (cmd.raw_verb,)), cmd.cwds):
        return deny_self(f"保護対象の実行（{cmd.raw_verb}）")
    return _judge_changes(cmd, hint)


def _judge_changes(cmd: Command, hint: bool) -> GateResult | None:
    """ファイルを変更し得るコマンド。プログラム本文を読めたときは、その書き込み先だけで判定する。"""
    covered = False
    if cmd.verb in CODE_VERBS | SHELL_STDIN | AWK_VERBS:
        found, covered = judge_code(cmd, judge)
        denied, permitted = _judge_script_run(cmd)
        if denied or found and found.decision == "deny" or permitted:
            return denied or found
        if found:
            return found if covered else _worst(_judge_targets(cmd, hint), found)
    if any(is_protected(Arg(c, (c,)), (c,)) for c in cmd.cwds):
        return deny_self("保護対象のフォルダ内での、読み取り以外の操作")
    if covered:
        return None
    if hint and cmd.cwd_unknown:
        return ask_unknown("現在地を確定できない操作")
    return _judge_targets(cmd, hint) or judge_extract(cmd) or judge_embedded(cmd, judge) or judge_mention(cmd)


def _judge_rules(cmd: Command) -> GateResult | None:
    """CLAUDE.md・rules・Git の設定などへの書き込みは ask。"""
    if cmd.verb == INJECTED:
        return None
    targets = list(cmd.writes) if is_read_only(cmd) else [*cmd.writes, *write_targets(cmd)]
    for arg in targets:
        if any(SELF_GATE_ASK_RE.search(p) for v in arg.values or () for p in canonical_paths(v, cmd.cwds)):
            return GateResult.ask("RULE-01 規約や Git の設定ファイルへの書き込み → 変更内容を示して承認を得る")
    return None


def _disables_hooks(commands: list[Command], text: str) -> bool:
    """hook を無効にする設定を、変更し得るコマンドに渡しているか。"""
    if not BYPASS_TEXT_RE.search(re.sub(r"[\"'\\`]", "", text)):
        return False
    writing = any(c.writes for c in commands)
    for cmd in commands:
        if is_read_only(cmd) and not writing:
            continue
        given = without_messages(cmd.args) if cmd.verb in MESSAGE_VERBS else [*cmd.args, *cmd.stdin]
        if any(BYPASS_TEXT_RE.search(v) for a in given for v in (a.values or (a.text,))):
            return True
    return False


def protected_shell_decision(command: str, dialect: str, cwd: str) -> tuple[GateResult | None, list[Command]]:
    """(判定, 実行され得るコマンド) を返す。構文を解釈できなければ ShellSyntaxError を投げる。"""
    Budget.start()
    commands = walk_command(command, dialect, cwd)
    mark_spoken(commands)
    text = command.replace("`", "") if dialect == POWERSHELL else command
    hint = bool(HINT_RE.search(canonicalize_text(text)) or HINT_RE.search(cwd))
    results = [r for c in commands for r in (judge(c, hint), _judge_rules(c))]
    if hint and any(c.verb in NAME_CHANGERS and c.args for c in commands):
        results.append(ask_unknown("保護対象に触れるコマンドの中での、コマンド名の差し替え"))
    if _disables_hooks(commands, text):
        results.append(deny_self("hook を無効にする設定"))
    return _worst(*results), commands
