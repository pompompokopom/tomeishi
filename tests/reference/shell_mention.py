# tests/reference/shell_mention.py
"""最後の歯止め: 保護対象の名前が出てくるのに、読み取りとも安全な操作とも言い切れなければ確認する。

個別の書き方を1つずつ禁止するのではなく、安全と分かる形だけを通す。
"""

from __future__ import annotations

import re

from gate_common import GateResult
from shell_embed import ask_unknown
from shell_paths import canonical_paths, covers_home_gate, is_protected
from shell_scope import Arg, Command
from shell_verbs import CODE_VERBS, COPY_VERBS, MESSAGE_VERBS, MOVE_VERBS, git_subcommand, is_read_only, without_messages, without_option_values

MENTION_RE = re.compile(
    r"\.claude[/\\]+(?:hooks|settings|state)|\.claude[/\\]*(?=$|[:\"'\s,;])|claude~\d|\.git[/\\]+hooks|\.githooks|managed-settings", re.IGNORECASE)
SIMPLE_COPY_RE = re.compile(
    r"-[rRafpPvnuidLhz]+|--(?:recursive|archive|force|verbose|update|no-clobber|preserve|interactive|delete|exclude|include|progress|checksum|human-readable|dry-run)(?:=.*)?"
    r"|-(?i:recurse|force|path|literalpath|dest\w*|verbose|passthru|container)|/[a-zA-Z]+(?::\S*)?")
# 保護対象の名前を渡しても、中身を書き換えない git の操作（書き換えるものは、対象のパスで別に判定する）
PLAIN_GIT = frozenset({"add", "commit", "tag", "push", "fetch", "stash", "notes", "merge", "branch", "remote"})
SCRIPTED_VERBS = frozenset({"ed", "ex", "vi", "vim", "sqlite3", "psql", "patch"})  # 標準入力の命令でファイルを書けるもの
EXTRACT_FOLDER:dict[str, re.Pattern[str]] = {
    "tar": re.compile(r"(?:-C|--directory)(?:=(.*))?"), "bsdtar": re.compile(r"(?:-C|--directory)(?:=(.*))?"), "unzip": re.compile(r"-d(.*)"),
    "7z": re.compile(r"-o(.+)"), "expand-archive": re.compile(r"(?i:-dest\w*)()"),
}


def _texts(args: list[Arg]) -> list[str]:
    return [v for a in args for v in (a.values or (a.text,))]


def _mentions(args: list[Arg], cwds: tuple[str, ...]) -> bool:
    return any(any(MENTION_RE.search(s) for s in a.shapes) or is_protected(a, cwds, claude_dir=True) or is_git_folder(a, cwds) for a in args)


def is_git_folder(arg: Arg, cwds: tuple[str, ...]) -> bool:
    """.git フォルダそのものか。"""
    return any(p.rstrip("/").endswith("/.git") for v in arg.values or () for p in canonical_paths(v, cwds))


def extract_target(cmd: Command) -> Arg | None:
    """アーカイブを展開するフォルダ。展開でなければ None。"""
    pattern, texts = EXTRACT_FOLDER.get(cmd.verb or ""), _texts(cmd.args)
    if pattern is None or cmd.verb in ("tar", "bsdtar") and not any(re.match(r"-?[a-zA-Z]*x|--(?:extract|get)", t) for t in texts[:2]):
        return None
    for index, arg in enumerate(cmd.args):
        m = pattern.fullmatch(arg.text)
        if m and m.group(1):
            return Arg(m.group(1), (m.group(1),))
        if m and index + 1 < len(cmd.args):
            return cmd.args[index + 1]
    plain = [a for a in cmd.args if not a.text.startswith("-")]
    return plain[1] if cmd.verb == "expand-archive" and len(plain) > 1 else Arg(".", (".",))


def judge_extract(cmd: Command) -> GateResult | None:
    """ホームや .claude への展開。中のファイル名が分からないため確認する。"""
    target = extract_target(cmd)
    if target is None:
        return None
    risky = is_protected(target, cmd.cwds, claude_dir=True) or covers_home_gate(target, cmd.cwds) or is_git_folder(target, cmd.cwds)
    return ask_unknown("保護対象を含むフォルダへの展開") if risky else None


def judge_mention(cmd: Command) -> GateResult | None:
    """ほかの判定で問題がなかったコマンドを、保護対象の名前の有無で見直す。"""
    if cmd.verb is None or cmd.delegated or cmd.verb in CODE_VERBS or is_read_only(cmd):
        return None
    args = without_messages(cmd.args) if cmd.verb in MESSAGE_VERBS else [*cmd.args, *(cmd.stdin if cmd.verb in SCRIPTED_VERBS else [])]
    if cmd.verb == "git" and git_subcommand(_texts(args)) in PLAIN_GIT or cmd.verb in ("gh", "glab") or not _mentions(args, cmd.cwds):
        return None
    if cmd.verb in COPY_VERBS | MOVE_VERBS:
        options = [a.text for a in without_option_values(cmd) if a.text.startswith("-") and a.text != "-"]
        if all(SIMPLE_COPY_RE.fullmatch(t) for t in options):
            return None
    return ask_unknown(f"保護対象の名前を渡す、影響を確定できない操作（{cmd.verb}）")
