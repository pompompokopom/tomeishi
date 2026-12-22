# tests/reference/shell_verbs.py
"""コマンドの分類表。読み取り専用か、書き込み先はどの引数かを決める。"""

from __future__ import annotations

import re

from shell_nested import exec_clauses
from shell_read import calls_method, evaluates_text, is_json_view, options_are_read, sed_is_read
from shell_scope import Arg, Command, verb_name

READ_VERBS: frozenset[str] = frozenset({
    "", ":", "true", "false", "exit", "return", "break", "continue", "shift", "sleep", "wait", "set", "cd", "chdir",
    "pushd", "popd", "pwd", "cat", "bat", "batcat", "tac", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ls", "dir", "diff",
    "cmp", "comm", "wc", "nl", "od", "xxd", "hexdump", "strings", "type", "stat", "file", "du", "df", "tree",
    "md5sum", "sha1sum", "sha256sum", "cksum", "echo", "printf", "cut", "sort", "uniq", "tr", "column", "fold", "rev",
    "basename", "dirname", "realpath", "readlink", "which", "where", "whereis", "whoami", "date", "seq", "test", "[",
    "[[", "((", "read", "jq", "sed", "find", "git", "awk", "gawk", "unset", "select-string", "sls", "get-content", "gc",
    "get-childitem", "gci", "get-item", "gi", "get-itemproperty", "test-path", "resolve-path", "split-path",
    "join-path", "get-filehash", "get-acl", "measure-object", "select-object", "where-object", "foreach-object",
    "sort-object", "group-object", "format-table", "format-list", "format-hex", "out-string", "out-null",
    "write-output", "write-host", "compare-object", "convertfrom-json", "convertto-json", "get-location",
    "set-location", "sl", "push-location", "pop-location", "get-date", "foreach", "%", "?", "if", "-not",
})
GIT_READ: frozenset[str] = frozenset({
    "status", "diff", "log", "show", "ls-files", "ls-tree", "grep", "blame", "rev-parse", "rev-list", "cat-file",
    "describe", "shortlog", "check-ignore", "merge-base", "name-rev", "for-each-ref", "diff-tree", "diff-index", "--version",
})
GIT_VALUES = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"})
COPY_VERBS: frozenset[str] = frozenset({"cp", "copy", "copy-item", "cpi", "install", "rsync", "scp", "xcopy", "robocopy"})
MOVE_VERBS: frozenset[str] = frozenset({"mv", "move", "move-item", "mi"})
DESTRUCTIVE: frozenset[str] = frozenset({
    "rm", "rmdir", "rd", "del", "erase", "ri", "remove-item", "unlink", "shred", "ren", "rename", "rename-item", "rni",
})
# コピー系のオプションのうち、次の語を値として取るもの
COPY_VALUES = frozenset({"-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group"})
PS_COPY_VALUES = frozenset({"-erroraction", "-ea", "-errorvariable", "-ev", "-warningaction", "-wa", "-filter", "-exclude", "-include", "-credential"})
CODE_VERBS: frozenset[str] = frozenset({
    "python", "python3", "py", "pythonw", "node", "deno", "bun", "perl", "ruby", "php", "osascript", "lua", "luajit",
})
AWK_VERBS: frozenset[str] = frozenset({"awk", "gawk", "mawk", "nawk"})
SHELL_STDIN: frozenset[str] = frozenset({"bash", "sh", "zsh", "dash", "ksh", "pwsh", "powershell", "cmd", "source", ".", "iex"})
MESSAGE_VERBS: frozenset[str] = frozenset({"git", "gh", "glab"})
AWK_WRITE_RE = re.compile(r"[>|]|\bsystem\s*\(|\bgetline\b|@(?:include|load)|\bclose\s*\(")
# インタープリタごとの、本文を渡すオプション（直後に続けて書ける形を含む）と、値を取るオプション
CODE_FLAGS: dict[str, re.Pattern[str]] = {
    "python": re.compile(r"^-[bBdEhiIOPqsSuvVx?]*c(.*)$", re.DOTALL), "node": re.compile(r"^(?:-p?e|-p|--(?:eval|print)(?:=|$))(.*)$", re.DOTALL),
    "perl": re.compile(r"^-[a-zA-Z0]*?[eE](.*)$", re.DOTALL), "php": re.compile(r"^-[rBRE](.*)$", re.DOTALL), "ruby": re.compile(r"^-[a-zA-Z0]*?e(.*)$", re.DOTALL),
}
DEFAULT_CODE_FLAG = re.compile(r"^(?:-e|-p|--eval|--print)(?:=(.*))?$", re.DOTALL)
VALUED_FLAGS: dict[str, frozenset[str]] = {
    "python": frozenset({"-X", "-W", "-Q", "--check-hash-based-pycs"}), "php": frozenset({"-d", "-c"}), "ruby": frozenset({"-r", "-I", "-C"}), "lua": frozenset({"-l"}),
    "node": frozenset({"-r", "--require", "--import", "--input-type", "--loader", "--experimental-loader", "-C", "--conditions", "--env-file", "--title"}),
}


def _texts(cmd: Command) -> list[str]:
    return [v for a in cmd.args for v in (a.values or (a.text,))]


def _find_is_read(cmd: Command, texts: list[str]) -> bool:
    """削除や書き出しがなく、-exec の中身がすべて読み取りなら True。"""
    if any(re.match(r"^-(?:delete|fprint\w*|fls)$", t) for t in texts):
        return False
    for clause in exec_clauses(cmd):
        if not clause or clause[0].values is None:
            return False
        if not is_read_only(Command(verb_name(clause[0].values[0]), clause[1:], [], [], cmd.cwds, cmd.cwd_unknown)):
            return False
    return True


def git_subcommand(texts: list[str]) -> str:
    """git の下位コマンド名（-C や -c の値は飛ばす）。"""
    return texts[git_global_end(texts)].lower() if git_global_end(texts) < len(texts) else ""


def git_global_end(texts: list[str]) -> int:
    """下位コマンドの位置。これより前が、git 全体へのオプション。"""
    index = 0
    while index < len(texts):
        if texts[index] in GIT_VALUES:
            index += 2
        elif not texts[index].startswith("-") or texts[index] == "--version":
            break
        else:
            index += 1
    return index


def _git_is_read(texts: list[str]) -> bool:
    end = git_global_end(texts)
    injected = any(t.startswith(("-c", "--config-env", "--exec-path")) for t in texts[:end])
    risky = any(t.startswith(("--output", "--ext-diff", "--open-files-in-pager", "-O")) for t in texts[end + 1:])
    return git_subcommand(texts) in GIT_READ and not injected and not risky


def _awk_is_read(cmd: Command, texts: list[str]) -> bool:
    if cmd.stdin or any(a.values is None for a in cmd.args):
        return False
    return not any(AWK_WRITE_RE.search(t) for t in texts)


def is_read_only(cmd: Command) -> bool:
    """引数のファイルを変更しないコマンドなら True。リダイレクト先は別に調べる。"""
    verb, texts = cmd.verb, _texts(cmd)
    if cmd.delegated:
        return True
    if verb in ("python", "python3", "py"):
        return is_json_view(texts)
    if verb is None or verb not in READ_VERBS or not options_are_read(verb, texts) or evaluates_text(verb, texts):
        return False
    if verb == "find":
        return _find_is_read(cmd, texts)
    if verb == "sed":
        return sed_is_read(texts) and not any(a.values is None and a.text.startswith("-") for a in cmd.args)
    if verb in AWK_VERBS:
        return _awk_is_read(cmd, texts)
    if verb == "git":
        return _git_is_read(texts)
    if verb in ("foreach-object", "%"):
        return not calls_method(texts)
    if verb == "rg":
        return not any(t.startswith("--pre") for t in texts)
    if verb == "date":
        return not any(re.match(r"^(?:-s|--set)", t) for t in texts)
    return True


def language(verb: str | None) -> str:
    """python3 や pythonw を python にそろえる。"""
    return "python" if verb in ("python", "python3", "py", "pythonw") else "lua" if verb == "luajit" else verb or ""


def code_args(cmd: Command) -> list[Arg]:
    """python -c や標準入力で渡されたプログラム本文。"""
    if cmd.verb in AWK_VERBS:
        return [*cmd.stdin, *cmd.args]
    if cmd.verb not in CODE_VERBS:
        return []
    lang, found, index = language(cmd.verb), list(cmd.stdin), 0
    pattern, valued = CODE_FLAGS.get(lang, DEFAULT_CODE_FLAG), VALUED_FLAGS.get(lang, frozenset())
    while index < len(cmd.args):
        arg = cmd.args[index]
        matched = pattern.match(arg.text)
        if matched or lang in ("deno", "bun") and arg.text == "eval":
            rest = matched.group(1) if matched else None
            if rest:
                found.append(Arg(rest, None if arg.values is None else (rest,), arg.patterns))
            else:
                found += cmd.args[index + 1:index + 2]
                index += 1
            if lang == "python":
                break
        elif arg.text in valued:
            index += 1
        elif lang == "python" and arg.text == "-":
            break  # 標準入力がプログラム本体。残りの引数は sys.argv[1:] に入る
        elif not arg.text.startswith("-") or lang == "python" and arg.text.startswith("-m"):
            return []  # スクリプトやモジュールの実行。標準入力はプログラムではなくデータ
        index += 1
    return found


def reads_stdin_program(cmd: Command) -> bool:
    """パイプで受け取った内容をプログラムとして実行し得るか。"""
    if cmd.verb in SHELL_STDIN:
        return not any(re.match(r"^(?:-\w*c|-c\w+|/{1,2}[ck])$", a.text.lower()) for a in cmd.args)
    return cmd.verb in CODE_VERBS and not code_args(cmd) and all(a.text.startswith("-") for a in cmd.args)


def without_messages(args: list[Arg]) -> list[Arg]:
    """git commit -m や gh --body の本文はパスではないので除く。"""
    kept: list[Arg] = []
    previous = ""
    for arg in args:
        if not re.match(r"^(?:-[a-z]*m|--message|--body|--title|--notes|-b|-t)$", previous) and not re.match(r"^(?:-m.|--(?:message|body|title|notes)=)", arg.text, re.DOTALL):
            kept.append(arg)
        previous = arg.text
    return kept


def without_option_values(cmd: Command) -> list[Arg]:
    """cp -S .bak や Copy-Item -ErrorAction Stop の、値の語を除いた引数。"""
    posix = COPY_VALUES if cmd.verb in ("cp", "mv", "install") else frozenset({"-e", "--rsh"}) if cmd.verb == "rsync" else frozenset()
    kept: list[Arg] = []
    previous = ""
    for arg in cmd.args:
        if previous not in posix and previous.lower() not in PS_COPY_VALUES:
            kept.append(arg)
        previous = arg.text
    return kept


def write_targets(cmd: Command) -> list[Arg]:
    """書き込み・変更の対象になり得る引数。コピーはコピー先だけ、それ以外は全引数。"""
    if cmd.verb in ("gh", "glab") or cmd.verb == "git" and git_subcommand(_texts(cmd)) in ("commit", "tag", "stash", "merge", "notes"):
        return without_messages(cmd.args)
    if cmd.verb not in COPY_VERBS | MOVE_VERBS:
        return cmd.args
    bundled = r"|-[a-z]*t" if cmd.verb in ("cp", "mv", "install") else ""  # cp -vt DIR。rsync の -t は別の意味
    named = [i for i, a in enumerate(cmd.args) if re.match(rf"^(?:-t|--target-directory|-dest\w*{bundled})$", a.text.lower())]
    if named:
        return cmd.args[named[0] + 1:named[0] + 2]
    if any(re.match(r"^(?:-t.|--t[\w-]*=|--remove-source|-dest\w*:|/mov)", a.text.lower()) for a in cmd.args):
        return cmd.args
    plain = [a for a in without_option_values(cmd) if not re.match(r"^(?:-|/[a-z]+(?::\S*)?$)", a.text.lower())]
    if cmd.verb == "robocopy":
        return plain[1:2]
    return plain[-1:] if len(plain) > 1 else plain


def copy_sources(cmd: Command) -> list[Arg]:
    """コピー元（コピー先のフォルダ内にできる名前を求めるために使う）。"""
    if cmd.verb not in COPY_VERBS | MOVE_VERBS:
        return []
    targets = write_targets(cmd)
    return [a for a in cmd.args if a not in targets and not a.text.startswith("-")]


def merges_contents(cmd: Command) -> bool:
    """コピー元フォルダの中身を、コピー先フォルダへ直接混ぜるコピーか。"""
    if cmd.verb not in COPY_VERBS:
        return False
    by_flag = cmd.verb in ("rsync", "robocopy", "xcopy") or any(re.match(r"^-\w*T|^--no-target", a.text) for a in cmd.args)
    return by_flag or any(re.search(r"[/\\](?:\.|\*)?$", v) for a in copy_sources(cmd) for v in (a.values or ()))
