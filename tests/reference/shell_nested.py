# tests/reference/shell_nested.py
"""別のコマンドを実行するコマンド（bash -c、sudo、xargs、find -exec など）から、中身を取り出す。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from shell_scope import UNKNOWN, Arg, Command, make_arg, produced_text
from shell_tokens import BASH, POWERSHELL, WILD

SHELLS = {"bash": BASH, "sh": BASH, "zsh": BASH, "dash": BASH, "ksh": BASH, "cmd": POWERSHELL, "pwsh": POWERSHELL, "powershell": POWERSHELL}
# 前置きのコマンド: 値を取るオプション
WRAPPERS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}), "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-D"}), "doas": frozenset({"-u", "-C"}),
    "exec": frozenset({"-a"}), "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}), "nice": frozenset({"-n"}), "ionice": frozenset({"-c", "-n"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}), "time": frozenset({"-f", "-o"}), "flock": frozenset({"-w", "-E"}), "chroot": frozenset(),
    **{name: frozenset() for name in ("nohup", "command", "builtin", "winpty", "start", "busybox", "setsid", "coproc", "unbuffer", "chronic")},
}
SKIP_WORDS = {"timeout": 1, "flock": 1, "chroot": 1}  # オプションの後にある、コマンドではない語の数
RUNNERS = {"uv": ("run",), "poetry": ("run",), "pipenv": ("run",), "pdm": ("run",), "hatch": ("run",), "rye": ("run",), "conda": ("run",),
           "npm": ("exec", "x"), "pnpm": ("exec",), "yarn": ("exec",), "npx": (), "bunx": ()}
RUNNER_VALUES = frozenset({"--with", "--python", "-p", "--project", "--directory", "--env-file", "--extra", "--group", "--package", "-n", "--name", "--prefix"})
XARGS_VALUES = frozenset({"-I", "-n", "-a", "-P", "-d", "-L", "-s", "-E"})
SCRIPT_OPTION_VERBS = frozenset({"su", "script", "flock", "npm", "npx", "runuser"})
ASSIGN_WORD_RE = re.compile(r"^[A-Za-z_]\w*=")
DASH_RE = re.compile(r"^[\u2010-\u2015\u2212]")


@dataclass
class Plan:
    """中身の取り出し結果。scripts は (文法, 本文)、本文が None なら確定不能。inner は実行されるコマンドの引数列。"""

    scripts: list[tuple[str, str | None]] = field(default_factory=list)
    inner: list[list[Arg]] = field(default_factory=list)
    delegated: bool = False
    folder: Arg | None = None  # env -C DIR のように、中身を実行する場所


def flag_text(arg: Arg, slash: bool = False) -> str:
    """オプションの文字列。全角や長いダッシュを - にそろえる。slash なら /c 形式も - にする。"""
    text = DASH_RE.sub("-", arg.text.lower())
    return "-" + text.lstrip("/") if slash and text.startswith("/") else text


def is_encoded_flag(arg: Arg) -> bool:
    """PowerShell の -EncodedCommand（省略形を含む）か。"""
    return bool(re.fullmatch(r"-e(?:c|n\w*)?", flag_text(arg, slash=True)))


def _skip_options(args: list[Arg], valued: frozenset[str], skip: int = 0) -> int:
    """オプションとその値を飛ばした位置。"""
    index = 0
    while index < len(args):
        text = args[index].text
        if text == "--":
            index += 1
            break
        if text in valued:
            index += 2
        elif text.startswith("-") or re.fullmatch(r"/[a-z]", text) or ASSIGN_WORD_RE.match(text):
            index += 1
        elif skip:
            skip -= 1
            index += 1
        else:
            break
    return index


def _texts(arg: Arg | None) -> list[str | None]:
    if arg is None:
        return []
    return [None] if arg.values is None else list(arg.values)


def _joined(args: list[Arg]) -> str | None:
    if any(a.values is None for a in args):
        return None
    return " ".join((a.values or ("",))[0] for a in args)


def _chosen_folder(args: list[Arg], pattern: str) -> Arg | None:
    """実行する場所を変えるオプションの値。"""
    for index, arg in enumerate(args):
        m = re.fullmatch(rf"(?:{pattern})(?:=(.*))?", arg.text, re.IGNORECASE if "-wo" in pattern else 0)
        if m and m.group(1):
            return make_arg(m.group(1), tuple(s.split("=", 1)[-1] for s in arg.shapes))
        if m and index + 1 < len(args):
            return args[index + 1]
    return None


def _shell_plan(cmd: Command, dialect: str) -> Plan:
    """bash -c / pwsh -Command / cmd /c と、標準入力で渡されたスクリプト。"""
    is_bash, is_cmd = dialect == BASH, cmd.verb == "cmd"
    plan = Plan([(dialect, t) for body in cmd.stdin for t in _texts(body)])
    flag = re.compile(r"-\w*c\w*" if is_bash else r"-[ck]" if is_cmd else r"-c(?:o\w*)?")
    for index, arg in enumerate(cmd.args):
        text = flag_text(arg, slash=not is_bash)
        rest = cmd.args[index + 1:]
        if not is_bash and not is_cmd and is_encoded_flag(arg):
            return Plan([(dialect, None)])
        if flag.fullmatch(text):
            while is_bash and rest and re.match(r"^(?:[-+]\w*|--[\w-]*)$", rest[0].text):  # bash -c -e -- 'x'
                rest = rest[1:]
            texts = _texts(rest[0] if rest else None) if is_bash else [_joined(rest)]
            plan.scripts += [(dialect, _from_cmd(t) if is_cmd and t else t) for t in texts]
            break
        if not is_bash and not is_cmd and not text.startswith("-") and not text.endswith(".ps1") and " " in text:
            plan.scripts.append((dialect, _joined(cmd.args[index:])))
            break
        if is_bash and not text.startswith(("-", "+")) and (not index or cmd.args[index - 1].text not in ("-o", "-O", "+o", "--rcfile", "--init-file")):
            break
    if not plan.scripts and cmd.piped and not any(not a.text.startswith("-") for a in cmd.args):
        plan.scripts.append((dialect, produced_text(cmd.piped[-1])))
    plan.delegated = bool(plan.scripts) and all(t is not None for _, t in plan.scripts)
    plan.folder = None if is_bash or is_cmd else _chosen_folder(cmd.args, r"-wo\w*|-wd")
    return plan


def _from_cmd(text: str) -> str:
    """cmd の本文を PowerShell の文法で読めるようにする。' と # は cmd では普通の文字。"""
    text = re.sub(r"%(?:USERPROFILE|HOME)%", "~", text.replace("^", ""), flags=re.IGNORECASE)
    return text.replace("'", "`'").replace("#", "`#")


def _option_script(cmd: Command) -> Plan | None:
    """su -c、script -c、npm exec -c のように、オプションの値がスクリプトになるもの。"""
    for index, arg in enumerate(cmd.args):
        attached = re.match(r"^--(?:command|call|session-command)=(.*)$", arg.text, re.DOTALL)
        if attached:
            return Plan([(BASH, t.split("=", 1)[1] if t else None) for t in _texts(arg)])
        if re.fullmatch(r"-\w*c|--command|--call|--session-command", arg.text):
            return Plan([(BASH, t) for t in _texts(cmd.args[index + 1] if index + 1 < len(cmd.args) else None)])
    return None


def xargs_inner(cmd: Command) -> list[Arg]:
    """xargs が実行するコマンド。受け取る値は、前の出力が分かればそれを、分からなければ WILD を入れる。"""
    start = _skip_options(cmd.args, XARGS_VALUES)
    inner = cmd.args[start:]
    if not inner:
        return []
    text = produced_text(cmd.piped[-1]) if cmd.piped else None
    given = make_arg("(入力)", UNKNOWN) if text is None else make_arg(text, tuple(text.split()) or ("",))
    holder = next((a.text[2:] or cmd.args[i + 1].text for i, a in enumerate(cmd.args[:start]) if a.text.startswith("-I") and i + 1 < len(cmd.args)), None)
    return [*inner, given] if holder is None else [_filled(a, holder, given) for a in inner]


def _filled(arg: Arg, holder: str, given: Arg) -> Arg:
    """{} などの置き場所に、受け取る値を入れる。"""
    if holder not in arg.text:
        return arg
    return make_arg(arg.text, tuple(shape.replace(holder, v) for shape in arg.shapes for v in given.shapes))


def exec_clauses(cmd: Command) -> list[list[Arg]]:
    """find の -exec / -ok の中身をすべて取り出す。{} は WILD にする。"""
    clauses: list[list[Arg]] = []
    current: list[Arg] | None = None
    for arg in cmd.args:
        if re.fullmatch(r"-(?:exec|execdir|ok|okdir)", arg.text):
            current = []
            clauses.append(current)
        elif current is not None and arg.text in (";", "+"):
            current = None
        elif current is not None:
            current.append(_filled(arg, "{}", make_arg("{}", UNKNOWN)))
    return clauses


def _wrapper_plan(cmd: Command, verb: str) -> Plan:
    args = cmd.args
    split = next((i for i, a in enumerate(args) if a.text in ("-S", "--split-string")), None) if verb == "env" else None
    if split is not None:
        return Plan([(BASH, t) for t in _texts(args[split + 1] if split + 1 < len(args) else None)])
    start = _skip_options(args, WRAPPERS[verb], SKIP_WORDS.get(verb, 0))
    writes_log = verb == "start" or verb == "time" and any(a.text.startswith(("-o", "--output")) for a in args[:start])
    folder = _chosen_folder(args[:start], "-C|--chdir" if verb == "env" else "-D|--chdir") if verb in ("env", "sudo") else None
    return Plan(inner=[args[start:]] if args[start:] else [], delegated=bool(args[start:]) and not writes_log, folder=folder)


def expand(cmd: Command) -> Plan:
    """コマンドが実行する中身を返す。ほかのコマンドを実行しないものは空。"""
    verb, args = cmd.verb or "", cmd.args
    if verb in SHELLS:
        return _shell_plan(cmd, SHELLS[verb])
    if verb in SCRIPT_OPTION_VERBS and (found := _option_script(cmd)):
        return found
    if verb in WRAPPERS:
        return _wrapper_plan(cmd, verb)
    if verb in RUNNERS and (not RUNNERS[verb] or (args and args[0].text in RUNNERS[verb])):
        body = args[1:] if RUNNERS[verb] else args
        start = _skip_options(body, RUNNER_VALUES)
        return Plan(inner=[body[start:]] if body[start:] else [], delegated=bool(body[start:]), folder=_chosen_folder([*args[:1], *body[:start]], "--directory|--prefix"))
    if verb == "watch":
        return Plan([(BASH, _joined(args[_skip_options(args, frozenset({"-n", "--interval"})):]))])
    if verb == "trap" and args and not args[0].text.startswith("-"):
        return Plan([(BASH, t) for t in _texts(args[0])], delegated=args[0].values is not None)
    if verb == "eval":
        return Plan([(BASH, _joined(args))])
    if verb in ("source", ".") and any(a.text in ("/dev/stdin", "/dev/fd/0") for a in args):
        texts = [t for body in cmd.stdin for t in _texts(body)] or [produced_text(cmd.piped[-1]) if cmd.piped else None]
        return Plan([(BASH, t) for t in texts])
    if verb == "xargs":
        inner = xargs_inner(cmd)
        return Plan(inner=[inner] if inner else [], delegated=bool(inner))
    if verb == "find":
        return Plan(inner=[c for c in exec_clauses(cmd) if c])
    return Plan()


__all__ = ["SHELLS", "WILD", "WRAPPERS", "Plan", "exec_clauses", "expand", "flag_text", "is_encoded_flag", "xargs_inner"]
