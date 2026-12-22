# tests/reference/shell_scope.py
"""シェルの変数と現在地の簡易追跡。決められない部分は WILD の印にして残す（許可側へは倒さない）。"""

from __future__ import annotations

import glob
import itertools
import os
import re
from dataclasses import dataclass, field

from gate_drive import is_reachable
from shell_parse import Lexer
from shell_tokens import (
    BASH,
    MAX_EXPANSIONS,
    MAX_VALUE_CHARS,
    POWERSHELL,
    WILD,
    Part,
    ShellSyntaxError,
    Token,
    expand_braces,
    format_printf,
)

Values = tuple[str, ...] | None
UNKNOWN = (WILD,)
GIT_BASH_DRIVE_RE = re.compile(r"^/([A-Za-z])(?=/|$)")
ECHO_VERBS = frozenset({"echo", "write-output"})


@dataclass(frozen=True)
class Arg:
    """1つの引数。values は取り得る値の一覧で、確定できなければ None。shapes は不明な部分を WILD にした値。"""

    text: str
    values: Values
    patterns: tuple[str, ...] = ()

    @property
    def shapes(self) -> tuple[str, ...]:
        """確定した値か、WILD を含む値。"""
        return self.patterns or (UNKNOWN if self.values is None else self.values)


@dataclass
class Command:
    """実行され得る1つのコマンド。verb が None のときは、何が実行されるか確定できない。

    delegated は、中身を別の Command として調べ済みで、これ自体はファイルを変更しないことを表す。
    """

    verb: str | None
    args: list[Arg]
    writes: list[Arg]
    stdin: list[Arg]
    cwds: tuple[str, ...]
    cwd_unknown: bool
    piped: list["Command"] = field(default_factory=list)
    raw_verb: str = ""
    reads: list[Arg] = field(default_factory=list)
    delegated: bool = False
    spoken: list[Arg] = field(default_factory=list)  # 検索語や表示する文章。ファイル名として扱わない


def make_arg(text: str, raw: tuple[str, ...]) -> Arg:
    """WILD を含む値から引数を作る。"""
    known = not any(WILD in v for v in raw)
    return Arg(text, raw if known else None, () if known else raw)


def native_path(path: str) -> str:
    """Git Bash の /c/... を c:/... に直し、先頭の ~ を展開する。"""
    if path == "~" or path.startswith(("~/", "~\\")):
        path = os.path.expanduser("~") + path[1:]
    return GIT_BASH_DRIVE_RE.sub(r"\1:/", path) if os.name == "nt" else path


def verb_name(value: str) -> str:
    """/usr/bin/rm や RM.EXE を rm にそろえる。"""
    base = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|com)$", "", base)


class Scope:
    """変数と現在地。確実な変更だけを置き換え、条件付きの変更は両方の可能性を残す。"""

    def __init__(self, dialect: str, cwds: tuple[str, ...], env: dict[str, tuple[str, ...]], cwd_unknown: bool = False,
                 previous: tuple[str, ...] | None = None) -> None:
        self.dialect, self.cwds, self.cwd_unknown, self.previous = dialect, cwds, cwd_unknown, previous
        self.env: dict[str, tuple[str, ...]] = dict(env)

    def copy(self, dialect: str | None = None) -> Scope:
        """サブシェル用の複製を返す。"""
        return Scope(dialect or self.dialect, self.cwds, self.env, self.cwd_unknown, self.previous)

    def _key(self, name: str) -> str:
        return name.lower() if self.dialect == POWERSHELL else name

    def lookup(self, name: str) -> tuple[str, ...]:
        """変数の取り得る値。未定義・不明なら WILD。"""
        key = self._key(name)
        if key in self.env:
            return self.env[key]
        low = key.lower()
        if low == "pwd":
            return UNKNOWN if self.cwd_unknown else self.cwds
        if low == "oldpwd":  # hook 自身の環境変数の値は使わない
            return self.previous or UNKNOWN
        if low == "null" and self.dialect == POWERSHELL:
            return ("",)
        if low in ("home", "env:home"):
            return (os.path.expanduser("~"),)
        if self.dialect == POWERSHELL and not low.startswith("env:"):
            return UNKNOWN
        found = os.environ.get(low[4:].upper() if low.startswith("env:") else key)
        return UNKNOWN if found is None else (found,)

    def raw(self, parts: tuple[Part, ...]) -> tuple[str, ...]:
        """語の構成要素をつなげる。不明な部分は WILD にし、値が多すぎる要素も WILD にまとめる。"""
        choices: list[tuple[str, ...]] = []
        total = 1
        for part in parts:
            got = {"lit": lambda p: (p.text,), "var": lambda p: self.lookup(p.text), "sub": lambda p: self._substituted(p.text)}.get(
                part.kind, lambda _: UNKNOWN)(part)
            if total * max(1, len(got)) > MAX_EXPANSIONS:
                got = UNKNOWN
            total *= max(1, len(got))
            choices.append(got)
        if sum(max((len(v) for v in got), default=0) for got in choices) > MAX_VALUE_CHARS:
            return UNKNOWN
        return tuple(dict.fromkeys("".join(combo) for combo in itertools.product(*choices)))

    def _substituted(self, text: str) -> tuple[str, ...]:
        """$(echo x) と $(printf ...) だけは結果を求める。ほかは WILD。"""
        if len(text) > 1000 or not re.match(r"\s*(?:echo|printf|write-output)\s", text, re.IGNORECASE):
            return UNKNOWN
        try:
            tokens = [t for t in Lexer(text, self.dialect).tokenize() if t.text != "\n"]
        except ShellSyntaxError:
            return UNKNOWN
        words = [self.raw(t.parts) for t in tokens]
        if any(t.kind != "word" for t in tokens) or any(len(w) != 1 for w in words):
            return UNKNOWN
        found = echoed(words[0][0].lower(), [w[0] for w in words[1:]])
        return UNKNOWN if found is None else (found,)

    def values(self, parts: tuple[Part, ...]) -> Values:
        """確定した値の一覧。1つでも不明な部分があれば None。"""
        got = self.raw(parts)
        return None if any(WILD in v for v in got) else got

    def arg(self, tok: Token) -> Arg:
        """トークンを引数に変える。bash ではブレース展開と ~- の展開も行う。"""
        raw = self.raw(tok.parts)
        if self.dialect == BASH and tok.kind == "word":
            try:
                # 空白を含む語は引用符で囲んだ本文なので、中の {a,b} は展開されない
                raw = tuple(dict.fromkeys(v for item in raw for v in ((item,) if re.search(r"\s", item) else expand_braces(item))))
            except ShellSyntaxError:
                raw = UNKNOWN
            raw = tuple(v for item in raw for v in self._tilde(item))
        return make_arg(tok.text, raw or ("",))

    def _tilde(self, value: str) -> tuple[str, ...]:
        if value[:2] not in ("~-", "~+") or value[2:3] not in ("", "/"):
            return (value,)
        bases = self.lookup("OLDPWD" if value[1] == "-" else "PWD")
        return tuple(b + value[2:] for b in bases)

    def assign(self, name: str, raw: tuple[str, ...], certain: bool) -> None:
        """変数を設定する。確実でない代入は、以前の値も残す。"""
        key = self._key(name)
        if not certain and self.lookup(name) != UNKNOWN:
            raw = tuple(dict.fromkeys(self.lookup(name) + raw))
        self.env[key] = raw if 0 < len(raw) <= MAX_EXPANSIONS else UNKNOWN

    def change_dir(self, cmd: Command, certain: bool) -> bool:
        """cd の結果を反映する。移動が確実なら True。"""
        targets = [a for a in cmd.args if (not a.text.startswith("-") or a.text == "-") and not (a.text.lower() == "/d" and len(cmd.args) > 1)]
        values = targets[0].values if targets else ("~",)
        if cmd.verb == "pushd" and (not targets or re.match(r"^\+\d", targets[0].text)):  # 積んだ場所との入れ替え
            values = None
        if values == ("-",):
            values = self.previous
        before = self.cwds
        if values is None or cmd.verb in ("popd", "pop-location"):
            self.cwd_unknown, self.previous = True, None
            return False
        joined = [os.path.join(c, native_path(v)) for c in self.cwds for v in values]
        if any(re.search(r"[*?\[]", v) for v in values):
            hits = [h for path in joined if is_reachable(path) for h in glob.glob(path)]
            joined, certain = hits[:MAX_EXPANSIONS] or joined, certain and len(hits) == 1
        new = tuple(dict.fromkeys(joined))
        moved = certain and len(new) == 1 and is_reachable(new[0]) and os.path.isdir(new[0])
        self.previous = before if moved else tuple(dict.fromkeys((self.previous or ()) + before + new))
        self.cwds = new if moved else tuple(dict.fromkeys(before + new))[:MAX_EXPANSIONS]
        self.cwd_unknown = self.cwd_unknown and not moved
        return moved


def echoed(verb: str, values: list[str]) -> str | None:
    """echo / printf が出力する文字列。求められなければ None。"""
    if verb in ECHO_VERBS:
        while values and re.fullmatch(r"-[neE]+", values[0]):
            values = values[1:]
        return " ".join(values)
    if verb == "printf" and values and not values[0].startswith("-"):
        return format_printf(values[0], values[1:])
    return None


def produced_text(cmd: Command) -> str | None:
    """パイプの前のコマンドが出力する内容。echo / printf / 標準入力付きの cat だけを求める。"""
    if any(a.values is None or len(a.values) != 1 for a in [*cmd.args, *cmd.stdin]):
        return None
    if cmd.verb == "cat" and cmd.stdin and not cmd.args:
        return "\n".join((a.values or ("",))[0] for a in cmd.stdin)
    return echoed(cmd.verb or "", [(a.values or ("",))[0] for a in cmd.args])
