# tests/reference/shell_tokens.py
"""シェル解析で共有する型・上限・時間制限と、ブレース展開・ANSI-Cエスケープの処理。"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

BASH, POWERSHELL = "bash", "powershell"
WILD = "\ue000"  # 静的に決められない部分を表す印（私用領域の文字）。「どんな文字列にもなり得る」と読む
MAX_COMMAND_CHARS = 200_000
MAX_EXPANSIONS = 64
MAX_VALUE_CHARS = 65_536
TIME_LIMIT_SEC = 5.0
BRACE_RE = re.compile(r"\{([^{}]*,[^{}]*)\}")
RANGE_RE = re.compile(r"\{(-?\d{1,9}|[A-Za-z])\.\.(-?\d{1,9}|[A-Za-z])(?:\.\.-?\d+)?\}")
ANSI_ESCAPE_RE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|(?:u(?=[0-9a-fA-F])|U0{0,4}(?=[0-9a-fA-F]))([0-9a-fA-F]{1,4})|([0-7]{1,3})|(.))", re.DOTALL)
SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}


class ShellSyntaxError(ValueError):
    """引用符の閉じ忘れなど、構文を確定できない入力。"""


class ShellLimitError(ShellSyntaxError):
    """件数・長さ・時間の上限を超え、最後まで調べられない入力。"""


class Budget:
    """1つのコマンドの判定に使える時間。hook 全体の制限時間より前に、自分で打ち切る。"""

    _until = float("inf")

    @classmethod
    def start(cls) -> None:
        """計測を始める。"""
        cls._until = time.monotonic() + TIME_LIMIT_SEC

    @classmethod
    def check(cls) -> None:
        """時間を超えていたら例外にする（許可側へ倒さない）。"""
        if time.monotonic() > cls._until:
            raise ShellLimitError("判定の制限時間を超えました")


@dataclass(frozen=True)
class Part:
    """語の構成要素。kind は lit（文字列）/ var（変数名）/ sub（置換コマンド）/ unknown。"""

    kind: str
    text: str


@dataclass(frozen=True)
class Token:
    """kind は word / op / redir / heredoc。"""

    kind: str
    text: str
    parts: tuple[Part, ...] = ()


def _range_items(first: str, last: str) -> list[str]:
    """{1..3} や {a..c} の中身。"""
    if first.lstrip("-").isdigit() != last.lstrip("-").isdigit():
        return [first, last]
    numeric = first.lstrip("-").isdigit()
    low, high = (int(first), int(last)) if numeric else (ord(first), ord(last))
    if abs(high - low) >= MAX_EXPANSIONS:
        raise ShellLimitError("ブレース展開の件数が上限を超えています")
    step = 1 if high >= low else -1
    return [str(n) if numeric else chr(n) for n in range(low, high + step, step)]


def expand_braces(pattern: str) -> list[str]:
    """{a,b} と {1..3} を展開する。件数が上限を超えたら例外にする（計算量の爆発を防ぐ）。"""
    done: list[str] = []
    queue = [pattern]
    while queue:
        item = queue.pop()
        listed = BRACE_RE.search(item)
        found = listed or RANGE_RE.search(item)
        if not found:
            done.append(item)
        else:
            options = found.group(1).split(",") if listed else _range_items(found.group(1), found.group(2))
            queue.extend(item[:found.start()] + opt + item[found.end():] for opt in options)
        if len(done) + len(queue) > MAX_EXPANSIONS:
            raise ShellLimitError("ブレース展開の件数が上限を超えています")
    return done


def decode_ansi(text: str) -> str:
    """bash の $'...' に含まれる \\x7e などを文字へ戻す。"""
    def _repl(m: re.Match[str]) -> str:
        hex2, uni, octal, other = m.groups()
        if hex2 or uni:
            return chr(int(hex2 or uni, 16))
        return chr(int(octal, 8)) if octal else SIMPLE_ESCAPES.get(other, other)
    return ANSI_ESCAPE_RE.sub(_repl, text)


def format_printf(template: str, values: list[str]) -> str | None:
    """printf の結果。%s と %d だけに対応し、ほかの書式があれば None。"""
    if re.search(r"%(?![sd%])", template):
        return None
    queue = list(values)
    return decode_ansi(re.sub(r"%([sd%])", lambda m: "%" if m.group(1) == "%" else (queue.pop(0) if queue else ""), template))
