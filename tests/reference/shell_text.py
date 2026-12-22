# tests/reference/shell_text.py
"""コマンドのうち「実際に使われる文字列」だけを取り出す。機密名と難読化の検査で、説明文への誤反応を防ぐ。"""

from __future__ import annotations

import re

from shell_paths import secrets_in
from shell_scope import Arg, Command, native_path
from shell_tokens import WILD
from shell_verbs import CODE_VERBS, MESSAGE_VERBS, without_messages
from shell_walk import INJECTED

PRINT_VERBS = frozenset({"echo", "printf", "write-output", "write-host", "write-error", "write-warning", "write-verbose"})
SEARCH_VERBS = frozenset({"grep", "egrep", "fgrep", "rg", "select-string", "sls"})
COPY_STDIN_VERBS = frozenset({"cat", "tee"}) | MESSAGE_VERBS
SHOW_VERBS = frozenset({"cat", "bat", "batcat", "tac", "head", "tail", "less", "more", "nl", "od", "xxd", "hexdump", "strings", "base64", "paste", "get-content", "gc"})
DOCUMENT_RE = re.compile(r"\.(?:md|markdown|txt|rst|adoc)$", re.IGNORECASE)
PATTERN_GIVEN_RE = re.compile(r"-[a-zA-Z]*e[^\s-]|--reg")  # -eKEY や --rege のように、パターンの位置を確定できない書き方
PATH_OPTION_RE = re.compile(r"-(?:pat?h?|li\w*)", re.IGNORECASE)  # Select-String -Path / -LiteralPath
STRING = r"(?:'([^'\\]*)'|\"([^\"\\]*)\")"
CONCAT_RE = re.compile(rf"{STRING}\s*\+\s*{STRING}")
JOIN_RE = re.compile(rf"\[?((?:{STRING}\s*,\s*)+{STRING})\s*\]?\s*(?:\.join\(\s*(?:''|\"\")\s*\)|-join\s*(?:''|\"\"))")
ITEM_RE = re.compile(STRING)


def _search_words(args: list[Arg]) -> list[Arg]:
    """grep などの検索パターン。-e や -Pattern があればその値、なければ最初の語。見分けられなければ空（すべてファイルとみなす）。"""
    named = [b for a, b in zip(args, args[1:]) if re.fullmatch(r"-\w*e|--regexp|-pattern", a.text.lower())]
    named += [a for a in args if a.text.startswith("--regexp=")]
    if named or any(PATTERN_GIVEN_RE.match(a.text) for a in args):
        return named
    files = {id(b) for a, b in zip(args, args[1:]) if PATH_OPTION_RE.fullmatch(a.text)}
    return [a for a in args if not a.text.startswith("-") and id(a) not in files][:1]


def mark_spoken(commands: list[Command]) -> None:
    """文章や検索語の引数に印を付ける。展開で複数になる値や不明な値は、ファイルかもしれないので付けない。"""
    piped = {id(p) for c in commands for p in c.piped}
    for cmd in commands:
        if cmd.verb != INJECTED:
            cmd.spoken = [a for a in _names(cmd, piped) if len(a.values or ()) == 1 and not re.search(r"[*?\[{]", a.text)]


def _spoken(cmd: Command, piped: set[int]) -> list[Arg]:
    """操作の内容ではなく、文章や検索語として渡しているだけの引数。"""
    verb, args = cmd.verb or "", cmd.args
    if verb == INJECTED or verb in PRINT_VERBS and id(cmd) not in piped:
        return list(args)
    if verb in MESSAGE_VERBS:
        kept = {id(a) for a in without_messages(args)}
        return [a for a in args if id(a) not in kept or a.text.startswith(("--grep=", "-S", "-G"))]
    file_given = any(re.match(r"^-(?:\w*f$|-file)", a.text.lower()) for a in args)
    return _search_words(args) if verb in SEARCH_VERBS and not file_given else []


def _names(cmd: Command, piped: set[int]) -> list[Arg]:
    """ファイル名ではないと分かる引数。_spoken に、jq が取り出す項目名を加える。"""
    if cmd.verb == "jq" and not any(re.match(r"-\w*f|--from", a.text) for a in cmd.args):
        return [a for a in cmd.args if not a.text.startswith("-")][:1]
    return _spoken(cmd, piped)


def without_speech(raw: str, commands: list[Command]) -> str:
    """危険な操作の検査に使う文字列。元のコマンドから文章と検索語を除き、実際に動くコマンドの一覧を加える。"""
    piped = {id(p) for c in commands for p in c.piped}
    text = raw
    lines: list[str] = []
    for cmd in commands:
        spoken = [] if cmd.writes else _spoken(cmd, piped)
        for arg in spoken:
            word = arg.text.split("=", 1)[-1] if arg.text.startswith("--") else arg.text
            if len(word) > 2:
                text = next((text.replace(q, "''", 1) for q in (f"'{word}'", f'"{word}"', arg.text if "=" in arg.text else "\0") if q in text), text)
        documents = cmd.verb in MESSAGE_VERBS or cmd.verb in ("cat", "tee") and cmd.writes and all(DOCUMENT_RE.search(w.text) for w in cmd.writes)
        for body in cmd.stdin if documents else []:
            text = text.replace(body.text, "", 1) if body.text else text
        if cmd.verb != INJECTED:
            hidden = {id(a) for a in spoken}
            words = [cmd.verb or cmd.raw_verb, *(v for a in cmd.args if id(a) not in hidden for v in (a.values or (a.text,)))]
            lines.append(" ".join(words).replace("\n", " "))
    return "\n".join([text, *lines]).replace(WILD, "?")


def visible_text(commands: list[Command]) -> str:
    """コマンドごとに1行。画面に出すだけの文字列、検索パターン、コミットメッセージ、保存する本文は除く。"""
    piped = {id(p) for c in commands for p in c.piped}
    lines: list[str] = []
    for cmd in commands:
        verb = cmd.verb or ""
        spoken = {id(a) for a in _names(cmd, piped)}
        args = [a for a in cmd.args if id(a) not in spoken]
        bodies = [] if verb in COPY_STDIN_VERBS else cmd.stdin
        used = [cmd.raw_verb, *[v for a in [*args, *cmd.writes, *cmd.reads, *bodies] for v in (a.values or (a.text, *a.patterns))]]
        lines.append(" ".join(used))
    return "\n".join(lines).replace(WILD, "\u0001")


def folded_code(commands: list[Command], powershell_text: str) -> str:
    """プログラム本文と PowerShell の式の中で、分割した文字列をつないだもの。つなぐ所がなければ空文字。"""
    codes = [v for c in commands if c.verb in CODE_VERBS for a in [*c.args, *c.stdin] for v in (a.values or (a.text,))]
    texts = [t for t in [powershell_text, *codes] if CONCAT_RE.search(t) or JOIN_RE.search(t)]
    return fold_strings("\n".join(texts))


def fold_strings(text: str) -> str:
    """'a' + 'b' と ['a','b'].join('') を、つないだ文字列に置き換える。"""
    def _join(m: re.Match[str]) -> str:
        return "'" + "".join(a or b for a, b in ITEM_RE.findall(m.group(1))) + "'"
    text = JOIN_RE.sub(_join, text)
    for _ in range(8):  # @slice-ok: 9個以上に分けた連結は、動的な読み取りとして別に検出する
        folded = CONCAT_RE.sub(lambda m: "'" + "".join(g or "" for g in m.groups()) + "'", text)
        if folded == text:
            break
        text = folded
    return text


def _listed_roots(cmd: Command) -> list[str]:
    """名前を絞らずに一覧を出すコマンドなら、その起点。"""
    texts = [v for a in cmd.args for v in (a.values or (a.text,))]
    plain = [t for t in texts if not t.startswith("-")]
    if cmd.verb == "find":
        if any(re.match(r"^-i?(?:name|path|regex|wholename)$", t) for t in texts) or "d" in plain[1:]:
            return []
        first = next((i for i, t in enumerate(texts) if t.startswith("-")), len(texts))
        return texts[:first] or ["."]
    if cmd.verb == "ls" and any(re.match(r"^-\w*[aA]", t) for t in texts) or cmd.verb in ("get-childitem", "gci") and any(t.lower().startswith("-fo") for t in texts):
        return plain or ["."]
    return []


def _shows_pipeline(cmd: Command) -> bool:
    """gci -Force | Get-Content のように、PowerShell の一覧をパイプで受けて中身を表示するか。"""
    named = any(not a.text.startswith("-") for a in cmd.args)
    return cmd.verb in ("get-content", "gc", "cat", "type") and not named and any(p.verb in ("get-childitem", "gci") for p in cmd.piped)


def shows_listed_secrets(commands: list[Command]) -> bool:
    """一覧した名前をそのまま表示コマンドへ渡し、フォルダ直下の機密ファイルまで表示し得るか。"""
    if not any(_shows_pipeline(c) or c.verb in SHOW_VERBS and any(a.values is None and set(s) <= {WILD, ".", "/"} for a in c.args for s in a.shapes) for c in commands):
        return False
    return any(secrets_in(f"{cwd}/{root}" if not re.match(r"^(?:[A-Za-z]:|/)", native_path(root)) else native_path(root))
               for c in commands for root in _listed_roots(c) for cwd in c.cwds)
