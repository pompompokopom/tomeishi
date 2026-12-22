# tests/reference/shell_read.py
"""読み取りだけと言い切れる書き方の一覧。知らないオプションがあれば、変更し得るものとして扱う。"""

from __future__ import annotations

import re

# オプションの名前と、値を別の語で取るもの、オプション以外に書ける語の数（None は制限なし）
READ_OPTIONS: dict[str, tuple[re.Pattern[str], frozenset[str], int | None]] = {
    "sort": (re.compile(r"-[bcCdfghiMnRrsuVz]+|-[kt].*|--(?:numeric-sort|reverse|unique|ignore-case|human-numeric-sort|version-sort|stable|key|field-separator|parallel)(?:=.*)?"),
             frozenset({"-k", "-t", "--key", "--field-separator", "--parallel"}), None),
    "uniq": (re.compile(r"-[cdDuiz]+|-[fsw]\d*|--(?:count|repeated|unique|ignore-case)"), frozenset({"-f", "-s", "-w"}), 1),
    "xxd": (re.compile(r"-(?:[beEipu]+|ps|plain|[clsgo]\d*|cols|len)"), frozenset({"-c", "-l", "-s", "-g", "-o", "-cols", "-len"}), 1),
    "less": (re.compile(r"-[^oO-]+|--(?!log)[\w-]+(?:=.*)?|\+.*"), frozenset(), None),
    "tree": (re.compile(r"-[adfilpstuDrLIPN]+|--[\w-]+(?<!output)(?:=.*)?"), frozenset({"-L", "-I", "-P"}), None),
    "awk": (re.compile(r"-[Fv].*|--(?:field-separator|assign)(?:=.*)?"), frozenset({"-F", "-v"}), None),
}
SED_OPTION_RE = re.compile(r"-[nrEsuz]+e?.*|-e.*|--(?:quiet|silent|regexp-extended|separate|expression(?:=.*)?|null-data)", re.DOTALL)
ADDRESS = r"(?:\d+(?:~\d+)?|\$|/(?:[^/\\\n]|\\.)*/I?)"
SED_READ_RE = re.compile(
    rf"\s*(?:{ADDRESS}(?:,(?:\+\d+|~\d+|{ADDRESS}))?!?)?(?:[pdDPNnGgHhxl=]|[qQ]\d*|y/[^/\n]*/[^/\n]*/|s([^\w\s\\])(?:(?!\1)[^\\\n]|\\.)*\1(?:(?!\1)[^\\\n]|\\.)*\1[gpiI\d]*)?\s*(?:;|$)")
MAX_SED = 2000
PS_METHOD_RE = re.compile(r"^(?:delete|move|copy|write|create|replace|set|append|open|encrypt|decrypt|kill|stop|remove|clear)", re.IGNORECASE)
JSON_PREFIX = frozenset({"-X", "utf8", "-I", "-B", "-u", "-E", "-s"})


def options_are_read(verb: str, texts: list[str]) -> bool:
    """オプションがすべて一覧にあり、出力先になり得る余分な語がないか。"""
    known = READ_OPTIONS.get("awk" if verb in ("gawk", "mawk", "nawk") else verb)
    if known is None:
        return True
    pattern, valued, limit = known
    plain, index = 0, 0
    while index < len(texts):
        text = texts[index]
        if text.startswith("-") and text not in ("-", "--") or verb == "less" and text.startswith("+"):
            if not pattern.fullmatch(text):
                return False
            index += text in valued
        else:
            plain += text != "--"
        index += 1
    return limit is None or plain <= limit


def sed_is_read(texts: list[str]) -> bool:
    """表示・置換だけの sed か。書き込み（w）と実行（e）は、一覧にない命令なので False になる。"""
    scripts: list[str] = []
    index = 0
    plain: list[str] = []
    while index < len(texts):
        text = texts[index]
        attached = re.fullmatch(r"(?:--expression=|-[nrEsuz]*e)(.*)", text, re.DOTALL)
        if text.startswith("-") and text != "-" and not SED_OPTION_RE.fullmatch(text):
            return False
        if text == "--expression" or attached and not attached.group(1):
            index += 1
            scripts += texts[index:index + 1]
        elif attached:
            scripts.append(attached.group(1))
        elif not text.startswith("-"):
            plain.append(text)
        index += 1
    return all(_sed_script_is_read(s) for s in scripts or plain[:1])  # @slice-ok: -e がなければ、先頭の語が sed スクリプト


def _sed_script_is_read(script: str) -> bool:
    if len(script) > MAX_SED:
        return False
    for line in script.splitlines():
        position = 0
        while position < len(line):
            m = SED_READ_RE.match(line, position)
            if not m or m.end() == position:
                return False
            position = m.end()
    return True


def is_json_view(texts: list[str]) -> bool:
    """python -m json.tool FILE（出力先の指定なし）か。"""
    if "-m" not in texts:
        return False
    start = texts.index("-m")
    rest = texts[start + 1:]
    plain = [t for t in rest[1:] if t == "-" or not t.startswith("-")]
    return all(t in JSON_PREFIX for t in texts[:start]) and rest[:1] == ["json.tool"] and len(plain) <= 1


def evaluates_text(verb: str, texts: list[str]) -> bool:
    """test -v 'a[$(x)]' のように、引用符の中の置換を実行し得る書き方か。"""
    return verb in ("test", "[", "[[", "((", "printf", "read", "let", "unset") and any("[" in t and ("$(" in t or "`" in t) for t in texts)


def calls_method(texts: list[str]) -> bool:
    """ForEach-Object Delete のような、メンバー名での呼び出しか。"""
    return any(PS_METHOD_RE.match(t) for t in texts if not t.startswith("-"))
