# tests/reference/web_audit.py
"""Web 系コードの監査。コメントと文字列の中身に反応しないよう、先に空白へ置き換えてから照合する。

正規表現はすべて長さに上限を設ける（入力の長さの二乗で遅くなり、hook の制限時間を超えるのを防ぐ）。
"""

from __future__ import annotations

import re

from audit_types import Finding, squash

MARKUP_EXTS = frozenset({".html", ".htm", ".vue", ".svelte", ".astro"})
SCRIPT_TOKEN_RE = re.compile(
    r"(?P<text>'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`(?:[^`\\]|\\.)*`"
    r"|[=(,:;!&|?{}][ \t]{0,20}/(?![/*])(?:[^/\\\n\[]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n]){0,200}\]){1,500}/)|(?P<note>/\*[\s\S]*?(?:\*/|\Z)|//[^\n]*)", re.DOTALL)
MARKUP_NOTE_RE = re.compile(r"<!--[\s\S]*?(?:-->|\Z)|/\*[\s\S]*?(?:\*/|\Z)|^[ \t]*//[^\n]*", re.MULTILINE)
XSS_RE = re.compile(
    r"(?:\.|\[\s*[\"'`])(?:inner|outer)HTML(?:[\"'`]\s*\])?\s*(?:\+=|=(?!=))(?!\s*([\"'`])\1\s*(?:;|$))"
    r"|\[\s*[\"'`](?:inner|outer)[\"'`]\s*\+\s*[\"'`]HTML[\"'`]\s*\]\s*\+?=(?!=)"
    r"|\b(?:inner|outer)HTML\s*\??:(?!\s*(?:string|any|unknown|never|boolean|TrustedHTML)\b)|\.insertAdjacentHTML\s*\(|\.setHTMLUnsafe\s*\(|\.srcdoc\s*=(?!=)"
    r"|\)\s*\.html\(\s*[^)\s]|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b|\bv-html\s*=",
    re.IGNORECASE | re.MULTILINE,
)
EXEC_RE = re.compile(
    r"(?<![\w.$])eval\s*\(|\b(?:window|globalThis|self)\s*\.\s*eval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*[\"'`]"
    r"|child_process[\"']\s*\)\s*\.\s*exec(?:Sync)?\s*\(")
LOCAL = r"(?!localhost\b|127\.0\.0\.1\b)"
CDN_RE = re.compile(
    rf"<script\b[^<>]{{0,2000}}\ssrc\s*=\s*[\"']?\s*(?:https?:)?//{LOCAL}[^<>]{{0,2000}}"
    rf"|<link\b(?![^<>]{{0,2000}}\brel\s*=\s*[\"']?(?:canonical|alternate|author|icon|me|license|preconnect|dns-prefetch)\b)[^<>]{{0,2000}}\shref\s*=\s*[\"']?\s*(?:https?:)?//{LOCAL}[^<>]{{0,2000}}"
    rf"|@import\s+(?:url\()?\s*[\"']?(?:https?:)?//[^\s;]{{1,2000}}"
    rf"|\b(?:import|from)\s*\(?\s*[\"']https?://[^\"']{{1,2000}}|\bimportScripts\s*\(\s*[\"']https?://[^\"']{{1,2000}}"
    rf"|\.src\s*=\s*[\"'](?:https?:)?//{LOCAL}[^\"']{{1,2000}}\.m?js\b",
    re.IGNORECASE,
)
EMPTY_CATCH_RE = re.compile(
    r"\bcatch\s*(?:\([^)]{0,300}\))?\s*\{[\s;]*\}|\.catch\s*\(\s*(?:\(\s*\w{0,100}\s*\)|\w{1,100}|function\s*\(\s*\w{0,100}\s*\))\s*(?:=>)?\s*\{[\s;]*\}\s*\)")
JS_SKIP_RE = re.compile(
    r"\b(?:it|test|describe|suite|context)(?:\s*\.\s*\w{1,40}){0,3}(?:\s*\.\s*|\s*\[\s*[\"'])(?:skip|skipIf|only|todo|fails|failing)\b"
    r"|(?<![\w.$])(?:xit|xtest|xdescribe|xcontext|fit|fdescribe|ftest)\s*\(\s*[\"'`]")
OTHER_SKIP_RE = re.compile(r"\b[tb]\.Skip(?:Now|f)?\(|#\[\s*ignore\b|@(?:Disabled|Ignore)\b|\[(?:Ignore|Skip)\b")


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def without_notes(content: str, ext: str, drop_text: bool = False) -> str:
    """コメントを同じ長さの空白に置き換える。drop_text なら、文字列の中身も置き換える。"""
    if ext in MARKUP_EXTS or ext == ".css":
        return MARKUP_NOTE_RE.sub(lambda m: _blank(m.group(0)), content)

    def _repl(m: re.Match[str]) -> str:
        if m.group("note") is not None:
            return _blank(m.group(0))
        return m.group(0)[0] + _blank(m.group(0)[1:-1]) + m.group(0)[-1] if drop_text else m.group(0)
    return SCRIPT_TOKEN_RE.sub(_repl, content)


def match_findings(rule: str, detail: str, pattern: re.Pattern[str], content: str, scan: str | None = None, by_line: bool = True) -> list[Finding]:
    """正規表現に一致した場所を指摘にする。照合は scan、表示と比較は元の内容で行う。"""
    lines = content.splitlines()
    found: list[Finding] = []
    position, first = 0, 1
    for m in pattern.finditer(content if scan is None else scan):
        first += content.count("\n", position, m.start())
        position = m.start()
        last = first + m.group(0).count("\n")
        text = "\n".join(lines[first - 1:last]) if by_line else content[m.start():m.end()]
        rest = re.split(r";|\n\s*\n", content[m.end():m.end() + 2000], maxsplit=1)[0]  # @slice-ok: 文の残り。免除の対象範囲に使う
        found.append(Finding(rule, detail, first, last, squash(text), context=squash(m.group(0) + rest)))
    return found


def audit_web(content: str, ext: str) -> list[Finding]:
    """HTML / JavaScript / TypeScript / CSS の指摘。"""
    plain = without_notes(content, ext)
    found = match_findings("WEB-CDN-01", "外部のスクリプト・スタイル", CDN_RE, content, plain, by_line=False)
    if ext == ".css":
        return found
    bare = without_notes(content, ext, drop_text=True)
    found += match_findings("WEB-XSS-01", "innerHTML など", XSS_RE, content, plain)
    found += match_findings("WEB-EXEC-01", "eval や new Function など", EXEC_RE, content, plain)
    return found + match_findings("WEB-EXC-01", "空の catch", EMPTY_CATCH_RE, content, bare)


def audit_skips(content: str, ext: str) -> list[Finding]:
    """Python 以外のテストのスキップ・限定実行。"""
    pattern = OTHER_SKIP_RE if ext in (".go", ".rs", ".java", ".kt", ".cs") else JS_SKIP_RE
    return match_findings("TEST-SKIP-01", "テストのスキップ", pattern, content, without_notes(content, ext))
