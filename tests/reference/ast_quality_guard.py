# tests/reference/ast_quality_guard.py
"""コード品質の監査。Python は構文木、Web 系と共通規則は正規表現で調べ、指摘の一覧を返す。"""

from __future__ import annotations

import json
import pathlib
import re

from audit_types import RULES, Finding, squash
from gate_common import GateResult
from py_audit import audit_python
from secret_scan import secret_findings
from web_audit import audit_skips, audit_web, match_findings

STUB_MARKER_RE = re.compile(
    r"(?:#|//|/\*|<!--)\s*(?:TODO|FIXME|XXX|HACK)\b"
)  # コメント内の大文字マーカーのみ
WEB_EXTS: frozenset[str] = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".html", ".htm", ".vue", ".svelte", ".astro"})
PY_EXTS: frozenset[str] = frozenset({".py", ".pyw", ".pyi"})
CODE_EXTS: frozenset[str] = WEB_EXTS | PY_EXTS | frozenset({
    ".css", ".ps1", ".sh", ".bat", ".cmd", ".go", ".rs", ".java", ".kt", ".cs", ".php", ".rb", ".yml", ".yaml",
})
# コードではないが、鍵の直書きだけは調べる形式
TEXT_EXTS: frozenset[str] = frozenset({".md", ".txt", ".toml", ".json", ".jsonc", ".ini", ".cfg", ".conf", ".xml", ".properties", ".sql", ".tf", ".example", ".sample", ".template"})
SHEBANG_RE = re.compile(r"^#!\s*\S+?(?:/env\s+(?:-S\s+)?|/)(python|node|deno|bun|bash|sh|zsh|dash|ruby|php)[\d.]*\b")
SHEBANG_EXTS = {"python": ".py", "node": ".js", "deno": ".ts", "bun": ".ts", "ruby": ".rb", "php": ".php"}
URL_CONTEXT_RE = re.compile(r"https?://|(?:src|href|url|import|from)\s*[=(]?\s*[\"']//", re.IGNORECASE)
EXT_URL_RE = re.compile(
    r"(?:https?:)?//(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:/\"'\s]|$))[A-Za-z0-9\-]{1,63}\.[A-Za-z0-9.\-]+", re.IGNORECASE)
SAFE_URL_LINE_RE = re.compile(
    r"rel\s*=\s*[\"']canonical[\"']|property\s*=\s*[\"']og:|<a\b[^<>]{0,2000}\bhref\s*=|https?://schema\.org|https?://www\.w3\.org/", re.IGNORECASE)
COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--)")


def code_ext(file_path: str, content: str) -> str:
    """拡張子。なければ1行目の #! から判断する。"""
    ext = pathlib.PurePath(file_path).suffix.lower()
    if ext:
        return ext
    m = SHEBANG_RE.match(content)
    return SHEBANG_EXTS.get(m.group(1), ".sh") if m else ""


def url_findings(content: str) -> list[Finding]:
    """外部 URL を含む行。コメントと、リンクとして表示するだけの行は除く。"""
    found: list[Finding] = []
    for number, line in enumerate(content.splitlines(), 1):
        if COMMENT_LINE_RE.match(line) or not URL_CONTEXT_RE.search(line) or SAFE_URL_LINE_RE.search(line):
            continue
        found.extend(Finding("NET-URL-01", m.group(0), number, number, squash(line)) for m in EXT_URL_RE.finditer(line))
    return found


def cell_code(source: str) -> str:
    """ノートブックのセルから、% と ! で始まる行を除いたコード。"""
    return "\n".join("" if line.lstrip().startswith(("%", "!")) else line for line in source.splitlines())


def _notebook_findings(content: str) -> list[Finding]:
    """.ipynb のコードセルを Python として調べる。"""
    try:
        cells = json.loads(content).get("cells", [])
    except (ValueError, AttributeError):
        return cell_findings(content, False)
    found: list[Finding] = []
    for cell in cells if isinstance(cells, list) else []:
        source = cell.get("source", "") if isinstance(cell, dict) else ""
        text = "".join(map(str, source)) if isinstance(source, list) else str(source)
        if isinstance(cell, dict) and cell.get("cell_type") == "code":
            found.extend(cell_findings(text, False))
    return found


def cell_findings(source: str, markdown: bool) -> list[Finding]:
    """ノートブックの1セル分。文章のセルは鍵の直書きだけを調べる。"""
    if markdown:
        return secret_findings(source)
    code = cell_code(source)
    return secret_findings(source) + match_findings("GEN-STUB-01", "TODO / FIXME など", STUB_MARKER_RE, code) + audit_python(code, whole_file=False)


def collect_findings(file_path: str, content: str, whole_file: bool = True) -> list[Finding]:
    """1ファイルの指摘をすべて集める。免除や、編集前との比較は呼び出し側が行う。"""
    ext = code_ext(file_path, content)
    if ext == ".ipynb":
        return _notebook_findings(content)
    found = secret_findings(content)
    if ext not in CODE_EXTS:
        return found
    found += match_findings("GEN-STUB-01", "TODO / FIXME など", STUB_MARKER_RE, content)
    if ext in PY_EXTS:
        return found + audit_python(content, whole_file, stubs_allowed=ext == ".pyi")
    if ext in WEB_EXTS or ext == ".css":
        found += audit_web(content, ext)
    return found + audit_skips(content, ext)


def describe(file_path: str, finding: Finding) -> str:
    """修正案付きの1行にする。"""
    rule = RULES[finding.rule]
    return f"{finding.rule} {file_path}:{finding.line} {rule.title}（{finding.detail}） → {rule.fix}"


def audit_code_content(file_path: str, content: str, is_full_file: bool) -> GateResult:
    """比較対象がない内容（新規ファイルや断片）を監査する。"""
    found = collect_findings(file_path, content, is_full_file) if content else []
    denied = [f for f in found if RULES[f.rule].decision == "deny"]
    if denied:
        return GateResult.deny("\n".join(describe(file_path, f) for f in denied))
    return GateResult.ask("\n".join(describe(file_path, f) for f in found)) if found else GateResult.allow()
