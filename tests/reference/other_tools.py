# tests/reference/other_tools.py
"""Bash・Read・Edit 以外のツール（MCP・WebFetch・検索）の判定。"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import urllib.parse
from typing import Any, Iterator

from gate_common import (
    SECRET_DIR_NAMES,
    GateResult,
    canonicalize_text,
    check_write_protection,
    is_allowed_env_sample,
    is_sensitive_path,
    join_cwd,
)
from shell_gate import check_shell_command, protected_decision, with_fix
from shell_tokens import expand_braces

SECRET_SAMPLES: tuple[str, ...] = (
    ".env", ".env.local", ".env.production", ".envrc", "prod.env",
    "server.key", "cert.pem", "id_rsa", "credentials.json", ".netrc",
)
NORMAL_SAMPLES: tuple[str, ...] = ("app.py", "index.ts", "README.md", "package.json", "src", "docs")
SHELL_KEY_RE = re.compile(r"(?:^|_)(?:commands?|cmd|cmdline|shell|script|commandline|bash|powershell)(?:$|_)", re.IGNORECASE)  # シェルのコマンドを渡す項目
MAYBE_SHELL_KEYS: frozenset[str] = frozenset({"input", "args", "argv", "arguments", "code", "stdin", "source", "line", "expression", "program", "sql"})  # コマンドかもしれない項目
FOLDER_KEYS = ("cwd", "workdir", "working_dir", "working_directory", "workingdirectory", "directory", "dir", "folder", "root", "base", "base_path", "parent")
NAME_KEYS = ("filename", "file_name", "file", "name", "path", "basename", "relative_path")
SAVE_KEY_RE = re.compile(r"(?:^|_)(?:save|out|output|dest|destination|target|to|export|download)(?:$|_)", re.IGNORECASE)
PATCH_PATH_RE = re.compile(r"^(?:\+\+\+|---|\*\*\* (?:Update|Add|Delete) File:)[ \t]+(?:[ab]/)?([^\t\r\n]+)", re.MULTILINE)
PATCH_KEYS = frozenset({"patch", "diff", "changes", "input"})
MAX_JSON = 200_000
TEXT_KEYS: frozenset[str] = frozenset({"content", "contents", "text", "body", "message", "description", "prompt", "title", "summary", "query", "old_string", "new_string"})
PATH_KEY_RE = re.compile(r"(?:^|[_\-])(?:path|file|filename|url|uri|dir|directory|folder|target|source|destination|dest|src|dst|from|to)s?(?:$|[_\-])", re.IGNORECASE)
READ_WORDS = frozenset({"read", "get", "list", "search", "find", "view", "show", "stat", "query", "describe", "info", "tree", "head", "tail", "context", "status", "logs"})
WRITE_WORDS = frozenset({
    "write", "edit", "create", "delete", "move", "copy", "set", "put", "update", "remove", "save", "append", "rename", "patch", "run", "exec", "execute",
    "insert", "replace", "upload", "apply", "install", "send", "post", "batch", "mkdir", "touch",
    "export", "dump", "clear", "reset", "drop", "truncate", "overwrite", "purge", "destroy", "sync", "push", "merge", "commit", "chmod", "chown", "download", "generate", "record",
    "restore", "import", "clone", "init", "screenshot", "extract", "unzip", "convert", "render", "start", "add",
})
# ファイルを変更しない、本体のツール
PASSIVE_TOOLS: frozenset[str] = frozenset({
    "Read", "Grep", "Glob", "WebFetch", "WebSearch", "ToolSearch", "TodoWrite", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "AskUserQuestion", "Skill",
    "Agent", "Task", "ExitPlanMode", "EnterPlanMode", "ListMcpResourcesTool", "ReadMcpResourceTool",
})


def is_targeted_glob(pattern: str) -> bool:
    """機密ファイルや機密フォルダを直接狙う検索パターンか。空白やカンマで並べた複数のパターンも調べる。"""
    pieces = [p for p in re.split(r"[\s,]+(?![^{}]*\})", pattern.replace("[^", "[!")) if p]
    return any(_is_targeted(p) for p in pieces)


def _is_targeted(pattern: str) -> bool:
    segments = [s for s in canonicalize_text(pattern).replace("\\", "/").split("/") if s]
    for index, segment in enumerate(segments):
        for alt in expand_braces(re.sub(r"\{([^{},]*)\}", r"\1", segment)):
            if re.fullmatch(r"[*?]*", alt):
                continue
            low = alt.lower()
            if any(fnmatch.fnmatchcase(name, low) for name in SECRET_DIR_NAMES) and not any(fnmatch.fnmatchcase(n, low) for n in NORMAL_SAMPLES):
                return True
            hits = index == len(segments) - 1 and any(fnmatch.fnmatch(s, alt) for s in SECRET_SAMPLES)
            if hits and not any(fnmatch.fnmatch(s, alt) for s in NORMAL_SAMPLES) and not is_allowed_env_sample(alt):
                return True
    return False


def _host_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """10進・8進・16進・省略形を含む IP アドレス。名前なら None。"""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pieces = host.split(".")
    if len(pieces) > 4 or not all(re.fullmatch(r"0x[0-9a-f]*|\d+", p) for p in pieces):
        return None
    try:
        numbers = [int(p[2:] or "0", 16) if p.startswith("0x") else int(p, 8 if len(p) > 1 and p.startswith("0") else 10) for p in pieces]
        value = numbers[-1] + sum(n << (24 - 8 * i) for i, n in enumerate(numbers[:-1]))
        return ipaddress.IPv4Address(value)
    except ValueError:  # 範囲外の数値。接続先を判断できないので、メタデータの IP と同じ扱いにする
        return ipaddress.IPv4Address("169.254.0.0")


def check_webfetch(url: str) -> GateResult:
    """取得先の URL。メタデータの配布元は拒否し、ほかは確認する。"""
    parsed = urllib.parse.urlparse(canonicalize_text(url).strip())
    if parsed.scheme not in {"http", "https"}:
        return GateResult.deny(f"許可されない WebFetch スキーム: {parsed.scheme} → http か https の URL を使う")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or host in ("metadata.google.internal", "metadata", "instance-data"):
        return GateResult.deny(f"メタデータホストへの SSRF 遮断: {host} → 公開ページの URL を使う")
    ip = _host_address(host)
    if ip is None:
        return with_fix(GateResult.ask(f"外部URL取得: {host}"))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_link_local or str(ip) in ("fd00:ec2::254", "100.100.100.200"):
        return GateResult.deny(f"リンクローカル/メタデータIPへの SSRF 遮断: {host} → 公開ページの URL を使う")
    if ip.is_private or ip.is_loopback or ip.is_reserved:
        return GateResult.ask(f"ローカル/プライベートIPへのアクセス: {host} → 接続先と理由を示して承認を得る")
    return with_fix(GateResult.ask(f"外部URL取得: {host}"))


def _parsed(text: str) -> Any:
    """文字列として渡された JSON。読めなければ None（ただの文字列）。"""
    try:
        return json.loads(text)
    except ValueError:
        return None


def runs_shell(key: str) -> bool:
    """シェルのコマンドを渡す項目名か。"""
    return bool(SHELL_KEY_RE.search(re.sub(r"([a-z])([A-Z])", r"\1_\2", key).replace("-", "_")))


def iter_strings(value: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """入れ子の中の文字列を (項目名, 値) で返す。文字列だけの配列、フォルダと名前の組は、つないだものも返す。"""
    if isinstance(value, str):
        yield key, value
        if key.lower() in PATCH_KEYS:
            yield from (("path", p.strip()) for p in PATCH_PATH_RE.findall(value))
        if value.lstrip()[:1] in ("{", "[") and len(value) < MAX_JSON and key.lower() not in TEXT_KEYS:
            yield from iter_strings(_parsed(value), key)
    elif isinstance(value, dict):
        low = {str(k).lower(): v for k, v in value.items() if isinstance(v, str)}
        yield from (("path", f"{low[f]}/{low[n]}") for f in FOLDER_KEYS for n in NAME_KEYS if f in low and n in low)
        for k, v in value.items():
            yield "", str(k)  # {パス: 内容} の形に備え、項目名も調べる
            yield from iter_strings(v, str(k))
    elif isinstance(value, list):
        if len(value) > 1 and all(isinstance(v, str) for v in value):
            yield key, " ".join(value)
        for v in value:
            yield from iter_strings(v, key)


def is_reading_tool(tool_name: str) -> bool:
    """名前から、読み取りだけのツールと分かるか。"""
    if tool_name in PASSIVE_TOOLS:
        return True
    words = set(re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", tool_name.rsplit("__", 1)[-1]).lower()))
    return bool(words & READ_WORDS) and not words & WRITE_WORDS


def _is_path_like(key: str, text: str) -> bool:
    if not text or len(text) > 4096 or "\n" in text:
        return False
    named = re.sub(r"([a-z])([A-Z])", r"\1_\2", key)
    if PATH_KEY_RE.search(named):
        return True
    if key.lower() not in TEXT_KEYS and re.match(r"(?:[A-Za-z]:|~|\.{1,2})?[\\/]", text):
        return True
    return key.lower() not in TEXT_KEYS and not re.search(r"\s", text) and bool(re.search(r"[/\\]|^\.", text))


def check_other_tool(tool_name: str, tool_input: dict[str, Any], cwd: str) -> GateResult:
    """MCP など。コマンドとパスらしき項目をすべて調べる。deny は ask より優先する。"""
    asked: GateResult | None = None
    folder = next((v for k, v in tool_input.items() if str(k).lower() in FOLDER_KEYS[:5] and isinstance(v, str) and v), "")
    shell_cwd = join_cwd(folder, cwd) if folder else cwd
    for key, text in iter_strings(tool_input):
        found = GateResult.allow()
        if runs_shell(key):
            found = check_shell_command(text, tool_name, shell_cwd)
        elif key.lower() in MAYBE_SHELL_KEYS:
            found = protected_decision(text, tool_name, shell_cwd)[0] or found
        if found.allowed and _is_path_like(key, text):
            path, reading = join_cwd(text, cwd), is_reading_tool(tool_name) and not SAVE_KEY_RE.search(key)
            blocked, message = is_sensitive_path(path, gate_read=reading)
            found = GateResult.deny(message) if blocked else GateResult.allow() if reading else check_write_protection(path)
        if found.decision == "deny":
            return with_fix(found)
        asked = asked or (None if found.allowed else with_fix(found))
    return asked or GateResult.allow()
