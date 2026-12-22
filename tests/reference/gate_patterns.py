# tests/reference/gate_patterns.py
"""Compiled regex tables for PreToolUse shell, secret, and bypass detection."""

from __future__ import annotations

import re

STRONG_TOKEN_RE = re.compile(
    r"(?<![\w.])(\.env(?:[.\-_][\w.\-]*)?|\.envrc|[\w.\-]{1,255}\.(?:pem|p12|pfx|jks|keystore|kdbx)"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)[\w.]*|\.(?:netrc|pgpass|npmrc|pypirc|git-credentials)"
    r"|credentials?\.(?:json|ya?ml|xml|ini|txt|csv)|\.ssh|\.aws|\.gnupg|\.kube)(?![\w])",
    re.IGNORECASE,
)
WEAK_TOKEN_RE = re.compile(r"(?<![\w.])([\w\-]{1,255}\.(?:env|key)|secrets)(?![\w.(\[])", re.IGNORECASE)
DOT_GLOB_RE = re.compile(r"(?:^|[\s/\\=:(])(\.[\w\-]{0,255}[*?\[{][^\s;&|]{0,1000})")
WORD_RE = re.compile(r"[^\s;&|<>()]+")

OBFUSCATION_RE = re.compile(
    r"(\bbase64\s+(?:-d|--decode)\b|\bxxd\s+-r\b|\bfrombase64string\b|\[char\]\s*\d"
    r"|\beval\s+|\bexec\s*\(|\bInvoke-Expression\b|\biex\b|\$IFS\b)",
    re.IGNORECASE,
)
BACKTICK_RE = re.compile(r"`[^`]+`")  # 構文を解釈できなかったときだけ使う
DYNAMIC_READ_RE = re.compile(
    r"(?:open|read_text|readfilesync|readfile|get-content|gc)\b[^;|&]*?"
    r"(?:['\"]\s*\+\s*['\"]|['\"]\s*-f\s*['\"]|\bchr\(|\.join\(|\.format\()",
    re.IGNORECASE,
)
ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\0?([0-7]{3})|\\u([0-9a-fA-F]{4})")

PROTECTED_MENTION_RE = re.compile(
    r"\.claude/(?:hooks|settings)|\.githooks|\b(?:guard|pre_tool_guard|verify_gate|ast_quality_guard)\.py\b"
    r"|disableallhooks|managed-settings|\.git/hooks|core\.hookspath|claude~\d|\.claude/state|auto_mode",
    re.IGNORECASE,
)
READONLY_VERBS: frozenset[str] = frozenset({
    "cat", "head", "tail", "less", "grep", "rg", "ls", "dir", "diff", "wc", "cd", "pwd",
    "type", "get-content", "gc", "select-string", "stat", "file", "sha256sum",
    "echo", "cut", "sort", "uniq", "tr", "basename", "dirname",
})
GATE_NAME_RE = re.compile(r"\bhooks\b|settings(?:\.local)?\.json", re.IGNORECASE)
HOME_HINT_RE = re.compile(r"~|\$\{?home\}?|%userprofile%|userprofile|home\(\)|expanduser|\.claude|\.cl[*?\[]|claude~\d",
                          re.IGNORECASE)
WRITE_HINT_RE = re.compile(
    r">|\s-i\b|--in-place|\b(?:mv|cp|rm|sed|tee|python|pwsh|powershell|set-content|add-content|out-file"
    r"|new-item|copy-item|move-item|remove-item|write_text|write_bytes|open)\b",
    re.IGNORECASE,
)
RULES_PATH_RE = re.compile(r"\.claude/(?:claude\.md|rules/)", re.IGNORECASE)

GIT = r"\bgit(?:\s+(?:-[Cc]\s+\S+|--[\w-]+(?:=\S+)?))*\s+"
DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pat, re.IGNORECASE | re.MULTILINE))
    for label, pat in (
        ("環境変数の一括出力",
         r"(?:^|[;&|(]\s*)(?:printenv|env(?:\s+-0)?|set|export(?:\s+-p)?|declare\s+-[a-z]*[px]|compgen\s+-e"
         r"|(?:get-childitem|gci|ls|dir|get-item)\s+env:[\\/*]*|cmd(?:\.exe)?\s+/+c\s+set)\s*(?:$|[;&|)])"),
        ("環境変数の一括出力",
         r"/proc/\S*environ|getenvironmentvariables\(|(?<!env=)(?<!env=dict\()(?<!env=\{\*\*)\bos\.environ\b(?!\s*(?:\.get|\[|\.setdefault))|process\.env\s*\)|\s-p\s+[\"']?process\.env[\"']?\s*(?:$|[;&|])|\$env:\*"),
        ("環境変数の一括出力",
         r"\bjq\b[^;&|\n]*\s[\"']?(?:env|\$ENV)[\"']?\s*(?:$|[;&|)])|\bperl\b[^\n]*%ENV\b(?!%)|\bruby\b[^\n]*(?:\b(?:p|pp|puts|print)[\s(]+ENV\b(?!\s*[\[.])|\bENV\.(?:to_|each|inspect|map))"
         r"|\bgetenv\(\s*\)|\$_ENV\s*\)|\((?:[^()\n]*[\s,(*])?environ\s*\)|\bconsole\.\w+\([^;\n]*process\.env\b(?!\s*[.\[?])|\bdeno\.env\.toobject\("),
        ("危険な強制再帰削除",
         r"\brm\s+(?:-[a-z]*\s+)*-[a-z]*(?:rf|fr)|\brm\s+(?:.*\s)?-r\b.*\s-f\b|\brm\s+(?:.*\s)?-f\b.*\s-r\b"
         r"|\brm\s+.*--recursive|remove-item\b.*-recurse|\bdel\s+/[sqf]|\b(?:rd|rmdir)\s+/s"
         r"|\bfind\b.*\s-delete\b|\bfind\b.*-exec\s+rm\b|shutil\.rmtree|\brmsync\(|\brm\(.*recursive"),
        ("Gitの強制push", GIT + r"push\b.*(?:\s-f\b|--force|\s\+\S)"),
        ("既定ブランチへの直接push", GIT + r"push\b.*\s(?:\S*:)?(?:refs/heads/)?(?:main|master)(?:\s|$)"),
        ("git reset --hard / clean", GIT + r"(?:reset\b.*--hard|clean\b)"),
        ("グローバル環境へのパッケージ導入",
         r"\b(?:npm|pnpm)\b(?=.*\b(?:i|install|add|link)\b)(?=.*(?:\s-g\b|--global\b|--location[= ]global\b))"
         r"|\byarn\s+global\b|\bpip[\d.]*(?:\.exe)?\b.*\binstall\b.*--user|\buv\s+pip\b.*--system"
         r"|\b(?:winget|choco|scoop|pipx|gem|conda|mamba)\s+install\b|\buv\s+tool\s+install\b"
         r"|\binstall-(?:module|package|script)\b"),
        ("永続的な環境変数・レジストリ変更", r"\bsetx\b|\breg(?:\.exe)?\s+(?:add|delete|import)\b|setenvironmentvariable\("),
        ("リンク（ジャンクション・シンボリックリンク）の作成",
         r"\bmklink\b|\bcreatejunction\b|\bos\.symlink\b|\.symlink_to\b|\bln\s+-[a-z]*s\b"
         r"|\bnew-item\b[^;|&]*-itemtype\s+(?:junction|symboliclink|hardlink)"),
        ("ディスク初期化・プロセス強制終了", r"\b(?:format\s+[a-z]:|diskpart|mkfs|dd\s+if=|format-volume|clear-disk|taskkill|stop-process|wscript)\b"),
    )
)

NETWORK_COMMANDS = r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\b"
ASK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pat, re.IGNORECASE | re.MULTILINE))
    for label, pat in (
        ("取得した内容の実行", NETWORK_COMMANDS + r"[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php|pwsh|powershell|cmd|iex)\b"
         r"|\b(?:ba|z|da|k)?sh\s+(?:-c\s+)?<?\(?\$?\(\s*(?:curl|wget)\b"),
        ("データの送信", NETWORK_COMMANDS + r"[^\n;&|]*\s(?:-d|--data[\w-]*|-F|--form[\w-]*|-T|--upload-file|--post-(?:data|file)|-body|-infile"
         r"|(?:-X|--request|-method)[\s=]*(?:post|put|patch|delete))(?=[\s=@]|$)|\b(?:scp|sftp|ftp|nc|ncat|socat|ssh)\b"
         r"|\b(?:requests|httpx|axios)\.(?:post|put|patch|delete|request)\(|\burlopen\([^()\n]{0,500},|\bmethod\s*[:=]\s*[\"']?(?:post|put|patch|delete)\b"),
        ("Git のリモート変更・push", GIT + r"(?:push|remote\s+(?:add|set-url|rename|remove|rm))\b"),
        ("外部通信",
         r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|ssh|scp|sftp|ftp|bitsadmin|nc|ncat|socat)\b"
         r"|" + GIT + r"(?:clone|fetch|pull|push|ls-remote|submodule|remote\s+(?:add|set-url|update))\b|start-bitstransfer"
         r"|\bcertutil\b.*-urlcache|\burlopen\(|\brequests\.(?:get|post|put|delete|head)\(|\bfetch\("
         r"|\bhttps?\.(?:get|request)\(|net\.webclient"),
        ("パッケージの追加・更新",
         r"\b(?:npm|pnpm)\s+(?:i|install|add|update)\b|\byarn\s+(?:add|install)\b|\bcargo\s+(?:add|install)\b"
         r"|\bgo\s+(?:get|install)\b|\buv\s+(?:add|pip|sync)\b|\bnpx\b|\buvx\b|\b(?:pnpm|yarn|bun)\s+dlx\b|\bbunx\b"),
        ("Gitの変更破棄・履歴変更",
         GIT + r"(?:checkout\s+(?:\S+\s+)?--\s|checkout\s+\.|restore\b(?!.*--staged)|branch\b.*\s(?:-[dD]\b|--delete)|rebase\b|commit\b.*--amend|reset\b|stash\s+(?:drop|clear)|checkout\s+(?:-f|--force)\b|switch\b.*(?:\s-f\b|--force|--discard-changes)"
         r"|filter-branch|reflog\s+expire)"),
        ("ファイル・フォルダ削除", r"(?:^|[;&|(]\s*)(?:rm|unlink|ri|del|erase|rd|rmdir|remove-item|truncate|shred)\b|\bgit\s+rm\b"),
    )
)

PS_RECURSE_RE = re.compile(r"\b(?:remove-item|ri|rm|rmdir|rd|del|erase)\b.*\s-r(?:e(?:c(?:u(?:r(?:se?)?)?)?)?)?\b", re.IGNORECASE)
BASH_NUL_RE = re.compile(r"\d?>\s*nul\b", re.IGNORECASE)
PIP_INSTALL_RE = re.compile(r"(?<!uv\s)\bpip[\d.]*(?:\.exe)?\b(?:\s+-\S+)*\s+install\b|-m\s+pip\b(?:\s+-\S+)*\s+install\b", re.IGNORECASE)
VENV_PIP_RE = re.compile(r"venv[\\/](?:scripts|bin)[\\/](?:python[\d.]*(?:\.exe)?[\"']?\s+-m\s+pip|pip[\d.]*(?:\.exe)?)\b|venv[\\/](?:scripts|bin)[\\/]activate\b.*&&\s*pip", re.IGNORECASE)
COMMIT_MSG_RE = re.compile(r"(\s-m\s*)(\"[^\"]*\"|'[^']*')")
