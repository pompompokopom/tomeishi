# tests/reference/secret_scan.py
"""秘密鍵・トークン・接続文字列の直書きを探す。値そのものは記録せず、ハッシュだけを残す。"""

from __future__ import annotations

import hashlib
import re

from audit_types import Finding

SECRET_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("秘密鍵", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{16,}")),
    ("AWS のアクセスキー", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub のトークン", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{40,}\b")),
    ("API キー", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}|\bAIza[0-9A-Za-z_\-]{35}\b|\bxox[abprs]-[A-Za-z0-9\-]{20,}")),
    ("Webhook の URL", re.compile(r"\bhooks\.slack\.com/services/T\w+/B\w+/(\w{16,})|\bdiscord(?:app)?\.com/api/webhooks/\d+/([\w\-]{40,})")),
    ("接続文字列のパスワード", re.compile(r"\b[a-z][a-z0-9+]{1,20}://[^\s:/@\"'<>{}$]{1,100}:([^\s/@\"'<>{}$%*]{6,200})@[\w.\-\[]")),
)
PLACEHOLDER_RE = re.compile(r"example|sample|dummy|placeholder|change_?me|your[_\-]|^(?:pass(?:word|wd)?|secret|postgres|mysql|root|admin|test(?:ing)?|user(?:name)?)\d{0,4}$", re.IGNORECASE)


def _is_placeholder(value: str) -> bool:
    """公式の見本や、同じ文字の繰り返しなど、本物ではない値か。"""
    body = value.rsplit("_", 1)[-1] if value.startswith("gh") else re.sub(r"^(?:sk|xox[abprs])-(?:ant-|proj-)?", "", value)
    return bool(PLACEHOLDER_RE.search(value)) or len(set(body)) <= 2


def secret_findings(content: str, line_offset: int = 0) -> list[Finding]:
    """直書きされた認証情報。"""
    found: list[Finding] = []
    for label, pattern in SECRET_RES:
        for m in pattern.finditer(content):
            value = next((g for g in m.groups() if g), m.group(0))
            if label != "秘密鍵" and _is_placeholder(value):
                continue
            first = content.count("\n", 0, m.start()) + 1 + line_offset
            digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
            found.append(Finding("SEC-KEY-01", label, first, first + m.group(0).count("\n"), digest))
    return found
