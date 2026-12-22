# tests/reference/stop_audit.py
"""完了前のコード監査。AI の操作で増え、いまも残っている指摘だけを、修正案付きで返す。

実行前のゲートを通らない変更（ヒアドキュメント・sed・スクリプトによる書き込みなど）もここで拾う。
"""

from __future__ import annotations

from ast_quality_guard import describe
from audit_types import Finding
from gate_exemptions import apply_exemptions
from gate_session import SessionStore, all_findings, read_code


def audit_touched(store: SessionStore, files: list[str]) -> list[str]:
    """AI が変更したファイルの、未解消の指摘を返す。"""
    errors: list[str] = []
    for path in files:
        content = read_code(path)
        if content is None:
            continue
        found: list[Finding] = sorted(store.remaining(path, content), key=lambda f: f.line)
        if not found:
            continue
        kept, pending = apply_exemptions(store, path, content, found, all_findings(path, content))
        for finding in kept:
            number = pending.get(finding)
            suffix = f"（免除には、ユーザーが入力欄の先頭に [Allow {number}] と書く承認が必要）" if number else ""
            errors.append(describe(path, finding) + suffix)
    return errors
