# tests/reference/gate_exemptions.py
"""品質規則の免除。AI は申請だけができ、人間が入力欄に [Allow 番号] と書いたときだけ有効になる。

書式: # gate: allow[規則ID] - 理由（10文字以上）   ※ 対象と同じ行か、直前の行に書く
番号は「規則・ファイル・理由・対象コード（try 文全体や関数名を含む）・同じ申請の何件目か」から作る。
どれかが変わると番号も変わり、承認は効かなくなる。
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import Counter

from audit_types import RULES, Finding, squash
from gate_git import path_key
from gate_session import SessionStore

COMMENT_RE = re.compile(r"(?:^|\s)(?:#|//|/\*|<!--)\s*gate:\s*allow(?:\[\s*([A-Z]+(?:-[A-Z]+)*-\d+)\s*\])?\s*-\s*(\S.{9,200})")
APPROVE_RE = re.compile(r"^\s*\[allow\s+((?:[0-9a-f]{10}[\s,]*)+)\]", re.IGNORECASE)


def _comment_for(finding: Finding, lines: list[str], same_line: list[Finding]) -> str | None:
    """指摘に対応する免除コメントの理由。規則IDの省略は、その行で免除できる指摘が1件だけのときに限る。"""
    for number in (finding.line, finding.line - 1):
        if not 1 <= number <= len(lines):
            continue
        m = COMMENT_RE.search(lines[number - 1])
        if m and (m.group(1) == finding.rule or (m.group(1) is None and len(same_line) == 1)):
            return squash(m.group(2))
    return None


def exemption_id(path: str, finding: Finding, reason: str, lines: list[str], order: int) -> str:
    """対象コード全体まで含めた申請番号。order は、同じ対象の何件目かを表す。"""
    target = "\n".join(line.rstrip() for line in lines[finding.line - 1:finding.end_line])
    if finding.size:  # 行数の免除は100行ごとに取り直す（1行の追加で失効させず、際限なく増えることも防ぐ）
        target = f"{finding.fingerprint}:{finding.size // 100}"
    source = "\x1f".join((finding.rule, path_key(path), reason, target, finding.context, str(order)))
    return hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()[:10]  # @slice-ok: 入力しやすい長さの申請番号


def _requests(path: str, lines: list[str], everything: list[Finding]) -> dict[Finding, tuple[str, str]]:
    """内容全体の指摘から、{指摘: (申請番号, 理由)} を作る。件数を全体で数え、1件の承認が複数に効くのを防ぐ。"""
    found: dict[Finding, tuple[str, str]] = {}
    seen: Counter[str] = Counter()
    for finding in sorted(everything, key=lambda f: (f.line, f.end_line)):
        if finding in found or not RULES[finding.rule].exemptable:
            continue
        peers = [f for f in everything if f.line == finding.line and RULES[f.rule].exemptable]
        reason = _comment_for(finding, lines, peers)
        if reason is not None:
            base = exemption_id(path, finding, reason, lines, 0)
            found[finding] = (exemption_id(path, finding, reason, lines, seen[base]), reason)
            seen[base] += 1
    return found


def apply_exemptions(store: SessionStore, path: str, content: str, findings: list[Finding],
                     everything: list[Finding]) -> tuple[list[Finding], dict[Finding, str]]:
    """(承認済みを除いた指摘, 申請中の番号) を返す。everything は、内容全体の指摘。"""
    requests = _requests(path, content.splitlines(), everything)
    kept: list[Finding] = []
    pending: dict[Finding, str] = {}
    for finding in findings:
        if finding not in requests:
            kept.append(finding)
            continue
        number, reason = requests[finding]
        row = store.db.execute("SELECT approved FROM ledger WHERE id=?", (number,)).fetchone()
        if row and row[0]:
            continue
        # 承認待ちの申請は、いま申請しているセッションのものにする（別のセッションの古い申請で塞がれないように）
        store.db.execute("INSERT INTO ledger VALUES(?,?,?,?,?,0,?) ON CONFLICT(id) DO UPDATE SET session=excluded.session, at=excluded.at WHERE approved=0",
                         (number, store.session, finding.rule, path, reason, int(time.time())))
        kept.append(finding)
        pending[finding] = number
    return kept, pending


def approve_from_prompt(store: SessionStore, prompt: str) -> list[str]:
    """人間の入力の先頭が [Allow 番号] なら、このセッションの申請を承認する。"""
    m = APPROVE_RE.match(prompt)
    approved: list[str] = []
    for number in re.findall(r"[0-9a-f]{10}", m.group(1).lower()) if m else []:
        row = store.db.execute("SELECT rule, path, reason FROM ledger WHERE id=? AND session=? AND approved=0",
                               (number, store.session)).fetchone()
        if row:
            store.db.execute("UPDATE ledger SET approved=1, at=? WHERE id=?", (int(time.time()), number))
            approved.append(f"{number} {row[0]} {row[1]}（{row[2]}）")
    return approved
