# tests/reference/audit_types.py
"""コード監査の規則表と、指摘の型。修正案は規則ごとに1行で持つ。"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    """decision は deny / ask。exemptable は人間の承認で免除できるか。"""

    decision: str
    exemptable: bool
    title: str
    fix: str


RULES: dict[str, Rule] = {
    "PY-SYNTAX-01": Rule("deny", False, "Python の構文エラー", "構文を直してから書き込む"),
    "PY-EXEC-01": Rule("deny", False, "危険な API", "subprocess.run([\"cmd\", \"引数\"], check=True, timeout=30) や json / ast.literal_eval を使う"),
    "PY-RISK-01": Rule("ask", True, "実行や復元につながる API", "渡す値を固定の候補に限るか、json など実行を伴わない形式を使う"),
    "PY-DYN-01": Rule("deny", False, "危険な API の動的な呼び出し", "動的に組み立てず、安全な API を直接呼ぶ"),
    "PY-DYN-02": Rule("ask", False, "呼び出し先を確定できない動的アクセス", "許可する名前の辞書を作り、そこから選ぶ"),
    "PY-EXC-01": Rule("deny", True, "例外の握りつぶし", "例外型を絞り、logging で記録するか raise で再送出する"),
    "PY-STUB-01": Rule("deny", True, "空の関数", "処理を実装する。抽象メソッドなら @abstractmethod を付ける"),
    "WEB-XSS-01": Rule("deny", True, "HTML の直接挿入", "textContent か createElement を使う"),
    "WEB-EXEC-01": Rule("deny", True, "文字列をコードとして実行", "関数を直接渡すか、JSON.parse / execFile（引数の配列）を使う"),
    "WEB-CDN-01": Rule("deny", False, "外部 CDN の読み込み", "ファイルを vendor/ に保存し、相対パスで読み込む"),
    "WEB-EXC-01": Rule("deny", True, "空の catch", "console.warn などで記録するか、throw で再送出する"),
    "GEN-STUB-01": Rule("deny", True, "未実装マーカー", "実装を終えてから書き込む"),
    "GEN-SIZE-01": Rule("deny", True, "行数の上限超過", "責務ごとにファイルか関数を分ける"),
    "TEST-SKIP-01": Rule("deny", True, "テストのスキップ・限定実行", "スキップを外し、失敗の原因を直す"),
    "SEC-KEY-01": Rule("deny", False, "秘密鍵・トークンの直書き", "環境変数から読み、値は書かない"),
    "NET-URL-01": Rule("deny", True, "外部 URL の追加", "ローカルのファイルか localhost を使う"),
}


@dataclass(frozen=True)
class Finding:
    """1件の指摘。

    fingerprint は行番号に依存しない照合用の文字列、size は行数系の比較に使う。
    context は免除の対象範囲（try 文全体、スキップする関数の名前など）で、変わると承認が失効する。
    """

    rule: str
    detail: str
    line: int
    end_line: int
    fingerprint: str
    size: int = 0
    context: str = ""


def squash(text: str) -> str:
    """空白の違いを無視して比べるため、連続する空白を1つにする。"""
    return re.sub(r"\s+", " ", text).strip()


def new_findings(before: list[Finding], after: list[Finding]) -> list[Finding]:
    """編集前にない指摘だけを返す。同じ指摘が増えた場合は、増えた数だけ返す（多重集合の差）。"""
    remaining = Counter((f.rule, f.fingerprint) for f in before)
    sizes = {(f.rule, f.fingerprint): f.size for f in before}
    added: list[Finding] = []
    for finding in after:
        key = (finding.rule, finding.fingerprint)
        if remaining[key] > 0:
            remaining[key] -= 1
            if finding.size <= sizes[key]:
                continue
        added.append(finding)
    return added
