# tests/reference/gate_session.py
"""セッションごとの記録（SQLite）。AI の操作の直前と直後を比べ、AI が増やした指摘だけを積み上げる。

- known: 最後に確認した時点のファイルの状態（更新時刻・サイズ・検査対象なら内容）
- touched / contrib: AI が変更したファイルと、AI の操作で増えた指摘
- foreign: AI の操作の外で変わったファイル（人間・別セッション・裏で動く処理。差し戻しには使わない）
- ledger: 免除の申請と承認
機密ファイルの内容は保存しない。
"""

from __future__ import annotations

import os
import pathlib
import sqlite3
import time
import zlib
from collections import Counter
from contextlib import closing
from typing import Iterator

from ast_quality_guard import CODE_EXTS, TEXT_EXTS, collect_findings, url_findings
from audit_types import Finding, new_findings
from auto_mode import state_dir
from gate_common import is_sensitive_path

DB_NAME = "gate-session.db"
KEEP_SEC = 7 * 24 * 60 * 60
OPEN_SEC = 15 * 60  # 完了の通知が来ない操作を、実行中とみなす上限
MAX_BLOB = 1_000_000
BUSY_MS = 8000
SCHEMA = """
CREATE TABLE IF NOT EXISTS known(session TEXT, path TEXT, sig TEXT, body BLOB, PRIMARY KEY(session, path));
CREATE TABLE IF NOT EXISTS touched(session TEXT, path TEXT, checked INTEGER, PRIMARY KEY(session, path));
CREATE TABLE IF NOT EXISTS contrib(session TEXT, path TEXT, rule TEXT, print TEXT, n INTEGER, base INTEGER, PRIMARY KEY(session, path, rule, print));
CREATE TABLE IF NOT EXISTS foreign_edits(session TEXT, path TEXT, PRIMARY KEY(session, path));
CREATE TABLE IF NOT EXISTS meta(session TEXT, key TEXT, value TEXT, at INTEGER, PRIMARY KEY(session, key));
CREATE TABLE IF NOT EXISTS ledger(id TEXT PRIMARY KEY, session TEXT, rule TEXT, path TEXT, reason TEXT, approved INTEGER, at INTEGER);
"""


def signature(path: str) -> str:
    """更新時刻とサイズ。存在しなければ空文字。"""
    try:
        info = os.stat(path)
    except OSError:
        return ""
    return f"{info.st_mtime_ns}:{info.st_size}"


def _is_audited(target: pathlib.Path) -> bool:
    """検査する形式か。拡張子がなければ、1行目が #! のものだけを対象にする。"""
    ext = target.suffix.lower()
    if ext:
        return ext in CODE_EXTS or ext in TEXT_EXTS or ext == ".ipynb"
    with target.open("rb") as stream:
        return stream.read(2) == b"#!"


def is_oversized(path: str) -> bool:
    """検査する形式なのに、大きすぎて内容を調べられないファイルか。"""
    target = pathlib.Path(path)
    try:
        return target.suffix.lower() in CODE_EXTS | {".ipynb"} and target.stat().st_size > MAX_BLOB
    except OSError:
        return False


def read_code(path: str) -> str | None:
    """検査対象のファイルの内容。対象外・大きすぎる・機密・存在しない場合は None。"""
    target = pathlib.Path(path)
    try:
        if target.stat().st_size > MAX_BLOB or not _is_audited(target) or is_sensitive_path(path)[0]:
            return None
        return target.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def all_findings(path: str, content: str) -> list[Finding]:
    """実行前の規則に、完了前だけの規則（外部 URL）を加えたもの。"""
    urls = url_findings(content) if pathlib.Path(path).suffix.lower() in CODE_EXTS else []
    return collect_findings(path, content) + urls


class SessionStore:
    """1セッション分の記録を扱う。with 文で使う。"""

    def __init__(self, session: str) -> None:
        self.session = session or "unknown"
        folder = state_dir()
        folder.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(folder / DB_NAME, timeout=BUSY_MS / 1000)
        self.db.execute("PRAGMA journal_mode=WAL")  # 読み取りと書き込みが互いを待たせないようにする
        self.db.executescript(SCHEMA)

    def __enter__(self) -> SessionStore:
        return self

    def __exit__(self, kind: object, value: object, trace: object) -> None:
        with closing(self.db):
            if kind is None:
                self.db.commit()

    # --- 付随情報 ---
    def get(self, key: str) -> str | None:
        """付随情報を読む。"""
        row = self.db.execute("SELECT value FROM meta WHERE session=? AND key=?", (self.session, key)).fetchone()
        return row[0] if row else None

    def put(self, key: str, value: str) -> None:
        """付随情報を書く。"""
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?,?,?)", (self.session, key, value, int(time.time())))

    def drop(self, key: str) -> None:
        """付随情報を消す。"""
        self.db.execute("DELETE FROM meta WHERE session=? AND key=?", (self.session, key))

    def running(self) -> list[str]:
        """完了の通知がまだ来ていない操作の記録。"""
        rows = self.db.execute("SELECT value FROM meta WHERE session=? AND key LIKE 'open:%' AND at>=?", (self.session, int(time.time()) - OPEN_SEC))
        return [r[0] for r in rows]

    def has_records(self) -> bool:
        """作業の記録が1つでもあるか。"""
        return any(self.db.execute(f"SELECT 1 FROM {table} WHERE session=? LIMIT 1", (self.session,)).fetchone()
                   for table in ("meta", "touched", "foreign_edits"))

    def cleanup(self) -> None:
        """古いセッションの記録を消す。"""
        limit = int(time.time()) - KEEP_SEC
        old = [r[0] for r in self.db.execute("SELECT session FROM meta GROUP BY session HAVING max(at) < ?", (limit,))]
        for table in ("known", "touched", "contrib", "foreign_edits", "meta"):
            self.db.executemany(f"DELETE FROM {table} WHERE session=?", [(s,) for s in old])
        self.db.execute("DELETE FROM ledger WHERE approved=0 AND at < ?", (limit,))

    # --- ファイルの状態 ---
    def known(self, path: str) -> tuple[str, str | None] | None:
        """最後に確認した状態（署名, 内容）。記録がなければ None。"""
        row = self.db.execute("SELECT sig, body FROM known WHERE session=? AND path=?", (self.session, path)).fetchone()
        if row is None:
            return None
        return row[0], None if row[1] is None else zlib.decompress(row[1]).decode("utf-8")

    def remember(self, path: str, content: str | None = None) -> None:
        """現在の状態を記録する。content を渡すと、その内容を使う。"""
        body = read_code(path) if content is None else content
        packed = None if body is None else zlib.compress(body.encode("utf-8", "replace"), 1)
        self.db.execute("INSERT OR REPLACE INTO known VALUES(?,?,?,?)", (self.session, path, signature(path), packed))

    def known_signatures(self) -> dict[str, str]:
        """記録済みの全ファイルの署名。"""
        return dict(self.db.execute("SELECT path, sig FROM known WHERE session=?", (self.session,)))

    # --- 変更の帰属 ---
    def mark_foreign(self, path: str) -> None:
        """AI の操作の外で変わったファイルとして記録する。"""
        self.db.execute("INSERT OR IGNORE INTO foreign_edits VALUES(?,?)", (self.session, path))

    def attribute(self, path: str, before: str | None) -> None:
        """AI の操作による変更として記録し、指摘の増減を積み上げる。before が None なら編集前は不明。"""
        after = read_code(path)
        checked = not is_oversized(path) if after is None else before is not None
        self.db.execute("INSERT INTO touched VALUES(?,?,?) ON CONFLICT(session, path) DO UPDATE SET checked=min(checked, excluded.checked)",
                        (self.session, path, int(checked)))
        if after is not None and before is not None:
            old, found = all_findings(path, before), all_findings(path, after)
            broken = [f for f in found if f.rule == "PY-SYNTAX-01"]
            sizes = {(f.rule, f.fingerprint): f.size for f in old}
            for finding in new_findings(old, broken or found):
                self._count(path, finding, 1, sizes.get((finding.rule, finding.fingerprint), 0))
            if not broken:  # 構文が崩れている間は減った分を数えず、最後に読めた内容を比較の基準として残す
                for finding in new_findings(found, old):
                    if not finding.size:
                        self._count(path, finding, -1, 0)
            after = before if broken else after
        self.remember(path, after)

    def _count(self, path: str, finding: Finding, change: int, base: int) -> None:
        """増えた数を加減する（0未満にはしない）。base は、最初に増えたときの元の行数。"""
        self.db.execute(
            "INSERT INTO contrib VALUES(?,?,?,?,max(?,0),?) ON CONFLICT(session, path, rule, print) DO UPDATE SET n=max(n+?,0)",
            (self.session, path, finding.rule, finding.fingerprint, change, base, change))

    def touched(self) -> list[tuple[str, bool]]:
        """AI が変更したファイルと、内容を確認できたかどうか。"""
        rows = self.db.execute("SELECT path, checked FROM touched WHERE session=? ORDER BY path", (self.session,))
        return [(p, bool(c)) for p, c in rows]

    def foreign(self) -> list[str]:
        """AI の操作の外で変わったファイル。"""
        return [r[0] for r in self.db.execute("SELECT path FROM foreign_edits WHERE session=? ORDER BY path", (self.session,))]

    def remaining(self, path: str, content: str) -> Iterator[Finding]:
        """AI が増やした指摘のうち、いまも残っているもの。行数は、開始時以下に戻っていれば除く。"""
        rows = self.db.execute("SELECT rule, print, n, base FROM contrib WHERE session=? AND path=?", (self.session, path)).fetchall()
        quota = Counter({(rule, mark): n for rule, mark, n, _ in rows})
        base = {(rule, mark): size for rule, mark, _, size in rows}
        for finding in reversed(all_findings(path, content)):
            key = (finding.rule, finding.fingerprint)
            if quota[key] > 0:
                quota[key] -= 1
                if not finding.size or finding.size > (base[key] or 0):
                    yield finding

    def reset_turn(self) -> None:
        """検証が終わった変更を忘れる（同じ指摘を次のターンへ持ち越さない）。"""
        for table in ("touched", "contrib", "foreign_edits"):
            self.db.execute(f"DELETE FROM {table} WHERE session=?", (self.session,))
        self.db.execute("DELETE FROM meta WHERE session=? AND key LIKE 'note:%'", (self.session,))
