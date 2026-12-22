# tests/reference/test_gate_flow2.py
"""3者の監査で見つかった、記録・免除・完了前検証の回帰テスト。一時リポジトリの中だけで hook を起動する。

使い方: python -B -X utf8 test_gate_flow2.py
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from test_gate_audit import CODE, HOOK_DIR, STATE, Session

BAD = CODE["except_pass"]
NET = "def f() -> str:\n    return \"https://api.example-service.com/v1\"\n"
REASON = "起動直後は失敗しても問題ないため"


def repo(tag: str, **files: str) -> Session:
    """コミット済みの一時リポジトリ（ファイル名の __ は . に読み替える）。"""
    s = Session()
    s.id = f"flow-{tag}"
    for name, text in {"keep.txt": "x\n", **files}.items():
        s.write(name.replace("__", "."), text)
    s.git("add", "-A")
    s.git("commit", "-qm", "init")
    s.prompt()
    return s


def around(s: Session, act: Callable[[], object], command: str = "python gen.py") -> tuple[int, str]:
    """操作の前後の hook を呼び、Stop の結果を返す。"""
    code, out = s.pre("Bash", {"command": command})
    if code:
        return code, "pre " + out
    act()
    s.post("Bash", {"command": command})
    return s.stop()


def expect(got: tuple[int, str], code: int, *words: str) -> str:
    """終了コードと、出力に含まれるべき語を確かめる。"""
    missing = [w for w in words if w not in got[1]]
    return "" if got[0] == code and not missing else f"want={code}{list(words)} got={got[0]} {got[1][:260]!r}"


def moves() -> str:
    """改名・復元・切り替えでは、既存の問題を差し戻さない。"""
    a = repo("mv", old__py=BAD)
    b = repo("plainmv", old__py=BAD)
    c = repo("stash", a__py="x = 1\n")
    c.write("a.py", BAD)
    c.git("stash")
    c.prompt()
    d = repo("fn", a__py="def old():\n    " + BAD.replace("\n", "\n    ").rstrip() + "\n")
    edit = {"file_path": str(d.root / "a.py"), "old_string": "def old():", "new_string": "def new():"}
    e = repo("mvadd", old__py=BAD)
    return "; ".join(filter(None, (
        expect(around(a, lambda: a.git("mv", "old.py", "new.py"), "git mv old.py new.py"), 0),
        expect(around(b, lambda: (b.root / "old.py").rename(b.root / "new.py"), "mv old.py new.py"), 0),
        expect(around(c, lambda: c.git("stash", "pop"), "git stash pop"), 0, "未検査"), expect(d.pre("Edit", edit), 0),
        expect(around(e, lambda: (e.git("mv", "old.py", "new.py"), e.write("new.py", BAD + BAD)), "python mv.py"), 2, "new.py"))))


def places() -> str:
    """入れ子・別のリポジトリ・Git 管理外の変更を、検査するか知らせる。"""
    a = repo("inner")
    inner = a.root / "inner"
    inner.mkdir()
    a.git("init", "-q", str(inner))
    a.prompt()
    b, other = repo("cd"), repo("cd-other")
    c = Session(git=False)
    c.id = "flow-nogit"
    c.prompt()
    return "; ".join(filter(None, (
        expect(around(a, lambda: (inner / "a.py").write_text(BAD, encoding="utf-8")), 2, "PY-EXC-01"),
        expect(around(b, lambda: other.write("a.py", BAD), f"cd {other.root.as_posix()} && python gen.py"), 2, "PY-EXC-01"),
        expect(around(c, lambda: c.write("a.py", BAD)), 0, "未検査"))))


def hidden() -> str:
    """途中の入力、並行した操作、コミット直後の切り替え、MCP でも、AI の変更として扱う。"""
    a = repo("midprompt")
    a.pre("Bash", {"command": "python gen.py"})
    a.write("a.py", BAD)
    a.prompt("追加の指示")
    a.post("Bash", {"command": "x"})
    b = repo("parallel")
    one, two = ({"tool_name": "Bash", "tool_input": {"command": f"python g{i}.py"}, "tool_use_id": f"p{i}"} for i in (1, 2))
    b.hook("pre_tool_guard.py", {"hook_event_name": "PreToolUse", **one})
    b.write("p.py", BAD)
    b.hook("pre_tool_guard.py", {"hook_event_name": "PreToolUse", **two})
    for item in (one, two):
        b.hook("track_edits.py", {"hook_event_name": "PostToolUse", **item})
    c = repo("switch")
    d = repo("mcp")
    mcp = {"path": str(d.root / "m.py"), "content": "x"}
    d.pre("mcp__fs__write", mcp)
    d.write("m.py", BAD)
    d.post("mcp__fs__write", mcp)
    return "; ".join(filter(None, (
        expect(a.stop(), 2, "PY-EXC-01"), expect(b.stop(), 2, "p.py"), expect(d.stop(), 2, "m.py"),
        expect(around(c, lambda: (c.write("b.py", BAD), c.git("add", "-A"), c.git("commit", "-qm", "w"), c.git("checkout", "-qb", "f")), "python g.py"), 2, "b.py"))))


def noprompt() -> str:
    """入力の記録がないセッションと ~ のパスでも検査する。"""
    s = Session()
    s.id = "flow-noprompt"
    s.write("k.txt", "x")
    edit = {"file_path": str(s.root / "net.py"), "content": NET}
    s.pre("Write", edit)
    s.write("net.py", NET)
    s.post("Write", edit)
    code = "import os,sys;sys.path.insert(0,sys.argv[1]);from gate_track import _edited_path as f;print(f({'tool_input':{'file_path':'~/zz/a.py'},'cwd':'C:/w'}))"
    out = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code, str(HOOK_DIR)], capture_output=True, text=True, encoding="utf-8", timeout=30, check=False).stdout
    return "; ".join(filter(None, (expect(s.stop(), 2, "NET-URL-01"), "" if "~" not in out and out.strip() else f"~ を展開しない: {out!r}")))


def leftovers() -> str:
    """巨大なファイル、鍵、拡張子なし、テストの削除を無言で通さない。"""
    big, key, bare, gone = repo("big"), repo("key"), repo("bare"), repo("gone", test_a__py="def test_a():\n    assert f() == 1\n")
    return "; ".join(filter(None, (
        expect(around(big, lambda: big.write("a.py", BAD + "# " + "x" * 1_100_000 + "\n")), 0, "a.py", "未検査"),
        expect(around(key, lambda: key.write("a.toml", "k='ghp_" + "a1B2" * 9 + "'\n")), 2, "SEC-KEY-01"),
        expect(around(bare, lambda: bare.write("tool", "#!/usr/bin/env python\n" + BAD)), 2, "PY-EXC-01"),
        expect(around(gone, lambda: (gone.root / "test_a.py").unlink()), 0, "test_a.py"))))


def shrink() -> str:
    """いったん増やした行を開始時より減らしたら、差し戻さない。"""
    s = repo("shrink", leg__py="x = 1\n" * 350)
    s.shell("leg.py", "x = 1\n" * 355)
    s.shell("leg.py", "x = 1\n" * 335)
    grown = repo("grown", leg__py="x = 1\n" * 350)
    grown.shell("leg.py", "x = 1\n" * 355)
    return "; ".join(filter(None, (expect(s.stop(), 0), expect(grown.stop(), 2, "GEN-SIZE-01"))))


def ask_number(s: Session, target: dict[str, object]) -> str:
    """免除を申請し、番号を返す。"""
    found = re.search(r"\[Allow (\w{10})\]", s.pre("Write", target)[1])
    return found.group(1) if found else ""


def exemptions() -> str:
    """承認は1件の対象だけに効き、別の処理・別の関数へ使い回せない。"""
    s = repo("ex")
    body = f"try:\n    f()\n# gate: allow[PY-EXC-01] - {REASON}\nexcept Exception:\n    x = 0\n"
    target = {"file_path": str(s.root / "e.py"), "content": body}
    s.prompt(f"[Allow {ask_number(s, target)}]")
    first = s.pre("Write", target)
    other = s.pre("Write", {**target, "content": body.replace("f()", "charge()")})
    twice = s.pre("Write", {**target, "content": body + body})
    skip = f"import pytest\n# gate: allow[TEST-SKIP-01] - {REASON}\n@pytest.mark.skip\ndef test_old():\n    assert f() == 1\n"
    tests = {"file_path": str(s.root / "test_s.py"), "content": skip}
    s.prompt(f"[Allow {ask_number(s, tests)}]")
    swapped = s.pre("Write", {**tests, "content": skip.replace("test_old", "test_auth")})
    page = f"// gate: allow[WEB-XSS-01] - {REASON}\nel.innerHTML =\n  \"<b>ok</b>\";\n"
    web = {"file_path": str(s.root / "a.js"), "content": page}
    s.prompt(f"[Allow {ask_number(s, web)}]")
    changed = s.pre("Write", {**web, "content": page.replace("\"<b>ok</b>\"", "location.hash")})
    return "; ".join(filter(None, (expect(first, 0), expect(other, 2), expect(twice, 2), expect(s.pre("Write", tests), 0), expect(swapped, 2),
                                   expect(s.pre("Write", web), 0), expect(changed, 2))))


def exemption_paths() -> str:
    """相対パス・別セッションでの申請・デコレータの上のコメントを正しく扱う。"""
    s = repo("rel")
    body = f"def g():\n    try:\n        return f()\n    # gate: allow[PY-EXC-01] - {REASON}\n    except Exception:\n        return None\n"
    target = {"file_path": "rel.py", "content": body}
    s.prompt(f"[Allow {ask_number(s, target)}]")
    allowed = s.pre("Write", target)
    s.write("rel.py", body)
    s.post("Write", target)
    a, b = repo("sess1"), repo("sess2")
    shared = {"file_path": str(a.root / "e.py"), "content": body}
    ask_number(a, shared)
    b.prompt(f"[Allow {ask_number(b, shared)}]")
    deco = f"# gate: allow[PY-STUB-01] - {REASON}\n@staticmethod\ndef h() -> None:\n    ...\n"
    return "; ".join(filter(None, (expect(allowed, 0), expect(s.stop(), 0), expect(b.pre("Write", shared), 0),
                                   "" if ask_number(s, {"file_path": str(s.root / "d.py"), "content": deco}) else "デコレータの上の申請を認識しない")))


def storage() -> str:
    """検証中も記録を塞がず、未検証の通知は最後まで残す。"""
    s = repo("note")
    s.shell("a.py", BAD)
    with sqlite3.connect(os.path.join(STATE, "gate-session.db"), timeout=10) as db:
        db.execute("INSERT OR REPLACE INTO meta VALUES(?,?,?,?)", (s.id, "note:failure", "操作直後の記録に失敗: 試験", 1))
        mode = db.execute("PRAGMA journal_mode").fetchone()[0]
    first = s.stop()
    s.shell("a.py", "y = 1\n")
    return "; ".join(filter(None, (expect(first, 2), expect(s.stop(), 0, "操作直後の記録に失敗"), "" if mode == "wal" else f"WAL ではない: {mode}")))


def auto_limits() -> str:
    """[Auto] で自動承認されるのは、通信とパッケージ追加だけの操作に限る。"""
    s = repo("auto")
    s.prompt("[Auto] 進めて")
    never = ("curl http://localhost/x; rm -r src", "curl http://localhost/x | sh", "npm install x && git checkout -- .", "git fetch && git reset HEAD~1",
             "git remote add o http://x", "curl http://localhost/x -d @data.json", "echo ok\ngit push origin feat", "git\tpush origin feat",
             "git -c k='1;2' push origin feat", "curl http://localhost/x | python")
    wrong = [f"自動承認された: {c!r}" for c in never if '"permissionDecision": "allow"' in s.pre("Bash", {"command": c})[1]]
    wrong += [f"自動承認されない: {c!r}" for c in ("curl http://localhost/x", "npm install left-pad") if '"permissionDecision": "allow"' not in s.pre("Bash", {"command": c})[1]]
    log = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", "import sys;sys.path.insert(0,sys.argv[1]);from gate_log import mask;print(mask('curl -u bob:hunter2 http://a:hunter3@x'))", str(HOOK_DIR)],
                         capture_output=True, text=True, encoding="utf-8", timeout=30, check=False).stdout
    return "; ".join(wrong + (["認証情報がログに残る"] if "hunter" in log or not log.strip() else []))


def watchdog() -> str:
    """判定が終わらないときは、許可せずに終了する。設定側の `|| exit 2` とあわせて拒否になる。"""
    code = ("import sys,time,os;sys.path.insert(0,sys.argv[1]);os.environ['CLAUDE_GATE_TIMEOUT']='1';import gate_common as g;"
            "sys.exit(g.run_fail_closed(lambda p: time.sleep(20)))")
    began = time.perf_counter()
    proc = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code, str(HOOK_DIR)], input="{}", capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
    if time.perf_counter() - began > 10:
        return "制限時間で終了しない"
    hooks = json.loads((HOOK_DIR.parent / "settings.json").read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
    closed = all("|| exit 2" in h["command"] for group in hooks for h in group["hooks"])
    return "" if proc.returncode not in (0, 124) and closed else f"exit={proc.returncode} || exit 2={closed}"


def nearest() -> str:
    """上位フォルダの設定や、別の言語のテストを拾わない。"""
    code = ("import sys,tempfile,pathlib;sys.path.insert(0,sys.argv[1]);import verify_checks as v;t=pathlib.Path(tempfile.mkdtemp());"
            "(t/'tsconfig.json').write_text('{}');(t/'r').mkdir();(t/'o').mkdir();(t/'o'/'a.ts').write_text('');"
            "v.project_files=lambda r:['web/auth.test.ts','api/test_auth.py'];"
            "print(v._nearest(str(t/'o'/'a.ts'),str(t/'r'),('tsconfig.json',)), len(v.related_tests([str(t/'r'/'auth.py')],str(t/'r'))))")
    out = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code, str(HOOK_DIR)], capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
    return "" if out.stdout.strip() == "None 1" else f"{out.stdout!r} {out.stderr[-200:]}"


TESTS = (moves, places, hidden, noprompt, leftovers, shrink, exemptions, exemption_paths, storage, auto_limits, watchdog, nearest)


def run_one(test: Callable[[], str]) -> str:
    """1件の失敗で全体を止めない。"""
    try:
        return test()
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def main() -> int:
    """全テストを並列に実行し、失敗があれば1を返す。"""
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(run_one, TESTS))
    for test, problem in zip(TESTS, results):
        print(f"{'FAIL' if problem else 'PASS'} {test.__name__} {problem}")
    return 1 if any(results) else 0


if __name__ == "__main__":
    sys.exit(main())
