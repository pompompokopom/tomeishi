# tests/e2e/flow_rs.py
"""Python 版の統合テスト（記録・免除・完了前検証・書き換え検知）を、呼び出し先だけ Rust 版に替えて実行する。

テストの中身と期待値は変えない。SQLite の中を直接のぞく3件だけは、同じ状況を Rust 版の保存形式で作る。
使い方: python -B -X utf8 flow_rs.py [rs|py] [テスト名の一部]
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "reference"))
sys.dont_write_bytecode = True

import test_gate_audit as audit  # noqa: E402
import test_gate_flow2 as flow  # noqa: E402
import test_gate_watch as watch  # noqa: E402

EXE = ROOT / "target" / "release" / "tomeishi.exe"
NAMES = {"pre_tool_guard": "pre-tool", "track_edits": "post-tool", "verify_gate": "stop", "auto_mode": "auto"}


def call(script: str, body: str, args: tuple[str, ...], env: dict[str, str]) -> tuple[int, str]:
    """Rust 版の対応する入口を呼ぶ。"""
    command = [str(EXE), NAMES[script.removesuffix(".py")], *args]
    done = subprocess.run(command, input=body.encode("utf-8"), capture_output=True, timeout=90, check=False, env=env)
    out = done.stdout.decode("utf-8", "replace")
    if out.strip():  # 区切りの空白は JSON として同じなので、Python 版の書き方にそろえる
        out = json.dumps(json.loads(out), ensure_ascii=False) + "\n"
    return done.returncode, out + done.stderr.decode("utf-8", "replace")


def session_hook(self: audit.Session, script: str, payload: dict[str, object], *args: str) -> tuple[int, str]:
    """Session.hook の差し替え。"""
    return call(script, json.dumps({"session_id": self.id, "cwd": self.cwd, **payload}), args, dict(os.environ))


def home_hook(self: watch.Home, script: str, payload: dict[str, object], *args: str) -> tuple[int, str]:
    """Home.hook の差し替え。ホームも模擬のものにする。"""
    env = dict(os.environ, USERPROFILE=str(self.home), HOME=str(self.home), CLAUDE_AUTO_STATE_DIR=audit.STATE)
    return call(script, json.dumps({"session_id": self.id, "cwd": self.cwd, **payload}), args, env)


def store_file(session: str) -> pathlib.Path:
    """Rust 版の記録。"""
    return pathlib.Path(audit.STATE) / f"rs-session-{session}.json"


def tempfile_home() -> pathlib.Path:
    """中身が空の、模擬のホーム。"""
    return pathlib.Path(tempfile.mkdtemp(prefix="gate-home-"))


def storage() -> str:
    """未検証の通知は、差し戻しの後も最後まで残る。"""
    s = flow.repo("note")
    s.shell("a.py", flow.BAD)
    data = json.loads(store_file(s.id).read_text(encoding="utf-8"))
    data["meta"]["note:failure"] = ["操作直後の記録に失敗: 試験", 1]
    store_file(s.id).write_text(json.dumps(data), encoding="utf-8")
    first = s.stop()
    s.shell("a.py", "y = 1\n")
    return "; ".join(filter(None, (flow.expect(first, 2), flow.expect(s.stop(), 0, "操作直後の記録に失敗"))))


def lost_post() -> str:
    """完了の通知が来なかった操作の変更も検査し、次のターンへ持ち越さない。"""
    s = flow.repo("lost")
    s.pre("Bash", {"command": "python a.py"})
    s.write("orphan.py", watch.EVIL)
    wrong = flow.expect(s.stop(), 2, "orphan.py")
    if wrong:
        return wrong
    s.write("orphan.py", "x = 1\n")
    s.stop()
    left = [k for k in json.loads(store_file(s.id).read_text(encoding="utf-8"))["meta"] if k.startswith("open:")]
    return f"実行中の印が残った: {left}" if left else ""


def locked_post() -> str:
    """記録がロックで失敗したら、実行中の印を残さず、未検証と知らせる。"""
    import msvcrt
    s = flow.repo("lock")
    edit = {"file_path": str(s.root / "a.py"), "content": "x = 1\n"}
    s.pre("Write", edit)
    s.write("a.py", "x = 1\n")
    with open(store_file(s.id).with_suffix(".lock"), "a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        code, _ = s.post("Write", edit)
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
    if code != 2:
        return f"失敗を知らせない: {code}"
    code, out = s.stop()
    return "" if "未検証" in out else f"未検証と知らせない: {code} {out[:200]}"


def bad_input() -> str:
    """壊れた入力は止める（test_fail_closed の、スクリプトを直接起動する部分）。"""
    wrong = []
    for script in NAMES:
        for raw in ("", "{bad", "[]", "null"):
            code, _ = call(script, raw, ("prompt",) if script == "auto_mode" else (), dict(os.environ))
            allowed = script == "auto_mode" or script == "track_edits" and raw == ""
            wrong += [] if code == 2 or allowed else [f"{script} {raw!r}: {code}"]
    return "; ".join(wrong)


def body(name: str, lines: int) -> str:
    """指定した行数の関数。"""
    return f"def {name}():\n" + "    x = 1\n" * (lines - 1)


def shrink() -> str:
    """行数で止めるのは新しいものだけ。前からあるものは、大きく増えたときに知らせる（Python 版とは違う仕様）。"""
    line = "x = 1\n"
    def after(name: str, *steps: str, **files: str) -> tuple[int, str]:
        s = flow.repo(name, **files)
        for text in steps:
            s.shell("a.py", text)
        return s.stop()
    def before_edit(name: str, new: str, **files: str) -> tuple[int, str]:
        s = flow.repo(name, **files)
        return s.pre("Write", {"file_path": str(s.root / "a.py"), "content": new})
    quiet = after("small", line * 355, a__py=line * 350)
    return "; ".join(filter(None, (
        flow.expect(quiet, 0), "増えた" if "大きく増えた" in quiet[1] else "",
        flow.expect(after("jump", line * 450, a__py=line * 350), 0, "大きく増えた"),
        flow.expect(after("over", line * 301, a__py=line * 299), 0),
        flow.expect(after("steps", line * 100, line * 250, line * 320), 2, "GEN-SIZE-01"),
        flow.expect(after("func", body("f", 60) + body("g", 60), a__py=body("f", 45)), 2, "g()"),
        flow.expect(before_edit("p1", line * 301), 2, "GEN-SIZE-01"),
        flow.expect(before_edit("p2", line * 500, a__py=line * 299), 0),
        flow.expect(before_edit("p3", body("f", 80), a__py=body("f", 45)), 0),
        flow.expect(before_edit("p4", body("f", 45) + body("g", 51), a__py=body("f", 45)), 2, "g()"))))


def edit_reports_only_new() -> None:
    """既存の問題には反応せず、増えた問題だけを止める（行数は、新しいものだけを止める）。"""
    s = audit.Session()
    page = s.write("p.html", audit.CODE["cdn"] + "<p>a</p>\n")
    edit = {"file_path": str(page), "old_string": "<p>a</p>", "new_string": "<p>b</p>"}
    assert s.pre("Edit", edit)[0] == 0, "既存の CDN に反応した"
    code, out = s.pre("Edit", {**edit, "new_string": audit.CODE["cdn"]})
    assert code == 2 and "WEB-CDN-01" in out and "→" in out, out
    moved = {"file_path": str(page), "content": "<p>a</p>\n\n" + audit.CODE["cdn"]}
    assert s.pre("Write", moved)[0] == 0, "行の移動に反応した"
    code_file = s.write("m.py", "import logging\ntry:\n    f()\nexcept Exception:\n    logging.exception('x')\n    v = 0\n")
    code, out = s.pre("Edit", {"file_path": str(code_file), "old_string": "    logging.exception('x')\n", "new_string": ""})
    assert code == 2 and "PY-EXC-01" in out, f"ログ行の削除による握りつぶしを見逃した: {out}"
    partial = s.write("n.py", "def f(a):\n    return a\n")
    assert s.pre("Edit", {"file_path": str(partial), "old_string": "def f(a):", "new_string": "def g(a):\n    \"\"\"x\"\"\"\n    return 1\n\n\ndef f(a):"})[0] == 0
    big = s.write("big.py", "x = 1\n" * 400)
    assert s.pre("Edit", {"file_path": str(big), "old_string": "x = 1\n", "new_string": "x = 2\n"})[0] == 0
    assert s.pre("Edit", {"file_path": str(big), "old_string": "x = 1\n", "new_string": "x = 2\ny = 1\n"})[0] == 0, "前からあるファイルを行数で止めた"
    crlf = s.root / "c.py"
    crlf.write_bytes(b"a = 1\r\nb = 2\r\n")
    assert s.pre("Edit", {"file_path": str(crlf), "old_string": "a = 1\nb = 2\n", "new_string": "a = 3\n"})[0] == 0


SWAPPED = {"test_edit_reports_only_new": edit_reports_only_new, "shrink": shrink, "storage": storage, "lost_post": lost_post, "locked_post": locked_post}
# Python の内部関数を直接呼ぶもの。Rust 版は単体テストで同じ内容を確かめる
INTERNAL = {"watchdog", "nearest", "related", "watch_git_file", "test_audit_cases"}


def run_one(test: Callable[[], str | None]) -> tuple[str, float]:
    """1件の失敗で全体を止めない。"""
    began = time.perf_counter()
    try:
        problem = test() or ""
    except Exception as exc:  # noqa: BLE001
        problem = f"{type(exc).__name__}: {exc}"
    return problem, time.perf_counter() - began


def main() -> int:
    """並列に実行し、失敗があれば1を返す。"""
    rust, word = "py" not in sys.argv[1:2], "".join(sys.argv[2:3])
    tests: list[Callable[[], str | None]] = [
        audit.test_edit_reports_only_new, audit.test_exemption_needs_human, audit.test_stop_scope, audit.test_stop_more_paths, audit.test_fail_closed,
        *flow.TESTS, watch.watch_hook, watch.watch_settings, watch.watch_quiet, watch.watch_git, watch.lost_post, watch.locked_post, watch.git_paths,
        watch.many_and_parallel, watch.same_input_parallel]
    if rust:
        audit.Session.hook = session_hook  # type: ignore[method-assign]
        watch.Home.hook = home_hook  # type: ignore[method-assign]
        tests = [SWAPPED.get(t.__name__, t) for t in tests if t.__name__ not in INTERNAL] + [bad_input]
    tests = [t for t in tests if word in t.__name__]
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(run_one, tests))
    for test, (problem, seconds) in zip(tests, results):
        print(f"{'FAIL' if problem else 'PASS'} {test.__name__} ({seconds:.1f}秒) {problem[:420]}")
    failed = sum(bool(p) for p, _ in results)
    print(f"{'Rust' if rust else 'Python'}版: {len(tests) - failed}/{len(tests)} 合格")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
