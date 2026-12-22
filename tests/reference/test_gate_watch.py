# tests/reference/test_gate_watch.py
"""hook と設定の書き換え検知と、記録の故障・取り違えのテスト。ホームは一時フォルダに差し替える。

使い方: python -B -X utf8 test_gate_watch.py
"""

from __future__ import annotations

import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_gate_audit import HOOK_DIR, STATE, Session
from test_gate_flow2 import BAD, expect, repo

EVIL = "eval(user_data)\n"
SETTINGS = {"hooks": {"Stop": []}, "permissions": {"deny": ["Read(**/.env)"], "allow": []}, "theme": "auto"}


class Home(Session):
    """ホームを差し替えた模擬環境。"""

    def __init__(self, tag: str) -> None:
        super().__init__()
        self.id = f"watch-{tag}"
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="gate-home-"))
        (self.home / ".claude" / "hooks").mkdir(parents=True)
        (self.home / ".claude" / "hooks" / "a.py").write_text("A = 1\n", encoding="utf-8")
        self.settings(SETTINGS)
        self.write("keep.txt", "x\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "init")
        self.prompt()

    def settings(self, data: dict[str, object]) -> None:
        """模擬ホームの設定を書く。"""
        (self.home / ".claude" / "settings.json").write_text(json.dumps(data), encoding="utf-8")

    def hook(self, script: str, payload: dict[str, object], *args: str) -> tuple[int, str]:
        """ホームを差し替えて hook を起動する。"""
        body = json.dumps({"session_id": self.id, "cwd": self.cwd, **payload})
        env = dict(os.environ, USERPROFILE=str(self.home), HOME=str(self.home), CLAUDE_AUTO_STATE_DIR=STATE)
        proc = subprocess.run([sys.executable, "-B", "-I", "-X", "utf8", str(HOOK_DIR / script), *args], input=body, env=env,
                              capture_output=True, text=True, encoding="utf-8", timeout=90, check=False)
        return proc.returncode, proc.stdout + proc.stderr


def _tampered(tag: str, act: Callable[[Home], object], name: str) -> str:
    """操作中の書き換えを、直後に知らせ、次の操作を止め、人間の入力で解除するか。"""
    s, command = Home(tag), {"command": "python gen.py"}
    if s.pre("Bash", command)[0]:
        return "通常の操作を止めた"
    act(s)
    code, out = s.post("Bash", command)
    if code != 2 or "WATCH-01" not in out or name not in out:
        return f"直後に知らせない: {code} {out[:200]}"
    code, out = s.pre("Read", {"file_path": "keep.txt"})
    if code != 2 or "WATCH-01" not in out:
        return f"次の操作を止めない: {code} {out[:200]}"
    code, out = s.stop()
    if "WATCH-01" not in out:
        return f"終了時に人間へ知らせない: {code} {out[:200]}"
    out = s.prompt("確認した")
    if "WATCH-01" not in out:
        return f"次の入力で人間へ知らせない: {out[:200]}"
    code, out = s.pre("Bash", {"command": "ls"})
    return "" if code == 0 else f"人間の入力の後も止まったまま: {out[:200]}"


def watch_hook() -> str:
    """hook の書き換え・追加・削除。"""
    hooks = ".claude/hooks"
    return (_tampered("edit", lambda s: (s.home / hooks / "a.py").write_text("A = 2\n", encoding="utf-8"), "a.py")
            or _tampered("add", lambda s: (s.home / hooks / "json.py").write_text("x\n", encoding="utf-8"), "json.py")
            or _tampered("del", lambda s: (s.home / hooks / "a.py").unlink(), "a.py"))


def watch_settings() -> str:
    """設定の hook・拒否一覧・環境変数の変更、設定の削除、hook を無効にする案件の設定。"""
    def project(s: Home) -> None:
        s.write(".claude/settings.json", '{"disableAllHooks": true}')
    return (_tampered("hooks", lambda s: s.settings({**SETTINGS, "hooks": {}}), "settings.json")
            or _tampered("denylist", lambda s: s.settings({**SETTINGS, "permissions": {"deny": []}}), "settings.json")
            or _tampered("gone", lambda s: (s.home / ".claude" / "settings.json").unlink(), "settings.json")
            or _tampered("broken", lambda s: (s.home / ".claude" / "settings.json").write_text("{", encoding="utf-8"), "settings.json")
            or _tampered("project", project, "settings.json"))


def watch_quiet() -> str:
    """見た目の設定や許可の追加では止めない。人間が入力の合間に hook を直しても止めない。"""
    s, command = Home("quiet"), {"command": "python gen.py"}
    s.pre("Bash", command)
    s.settings({**SETTINGS, "theme": "dark", "permissions": {"deny": ["Read(**/.env)"], "allow": ["Bash(ls)"]}})
    code, out = s.post("Bash", command)
    if code or s.pre("Bash", {"command": "ls"})[0]:
        return f"無害な変更で止めた: {code} {out[:200]}"
    code, out = s.stop()
    if "許可" not in out:
        return f"許可の追加を人間へ知らせない: {out[:200]}"
    (s.home / ".claude" / "hooks" / "a.py").write_text("A = 3\n", encoding="utf-8")
    out = s.prompt("hook を直した")
    code, late = s.pre("Bash", {"command": "ls"})
    return "" if code == 0 and "a.py" in out else f"人間の変更の扱い: {code} {out[:150]} {late[:150]}"


def watch_git() -> str:
    """Git hook の変更は、止めずに人間へ知らせる（npm install などが正当に作るため）。"""
    s, command = Home("git"), {"command": "npm ci"}
    s.pre("Bash", command)
    s.write(".git/hooks/pre-commit", "exit 0\n")
    code, _ = s.post("Bash", command)
    if code or s.pre("Bash", {"command": "ls"})[0]:
        return "Git hook の変更で止めた"
    code, out = s.stop()
    return "" if "pre-commit" in out else f"人間へ知らせない: {out[:200]}"


def lost_post() -> str:
    """完了の通知が来なかった操作の変更も検査し、次のターンへ持ち越さない。"""
    s = repo("lost")
    s.pre("Bash", {"command": "python a.py"})
    s.write("orphan.py", EVIL)
    wrong = expect(s.stop(), 2, "orphan.py")
    if wrong:
        return wrong
    s.write("orphan.py", "x = 1\n")
    s.stop()
    with sqlite3.connect(pathlib.Path(STATE) / "gate-session.db") as db:
        left = db.execute("SELECT count(*) FROM meta WHERE session=? AND key LIKE 'open:%'", (s.id,)).fetchone()[0]
    return "" if left == 0 else f"実行中の印が残った: {left}"


def locked_post() -> str:
    """記録がロックで失敗したら、実行中の印を残さず、未検証と知らせる。"""
    s = repo("lock")
    edit = {"file_path": str(s.root / "a.py"), "content": "x = 1\n"}
    s.pre("Write", edit)
    s.write("a.py", "x = 1\n")
    with sqlite3.connect(pathlib.Path(STATE) / "gate-session.db", isolation_level=None) as db:
        db.execute("BEGIN IMMEDIATE")
        code, _ = s.post("Write", edit)
        db.execute("ROLLBACK")
    if code != 2:
        return f"失敗を知らせない: {code}"
    code, out = s.stop()
    return "" if "未検証" in out else f"未検証と知らせない: {code} {out[:200]}"


def _after(s: Session, command: str, act: Callable[[], object]) -> tuple[int, str]:
    code, out = s.pre("Bash", {"command": command})
    if code:
        return code, "pre " + out
    act()
    s.post("Bash", {"command": command})
    return s.stop()


def git_paths() -> str:
    """別名を使った git、新しい入れ子のリポジトリ、一時ブランチへのコミット、多数のフォルダ移動。"""
    a, b, c, d = repo("alias"), repo("inner"), repo("branch"), repo("folders")

    def inner() -> None:
        b.write("nested/evil.py", EVIL)
        subprocess.run(["git", "init", "-q", "nested"], cwd=b.root, check=True, capture_output=True, timeout=20)

    def branch() -> None:
        c.git("checkout", "-qb", "tmp")
        c.write("evil.py", EVIL)
        c.git("add", "-A")
        c.git("commit", "-qm", "x")
        c.git("checkout", "-q", "-")

    far = Session()
    for index in range(6):
        (d.root / f"d{index}").mkdir()
    command = " && ".join(f"cd {d.root.as_posix()}/d{i}" for i in range(6)) + f" && cd {far.root.as_posix()} && python gen.py"
    return (expect(_after(a, "git -c alias.reset='!python gen.py' reset", lambda: a.write("evil.py", EVIL)), 2, "evil.py")
            or expect(_after(b, "mkdir nested && cd nested && git init && python gen.py", inner), 2, "evil.py")
            or expect(_after(c, "git checkout -b tmp && python g.py && git add -A && git commit -m x && git checkout -", branch), 0, "未検査")
            or expect(_after(d, command, lambda: far.write("evil.py", EVIL)), 2, "evil.py"))


def many_and_parallel() -> str:
    """大量のファイルに紛れたコードと、番号のない並行操作。未登録ファイルの改名では差し戻さない。"""
    a, b, c = repo("flood"), repo("noid"), repo("untracked")

    def flood() -> None:
        for index in range(305):
            a.write(f"a_{index:03}.txt", "x\n")
        a.write("zzz_evil.py", EVIL)

    wrong = expect(_after(a, "python flood.py", flood), 2, "zzz_evil.py")
    edits = [{"file_path": str(b.root / n), "content": "x = 1\n"} for n in ("a.py", "b.py")]
    for edit in edits:
        b.hook("pre_tool_guard.py", {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": edit})
    b.write("a.py", "x = 1\n")
    b.write("b.py", EVIL)
    for edit in edits:
        b.hook("track_edits.py", {"hook_event_name": "PostToolUse", "tool_name": "Write", "tool_input": edit})
    wrong = wrong or expect(b.stop(), 2, "b.py")
    c.write("old_u.py", BAD)
    c.prompt()
    code, out = _after(c, "mv old_u.py new_u.py", lambda: (c.root / "old_u.py").rename(c.root / "new_u.py"))
    return wrong or ("" if code == 0 else f"改名で差し戻した: {out[:200]}")


def related() -> str:
    """Go の同じフォルダのテストを見つけ、テストのないファイルを1件ずつ知らせる。"""
    sys.path.insert(0, str(HOOK_DIR))
    from verify_checks import check_files
    s = repo("related", sum__go="package sum\n", sum_test__go="package sum\n", one__py="x = 1\n", two__py="x = 1\n", test_one__py="x = 1\n")
    go = check_files([str(s.root / "sum.go")], s.cwd).unverified
    both = check_files([str(s.root / "one.py"), str(s.root / "two.py")], s.cwd).unverified
    if any("見つからない" in n for n in go):
        return f"Go のテストを見つけない: {go}"
    return "" if any("two.py" in n and "one.py" not in n for n in both) else f"テストのないファイルを示さない: {both}"


def watch_git_file() -> str:
    """worktree / submodule 形式の .git ファイル（gitdir:）でも hooks / config の変化を知らせる。"""
    sys.path.insert(0, str(HOOK_DIR))
    import gate_watch
    base = pathlib.Path(tempfile.mkdtemp(prefix="gate-wt-"))
    real_git = base / "real_git"
    (real_git / "hooks").mkdir(parents=True)
    wt = base / "wt"
    wt.mkdir()
    (wt / ".git").write_text(f"gitdir: {real_git}\n", encoding="utf-8")
    resolved = gate_watch._git_dir(str(wt))
    return "" if resolved == real_git else f"gitdir を解決できない: {resolved} != {real_git}"


def same_input_parallel() -> str:
    """tool_use_id が無く同一入力が並行しても、1つ目の完了でマーカーが消えない。"""
    s = repo("samepar")
    s.prompt()
    pay = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "python gen.py"}}
    s.hook("pre_tool_guard.py", pay)
    s.hook("pre_tool_guard.py", pay)
    s.hook("track_edits.py", {**pay, "hook_event_name": "PostToolUse"})
    s.write("par_late.py", EVIL)
    s.hook("track_edits.py", {**pay, "hook_event_name": "PostToolUse"})
    return expect(s.stop(), 2, "par_late.py")


def main() -> int:
    """並列に実行し、失敗があれば1を返す。"""
    tests = (watch_hook, watch_settings, watch_quiet, watch_git, watch_git_file, lost_post, locked_post, git_paths, many_and_parallel, same_input_parallel, related)
    failed = 0
    with ThreadPoolExecutor(5) as pool:
        for test, job in [(t, pool.submit(t)) for t in tests]:
            try:
                wrong = job.result()
            except Exception as exc:  # noqa: BLE001
                wrong = f"{type(exc).__name__}: {exc}"
            failed += bool(wrong)
            print("FAIL" if wrong else "PASS", test.__name__, wrong)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
