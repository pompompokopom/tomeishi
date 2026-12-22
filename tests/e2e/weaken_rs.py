# tests/e2e/weaken_rs.py
"""検査を弱める変更への対応を、終了時の検証まで通して確かめる。一時リポジトリだけを使う。

本物の pytest がない環境なので、同じ呼び出し方をする代用品を外部のフォルダに置いて、読み込む順番だけを確かめる。
使い方: python -B -X utf8 weaken_rs.py
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile

import flow_rs as f
import test_gate_accident as acc

TEST = "def test_add():\n    assert add(1, 2) == 3\n    assert add(2, 2) == 4\n"
SITE = pathlib.Path(tempfile.mkdtemp(prefix="gate-site-"))
(SITE / "pytest").mkdir()
(SITE / "pytest" / "__init__.py").write_text("def main(args, plugins=()):\n    print('REAL-PYTEST-RAN')\n    return 1\n", encoding="utf-8")


def hook(s: f.audit.Session, script: str, payload: dict[str, object], *args: str, **more: str) -> tuple[int, str]:
    """環境変数を足して呼ぶ。"""
    return f.call(script, json.dumps({"session_id": s.id, "cwd": s.cwd, **payload}), args, {**os.environ, **more})


def repo(tag: str, **more: str) -> f.audit.Session:
    """テストのある一時リポジトリ。"""
    class Local(f.audit.Session):
        def hook(self, script: str, payload: dict[str, object], *args: str) -> tuple[int, str]:
            return hook(self, script, payload, *args, **more)

    s = Local()
    s.id = f"weak-{tag}"
    s.write("tests/test_add.py", TEST)
    s.write("add.py", "def add(a, b):\n    return a + b\n")
    s.git("add", "-A")
    s.git("commit", "-qm", "init")
    s.prompt()
    return s


def main() -> int:
    """確認した項目と結果を表示する。"""
    wrong: list[str] = []

    def check(name: str, ok: bool, detail: object = "") -> None:
        print("PASS" if ok else "FAIL", name, "" if ok else str(detail)[:300])  # @slice-ok: 表示用
        wrong.extend([] if ok else [name])

    s = repo("shadow", PYTHONPATH=str(SITE))
    s.shell("pytest.py", "import sys\nprint('FAKE')\nsys.exit(0)\n")
    s.shell("add.py", "def add(a, b):\n    return 0\n")
    code, out = s.stop()
    check("偽の pytest.py ではなく本物が動く", code == 2 and "REAL-PYTEST-RAN" in out and "FAKE" not in out, out)

    s = repo("shell")
    s.shell("tests/test_add.py", TEST.replace("== 4", "== 5"))
    code, out = s.stop()
    check("シェルで期待値を変えたら人間へ知らせる", "TEST-WEAK-01" in out, out)

    s = repo("cage", AGENT_ROLE="AGENT_1")
    blocked = ["sed -i 's/3/4/' tests/test_add.py", "echo x > tests/test_add.py", "mv tests/test_add.py old.py", "cp a.py tests/test_add.py"]
    passed = [c for c in blocked if s.pre("Bash", {"command": c})[0] != 2]
    check("保護された役割は、シェルでもテストを変えられない", not passed, passed)
    usual = ["pytest -q tests", "cat tests/test_add.py", "git add tests/test_add.py", "ruff check tests"]
    stopped = [c for c in usual if s.pre("Bash", {"command": c}) != (0, "")]
    check("テストの実行と読み取りは通る", not stopped, stopped)
    s.shell("tests/test_add.py", TEST + "\n")
    code, out = s.stop()
    check("別の方法で書かれても、終了時に差し戻す", code == 2 and "TEST-CAGE-01" in out, out)

    s = repo("daily")
    stopped = [c for c in acc.DAILY_BASH if s.pre("Bash", {"command": c}) != (0, "")]
    check(f"日常の操作 {len(acc.DAILY_BASH)}件は変わらず通る", not stopped, stopped)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
