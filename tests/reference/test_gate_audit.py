# tests/reference/test_gate_audit.py
"""コード監査・差分・免除台帳・完了前検証のテスト。一時フォルダの Git リポジトリだけを使う。

使い方: python -B -X utf8 test_gate_audit.py
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HOOK_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HOOK_DIR))
STATE = tempfile.mkdtemp(prefix="gate-state-")
os.environ["CLAUDE_AUTO_STATE_DIR"] = STATE

from ast_quality_guard import collect_findings  # noqa: E402

CASES = json.loads((HOOK_DIR / "test_cases_audit.json").read_text(encoding="utf-8"))["cases"]
CODE = {c["name"]: c["code"] for c in CASES}


class Session:
    """hook を本物と同じ順序・別プロセスで呼び出す、1セッション分の模擬環境。"""

    counter = 0

    def __init__(self, git: bool = True) -> None:
        Session.counter += 1
        self.id = f"s{Session.counter}"
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="gate-repo-"))
        self.cwd = str(self.root)
        self.uses = 0
        if git:
            self.git("init", "-q")
            self.git("config", "user.email", "t@example.com")
            self.git("config", "user.name", "t")

    def git(self, *args: str) -> None:
        """模擬リポジトリで git を実行する。"""
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True, timeout=20)

    def write(self, name: str, text: str) -> pathlib.Path:
        """hook を通さずにファイルを書く。"""
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def hook(self, script: str, payload: dict[str, object], *args: str) -> tuple[int, str]:
        """hook を1回実行して (終了コード, 出力) を返す。"""
        body = {"session_id": self.id, "cwd": self.cwd, **payload}
        proc = subprocess.run([sys.executable, "-B", "-I", "-X", "utf8", str(HOOK_DIR / script), *args], input=json.dumps(body),
                              capture_output=True, text=True, encoding="utf-8", timeout=90, check=False)
        return proc.returncode, proc.stdout + proc.stderr

    def prompt(self, text: str = "続けて") -> str:
        """人間の入力。"""
        return self.hook("auto_mode.py", {"hook_event_name": "UserPromptSubmit", "prompt": text}, "prompt")[1]

    def pre(self, tool: str, tool_input: dict[str, object]) -> tuple[int, str]:
        """PreToolUse。"""
        self.uses += 1
        return self.hook("pre_tool_guard.py", {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "tool_use_id": f"u{self.uses}"})

    def post(self, tool: str, tool_input: dict[str, object]) -> tuple[int, str]:
        """PostToolUse。"""
        return self.hook("track_edits.py", {"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": tool_input, "tool_use_id": f"u{self.uses}"})

    def shell(self, name: str, text: str) -> None:
        """シェルコマンドがファイルを書いた状況を再現する。"""
        command = {"command": f"python gen.py {name}"}
        code, out = self.pre("Bash", command)
        assert code == 0, out
        self.write(name, text)
        assert self.post("Bash", command)[0] == 0

    def stop(self) -> tuple[int, str]:
        """Stop。"""
        return self.hook("verify_gate.py", {"hook_event_name": "Stop"})


def test_audit_cases() -> None:
    """見本ごとに、期待する規則だけが出る。"""
    failures = []
    for case in CASES:
        rules = {f.rule for f in collect_findings(case["file"], case["code"])}
        if rules != ({case["rule"]} if case["rule"] else set()):
            failures.append(f"{case['name']}: got={sorted(rules)} want={case['rule'] or 'なし'}")
    assert not failures, "\n".join(failures)


def test_edit_reports_only_new() -> None:
    """既存の問題には反応せず、増えた問題だけを止める。"""
    s = Session()
    page = s.write("p.html", CODE["cdn"] + "<p>a</p>\n")
    edit = {"file_path": str(page), "old_string": "<p>a</p>", "new_string": "<p>b</p>"}
    assert s.pre("Edit", edit)[0] == 0, "既存の CDN に反応した"
    code, out = s.pre("Edit", {**edit, "new_string": CODE["cdn"]})
    assert code == 2 and "WEB-CDN-01" in out and "→" in out, out
    moved = {"file_path": str(page), "content": "<p>a</p>\n\n" + CODE["cdn"]}
    assert s.pre("Write", moved)[0] == 0, "行の移動に反応した"
    code_file = s.write("m.py", "import logging\ntry:\n    f()\nexcept Exception:\n    logging.exception('x')\n    v = 0\n")
    code, out = s.pre("Edit", {"file_path": str(code_file), "old_string": "    logging.exception('x')\n", "new_string": ""})
    assert code == 2 and "PY-EXC-01" in out, f"ログ行の削除による握りつぶしを見逃した: {out}"
    partial = s.write("n.py", "def f(a):\n    return a\n")
    assert s.pre("Edit", {"file_path": str(partial), "old_string": "def f(a):", "new_string": "def g(a):\n    \"\"\"x\"\"\"\n    return 1\n\n\ndef f(a):"})[0] == 0
    big = s.write("big.py", "x = 1\n" * 400)
    assert s.pre("Edit", {"file_path": str(big), "old_string": "x = 1\n", "new_string": "x = 2\n"})[0] == 0
    assert s.pre("Edit", {"file_path": str(big), "old_string": "x = 1\n", "new_string": "x = 2\ny = 1\n"})[0] == 2
    crlf = s.root / "c.py"
    crlf.write_bytes(b"a = 1\r\nb = 2\r\n")
    assert s.pre("Edit", {"file_path": str(crlf), "old_string": "a = 1\nb = 2\n", "new_string": "a = 3\n"})[0] == 0


def test_exemption_needs_human() -> None:
    """免除は人間の承認後だけ有効で、対象が変わると失効する。"""
    s = Session()
    body = "def g():\n    try:\n        return f()\n    # gate: allow[PY-EXC-01] - 起動直後は失敗しても問題ないため\n    except Exception:\n        return None\n"
    target = {"file_path": str(s.root / "e.py"), "content": body}
    code, out = s.pre("Write", target)
    m = re.search(r"\[Allow ([0-9a-f]{10})\]", out)
    assert code == 2 and m, out
    assert s.pre("Write", target)[0] == 2, "承認前に通った"
    assert "承認" not in s.prompt(f"以下を見て [Allow {m.group(1)}]"), "文中の引用で承認された"
    assert Session().prompt(f"[Allow {m.group(1)}]") == "", "別セッションから承認された"
    assert "免除を承認" in s.prompt(f"[Allow {m.group(1)}] お願いします")
    assert s.pre("Write", target)[0] == 0, "承認後に通らない"
    assert s.pre("Write", {**target, "content": body.replace("return None", "return 0")})[0] == 2, "対象の変更後も有効だった"
    cdn = {"file_path": str(s.root / "x.html"), "content": "<!-- gate: allow[WEB-CDN-01] - 検証のため一時的に使う -->\n" + CODE["cdn"]}
    code, out = s.pre("Write", cdn)
    assert code == 2 and "[Allow" not in out, "免除できない規則を申請できた"
    fake = "def g():\n    s = 'gate: allow[PY-EXC-01] - 文字列の中の偽の免除申請コメント'\n    try:\n        return f(s)\n    except Exception:\n        return None\n"
    code, out = s.pre("Write", {"file_path": str(s.root / "fake.py"), "content": fake})
    assert code == 2 and "[Allow" not in out, f"文字列リテラル内で免除申請できた: {out}"


def test_stop_scope() -> None:
    """AI が増やした分だけを差し戻す。以前からの分・人間の分・サブフォルダを正しく扱う。"""
    s = Session()
    s.write("old.html", CODE["empty_catch"])
    s.write("sub/keep.py", "x = 1\n")
    s.git("add", "sub/keep.py")
    s.git("commit", "-qm", "init")
    s.prompt()
    assert s.stop() == (0, ""), "変更がないのに反応した"
    s.shell("sub/new.py", CODE["except_pass"])
    s.write("human.html", CODE["empty_catch"])
    s.cwd = str(s.root / "sub")
    code, out = s.stop()
    assert code == 2 and "PY-EXC-01" in out and "new.py" in out, f"サブフォルダで見逃した: {out}"
    assert "old.html" not in out and "human.html" not in out, out
    code, out = s.stop()
    assert code == 0 and "不合格のまま終了" in out, out
    assert "human.html" in out, "帰属不明の変更を知らせていない"
    s.prompt()
    assert s.stop() == (0, ""), "解決を人間に渡した指摘を繰り返した"


def test_stop_more_paths() -> None:
    """コミット済みの変更、免除コメントの自己追加、未導入の道具、Git 管理外を扱う。"""
    s = Session()
    s.write("a.py", "x = 1\n")
    s.git("add", "-A")
    s.git("commit", "-qm", "init")
    s.prompt()
    command = {"command": "python gen.py && git add -A && git commit -m x"}
    assert s.pre("Bash", command)[0] == 0
    s.write("c.py", CODE["except_pass"])
    s.git("add", "-A")
    s.git("commit", "-qm", "x")
    s.post("Bash", command)
    code, out = s.stop()
    assert code == 2 and "c.py" in out, f"同じコマンドでコミットした変更を見逃した: {out}"
    s.shell("c.py", CODE["except_pass"].replace("except ValueError:", "except ValueError:  # gate: allow[PY-EXC-01] - 自分で足した免除の理由"))
    code, out = s.stop()
    assert code == 2 and "[Allow" in out, f"シェルで足した免除が有効になった: {out}"
    s.shell("c.py", "y = 1\n")
    code, out = s.stop()
    assert code == 0 and "PY-EXC-01" not in out, out
    plain = Session(git=False)
    plain.prompt()
    edit = {"file_path": str(plain.root / "z.py"), "content": "z = 1\n"}
    assert plain.pre("Write", edit)[0] == 0
    plain.write("z.py", CODE["except_pass"])
    plain.post("Write", edit)
    code, out = plain.stop()
    assert code == 2 and "PY-EXC-01" in out, f"Git 管理外の編集を見逃した: {out}"


def test_fail_closed() -> None:
    """壊れた入力は止め、機密の変数経由の読み取りも止める。"""
    s = Session()
    for script in ("pre_tool_guard.py", "verify_gate.py", "track_edits.py"):
        for raw in ("", "{bad", "[]", "null"):
            proc = subprocess.run([sys.executable, "-B", "-I", "-X", "utf8", str(HOOK_DIR / script)], input=raw, capture_output=True,
                                  text=True, encoding="utf-8", timeout=30, check=False)
            assert proc.returncode == 2 or (script == "track_edits.py" and raw == ""), f"{script} {raw!r}: {proc.returncode}"
    s.write(".env", "K=V\n")
    for command in ("F=.en; cat ${F}v", "cat < .e{n,x}v", "A=v; head -1 .en$A"):
        code, out = s.pre("Bash", {"command": command})
        assert code == 2 and "SEC-01" in out, f"{command}: {code} {out}"


def main() -> int:
    """全テストを実行し、失敗があれば1を返す。"""
    failed = 0
    for test in (test_audit_cases, test_edit_reports_only_new, test_exemption_needs_human, test_stop_scope, test_stop_more_paths, test_fail_closed):
        try:
            test()
            print(f"PASS {test.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {test.__name__}: {exc}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
