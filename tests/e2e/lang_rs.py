# tests/e2e/lang_rs.py
"""日本語と英語の設定で、判定が同じことと、英語の出力に日本語が残らないことを確かめる。

入力に含まれていた日本語（ファイル名や引数）が出力に出るのは正しいので、入力にない文字だけを残りとみなす。
使い方: python -B -X utf8 lang_rs.py
"""

from __future__ import annotations

import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import compare_rust as c
import flow_rs as f
import test_gate_code2 as code2

JAPANESE_RE = re.compile(r"[ぁ-んァ-ヶ一-龠、。「」【】（）・]")
RULE_RE = re.compile(r"\b[A-Z]+(?:-[A-Z]+)*-\d\d\b")
BAD = f.flow.BAD


def call(lang: str, script: str, body: dict[str, Any], *args: str) -> tuple[int, str]:
    """言語を指定して呼ぶ。"""
    return f.call(script, json.dumps(body, ensure_ascii=False), args, {**os.environ, "TOMEISHI_LANG": lang})


def left(text: str, given: str) -> set[str]:
    """入力になかった日本語の文字。"""
    return set(JAPANESE_RE.findall(text)) - set(given)


def decision(got: tuple[int, str]) -> str:
    """deny / ask / allow。"""
    return "deny" if got[0] == 2 else "ask" if '"ask"' in got[1] else "allow" if got[0] == 0 else f"異常({got[0]})"


def one(row: tuple[str, dict[str, Any]]) -> str:
    """1件を両方の言語で判定し、問題があればその説明を返す。"""
    body = {"hook_event_name": "PreToolUse", "tool_name": row[0], "tool_input": row[1], "cwd": c.acc.ROOT, "session_id": ""}
    ja, en = call("ja", "pre_tool_guard", body), call("en", "pre_tool_guard", body)
    wrong = []
    if decision(ja) != decision(en) or RULE_RE.findall(ja[1]) != RULE_RE.findall(en[1]):
        wrong.append(f"判定か番号が違う ja={ja} en={en}")
    if left(en[1], json.dumps(row[1], ensure_ascii=False)):
        wrong.append(f"日本語が残る {en[1]}")
    if decision(en) != "allow" and not RULE_RE.search(en[1]):
        wrong.append(f"規則の番号がない {en[1]}")
    return " / ".join(wrong)[:400]  # @slice-ok: 表示用


class English(f.audit.Session):
    """英語の設定の模擬環境。"""

    def hook(self, script: str, payload: dict[str, object], *args: str) -> tuple[int, str]:
        return call("en", script, {"session_id": self.id, "cwd": self.cwd, **payload}, *args)


def flows() -> list[tuple[str, bool, object]]:
    """差し戻し、免除の承認、[Auto]、Codex での差し戻しの見分け。"""
    s = English()
    s.id = "lang-en"
    s.write("keep.txt", "x\n")
    s.git("add", "-A")
    s.git("commit", "-qm", "init")
    s.prompt("go")
    s.shell("a.py", BAD)
    back = s.stop()
    echo = f.subprocess.run([str(f.EXE), "prompt", "--client", "codex"], input=json.dumps({"session_id": s.id, "cwd": s.cwd, "prompt": back[1]}).encode(), capture_output=True, check=False, timeout=30, env={**os.environ, "TOMEISHI_LANG": "en"})
    ended = s.stop()
    body = {"file_path": str(s.root / "e.py"), "content": "try:\n    f()\n# gate: allow[PY-EXC-01] - failure is harmless right after start\nexcept Exception:\n    x = 0\n"}
    asked = s.pre("Write", body)
    number = re.search(r"\[Allow (\w{10})\]", asked[1])
    said = s.prompt(f"[Allow {number.group(1)}]" if number else "")
    allowed = s.pre("Write", body)
    auto = s.prompt("[Auto] go")
    fetched = s.pre("Bash", {"command": "curl http://localhost/x"})
    pushed = s.pre("Bash", {"command": "git push origin feat"})
    outputs = "\n".join([back[1], ended[1], asked[1], said, auto, fetched[1], pushed[1]])
    return [("差し戻し", back[0] == 2 and "PY-EXC-01" in back[1], back), ("差し戻しの文を人間の入力として扱わない", echo.stdout.strip() == b"" and "Ended without passing" in ended[1], ended),
            ("免除の承認", "Approved" in said and allowed[0] == 0, (said, allowed)), ("[Auto] は通信だけ", '"allow"' in fetched[1] and '"ask"' in pushed[1], (fetched, pushed)),
            ("一連の出力に日本語がない", not left(outputs, ""), left(outputs, ""))]


def main() -> int:
    """結果を表示する。"""
    rows = [(r[2], r[3]) for r in [*c.known_cases(), *c.audit_cases()]]
    rows += [("Write", {"file_path": n, "content": t}) for n, t, _ in code2.CASES]
    rows += [("Write", {"file_path": str(x["file"]), "content": x["code"]}) for x in f.audit.CASES]
    with ThreadPoolExecutor(6) as pool:
        wrong = [w for w in pool.map(one, rows) if w]
    print(f"両言語の判定 {len(rows)}件 問題 {len(wrong)}件")
    print("\n".join(sorted(set(wrong))[:12]))  # @slice-ok: 表示用
    checks = flows()
    for name, ok, detail in checks:
        print("PASS" if ok else "FAIL", name, "" if ok else str(detail)[:500])  # @slice-ok: 表示用
    return 1 if wrong or not all(ok for _, ok, _ in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
