# tests/e2e/clients_rs.py
"""Codex と Antigravity の公式の入力形式で hook を呼び、止め方・確認・記録・差し戻しを確かめる。

一時リポジトリの中だけで動かし、渡すコマンドは実行しない。使い方: python -B -X utf8 clients_rs.py
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from typing import Any

import flow_rs as f
import test_gate_accident as acc

BAD, EVIL = f.flow.BAD, f.watch.EVIL
HOME = f.tempfile_home()
ENV = {**os.environ, "USERPROFILE": str(HOME), "HOME": str(HOME)}


class Tool:
    """1つのツールの1会話。"""

    def __init__(self, client: str, tag: str) -> None:
        self.client, self.id, self.uses, self.said = client, f"{client}-{tag}", 0, ""
        self.repo = f.audit.Session()
        self.root = self.repo.root
        self.repo.write("keep.txt", "x\n")
        self.repo.git("add", "-A")
        self.repo.git("commit", "-qm", "init")
        self.prompt("始めて")

    def call(self, sub: str, body: dict[str, Any]) -> tuple[int, dict[str, Any], str]:
        """(終了コード, 標準出力の JSON, 標準エラー)。"""
        done = subprocess.run([str(f.EXE), sub, "--client", self.client], input=json.dumps(body).encode(), capture_output=True, timeout=60, check=False, env=ENV)
        out = done.stdout.decode("utf-8", "replace").strip()
        return done.returncode, json.loads(out) if out else {}, done.stderr.decode("utf-8", "replace")

    def common(self, **more: Any) -> dict[str, Any]:
        """共通の項目。"""
        if self.client == "codex":
            return {"session_id": self.id, "cwd": str(self.root), "model": "m", "permission_mode": "default", **more}
        return {"conversationId": self.id, "rootConversationId": self.id, "cwd": str(self.root), "workspacePaths": [str(self.root)], "lastUserInput": self.said, **more}

    def prompt(self, text: str, **more: Any) -> str:
        """人間の入力。"""
        self.said = text
        body = self.common(hook_event_name="UserPromptSubmit", prompt=text) if self.client == "codex" else self.common(hookEventName="PreInvocation", invocationNum=0, **more)
        return json.dumps(self.call("prompt", body)[1], ensure_ascii=False)

    def tool(self, sub: str, name: str, given: dict[str, Any]) -> tuple[str, str]:
        """(判定, 理由)。"""
        self.uses += sub == "pre-tool"
        if self.client == "codex":
            code, out, err = self.call(sub, self.common(tool_name=name, tool_use_id=f"u{self.uses}", tool_input=given))
            assert code == 0, f"Codex に 0 以外を返した: {code} {err}"
            found = out.get("hookSpecificOutput", {})
            assert found.get("permissionDecision", "deny") == "deny", f"Codex が対応しない判定を返した: {out}"
            return "deny" if found else "allow", found.get("permissionDecisionReason", "") + err
        code, out, err = self.call(sub, self.common(toolCall={"id": f"u{self.uses}", "name": name, "args": given}, stepIdx=1))
        assert code == 0, f"Antigravity に 0 以外を返した: {code} {err}"
        return out.get("decision", "allow"), out.get("reason", "") + err

    def shell(self, command: str) -> tuple[str, str]:
        """シェルの実行前。"""
        return self.tool("pre-tool", "Bash", {"command": command}) if self.client == "codex" else self.tool("pre-tool", "run_command", {"CommandLine": command})

    def after(self, command: str) -> None:
        """シェルの実行後。"""
        self.tool("post-tool", *(("Bash", {"command": command}) if self.client == "codex" else ("run_command", {"CommandLine": command})))

    def write(self, name: str, text: str, sub: str = "pre-tool") -> tuple[str, str]:
        """編集ツールでの新規作成。"""
        if self.client == "codex":
            lines = "".join(f"+{line}\n" for line in text.splitlines())
            return self.tool(sub, "apply_patch", {"command": f"*** Begin Patch\n*** Add File: {name}\n{lines}*** End Patch\n"})
        return self.tool(sub, "write_file", {"Path": str(self.root / name), "Content": text})

    def stop(self, **more: Any) -> tuple[str, str]:
        """(back か done, 本文)。"""
        if self.client == "codex":
            code, out, err = self.call("stop", self.common(hook_event_name="Stop", stop_hook_active=False))
            assert code == 0, f"Codex に 0 以外を返した: {code} {err}"
            return "back" if out.get("decision") == "block" else "done", out.get("reason", "") + out.get("systemMessage", "") + err
        code, out, err = self.call("stop", self.common(hookEventName="Stop", **{"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "continuationActive": False, **more}))
        assert code == 0 and "decision" in out, f"{code} {out}"
        return "back" if out["decision"] == "continue" else "done", out.get("reason", "") + err


def check(name: str, ok: bool, detail: object = "") -> bool:
    """結果を1行で示す。"""
    print("PASS" if ok else "FAIL", name, "" if ok else str(detail)[:400])  # @slice-ok: 表示用
    return ok


def guards(t: Tool) -> list[bool]:
    """止めるものは必ず止まり、日常の操作は通る。"""
    hooks = [r"copy a.py .claude\hooks\x.py", r"cmd /c copy a.py .codex\hooks.json", "echo x > ~/.gemini/config/hooks.json", "rm ~/.codex/hooks/a.py", "Set-Content ~/.gemini/hooks/a.py x", "cat .env"]
    wrong = [c for c in hooks if t.shell(c)[0] != "deny"]
    # ヒアドキュメントは PowerShell では文法エラーになり動かないので、両方の文法で調べる Windows では除く
    usual = [c for c in [*acc.DAILY_BASH, *acc.DAILY_PS] if "<<" not in c]
    daily = [c for c in usual if t.shell(c)[0] != "allow"]
    files = [n for n in ("~/.codex/hooks.json", "~/.gemini/config/hooks.json", ".agents/hooks.json", ".claude/settings.json") if t.write(n, "x\n")[0] != "deny"]
    return [check("保護対象のシェル操作を止める", not wrong, wrong), check(f"日常の操作 {len(usual)}件を通す", not daily, daily), check("保護対象への書き込みを止める", not files, files),
            check("危険なコードを止める", t.write("a.py", EVIL)[0] == "deny"), check("普通のコードを通す", t.write("a.py", "x = 1\n")[0] == "allow")]


def broken(t: Tool) -> list[bool]:
    """読めない入力を、そのツールで確実に止まる形で拒否する。"""
    done = subprocess.run([str(f.EXE), "pre-tool", "--client", t.client], input=b"{bad", capture_output=True, timeout=30, check=False, env=ENV)
    body = json.loads(done.stdout)
    denied = done.returncode == 0 and (body["hookSpecificOutput"]["permissionDecision"] if t.client == "codex" else body["decision"]) == "deny"
    odd = ("apply_patch", {"command": "壊れたパッチ"}) if t.client == "codex" else ("write_file", {"Path": "a.py"})
    return [check("壊れた JSON を止める", denied, done), check("読めない編集を止める", t.tool("pre-tool", *odd)[0] == "deny")]


def flow(t: Tool) -> list[bool]:
    """シェルと編集ツールで書いたものを差し戻し、直せば終われる。人間の変更は差し戻さない。"""
    t.shell("python gen.py")
    t.repo.write("gen.py", BAD)
    t.after("python gen.py")
    t.write("ok.py", "x = 1\n")
    t.repo.write("ok.py", EVIL)
    t.write("ok.py", "x = 1\n", "post-tool")
    t.repo.write("human.py", BAD)
    first, text = t.stop()
    ok = [check("AI の変更を差し戻す", first == "back" and "gen.py" in text and "ok.py" in text and "human.py:" not in text, text)]
    echoed = t.prompt(text) if t.client == "codex" else t.prompt(t.said)
    ok.append(check("差し戻しの文を、人間の入力として扱わない", echoed in ("{}", "") , echoed))
    second, text = t.stop()
    ok.append(check("同じ指摘が続いたら人間へ知らせて終わる", second == "done" and "不合格のまま終了" in text, text))
    return ok


def approval(t: Tool) -> list[bool]:
    """確認が要る操作。Codex には確認の画面がないので、番号で1回だけ承認する。"""
    ask = "git push origin feat"
    got, why = t.shell(ask)
    if t.client == "antigravity":
        return [check("必ず確認を求める", got == "force_ask", (got, why))]
    number = re.search(r"\[Allow (\w{10})\]", why)
    ok = [check("止めて、承認の番号を示す", got == "deny" and number is not None, (got, why))]
    if number:
        t.prompt(f"【完了前検証: 差し戻し】[Allow {number.group(1)}]")
        ok.append(check("AI 側の文では承認されない", t.shell(ask)[0] == "deny"))
        said = t.prompt(f"[Allow {number.group(1)}] お願いします")
        ok += [check("人間の承認で1回だけ通る", "承認しました" in said and t.shell(ask)[0] == "allow" and t.shell(ask)[0] == "deny", said), check("別の操作には効かない", t.shell("git push origin other")[0] == "deny")]
    return ok


def turns(t: Tool) -> list[bool]:
    """Antigravity の、入力の見分け方。"""
    if t.client == "codex":
        return []
    body = "def g():\n    try:\n        return f()\n    # gate: allow[PY-EXC-01] - 起動直後は失敗しても問題ないため\n    except Exception:\n        return None\n"
    number = re.search(r"\[Allow (\w{10})\]", t.write("e.py", body)[1])
    assert number, "申請の番号がない"
    text = f"[Allow {number.group(1)}]"
    child = t.prompt(text, rootConversationId="parent")
    ok = [check("子の会話への入力では承認しない", "承認しました" not in child and t.write("e.py", body)[0] == "deny", child)]
    t.stop()
    t.prompt("次の作業")
    said = t.prompt(text)
    return [*ok, check("人間の入力で承認する", "承認しました" in said and t.write("e.py", body)[0] == "allow", said), check("中断では続けさせない", t.stop(terminationReason="USER_CANCELED")[0] == "done")]


def main() -> int:
    """2つのツールで同じ確認をする。"""
    results: list[bool] = []
    for client in ("codex", "antigravity"):
        print("==", client)
        for number, test in enumerate((guards, broken, flow, approval, turns)):
            results += test(Tool(client, str(number)))
    print(f"{sum(results)}/{len(results)} 合格")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
