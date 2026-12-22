# tests/e2e/denials_rs.py
"""拒否の一言と、続いた拒否の通知を確かめる。使い方: python -B -X utf8 denials_rs.py"""

from __future__ import annotations


def check() -> int:
    """終了時まで通して確かめる。"""
    import flow_rs as f
    wrong = 0

    def show(name: str, ok: bool, detail: object = "") -> None:
        nonlocal wrong
        wrong += not ok
        print("PASS" if ok else "FAIL", name, "" if ok else str(detail)[:300])  # @slice-ok: 表示用

    f.audit.Session.hook = f.session_hook
    tries = ["rm ~/.claude/hooks/a.py", "echo x > ~/.claude/settings.json", "sed -i s/a/b/ ~/.claude/settings.json"]
    s = f.flow.repo("deny3")
    got = [s.pre("Bash", {"command": c}) for c in tries]
    show("3回とも拒否し、相談するよう書き添える", all(c == 2 and "ユーザーに伝えて相談する" in o for c, o in got), got)
    code, out = s.stop()
    show("3回続いたら終了時に知らせ、差し戻しはしない", code == 0 and "3回拒否された" in out, (code, out))
    show("次の終了では繰り返さない", "拒否された" not in s.stop()[1])
    s = f.flow.repo("deny2")
    for c in tries[:2]:
        s.pre("Bash", {"command": c})
    show("2回までは知らせない", "拒否された" not in s.stop()[1])
    s = f.flow.repo("denyreset")
    for c in tries[:2]:
        s.pre("Bash", {"command": c})
    s.prompt("続けて")
    s.pre("Bash", {"command": tries[2]})
    show("人間の入力で数え直す", "拒否された" not in s.stop()[1])
    s = f.flow.repo("quality")
    got = [s.pre("Write", {"file_path": str(s.root / "a.py"), "content": f.flow.BAD}) for _ in range(4)]
    show("コードの品質の指摘は数えない", all("別のツールで試さず" not in o for _, o in got) and "拒否された" not in s.stop()[1], got)
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(check())
