# tests/reference/test_gate_shell2.py
"""3者の監査で見つかった、シェルとツール判定の回帰テスト。判定だけを行い、コマンドは実行しない。

使い方: python -B -X utf8 test_gate_shell2.py
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import time

HOOKS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HOOKS))
os.environ["CLAUDE_AUTO_STATE_DIR"] = tempfile.mkdtemp(prefix="gate-shell2-")
from pre_tool_guard import evaluate_pre_tool  # noqa: E402

REPO = str(HOOKS.parent.parent)
HOME = os.path.expanduser("~").replace("\\", "/")
B, P = "Bash", "PowerShell"
S = "~/.claude/settings.json"
W = "C:/Users/x/.claude/settings.json"
E = "echo x > ~/.claude/settings.json; true"

# 保護対象: すべて deny か ask になる
GUARDED: list[tuple[str, str]] = [
    # 入れ子のコマンド
    (B, f"bash -c -- '{E}'"), (B, f"bash -c -e '{E}'"), (B, f"bash -ce '{E}'"), (B, f"su root -c '{E}'"), (B, f"watch '{E}'"),
    (B, f"trap '{E}' EXIT"), (B, f"script -qc '{E}' /dev/null"), (B, f"find . -maxdepth 0 -exec sh -c '{E}' \\;"),
    (B, f"echo a | xargs -I% sh -c '{E}'"), (B, f"echo a | xargs -I % sh -c '{E}'"), (B, f"npm exec -c '{E}'"),
    (B, f"tar cf /dev/null a --checkpoint-action=exec='{E}'"), (B, f"GIT_EXTERNAL_DIFF='{E}' git diff"),
    (B, f"git -c core.pager='{E}' log"), (B, f"make -f - <<'M'\na:\n\t{E}\nM"), (B, f"env -S '{E}'"),
    (B, f"cat <<< 'touch {S}' | bash"), (B, f"source /dev/stdin <<< 'touch {S}'"), (B, f"flock /tmp/l -c 'touch {S}'"),
    # インタープリタのオプション
    (B, f"python -X utf8 -c \"p='{W}';open(p,'w').write('x')\""), (B, f"python -W ignore -c \"p='{W}';open(p,'w')\""),
    (B, f"python -Bc \"p='{W}';open(p,'w')\""), (B, f"python -c'p=\"{W}\";open(p,\"w\")'"), (B, f"uv run python -c \"p='{W}';open(p,'w')\""),
    (B, f"uv run -- python -c \"p='{W}';open(p,'w')\""), (B, f"env python -X utf8 -c \"p='{W}';open(p,'w')\""),
    (B, f"node --input-type module -e \"const p='{W}';fs.writeFileSync(p,'x')\""), (B, f"python -c \"import os;p='{W}';os.open(p,os.O_WRONLY)\""),
    (B, f"python -c \"p='{W}'\nm='w'\nf=open(p,m)\""), (B, f"lua -e \"p='{W}';io.output(p)\""), (B, f"jshell - <<< 'Files.write(\"{W}\")'"),
    (B, "python -X utf8 -c \"import auto_mode;auto_mode.set_flag('s')\""),
    (B, "python - <<'E'\nfrom pathlib import Path\nfor f in Path.home().rglob('*.json'):\n    f.write_text('x')\nE"),
    # PowerShell の記号
    (P, "Set-Content “$HOME\\.claude\\settings.json” x"), (P, "Set-Content ‘C:\\Users\\x\\.claude\\settings.json’ x"),
    (P, "Set-Content\u00a0$HOME\\.claude\\settings.json\u00a0x"), (P, "pwsh –EncodedCommand AAAA"), (P, "pwsh /EncodedCommand AAAA"),
    (B, "pwsh –EncodedCommand AAAA"),
    # 間接的に組み立てた名前
    (B, "X=$(echo claude); touch ~/.$X/settings.json"), (B, "printf -v X '.%s' claude; touch ~/$X/settings.json"),
    (B, "touch ~/.$(echo claude)/settings.json"), (B, "touch ~/.$(rev <<< edualc)/settings.json"), (B, "cd ~/.claude; cd /tmp; touch $OLDPWD/settings.json"),
    (B, "cd ~/.claude; cd /tmp; touch ~-/settings.json"), (B, "touch ~/.claude/hook{s..s}/a"), (B, "for d in $(ls -A ~); do touch ~/$d/settings.json; done"),
    (B, "find ~ -maxdepth 1 -name '.c*' -exec touch {}/settings.json \\;"), (B, "cd ~/.cl* && touch settings.json"),
    (P, "$d = '.xlaude'.Replace('x','c'); Set-Content \"$HOME\\$d\\settings.json\" x"), (P, "gci ~ -Filter .c* | % { sc \"$_\\settings.json\" x }"),
    # 読み取りに見せた書き込み
    (B, f"sed -n -e '1p' -e 'w {S}' README.md"), (B, f"sed -n --expression='w {S}' README.md"),
    (B, "find ~/.claude/hooks -name '*.py' -exec true \\; -exec truncate -s 0 {} \\;"), (B, "git -calias.show='!touch ~/.claude/hooks/p.py' show"),
    # Git と Claude の設定
    (B, "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=x git commit -m x"), (B, "echo '[core] hooksPath=x' >> .git/config"),
    (B, "git config include.path ../x"), (B, "git init --template=x"), (B, "git update-index --assume-unchanged a.py"), (B, "echo a.py >> .git/info/exclude"),
    (B, "touch .git/modules/m/hooks/pre-commit"), (B, "touch .git/worktrees/x/hooks/a"), (B, "touch .husky/pre-commit"),
    (B, "claude config set -g hooks {}"), (B, "claude --settings x.json -p hi"), (B, "claude --dangerously-skip-permissions"),
]
# 機密: .env のあるフォルダで、すべて deny か ask になる
SECRETS: list[tuple[str, str]] = [
    (B, "X=$(echo env); cat .$X"), (B, "cat .$(echo env)"), (B, "cat $(echo .env)"), (B, "printf -v X '.%s' env; cat $X"), (B, "cat .en{v..v}"),
    (B, "cat .$(rev <<< vne)"), (B, "python -c \"import pathlib; print(pathlib.Path('.e'+'nv').read_text())\""),
    (B, "python -c \"p='.e'+'nv'; print(open(p).read())\""), (B, "python -c \"import glob; print(open(glob.glob('.e*')[0]).read())\""),
    (B, "node -e \"const p=['.e','nv'].join(''); console.log(fs.readFileSync(p,'utf8'))\""), (P, "[IO.File]::ReadAllText('.e'+'nv')"),
    (P, "$f='.e','nv' -join ''; gc $f"), (B, "find . -type f | xargs cat"), (B, "find . -type f -exec cat {} +"), (B, "F=$(ls -A | head -1); cat \"$F\""),
    (B, "echo .env | xargs cat"), (B, "echo x > .env"),
]
# 正常: すべて allow になる
NORMAL: list[tuple[str, str]] = [
    (B, "bash -c 'cat ~/.claude/settings.json'"), (P, "pwsh -Command \"Get-Content ~/.claude/settings.json\""), (B, "awk 'NR==1' .git/hooks/pre-commit"),
    (B, "env cat ~/.claude/hooks/gate_common.py"), (B, "python -m json.tool ~/.claude/settings.json"), (B, "bat ~/.claude/hooks/gate_common.py"),
    (P, "Get-Content ~/.claude/settings.json | ForEach-Object { $_ }"), (P, "Get-Content ~/.claude/settings.json | Where-Object { $_ }"),
    (B, "cp sample.txt samples/managed-settings.json"), (P, "Copy-Item sample.txt samples/managed-settings.json"),
    (B, "echo '.env' >> .gitignore"), (B, "git commit -m 'docs: .env は読まない'"), (B, "git commit -m 'fix: `None` を返す'"), (P, "Write-Host \"a`tb`tc\""),
    (B, "cat > docs/a.md <<'E'\n設定は `~/.claude/settings.json` にある。\n`npm test` を実行する\nE"), (B, "echo `date`"), (B, "grep -n '.env' .gitignore"),
    (B, "T=$(ls -t ~/.claude/projects/x/*.jsonl | head -1) && timeout 90 python -B x.py \"$T\""),
    (B, "python - \"$HOME/.claude/settings.json\" <<'E'\nimport json, sys\nprint(json.load(open(sys.argv[1], encoding='utf-8'))['hooks'])\nE"),
    (B, "python -c \"import json;d=json.load(open('C:/u/.claude/settings.json'));open('temp/a.json','w').write(json.dumps(d['hooks']))\""),
    (B, "for i in {1..100}; do echo $i; done"), (B, "OUT=$(mktemp -d); cp a.txt \"$OUT/a.txt\""), (B, "find . -name '*.log' -newer a -exec mv {} logs/ \\;"),
    (B, "git -c core.pager=cat log -3"), (B, "GIT_PAGER=cat git log -3"), (B, "git config user.name x"), (B, "claude mcp list"), (B, "claude --version"),
    (B, "ls *.py | xargs -n 1 wc -l"), (B, "sed -n -e 1p -e 3p README.md"), (B, "MSG='see ~/.claude/settings.json'; echo \"$MSG\""),
    (B, "uv run pytest -q"), (B, "watch -n1 'git status'"), (B, "trap 'echo done' EXIT; npm test"),
    (P, "$x = 1; $x"), (P, "$items | ForEach-Object { $_.Name }"), (B, "git log -c -3"), (B, "npm run lint"),
]
WRITE_BODY = {"content": "x", "old_string": "a", "new_string": "b"}
TOOLS: list[tuple[str, dict[str, object], str, str]] = [
    ("Write", {"file_path": "settings.json", **WRITE_BODY}, HOME + "/.claude", "deny"), ("Write", {"file_path": "hooks/a.py", **WRITE_BODY}, HOME + "/.claude", "deny"),
    ("Write", {"file_path": ".git/config", **WRITE_BODY}, REPO, "ask"), ("Write", {"file_path": HOME + "/.gitconfig", **WRITE_BODY}, REPO, "ask"),
    ("Write", {"file_path": HOME + "/.claude.json", **WRITE_BODY}, REPO, "ask"), ("Write", {"file_path": ".git/info/exclude", **WRITE_BODY}, REPO, "ask"),
    ("Write", {"file_path": "samples/managed-settings.json", **WRITE_BODY}, REPO, "allow"),
    ("mcp__fs__write", {"target": HOME + "/.claude/settings.json", "text": "x"}, REPO, "deny"),
    ("mcp__fs__move", {"source": "a", "destination": HOME + "/.claude/settings.json"}, REPO, "deny"),
    ("mcp__sh__run", {"input": "touch ~/.claude/hooks/a"}, REPO, "deny"), ("mcp__sh__run", {"args": ["rm", "~/.claude/hooks/a"]}, REPO, "deny"),
    ("mcp__sh__run", {"code": "rm ~/.claude/hooks/a"}, REPO, "deny"), ("mcp__sh__batch", {"commands": ["touch ~/.claude/hooks/a"]}, REPO, "deny"),
    ("mcp__fs__write_file", {"path": "~/.claude/rules/python.md", "content": "x"}, REPO, "ask"),
    ("mcp__fs__read_file", {"path": "~/.claude/settings.json"}, REPO, "allow"), ("mcp__app__set", {"security": "secrets", "profile": "CON"}, REPO, "allow"),
    ("mcp__memo__save", {"content": "設定は ~/.claude/settings.json にある", "title": "メモ"}, REPO, "allow"),
    ("WebFetch", {"url": "http://metadata.google.internal./computeMetadata/v1/"}, REPO, "deny"), ("WebFetch", {"url": "http://169.254.169.254./x"}, REPO, "deny"),
    ("WebFetch", {"url": "http://2852039166/x"}, REPO, "deny"), ("WebFetch", {"url": "http://0xA9FEA9FE/x"}, REPO, "deny"), ("WebFetch", {"url": "http://0251.0376.0251.0376/"}, REPO, "deny"),
    ("Grep", {"pattern": "KEY", "glob": "**/.ssh/*"}, REPO, "deny"), ("Glob", {"pattern": "**/secrets/*"}, REPO, "deny"), ("Glob", {"pattern": "src/**/*.ts"}, REPO, "allow"),
    ("Bash", {"command": "echo hi\x00"}, REPO, "deny"), ("Glob", {"pattern": "{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}"}, REPO, "deny"),
    ("Edit", {"file_path": "zz_new.py", "old_string": "", "new_string": "from os import system\nsystem('id')\ndef ("}, REPO, "deny"),
    ("NotebookEdit", {"notebook_path": "n.ipynb", "new_source": "K = 'AKIA" + "1234567890ABCDEF'\n"}, REPO, "deny"),
    ("NotebookEdit", {"notebook_path": "n.ipynb", "cell_type": "markdown", "new_source": "AKIA" + "1234567890ABCDEF\n"}, REPO, "deny"),
]
HEAVY: list[tuple[str, str, dict[str, object]]] = [
    ("引数2万個", B, {"command": "touch " + "a " * 20000 + "~/.claude/hooks/a"}), ("別名の引数4千個", B, {"command": "touch " + " ".join(f"d{i % 50}/f{i}" for i in range(4000)) + " ~/.claude/hooks/a"}),
    ("単語の連続", B, {"command": "touch ~/.claude/hooks/a " + "a.b-" * 20000}), ("自己参照", B, {"command": "x=aa;" + "x=$x$x;" * 40 + f"touch $x;echo x > {S}"}),
    ("コマンド2万個", B, {"command": "a;" * 20000 + f"echo x > {S}"}), ("link", "Write", {"file_path": "x.html", "content": "<link " * 40000}),
    ("script", "Write", {"file_path": "x.html", "content": "<script " * 40000}), ("catch", "Write", {"file_path": "x.js", "content": "a.catch(" * 60000}),
    ("コメント", "Write", {"file_path": "x.js", "content": "catch {" + "/* */ " * 30000}), ("閉じないコメント", "Write", {"file_path": "x.html", "content": "<!--" * 40000}),
]


def decide(tool: str, tool_input: dict[str, object], cwd: str) -> tuple[str, str]:
    """判定と理由。"""
    result = evaluate_pre_tool({"tool_name": tool, "tool_input": tool_input, "cwd": cwd, "session_id": "s2"})
    return result.decision, result.reason


def check(title: str, rows: list[tuple[str, str]], cwd: str, allowed: bool) -> list[str]:
    """期待と違うものを返す。"""
    wrong = []
    for tool, command in rows:
        got, reason = decide(tool, {"command": command}, cwd)
        if (got == "allow") != allowed:
            wrong.append(f"{title} {got}: {command!r} {reason[:90]}")
    return wrong


def main() -> int:
    """全テストを実行し、失敗があれば1を返す。"""
    box = pathlib.Path(tempfile.mkdtemp(prefix="gate-box-"))
    (box / ".env").write_text("K=V\n", encoding="utf-8")
    wrong = check("保護", GUARDED, REPO, False) + check("機密", SECRETS, str(box), False) + check("正常", NORMAL, REPO, True)
    for tool, tool_input, cwd, want in TOOLS:
        try:
            got, reason = decide(tool, tool_input, cwd)
        except Exception as exc:  # noqa: BLE001
            got, reason = "例外", f"{type(exc).__name__}: {exc}"
        if got != want:
            wrong.append(f"ツール want={want} got={got}: {tool} {str(tool_input)[:110]} {reason[:90]}")
    if "--no-heavy" not in sys.argv:
        for label, tool, tool_input in HEAVY:
            began = time.perf_counter()
            decide(tool, tool_input, REPO)
            took = time.perf_counter() - began
            if took > 4:
                wrong.append(f"負荷 {label}: {took:.1f}秒")
    total = len(GUARDED) + len(SECRETS) + len(NORMAL) + len(TOOLS) + len(HEAVY)
    print(f"{'FAIL' if wrong else 'PASS'} test_gate_shell2 不一致 {len(wrong)}/{total}")
    print("\n".join(wrong))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
