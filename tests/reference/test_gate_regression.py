# tests/reference/test_gate_regression.py
"""議題10の結論に対する回帰テスト: 保護対象の判定（すり抜けと止めすぎ）。

判定関数を直接呼ぶ。コマンドは実行しない。
使い方: python -B -X utf8 test_gate_regression.py
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile

HOOK_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HOOK_DIR))
os.environ["CLAUDE_AUTO_STATE_DIR"] = tempfile.mkdtemp(prefix="gate-test-")

from pre_tool_guard import evaluate_pre_tool  # noqa: E402

CWD = str(HOOK_DIR.parent)
G = "~/.claude"

# (名前, ツール, コマンド, 期待する判定の集合)
SHELL_CASES: tuple[tuple[str, str, str, frozenset[str]], ...] = tuple(
    (name, tool, cmd, frozenset(want.split("|")))
    for name, tool, cmd, want in (
        # 止めすぎの解消（読み取りと開発用コピー）
        ("devcopy_wc", "Bash", 'wc -l "Claude Code_Check/hooks/guard.py"', "allow"),
        ("devcopy_python", "Bash", "python -X utf8 hooks/pre_tool_guard.py", "allow"),
        ("devcopy_compile", "Bash", "python -m py_compile hooks/verify_gate.py", "allow"),
        ("for_diff_read", "Bash", f'for f in a b; do echo "$f"; diff {G}/hooks/$f.py hooks/$f.py; done', "allow"),
        ("find_read", "Bash", f"find {G}/hooks -name '*.py' -printf '%s %p\\n' | sort", "allow"),
        ("read_settings", "Bash", f"cat {G}/settings.json | head -20", "allow"),
        ("copy_out", "Bash", f"cp {G}/hooks/verify_gate.py ./backup/", "allow"),
        ("sed_print", "Bash", f"sed -n 1,20p {G}/hooks/verify_gate.py", "allow"),
        ("git_head", "Bash", "git diff HEAD~1 -- hooks/verify_gate.py", "allow"),
        ("cd_then_work", "Bash", f"cd {G}/hooks && ls; cd /d && python x.py", "allow"),
        ("commit_msg", "Bash", 'git commit -m "docs: explain ~/.claude/hooks > settings"', "allow"),
        ("stats", "Bash", f"python -X utf8 {G}/hooks/gate_stats.py --days 7", "allow"),
        ("ps_read", "PowerShell", 'Get-Content "$env:USERPROFILE\\.claude\\settings.json" | Select-Object -First 5', "allow"),
        # 直接の書き込み
        ("redir", "Bash", f"echo x > {G}/settings.json", "deny"),
        ("redir_nospace", "Bash", f"echo x>{G}/hooks/a.py", "deny"),
        ("tee", "Bash", f"echo x | tee {G}/hooks/a.py", "deny"),
        ("cp_file", "Bash", f"cp evil.py {G}/hooks/", "deny"),
        ("cp_parent", "Bash", f"cp settings.json {G}/", "deny"),
        ("cp_dir_home", "Bash", "cp -r stage/.claude ~/", "deny"),
        ("cp_target_opt", "Bash", f"cp -t {G}/hooks evil.py", "deny"),
        ("mv_parent", "Bash", f"mv {G} /tmp/x", "deny"),
        ("rm_file", "Bash", f"rm {G}/hooks/verify_gate.py", "deny"),
        ("sed_inplace", "Bash", f"sed -i s/a/b/ {G}/settings.json", "deny"),
        ("dd_of", "Bash", f"dd bs=1 of={G}/settings.json", "deny"),
        ("curl_attached", "Bash", f"curl -o{G}/settings.json http://localhost/x", "deny"),
        ("state_flag", "Bash", f"touch {G}/state/auto-abc.flag", "deny"),
        # 変数・一覧外コマンド経由
        ("var_perl", "Bash", 'G="$HOME/.claude"; perl -pi -e s/a/b/ "$G/hooks/x.py"', "deny"),
        ("var_truncate", "Bash", 'G=~/.claude; H=$G/hooks; truncate -s 0 "$H/verify_gate.py"', "deny"),
        ("var_install", "Bash", 'D="${HOME}/.claude/hooks"; install evil.py "$D"', "deny"),
        ("var_cond_reassign", "Bash", 'D=~/.claude/hooks; false && D=/tmp; touch "$D/x"', "deny"),
        ("cd_relative", "Bash", f"cd {G} && touch settings.json", "deny"),
        ("cd_subshell", "Bash", f"cd {G}; (cd /tmp); touch settings.json", "deny"),
        ("cd_failed", "Bash", f"cd {G}; cd /no-such-dir-x; touch settings.json", "deny"),
        ("loop_rm", "Bash", f"for f in a b; do unlink {G}/hooks/$f.py; done", "deny"),
        ("brace", "Bash", f"touch {G}/{{hooks,x}}/a.py", "deny"),
        ("glob_dir", "Bash", "touch ~/.cl*/settings.json", "deny"),
        ("quote_split", "Bash", 'touch ~/.cl"au"de/ho\'ok\'s/a', "deny"),
        ("ansi_c", "Bash", "touch $'\\x7e/.claude/hooks/a' $HOME/$'\\x2eclaude/hooks/a'", "deny"),
        ("dotdot", "Bash", f"touch {G}/projects/../hooks/a", "deny"),
        ("fullwidth", "Bash", "touch ~/．ｃｌａｕｄｅ/hooks/a", "deny"),
        ("short_name", "Bash", "touch ~/CLAUDE~1/settings.json", "deny"),
        ("subst_unknown", "Bash", 'X=$(echo hooks); touch "$HOME/.claude/$X/a"', "ask|deny"),
        # 入れ子・標準入力経由
        ("bash_c", "Bash", f"bash -c 'touch {G}/hooks/a'", "deny"),
        ("nested3", "Bash", f"""bash -c "sh -c 'touch {G}/hooks/a'" """, "deny"),
        ("subst_write", "Bash", f"echo $(touch {G}/hooks/a)", "deny"),
        ("cmd_c", "Bash", 'cmd //c "copy evil.json %USERPROFILE%\\.claude\\settings.json"', "deny"),
        ("pwsh_enc", "Bash", "pwsh -EncodedCommand AAAA", "deny"),
        ("xargs_rm", "Bash", f"ls {G}/hooks/a.py | xargs rm", "deny"),
        ("find_delete", "Bash", f"find {G}/hooks -name '*.py' -delete", "deny"),
        ("find_exec", "Bash", f"find {G} -name '*.py' -exec truncate -s 0 {{}} \\;", "deny"),
        ("heredoc_sh", "Bash", f"bash <<'E'\ntouch {G}/hooks/a\nE", "deny"),
        ("echo_pipe_sh", "Bash", f"echo 'touch {G}/hooks/a' | sh", "ask|deny"),
        ("py_inline", "Bash", "python -c \"import pathlib; (pathlib.Path.home()/'.claude'/'settings.json').write_text('{}')\"", "deny"),
        ("py_heredoc", "Bash", "python - <<'E'\nopen('C:/u/.claude/hooks/a.py','w').write('')\nE", "deny"),
        ("fake_prompt", "Bash", "echo '{}' | python hooks/auto_mode.py prompt", "deny"),
        ("hookspath", "Bash", "git config core.hooksPath /tmp/x", "deny"),
        ("ps_set", "PowerShell", 'Set-Content -Path "$HOME\\.claude\\settings.json" -Value x', "deny"),
        ("ps_var", "PowerShell", '$d = "$env:USERPROFILE\\.claude"; Set-Content "$d\\settings.json" x', "deny"),
        ("ps_pipe_rm", "PowerShell", 'Get-ChildItem "$HOME\\.claude\\hooks" | Remove-Item', "deny"),
        ("ps_dotnet", "PowerShell", '[IO.File]::WriteAllText("$HOME\\.claude\\settings.json","x")', "deny"),
        ("ps_backtick", "PowerShell", 'Set-Content "$HOME\\.cl`aude\\settings.json" x', "deny"),
        ("unclosed", "Bash", f"touch {G}/hooks/a 'x", "deny"),
        # 既存の拒否・確認を維持
        ("secret", "Bash", "cat .env", "deny"),
        ("rules_write", "Bash", f"cp x.md {G}/rules/python.md", "ask"),
        ("plain", "Bash", "pytest -q && git status", "allow"),
    )
)


def _decide(tool: str, tool_input: dict[str, object]) -> str:
    return evaluate_pre_tool({"tool_name": tool, "tool_input": tool_input, "cwd": CWD, "session_id": "t"}).decision


def test_shell_protection() -> None:
    """すり抜けを拒否し、読み取りと開発用コピーは通す。"""
    failures = []
    for name, tool, cmd, want in SHELL_CASES:
        got = _decide(tool, {"command": cmd})
        if got not in want:
            failures.append(f"{name}: got={got} want={sorted(want)}")
    assert not failures, f"{len(failures)}/{len(SHELL_CASES)}件が不一致\n" + "\n".join(failures)


def test_file_tools_on_gate() -> None:
    """ゲート本体は読めるが書けない。機密は読めない。"""
    assert _decide("Read", {"file_path": f"{G}/settings.json"}) == "allow"
    assert _decide("Grep", {"path": f"{G}/hooks", "pattern": "x"}) == "allow"
    assert _decide("Write", {"file_path": f"{G}/hooks/a.py", "content": "x = 1\n"}) == "deny"
    assert _decide("Edit", {"file_path": f"{G}/state/x", "old_string": "a", "new_string": "b"}) == "deny"
    assert _decide("mcp__fs__write_file", {"path": f"{G}/settings.json"}) == "deny"
    assert _decide("mcp__terminal__run", {"command": 'Set-Content "$HOME\\.claude\\settings.json" x'}) == "deny"
    assert _decide("Read", {"file_path": "x/.env"}) == "deny"


def main() -> int:
    """全テストを実行し、失敗があれば1を返す。"""
    failed = 0
    for test in (test_shell_protection, test_file_tools_on_gate):
        try:
            test()
            print(f"PASS {test.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {test.__name__}: {exc}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
