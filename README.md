# Tomeishi

[日本語](README.ja.md)

A hook gate for AI coding agents: Claude Code, Codex and Antigravity. It stops risky operations before they run, and when the agent finishes it re-checks **only what the agent changed**.

A *tomeishi* is a stone placed on a Japanese garden path to say "please do not go further".

> **This prevents accidents. It is not a sandbox.** An agent, or a person, that sets out to get around it can do so. See [Limits](#limits).

## What it does

- **Sends back only problems the agent added.** Problems that were already there, and changes made by you or another session, are not sent back.
- **The agent cannot exempt itself.** It can request an exemption, but the request works only after you start a message with `[Allow <number>]`.
- **Notices changes to its own hooks and settings.** Work stops until you have seen the change.
- **Says what to do next.** Each message has a rule ID, the reason and a one-line fix.

It also asks before the agent weakens your checks: changed assertions, new lint-suppression comments, and edits to test, linter or CI settings. If operations on protected files are denied three times or more in a turn, you are told at the end.

> **Do not use it in repositories you do not trust.** At the end of a turn it runs the project's own tests and tools, such as pytest and those in `node_modules`, so code in the repository can run.

## Status

| Item | State |
|---|---|
| Windows | Tested |
| Linux, macOS | Not tested yet |
| Real Claude Code, Codex and Antigravity sessions on Windows | Basic blocking and confirmation checked. Sending work back at the end of a turn is tested with simulated input only |

## Build

Requires Rust 1.89 or later. Git is used at run time to track changes made through the shell; outside a Git repository, those changes are reported as not checked.

```bash
cargo build --release
```

With the dependencies already downloaded, `cargo build --release --offline` works without a network. Tomeishi itself makes no network requests.

Optional tools are used only if they are installed: Python, pytest, ruff, tsc, vitest and go. A missing tool is reported as "not verified", never as a pass.

## Set up

Copy the matching file from [`examples/`](examples/) into your agent's settings and replace `/path/to/tomeishi`.

| Agent | Example | Destination |
|---|---|---|
| Claude Code | `claude-code.settings.json` | `~/.claude/settings.json` |
| Codex | `codex.hooks.json` | `~/.codex/hooks.json`, then trust it with `/hooks` |
| Antigravity on Windows | `antigravity.hooks.json` | `~/.gemini/config/hooks.json` |
| Antigravity on Linux or macOS | `antigravity.posix.hooks.json` | `~/.gemini/config/hooks.json` |

After setting it up, check that it really blocks: ask the agent to run `curl http://localhost:9`. You should see a message with `NET-03`. If you only see a connection error, the hook is not running.

Always pass the right `--client`. The agents stop an operation in different ways, and with the wrong value a blocked operation may run.

| | Block | Confirm |
|---|---|---|
| Claude Code | Exit code 2 | Its own prompt |
| Codex | JSON `deny` with exit code 0 | No prompt for hooks, so the operation is blocked until you send `[Allow <number>]`; valid once |
| Antigravity | JSON `deny` with exit code 0 | Its own prompt (`force_ask`) |

## Language

Messages are in Japanese by default. Set an environment variable for English:

```bash
export TOMEISHI_LANG=en
```

Rule IDs, decisions and the `[Allow <number>]` format are the same in both languages.

## Words you can type

These work only at the start of your own message.

- `[Allow <number>]` approves one exemption or one operation.
- `[Auto]` approves network access and adding packages for that turn only. Denied operations, pushes and deletions are not included.

## Exempting a finding

Put a comment on the same line or the line above. The reason needs at least 10 characters.

```python
# gate: allow[PY-EXC-01] - failure here is harmless right after startup
except Exception:
```

The approval stops working when the code it covers changes. Some rules, such as hard-coded keys, cannot be exempted.

## Limits

- Command checks read text. Unusual ways of writing a command can get through: 53 of 220 deliberately evasive test inputs are not caught.
- It does not limit memory or isolate the network. Use a container or your agent's sandbox for that.
- It cannot tell when code only fits the expected test values. Hidden tests, run where the agent cannot see them, are needed for that.
- If the program itself is replaced, its checks stop working. Install it where only an administrator can write.
- Codex and Antigravity document cases where a failed hook does not stop the operation. The examples cover a missing program, but not every failure.
- Some limits cannot be configured yet, such as 300 lines per file and 50 per function for Python. They block only new files and functions. Existing ones are never blocked for size; you are told at the end of the turn if a file grew by 100 lines or more, or a function by 30 or more, and it is over the limit.

## Similar tools

[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) and [claude-code-safety-net](https://github.com/kenryu42/claude-code-safety-net) focus on blocking destructive commands. If that is all you need, look at them first.

Tomeishi adds a check of the agent's own changes at the end of each turn. We have not compared the tools side by side.

## Files it writes

State is kept in `~/.claude/state/`: file times, the last known content of checked source files, and approvals. Files with names that suggest secrets are not stored, but a secret written inside ordinary source code may be. Records not used for seven days are deleted.

## Support

This is a personal project. Bug reports are welcome, but replies and fixes are not promised. Pull requests are not accepted. Ways around the checks are known limits, so please report them as ordinary issues.

## License

Copyright 2026 ぽむ. [Apache License 2.0](LICENSE). It does not grant permission to use the name Tomeishi for modified versions. See [NOTICE](NOTICE) for the Unicode data.
