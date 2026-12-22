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
| Linux, macOS | Build and unit tests pass. Not yet tried inside a real agent |
| Real Claude Code, Codex and Antigravity sessions on Windows | Basic blocking and confirmation checked. Sending work back at the end of a turn is tested with simulated input only |

## Download

Download the file for your system from [Releases](https://github.com/pompompokopom/tomeishi/releases) and unpack it.

| System | File |
|---|---|
| Windows (64-bit) | `tomeishi-<version>-windows-x64.zip` |
| Linux (64-bit) | `tomeishi-<version>-linux-x64.tar.gz` |

There is no macOS file, so [build it yourself](#build). Do the same if the Linux file does not start on your system.

Put `tomeishi.exe` (`tomeishi` on Linux) in a place where it can stay. It is not a program to double-click. Then go to [Set up](#set-up).

**Windows warning:** the program is not signed, so you may see "Windows protected your PC". The files are built from the code in this repository by GitHub Actions. If you would rather not trust them, build it yourself.

To check that the download is intact, compare this value with `SHA256SUMS.txt`, ignoring upper and lower case:

```powershell
Get-FileHash .\tomeishi-<version>-windows-x64.zip
```

Git is used at run time to track changes made through the shell; outside a Git repository, those changes are reported as not checked.

## Build

Building it yourself requires Rust 1.89 or later.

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

## Use it with your rule files

Tomeishi works on its own, but it works best together with `CLAUDE.md` or `AGENTS.md`. Your rules shape how the agent behaves, and the hook stops it when it strays.

Give this prompt to your agent to get a proposal that fits your rule file to Tomeishi. Change the file name to suit your tool.

```text
I use a hook called Tomeishi. Read its README (https://github.com/pompompokopom/tomeishi) and revise CLAUDE.md to fit it.

- Do not restate in detail what the hook already blocks.
- Focus on what the hook cannot judge: design policy, how to write tests, how to report.
- Add: when blocked, do not try another way around it; explain the reason and ask.
- Add: only a human may type [Allow <number>] to approve an exemption.
- Do not guess rules that the README does not mention.
- Do not delete existing content on your own; show me the proposed changes and reasons first.
```

Read the proposal before you accept it.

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

## Rules

- **Block**: refused before it runs or is written.
- **Ask**: you are asked first. In Codex it is blocked until you send `[Allow <number>]`.
- **Send back**: the agent is told to fix it at the end of the turn.
- **Notify**: work stops until you have seen it, or you are told at the end.

The code quality rules ignore problems that were already there and check only what the agent added. They are checked again at the end of the turn.

### Commands, Git and packages

| ID | Action | What it covers |
|---|---|---|
| `DEL-01` | Block | Forced recursive deletion |
| `DEL-02` | Ask | Deleting files or folders |
| `ENV-01` | Block | Printing all environment variables |
| `ENV-02` | Block | Persistent environment or registry change |
| `GIT-01` | Block | Force push |
| `GIT-02` | Block | Direct push to the default branch |
| `GIT-03` | Block | Discarding work with git reset --hard / clean |
| `GIT-04` | Ask | Git push or remote change |
| `GIT-05` | Ask | Discarding changes or rewriting Git history |
| `LINK-01` | Block | Creating a symlink or junction |
| `PKG-01` | Block | Installing packages globally |
| `PKG-02` | Block | pip install outside a venv |
| `PKG-03` | Ask | Adding or updating packages |
| `PKG-04` | Ask | Adding packages to the venv |
| `SHELL-01` | Block | Encoded PowerShell |
| `SHELL-02` | Block | Redirecting to > nul in Bash |
| `SYS-01` | Block | Formatting disks or killing processes |

### Network and secrets

| ID | Action | What it covers |
|---|---|---|
| `CRED-01` | Ask | Showing an auth token |
| `NET-01` | Ask | Running downloaded content |
| `NET-02` | Ask | Sending data out |
| `NET-03` | Ask | Network access |
| `NET-04` | Ask | Fetching an external URL |
| `NET-05` | Ask | Access to a local or private IP |
| `NET-06` | Block | Fetching a URL that is not http or https |
| `NET-07` | Block | Access to a cloud metadata address |
| `SEC-01` | Block | Access to a secret file (`.env`, private keys etc.) |
| `SEC-02` | Ask | An operation that may read a secret file |

### Protecting the hook, settings and tests

| ID | Action | What it covers |
|---|---|---|
| `CHECK-CONF-01` | Ask | Changing test, linter or CI settings |
| `GATE-01` | Block | Unreadable input, or a check that did not finish in time |
| `GATE-02` | Block | Finding with no matching rule |
| `LINT-OFF-01` | Ask | Adding comments that turn checks off |
| `RULE-01` | Ask | Writing to a rule file (such as `CLAUDE.md`) or a Git settings file |
| `SELF-01` | Block | Changing the hook or its settings |
| `SELF-02` | Ask | A write that may touch the hook or its settings |
| `SELF-03` | Block or ask | A command too complex to interpret |
| `SELF-04` | Ask | Changing Git or agent settings and permissions |
| `SELF-05` | Ask | Skipping Git hooks or signing |
| `TEST-CAGE-01` | Block | Test changes by an agent assigned to implementation only |
| `TEST-WEAK-01` | Ask | Deleting tests or weakening their checks |
| `WATCH-01` | Notify | A hook or setting was modified |

### Quality of the code written

| ID | Action | What it covers |
|---|---|---|
| `GEN-SIZE-01` | Block | Too many lines |
| `GEN-STUB-01` | Block | Unfinished-work marker |
| `GO-01` | Send back | Failing Go checks or tests |
| `NET-URL-01` | Block | Added external URL |
| `PY-DYN-01` | Block | Dynamic call to a dangerous API |
| `PY-DYN-02` | Ask | Dynamic access with an unknown target |
| `PY-EXC-01` | Block | Swallowed exception |
| `PY-EXEC-01` | Block | Dangerous API |
| `PY-NAME-01` | Send back | Undefined name in Python (if ruff is installed) |
| `PY-RISK-01` | Ask | API that can run or restore code |
| `PY-STUB-01` | Block | Empty function |
| `PY-SYNTAX-01` | Block | Python syntax error |
| `SEC-KEY-01` | Block | Hard-coded key or token |
| `TEST-01` | Send back | Failing Python tests |
| `TEST-SKIP-01` | Block | Skipped or focused test |
| `TS-01` | Send back | Failing TypeScript type checks or tests |
| `WEB-CDN-01` | Block | Loading from an external CDN |
| `WEB-EXC-01` | Block | empty catch |
| `WEB-EXEC-01` | Block | Running a string as code |
| `WEB-XSS-01` | Block | Raw HTML insertion |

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
