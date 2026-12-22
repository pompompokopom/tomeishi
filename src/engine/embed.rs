// src/engine/embed.rs
//! 引数や標準入力に埋め込まれた内容の判定: プログラム本文、文字列の中のコマンド、git / claude の設定。

use crate::lang::pick;
use crate::tr;
use super::paths::{is_protected, may_be_secret, may_touch_gate, secret_target, EXACT, WITH_DIR};
use super::protect::judge;
use super::py_effects::{inline_effects, Effects};
use super::scope::{verb_name, Arg, Command};
use super::tokens::{Dialect, WILD, WILD_TEXT};
use super::verbs::{code_args, git_global_end, git_subcommand, has_messages, is_code, is_copy, is_destructive, is_move, is_read_only, is_shell, language, without_messages};
use super::walk::{walk_command, INJECTED, PASSED};
use crate::common::{Decision, GateResult};
use crate::rx;

rx! {
    // ~/.claude の中でも、会話記録・スキルなどの保護しない場所は手掛かりにしない
    HINT_RE = r"(?i)\.claude(?![\w.]|[/\\]+(?:projects|skills|commands|agents|plugins|plans|todos|worktrees)\b)|\.(?:codex|agents|gemini)(?:[/\\]+config)?[/\\]+hooks|\.codex(?![\w./\\])|\.cl(?:[*?\[]|a(?!ude))|claude~|githooks|\.git[/\\]+(?:hooks|modules|worktrees)|\.git~";
    CODE_TARGET_RE = r#"(?i)hooks|settings|["'/\\]state\b|managed-settings"#;
    CODE_HOME_RE = r"(?i)home\(|expanduser|userprofile|homedir|environ|getenv|process\.env|\$ENV|~";
    CODE_WRITE_RE = r#"(?i)open\s*\([^)]*,\s*(?:mode\s*=\s*)?["'][^"']*[wax+]|\.open\s*\(\s*["'][^"']*[wax+]|write|unlink|remove|rename|replace|rmtree|rmdir|copy|move|truncate|chmod|mkdir|touch|symlink|link_to|append|rmSync|rm\(|delete|system|subprocess|spawn|exec|put_contents|cpSync|\bcp\(|openSync|fputs|create|output|>\s*["'$]|-i\b"#;
    INDIRECT_RE = r"\b(?:exec|eval|compile|__import__|import_module|getattr|ctypes)\b";
    STATE_TOOL_RE = r"(?i)\b(?:auto_mode|gate_exemptions|gate_session)\b";
    // git の設定のうち、別のプログラムを実行するもの・設定を外から読み込むもの。cat などの無害な値は除く
    GIT_RUNS_RE = r"(?i)\bcore\.(?:pager|editor|sshcommand|fsmonitor|askpass|gitproxy|attributesfile|excludesfile|worktree)\b(?!\s*[= ]\s*(?:cat|less|true|false)?\s*$)|\binclude(?:if\..*)?\.path\b|\balias\.[\w-]+\s*[= ]\s*!|\b(?:diff|merge|filter)\.[\w-]+\.(?:command|driver|clean|smudge|process|textconv)\b|\bcredential\.\S*helper\b|\binit\.templatedir\b|\bgpg\.(?:\w+\.)?program\b|\bdiff\.external\b|\bsequence\.editor\b|\b(?:pager|browser|man|difftool|mergetool)\.[\w.-]+";
    SHORT_SKIP_RE = r"-[aqsvepz]*n[a-zA-Z]*";
    READ_CODE_RE = r"(?i)readFile|file_get_contents|File\.read|require\(|\bcat\b|<\s*STDIN|while\s*\(?<|-[pn]?e\b";
    MOVES_RE = r"\bchdir\s*\(|\bcwd\s*=";
    GIT_PLACE_RE = r"\.(?:claude|codex|gemini)\b|\.git\b";
    MENTIONED_RE = r"(?i)\.(?:claude|codex|gemini)\b";
    GIT_HIDE_RE = r"^--(?:assume-unchanged|skip-worktree|no-assume-unchanged|no-skip-worktree)$";
    CLAUDE_FLAGS_RE = r"(?i)^--(?:settings|dangerously-skip-permissions|allow-dangerously-skip-permissions|permission-mode|allowed-?tools|setting-sources|mcp-config|plugin-dir)\b";
}

pub type Found = Option<GateResult>;

/// 保護対象への確実な変更。
pub fn deny_self(what: &str) -> GateResult {
    GateResult::deny(tr!("SELF-01 {what} → 変更はユーザーに依頼する。読むだけなら cat / grep / Read を使う", "SELF-01 {what} → Ask the user to make the change. To read only, use cat / grep / Read"))
}

/// 保護対象に触れる可能性がある、確定できない操作。
pub fn ask_unknown(what: &str) -> GateResult {
    GateResult::ask(tr!("SELF-02 {what} → 変数や置換を使わず、書き込み先のパスを直接書く", "SELF-02 {what} → Write the target path directly, without variables or substitution"))
}

pub fn denies(found: &Found) -> bool {
    found.as_ref().is_some_and(|r| r.decision == Decision::Deny)
}

/// Python の本文が読み書きするパスを調べる。
fn judge_effects(cmd: &Command, effects: &Effects, mentioned: bool) -> Found {
    let mut asked: Found = None;
    let arg = |shape: &String| Arg::new(shape.clone(), vec![shape.clone()]);
    for shape in &effects.writes {
        if is_protected(&arg(shape), &cmd.cwds, EXACT) {
            return Some(deny_self(pick("ゲート・設定へ書き込むプログラム", "Program that writes to the gate or its settings")));
        }
        if may_touch_gate(&arg(shape), &cmd.cwds) || mentioned && shape.chars().all(|c| c == WILD) {
            asked = Some(ask_unknown(pick("hooks / settings に書き込む可能性があるプログラム", "Program that may write to hooks / settings")));
        }
    }
    if asked.is_none() && effects.passed.iter().any(|s| is_protected(&arg(s), &cmd.cwds, EXACT)) {
        asked = Some(ask_unknown(pick("保護対象のパスを、内容を確定できない処理へ渡すプログラム", "Program that passes a protected path to code with unknown effect")));
    }
    for shape in effects.reads.iter().chain(&effects.writes) {
        if !shape.contains(WILD) && secret_target(shape, &cmd.cwds) {
            return Some(GateResult::deny(pick("SEC-01 機密ファイルを開くプログラム → 値は読まず、.env.example などの見本を使う", "SEC-01 Program that opens a secret file → Do not read the values; use a sample such as .env.example")));
        }
        if asked.is_none() && may_be_secret(&arg(shape), &cmd.cwds) {
            asked = Some(GateResult::ask(pick("SEC-02 機密ファイルを開く可能性があるプログラム → 読むファイル名を直接書く", "SEC-02 Program that may open a secret file → Write the file name to read directly")));
        }
    }
    for words in &effects.commands {
        let found = judge_words(cmd, words);
        if denies(&found) {
            return found;
        }
        asked = asked.or(found);
    }
    asked
}

/// プログラムの中から起動される別のコマンド。
fn judge_words(cmd: &Command, words: &[String]) -> Found {
    let first = words.first()?;
    if first.contains(WILD) {
        return None;
    }
    if words.len() == 1 {
        return judge_script(first, cmd, true);
    }
    let args = words[1..].iter().map(|w| Arg::new(w.clone(), vec![w.clone()])).collect();
    let inner = Command { raw_verb: first.clone(), ..Command::plain(verb_name(first), args, &cmd.cwds, cmd.cwd_unknown) };
    judge(&inner, words.iter().any(|w| HINT_RE.is_match(w)))
}

/// (判定, 本文を最後まで読めたか)。読めた本文は、書き込み先のパスだけで判定する。
pub fn judge_code(cmd: &Command) -> (Found, bool) {
    let bodies = code_args(cmd);
    let is_python = language(cmd.name()) == "python";
    let mut covered = !bodies.is_empty() && is_python;
    let given = cmd.args.iter().filter(|a| !bodies.contains(a) && !a.is_option());
    let argv: Vec<String> = ["-c".to_string()].into_iter().chain(given.map(|a| a.sure().first().cloned().unwrap_or_else(|| WILD_TEXT.into()))).collect();
    let mut asked: Found = None;
    for arg in &bodies {
        for code in arg.texts() {
            if STATE_TOOL_RE.is_match(&code) {
                return (Some(deny_self(pick("承認状態を扱うモジュールの呼び出し", "Calling a module that handles approvals"))), true);
            }
            let mentioned = [&code].into_iter().chain(&argv).any(|t| MENTIONED_RE.is_match(t) && CODE_TARGET_RE.is_match(t));
            let effects = if covered && arg.values.is_some() { inline_effects(&code, &argv) } else { None };
            let found = match effects {
                Some(effects) => judge_effects(cmd, &effects, mentioned).or_else(|| {
                    let moved = MOVES_RE.is_match(&code) && GIT_PLACE_RE.is_match(&code);
                    (mentioned && INDIRECT_RE.is_match(&code) || moved).then(|| ask_unknown(pick("hooks / settings に触れる可能性がある、動的なプログラム", "Dynamic program that may touch hooks / settings")))
                }),
                None => {
                    covered = false;
                    judge_text(&code, mentioned)
                }
            };
            if denies(&found) {
                return (found, true);
            }
            asked = asked.or(found);
        }
    }
    (asked, covered)
}

/// 構文木で読めない言語の本文。保護対象の名前と、書き込み操作の両方があれば止める。
fn judge_text(code: &str, mentioned: bool) -> Found {
    if !CODE_WRITE_RE.is_match(code) {
        return (mentioned && !READ_CODE_RE.is_match(code)).then(|| ask_unknown(pick("保護対象の名前を含む、内容を確定できないプログラム", "Program with unknown content that names a protected file")));
    }
    if mentioned {
        return Some(deny_self(pick("ゲート・設定へ書き込むプログラム", "Program that writes to the gate or its settings")));
    }
    (CODE_HOME_RE.is_match(code) && CODE_TARGET_RE.is_match(code)).then(|| ask_unknown(pick("ホーム配下の hooks / settings に触れる可能性があるプログラム", "Program that may touch hooks / settings under the home folder")))
}

fn is_known_writer(verb: &str) -> bool {
    is_destructive(verb)
        || is_copy(verb)
        || is_move(verb)
        || is_code(verb)
        || is_shell(verb)
        || matches!(
            verb,
            "touch" | "tee" | "truncate" | "chmod" | "chown" | "mkdir" | "ln" | "dd" | "sed" | "curl" | "wget" | "git" | "tar" | "unzip" | "patch" | "sqlite3" | "ed" | "vim" | "vi" | "set-content"
                | "sc" | "add-content" | "ac" | "out-file" | "new-item" | "ni" | "clear-content" | "clc" | "set-itemproperty"
        )
}

/// 文字列をシェルのコマンドとして読み、保護対象への書き込みがあるかを調べる。
fn judge_script(text: &str, cmd: &Command, strict: bool) -> Found {
    for cwd in &cmd.cwds {
        let Ok(commands) = walk_command(text, Dialect::Bash, cwd) else {
            return CODE_WRITE_RE.is_match(text).then(|| ask_unknown(pick("構文を解釈できない、埋め込まれたコマンド", "Embedded command that cannot be parsed")));
        };
        for inner in commands.iter().filter(|c| !c.writes.is_empty() || is_known_writer(c.name()) && !is_read_only(c)) {
            if let Some(found) = judge(inner, true) {
                return Some(if strict { found } else { ask_unknown(pick("文字列の中にある、保護対象への書き込み", "Write to a protected file inside a string")) });
            }
        }
    }
    None
}

/// 知らないコマンドの引数・標準入力・環境変数に、保護対象へ書き込むコマンドが含まれないか。
pub fn judge_embedded(cmd: &Command) -> Found {
    let verb = cmd.name();
    if is_code(verb) || is_shell(verb) {
        return None;
    }
    let args = if has_messages(verb) { without_messages(&cmd.args) } else { cmd.args.clone() };
    let texts = args.iter().flat_map(Arg::shapes).filter(|v| v.contains(char::is_whitespace)).map(|t| (t, false));
    let bodies = if has_messages(verb) { &[][..] } else { &cmd.stdin[..] };
    for (text, is_body) in texts.chain(bodies.iter().flat_map(Arg::shapes).map(|t| (t, true))) {
        if !HINT_RE.is_match(&text) {
            continue;
        }
        let mut pieces = vec![text.as_str()];
        let mut rest = text.as_str();
        while let Some((_, after)) = rest.split_once('=').filter(|_| pieces.len() < 4) {
            rest = after;
            pieces.push(after.trim_start_matches(['"', '\'', '!']));
        }
        if let Some(found) = pieces.iter().find_map(|p| judge_script(p.trim_start_matches('!'), cmd, false)) {
            return Some(found);
        }
        if is_body && CODE_TARGET_RE.is_match(&text) && CODE_WRITE_RE.is_match(&text) {
            return Some(ask_unknown(pick("保護対象に触れる可能性がある、標準入力の内容", "Standard input that may touch a protected file")));
        }
    }
    None
}

/// hook や記録を無効にし得る、git と claude の設定。
pub fn judge_settings(cmd: &Command) -> Found {
    match cmd.name() {
        INJECTED => {
            let name = cmd.args.first().map_or("", |a| a.text.as_str());
            if name == PASSED {
                return cmd.args.get(1).filter(|a| is_protected(a, &cmd.cwds, WITH_DIR)).map(|_| ask_unknown(pick("保護対象のパスを環境変数で渡す操作", "Passing a protected path through an environment variable")));
            }
            name.starts_with("GIT_CONFIG").then(|| GateResult::ask(pick("SELF-04 環境変数による git の設定変更 → 設定の内容と理由を示して承認を得る", "SELF-04 Changing git settings through environment variables → Show the setting and reason, then get approval")))
        }
        "git" => judge_git(cmd),
        "claude" => {
            let texts = cmd.texts();
            let mut plain = texts.iter().filter(|t| !t.starts_with('-'));
            let area = plain.next().is_some_and(|t| matches!(t.as_str(), "config" | "mcp" | "plugin" | "plugins" | "install" | "update"));
            let changes = area && !plain.next().is_some_and(|t| t == "list" || t == "get");
            (changes || texts.iter().any(|t| CLAUDE_FLAGS_RE.starts(t))).then(|| GateResult::ask(pick("SELF-04 Claude Code の設定・権限を変える操作 → 変更内容と理由を示して承認を得る", "SELF-04 Changing Claude Code settings or permissions → Show the change and reason, then get approval")))
        }
        _ => None,
    }
}

fn judge_git(cmd: &Command) -> Found {
    let plain: Vec<String> = without_messages(&cmd.args).iter().flat_map(Arg::texts).collect();
    let sub = git_subcommand(&plain);
    let mut configured: Vec<String> = plain[..git_global_end(&plain).min(plain.len())].to_vec();
    if sub == "config" {
        configured.extend(plain.iter().cloned());
        configured.extend(plain.windows(2).map(|w| w.join(" ")));
    }
    let templated = matches!(sub.as_str(), "init" | "clone") && plain.iter().any(|t| t.starts_with("--template"));
    if configured.iter().any(|t| GIT_RUNS_RE.is_match(t)) || plain.iter().any(|t| GIT_HIDE_RE.starts(t)) || templated {
        return Some(GateResult::ask(pick("SELF-04 プログラムの実行や変更の隠蔽につながる git の設定 → 設定の内容と理由を示して承認を得る", "SELF-04 Git setting that can run programs or hide changes → Show the setting and reason, then get approval")));
    }
    let skips = |t: &String| matches!(t.as_str(), "--no-verify" | "--no-gpg-sign") || sub == "commit" && SHORT_SKIP_RE.is_full(t);
    (matches!(sub.as_str(), "commit" | "merge" | "push" | "am" | "rebase") && plain.iter().any(skips)).then(|| GateResult::ask(pick("SELF-05 Git hook や署名を飛ばす操作 → 飛ばす理由を示して承認を得る", "SELF-05 Skipping Git hooks or signing → Explain why and get approval")))
}
