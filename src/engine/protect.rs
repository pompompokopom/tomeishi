// src/engine/protect.rs
//! ゲート本体・設定・状態への書き込みを、名前ではなく「解決した後のパス」で判定する。

use crate::lang::pick;
use crate::tr;
use super::embed::{ask_unknown, deny_self, denies, judge_code, judge_embedded, judge_settings, Found, HINT_RE, STATE_TOOL_RE};
use super::mention::{judge_extract, judge_mention};
use super::nested::{is_encoded_flag, xargs_inner};
use super::paths::{is_caged, covers_home_gate, is_git_folder, is_protected, may_be_secret, may_touch_gate, needs_approval, secret_target, Reach, EXACT, WITH_DIR};
use super::scope::{verb_name, Arg, Command};
use super::text::mark_spoken;
use super::tokens::{Dialect, Shell};
use super::verbs::{is_copy, copy_sources, has_messages, is_awk, is_code, is_destructive, is_move, is_read_only, is_shell, language, merges_contents, reads_stdin_program, without_messages, write_targets};
use super::walk::{walk_command, INJECTED};
use crate::common::{canonicalize_text, GateResult};
use crate::rx;
use std::rc::Rc;

rx! {
    BYPASS_TEXT_RE = r"(?i)disableallhooks|core\.hookspath|\[\s*core\s*\][^\[]*\bhookspath";
    PS_METHOD_WRITE_RE = r"(?i)^\.(?:delete|move|copy|write|create|replace|set|append|open)";
    PIPE_VALUE_RE = r"-(?:value|enc|width|stream)";
}

fn takes_pipe(verb: &str) -> bool {
    matches!(
        verb,
        "remove-item" | "ri" | "rm" | "del" | "erase" | "rd" | "rmdir" | "move-item" | "mi" | "mv" | "rename-item" | "rni" | "ren" | "set-itemproperty" | "clear-content" | "clc" | "set-content" | "out-file"
            | "sc" | "ac" | "add-content" | "clear-item" | "cli" | "foreach-object" | "%"
    )
}

/// (判定, 許可済みか)。保護対象にあるスクリプトの実行は、集計用の gate_stats.py だけを許す。
fn judge_script_run(cmd: &Command) -> (Found, bool) {
    let mut names = cmd.args.iter().flat_map(Arg::sure).map(|v| v.replace('\\', "/").rsplit('/').next().unwrap_or("").to_lowercase());
    if names.any(|n| STATE_TOOL_RE.starts(&n)) {
        return (Some(deny_self(pick("承認状態を扱うスクリプトの実行", "Running a script that handles approvals"))), false);
    }
    let protected: Vec<&Arg> = cmd.args.iter().filter(|a| is_protected(a, &cmd.cwds, EXACT)).collect();
    let first = cmd.args.iter().find(|a| !a.is_option() && a.text != "utf8");
    let statistics = language(cmd.name()) == "python" && first.is_some_and(|f| protected == [f] && f.text.ends_with("gate_stats.py"));
    (None, statistics)
}

/// Set-Content b.txt のように、書き込み先が引数で決まり、パイプの内容は中身として使われるだけか。
fn names_target(cmd: &Command) -> bool {
    let befores = [String::new()].into_iter().chain(cmd.args.iter().map(|a| a.text.to_lowercase()));
    matches!(cmd.name(), "set-content" | "add-content" | "out-file" | "sc" | "ac") && befores.zip(&cmd.args).any(|(before, a)| !a.is_option() && !PIPE_VALUE_RE.starts(&before))
}

fn judge_pipeline(cmd: &Command, hint: bool) -> Found {
    let sources: Vec<&Arg> = cmd.piped.iter().flat_map(|p| &p.args).collect();
    if sources.is_empty() {
        return None;
    }
    let is_xargs = cmd.name() == "xargs";
    let writes = takes_pipe(cmd.name()) && !is_read_only(cmd) && !names_target(cmd);
    let acts = is_xargs || writes || PS_METHOD_WRITE_RE.starts(&cmd.raw_verb);
    if acts && sources.iter().any(|a| is_protected(a, &cmd.cwds, WITH_DIR)) {
        let given = if is_xargs { xargs_inner(cmd) } else { Vec::new() };
        let verb = given.first().map(|a| verb_name(&a.text)).unwrap_or_default();
        let inner = Command::plain(verb, given.into_iter().skip(1).collect(), &cmd.cwds, false);
        if !is_xargs || !is_read_only(&inner) {
            return Some(deny_self(pick("パイプで渡した保護対象への変更", "Changing protected files passed through a pipe")));
        }
    }
    (hint && !cmd.delegated.get() && reads_stdin_program(cmd)).then(|| ask_unknown(pick("パイプで渡した内容の実行", "Running content passed through a pipe")))
}

/// 引数のファイルを書き換えると分かっているコマンドか。テストの実行などを巻き込まないために使う。
fn surely_writes(verb: &str) -> bool {
    is_destructive(verb) || is_copy(verb) || is_move(verb) || matches!(verb, "sed" | "tee" | "touch" | "perl" | "patch" | "dd" | "ln" | "set-content" | "add-content" | "out-file" | "clear-content" | "new-item")
}

fn deny_caged(arg: &Arg) -> GateResult {
    GateResult::deny(tr!("TEST-CAGE-01 この役割ではテストを変更できない（{}） → 実装を直す。テストの変更はユーザーに依頼する", "TEST-CAGE-01 This role cannot change tests ({}) → Fix the implementation. Ask the user to change tests", arg.text))
}

/// リダイレクト先。読み取り専用のコマンドでも調べる。
fn judge_writes(cmd: &Command, hint: bool) -> Found {
    if let Some(arg) = cmd.writes.iter().find(|a| is_caged(a, &cmd.cwds)) {
        return Some(deny_caged(arg));
    }
    cmd.writes.iter().find_map(|arg| {
        if is_protected(arg, &cmd.cwds, EXACT) {
            return Some(deny_self(&tr!("保護対象への書き込み（{}）", "Writing to a protected file ({})", arg.text)));
        }
        let vague = may_touch_gate(arg, &cmd.cwds) || hint && (arg.values.is_none() || cmd.cwd_unknown);
        vague.then(|| ask_unknown(&tr!("書き込み先を確定できないリダイレクト（{}）", "Redirect with an unknown target ({})", arg.text)))
    })
}

fn judge_targets(cmd: &Command, hint: bool) -> Found {
    let (verb, cwds) = (cmd.name(), &cmd.cwds[..]);
    let destructive = is_destructive(verb);
    let (targets, sources) = (write_targets(cmd), copy_sources(cmd));
    let moved = if is_move(verb) { sources.as_slice() } else { &[] };
    if let Some(arg) = targets.iter().chain(moved).find(|a| surely_writes(verb) && is_caged(a, cwds)) {
        return Some(deny_caged(arg));
    }
    if is_move(verb) && sources.iter().any(|a| is_protected(a, cwds, Reach { ancestors: true, claude_dir: true })) {
        return Some(deny_self(&tr!("保護対象の移動（{verb}）", "Moving a protected file ({verb})")));
    }
    if merges_contents(cmd) && targets.iter().any(|a| is_protected(a, cwds, WITH_DIR) || covers_home_gate(a, cwds) || is_git_folder(a, cwds)) {
        return Some(ask_unknown(pick("保護対象を含むフォルダへ中身を混ぜるコピー", "Copy that merges into a folder with protected files")));
    }
    let reach = Reach { ancestors: destructive, claude_dir: destructive || verb == "find" };
    for arg in &targets {
        if is_protected(arg, cwds, reach) {
            return Some(deny_self(&tr!("保護対象の変更（{verb} {}）", "Changing a protected file ({verb} {})", arg.text)));
        }
        if arg.values.is_none() && (hint || may_touch_gate(arg, cwds)) {
            return Some(ask_unknown(&tr!("対象を確定できない変更（{verb} {}）", "Change with an unknown target ({verb} {})", arg.text)));
        }
        if !is_shell(verb) && sources.is_empty() && is_protected(arg, cwds, WITH_DIR) {
            return Some(ask_unknown(&tr!(".claude フォルダを対象にした変更の可能性（{verb}）", "Possible change to the .claude folder ({verb})")));
        }
    }
    judge_copied_names(cmd, &sources, &targets)
}

/// コピー先のフォルダの中に、保護対象と同じ名前ができないか。
fn judge_copied_names(cmd: &Command, sources: &[Arg], targets: &[Arg]) -> Found {
    let verb = cmd.name();
    if sources.iter().any(|s| s.values.is_none()) && targets.iter().any(|a| is_protected(a, &cmd.cwds, WITH_DIR)) {
        return Some(ask_unknown(&tr!(".claude フォルダへの、名前を確定できないコピー（{verb}）", "Copy into the .claude folder with unknown names ({verb})")));
    }
    for source in sources {
        for value in source.sure() {
            let slashed = value.replace('\\', "/");
            let base = slashed.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            let lands = |a: &Arg| Arg { text: a.text.clone(), values: Some(a.sure().iter().map(|v| format!("{v}/{base}")).collect()), patterns: Vec::new() };
            if targets.iter().any(|a| is_protected(&lands(a), &cmd.cwds, WITH_DIR)) {
                return Some(deny_self(&tr!("保護対象の上書き（{verb} {}）", "Overwriting a protected file ({verb} {})", source.text)));
            }
        }
    }
    None
}

/// 変数・ワイルドカード・ブレースを展開した後の引数が、実在する機密ファイルを指すか。
fn judge_secret(cmd: &Command) -> Found {
    let spoken = cmd.spoken.borrow();
    let mut asked: Found = None;
    let args = cmd.args.iter().enumerate().filter(|(i, _)| !spoken.contains(i)).map(|(_, a)| a);
    for arg in args.chain(&cmd.reads).chain(&cmd.writes) {
        if arg.sure().iter().any(|v| secret_target(v, &cmd.cwds)) {
            return Some(GateResult::deny(tr!("SEC-01 機密ファイルへのアクセス（{}） → 値は読まず、.env.example などの見本を使う", "SEC-01 Access to a secret file ({}) → Do not read the values; use a sample such as .env.example", arg.text)));
        }
        if asked.is_none() && may_be_secret(arg, &cmd.cwds) {
            asked = Some(GateResult::ask(tr!("SEC-02 機密ファイルに一致し得る指定（{}） → ファイル名を直接書く", "SEC-02 May match a secret file ({}) → Write the file name directly", arg.text)));
        }
    }
    asked
}

/// deny を優先し、なければ最初の ask を返す。
fn worst(found: Vec<Found>) -> Found {
    let at = found.iter().position(denies).or_else(|| found.iter().position(Option::is_some))?;
    found.into_iter().nth(at).flatten()
}

/// 1つのコマンドを判定する。問題がなければ None。
pub fn judge(cmd: &Command, hint: bool) -> Found {
    if cmd.name() == INJECTED {
        return worst(vec![judge_settings(cmd), judge_embedded(cmd)]);
    }
    let found = worst(vec![judge_secret(cmd), judge_writes(cmd, hint), judge_pipeline(cmd, hint), judge_settings(cmd)]);
    if found.is_some() || is_read_only(cmd) {
        return found;
    }
    let Some(verb) = cmd.verb.as_deref() else { return hint.then(|| ask_unknown(pick("実行内容を確定できないコマンド", "Command whose content cannot be determined"))) };
    if matches!(verb, "pwsh" | "powershell") && cmd.args.iter().any(is_encoded_flag) {
        return Some(GateResult::deny(pick("SHELL-01 符号化された PowerShell の実行 → -Command に平文で書く", "SHELL-01 Encoded PowerShell → Write it in plain text with -Command")));
    }
    if is_protected(&Arg::known(cmd.raw_verb.clone()), &cmd.cwds, EXACT) {
        return Some(deny_self(&tr!("保護対象の実行（{}）", "Running a protected file ({})", cmd.raw_verb)));
    }
    judge_changes(cmd, hint)
}

/// ファイルを変更し得るコマンド。プログラム本文を読めたときは、その書き込み先だけで判定する。
fn judge_changes(cmd: &Command, hint: bool) -> Found {
    let verb = cmd.name();
    let mut covered = false;
    if is_code(verb) || is_shell(verb) || is_awk(verb) {
        let (found, read_all) = judge_code(cmd);
        covered = read_all;
        let (denied, permitted) = judge_script_run(cmd);
        if denied.is_some() || denies(&found) || permitted {
            return denied.or(found);
        }
        if found.is_some() {
            return if covered { found } else { worst(vec![judge_targets(cmd, hint), found]) };
        }
    }
    if cmd.cwds.iter().any(|c| is_protected(&Arg::known(c.clone()), std::slice::from_ref(c), EXACT)) {
        return Some(deny_self(pick("保護対象のフォルダ内での、読み取り以外の操作", "Operation other than reading inside a protected folder")));
    }
    if covered {
        return None;
    }
    if hint && cmd.cwd_unknown {
        return Some(ask_unknown(pick("現在地を確定できない操作", "Operation in an unknown working folder")));
    }
    judge_targets(cmd, hint).or_else(|| judge_extract(cmd)).or_else(|| judge_embedded(cmd)).or_else(|| judge_mention(cmd))
}

/// CLAUDE.md・rules・Git の設定などへの書き込みは ask。
fn judge_rules(cmd: &Command) -> Found {
    if cmd.name() == INJECTED {
        return None;
    }
    let changed = if is_read_only(cmd) { Vec::new() } else { write_targets(cmd) };
    cmd.writes.iter().chain(&changed).any(|a| needs_approval(a, &cmd.cwds)).then(|| GateResult::ask(pick("RULE-01 規約や Git の設定ファイルへの書き込み → 変更内容を示して承認を得る", "RULE-01 Writing to a rule or Git settings file → Show the change and get approval")))
}

/// hook を無効にする設定を、変更し得るコマンドに渡しているか。
fn disables_hooks(commands: &[Rc<Command>], text: &str) -> bool {
    let bare: String = text.chars().filter(|c| !matches!(c, '"' | '\'' | '\\' | '`')).collect();
    if !BYPASS_TEXT_RE.is_match(&bare) {
        return false;
    }
    let writing = commands.iter().any(|c| !c.writes.is_empty());
    commands.iter().filter(|c| writing || !is_read_only(c)).any(|cmd| {
        let given = if has_messages(cmd.name()) { without_messages(&cmd.args) } else { cmd.args.iter().chain(&cmd.stdin).cloned().collect() };
        given.iter().flat_map(Arg::texts).any(|v| BYPASS_TEXT_RE.is_match(&v))
    })
}

fn changes_names(cmd: &Command) -> bool {
    matches!(cmd.name(), "alias" | "hash" | "enable" | "set-alias" | "sal" | "new-alias" | "nal") && !cmd.args.is_empty()
}

/// (判定, 実行され得るコマンド)。構文を解釈できなければエラー。
pub fn protected_shell_decision(command: &str, dialect: Dialect, cwd: &str) -> Shell<(Found, Vec<Rc<Command>>)> {
    let commands = walk_command(command, dialect, cwd)?;
    mark_spoken(&commands);
    let text = if dialect == Dialect::PowerShell { command.replace('`', "") } else { command.to_string() };
    let hint = HINT_RE.is_match(&canonicalize_text(&text).unwrap_or_else(|_| text.clone())) || HINT_RE.is_match(cwd);
    let mut results: Vec<Found> = commands.iter().flat_map(|c| [judge(c, hint), judge_rules(c)]).collect();
    if hint && commands.iter().any(|c| changes_names(c)) {
        results.push(Some(ask_unknown(pick("保護対象に触れるコマンドの中での、コマンド名の差し替え", "Redefining command names in a command that touches protected files"))));
    }
    if disables_hooks(&commands, &text) {
        results.push(Some(deny_self(pick("hook を無効にする設定", "Setting that disables hooks"))));
    }
    Ok((worst(results), commands))
}
