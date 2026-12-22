// src/engine/nested_shell.rs
//! bash -c・pwsh -Command・cmd /c の中身の取り出し。

use super::nested::*;
use super::scope::*;
use super::tokens::Dialect;

/// bash -c と、標準入力で渡されたスクリプト。
pub(super) fn bash_plan(cmd: &Command) -> Plan {
    let mut plan = bash(cmd.stdin.iter().flat_map(|b| texts(Some(b))).collect());
    for (index, arg) in cmd.args.iter().enumerate() {
        let text = flag_text(arg, false);
        if BASH_C_RE.is_full(&text) {
            let body = cmd.args[index + 1..].iter().find(|a| !BASH_FLAG_RE.starts(&a.text)); // bash -c -e -- 'x'
            plan.scripts.extend(texts(body).into_iter().map(|t| (Dialect::Bash, t)));
            break;
        }
        let takes_value = index > 0 && matches!(cmd.args[index - 1].text.as_str(), "-o" | "-O" | "+o" | "--rcfile" | "--init-file");
        if !text.starts_with(['-', '+']) && !takes_value {
            break;
        }
    }
    plan
}

/// pwsh -Command と cmd /c。
pub(super) fn windows_plan(cmd: &Command) -> Plan {
    let (ps, is_cmd) = (Dialect::PowerShell, cmd.name() == "cmd");
    let mut plan = Plan { scripts: cmd.stdin.iter().flat_map(|b| texts(Some(b))).map(|t| (ps, t)).collect(), ..Plan::default() };
    for (index, arg) in cmd.args.iter().enumerate() {
        let text = flag_text(arg, true);
        if !is_cmd && is_encoded_flag(arg) {
            return Plan { scripts: vec![(ps, None)], ..Plan::default() };
        }
        if if is_cmd { CMD_C_RE.is_full(&text) } else { PWSH_C_RE.is_full(&text) } {
            let body = joined(&cmd.args[index + 1..]);
            plan.scripts.push((ps, if is_cmd { body.map(|t| from_cmd(&t)) } else { body }));
            break;
        }
        if !is_cmd && !text.starts_with('-') && !text.ends_with(".ps1") && text.contains(' ') {
            plan.scripts.push((ps, joined(&cmd.args[index..])));
            break;
        }
    }
    if !is_cmd {
        plan.folder = chosen_folder(&cmd.args, &PWSH_FOLDER_RE);
    }
    plan
}

pub(super) fn shell_plan(cmd: &Command, dialect: Dialect) -> Plan {
    let mut plan = if dialect == Dialect::Bash { bash_plan(cmd) } else { windows_plan(cmd) };
    if let Some(before) = cmd.piped.last().filter(|_| plan.scripts.is_empty() && cmd.args.iter().all(Arg::is_option)) {
        plan.scripts.push((dialect, produced_text(before)));
    }
    let encoded = dialect == Dialect::PowerShell && plan.scripts.iter().any(|(_, t)| t.is_none());
    plan.delegated = !encoded && !plan.scripts.is_empty() && plan.scripts.iter().all(|(_, t)| t.is_some());
    plan
}

/// cmd の本文を PowerShell の文法で読めるようにする。' と # は cmd では普通の文字。
pub(super) fn from_cmd(text: &str) -> String {
    let bare = text.replace('^', "");
    HOME_VAR_RE.replace(&bare, |_| "~".into()).replace('\'', "`'").replace('#', "`#")
}
