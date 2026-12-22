// src/engine/nested.rs
//! bash -c・env・xargs・find -exec のように、ほかのコマンドを実行するコマンドの中身を取り出す。

use super::nested_shell::shell_plan;
use super::rx::{group, Rx};
use super::scope::{produced_text, unknown, Arg, Command};
use super::tokens::Dialect;
use crate::rx;

rx! {
    ASSIGN_WORD_RE = r"^[A-Za-z_]\w*=";
    ENCODED_RE = r"-e(?:c|n\w*)?";
    SLASH_FLAG_RE = r"/[a-z]";
    BASH_C_RE = r"-\w*c\w*";
    CMD_C_RE = r"-[ck]";
    PWSH_C_RE = r"-c(?:o\w*)?";
    BASH_FLAG_RE = r"^(?:[-+]\w*|--[\w-]*)$";
    HOME_VAR_RE = r"(?i)%(?:USERPROFILE|HOME)%";
    ATTACHED_RE = r"(?s)^--(?:command|call|session-command)=(.*)$";
    OPTION_C_RE = r"-\w*c|--command|--call|--session-command";
    EXEC_RE = r"-(?:exec|execdir|ok|okdir)";
    PWSH_FOLDER_RE = r"(?i)(?:-wo\w*|-wd)(?:=(.*))?";
    ENV_FOLDER_RE = r"(?:-C|--chdir)(?:=(.*))?";
    SUDO_FOLDER_RE = r"(?:-D|--chdir)(?:=(.*))?";
    RUN_FOLDER_RE = r"(?:--directory|--prefix)(?:=(.*))?";
}

pub(super) const RUNNER_VALUES: &[&str] = &["--with", "--python", "-p", "--project", "--directory", "--env-file", "--extra", "--group", "--package", "-n", "--name", "--prefix"];
pub(super) const XARGS_VALUES: &[&str] = &["-I", "-n", "-a", "-P", "-d", "-L", "-s", "-E"];

/// 中身の取り出し結果。scripts の本文が None なら確定不能。inner は実行されるコマンドの引数列。
#[derive(Default)]
pub struct Plan {
    pub scripts: Vec<(Dialect, Option<String>)>,
    pub inner: Vec<Vec<Arg>>,
    pub delegated: bool,
    /// env -C DIR のように、中身を実行する場所。
    pub folder: Option<Arg>,
}

pub(super) fn bash(texts: Vec<Option<String>>) -> Plan {
    Plan { scripts: texts.into_iter().map(|t| (Dialect::Bash, t)).collect(), ..Plan::default() }
}

pub(super) fn shell_dialect(verb: &str) -> Option<Dialect> {
    match verb {
        "bash" | "sh" | "zsh" | "dash" | "ksh" => Some(Dialect::Bash),
        "cmd" | "pwsh" | "powershell" => Some(Dialect::PowerShell),
        _ => None,
    }
}

/// 前置きのコマンドと、値を取るオプション。
pub(super) fn wrapper_values(verb: &str) -> Option<&'static [&'static str]> {
    Some(match verb {
        "env" => &["-u", "--unset", "-C", "--chdir"],
        "sudo" => &["-u", "-g", "-h", "-p", "-C", "-r", "-t", "-D"],
        "doas" => &["-u", "-C"],
        "exec" => &["-a"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after"],
        "nice" => &["-n"],
        "ionice" => &["-c", "-n"],
        "stdbuf" => &["-i", "-o", "-e"],
        "time" => &["-f", "-o"],
        "flock" => &["-w", "-E"],
        "chroot" | "nohup" | "command" | "builtin" | "winpty" | "start" | "busybox" | "setsid" | "coproc" | "unbuffer" | "chronic" => &[],
        _ => return None,
    })
}

pub(super) fn runner_words(verb: &str) -> Option<&'static [&'static str]> {
    Some(match verb {
        "uv" | "poetry" | "pipenv" | "pdm" | "hatch" | "rye" | "conda" => &["run"],
        "npm" => &["exec", "x"],
        "pnpm" | "yarn" => &["exec"],
        "npx" | "bunx" => &[],
        _ => return None,
    })
}

/// オプションの文字列。長いダッシュを - にそろえる。slash なら /c 形式も - にする。
pub fn flag_text(arg: &Arg, slash: bool) -> String {
    let low = arg.text.to_lowercase();
    let text = low.strip_prefix(|c| matches!(c, '\u{2010}'..='\u{2015}' | '\u{2212}')).map_or(low.clone(), |rest| format!("-{rest}"));
    if slash && text.starts_with('/') { format!("-{}", text.trim_start_matches('/')) } else { text }
}

/// PowerShell の -EncodedCommand（省略形を含む）か。
pub fn is_encoded_flag(arg: &Arg) -> bool {
    ENCODED_RE.is_full(&flag_text(arg, true))
}

/// オプションとその値を飛ばした位置。
pub(super) fn skip_options(args: &[Arg], valued: &[&str], mut skip: usize) -> usize {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        let text = arg.text.as_str();
        if text == "--" {
            return index + 1;
        }
        if valued.contains(&text) {
            index += 2;
        } else if text.starts_with('-') || SLASH_FLAG_RE.is_full(text) || ASSIGN_WORD_RE.starts(text) {
            index += 1;
        } else if skip > 0 {
            skip -= 1;
            index += 1;
        } else {
            break;
        }
    }
    index.min(args.len())
}

pub(super) fn texts(arg: Option<&Arg>) -> Vec<Option<String>> {
    match arg {
        None => Vec::new(),
        Some(a) => a.values.as_ref().map_or_else(|| vec![None], |v| v.iter().cloned().map(Some).collect()),
    }
}

pub(super) fn joined(args: &[Arg]) -> Option<String> {
    let words: Option<Vec<String>> = args.iter().map(|a| a.values.as_ref().map(|v| v.first().cloned().unwrap_or_default())).collect();
    words.map(|w| w.join(" "))
}

/// 実行する場所を変えるオプションの値。
pub(super) fn chosen_folder(args: &[Arg], pattern: &Rx) -> Option<Arg> {
    for (index, arg) in args.iter().enumerate() {
        let Some(caps) = pattern.full(&arg.text) else { continue };
        if let Some(value) = group(&arg.text, &caps, 1).filter(|v| !v.is_empty()) {
            let raw = arg.shapes().iter().map(|s| s.split_once('=').map_or(s.as_str(), |p| p.1).to_string()).collect();
            return Some(Arg::new(value, raw));
        }
        if let Some(next) = args.get(index + 1) {
            return Some(next.clone());
        }
    }
    None
}

/// su -c、script -c、npm exec -c のように、オプションの値がスクリプトになるもの。
pub(super) fn option_script(cmd: &Command) -> Option<Plan> {
    for (index, arg) in cmd.args.iter().enumerate() {
        if ATTACHED_RE.starts(&arg.text) {
            return Some(bash(texts(Some(arg)).into_iter().map(|t| t.and_then(|t| t.split_once('=').map(|p| p.1.to_string()))).collect()));
        }
        if OPTION_C_RE.is_full(&arg.text) {
            return Some(bash(texts(cmd.args.get(index + 1))));
        }
    }
    None
}

/// xargs が実行するコマンド。受け取る値は、前の出力が分かればそれを、分からなければ WILD を入れる。
pub fn xargs_inner(cmd: &Command) -> Vec<Arg> {
    let start = skip_options(&cmd.args, XARGS_VALUES, 0);
    let inner = &cmd.args[start..];
    if inner.is_empty() {
        return Vec::new();
    }
    let given = match cmd.piped.last().and_then(|p| produced_text(p)) {
        None => Arg::new("(input)", unknown()),
        Some(text) => {
            let mut words: Vec<String> = text.split_whitespace().map(String::from).collect();
            if words.is_empty() {
                words.push(String::new());
            }
            Arg::new(text, words)
        }
    };
    let holder = cmd.args[..start].iter().enumerate().find_map(|(i, a)| {
        let rest = a.text.strip_prefix("-I")?;
        let next = cmd.args.get(i + 1)?;
        Some(if rest.is_empty() { next.text.clone() } else { rest.to_string() })
    });
    match holder {
        None => inner.iter().cloned().chain([given]).collect(),
        Some(holder) => inner.iter().map(|a| filled(a, &holder, &given)).collect(),
    }
}

/// {} などの置き場所に、受け取る値を入れる。
pub(super) fn filled(arg: &Arg, holder: &str, given: &Arg) -> Arg {
    if !arg.text.contains(holder) {
        return arg.clone();
    }
    let values = given.shapes();
    Arg::new(arg.text.clone(), arg.shapes().iter().flat_map(|s| values.iter().map(move |v| s.replace(holder, v))).collect())
}

/// find の -exec / -ok の中身をすべて取り出す。{} は WILD にする。
pub fn exec_clauses(cmd: &Command) -> Vec<Vec<Arg>> {
    let mut clauses: Vec<Vec<Arg>> = Vec::new();
    let mut open = false;
    for arg in &cmd.args {
        if EXEC_RE.is_full(&arg.text) {
            clauses.push(Vec::new());
            open = true;
        } else if open && matches!(arg.text.as_str(), ";" | "+") {
            open = false;
        } else if let Some(current) = clauses.last_mut().filter(|_| open) {
            current.push(filled(arg, "{}", &Arg::new("{}", unknown())));
        }
    }
    clauses
}

pub(super) fn wrapper_plan(cmd: &Command, verb: &str, valued: &[&str]) -> Plan {
    let args = &cmd.args;
    if let Some(split) = args.iter().position(|a| verb == "env" && matches!(a.text.as_str(), "-S" | "--split-string")) {
        return bash(texts(args.get(split + 1)));
    }
    // オプションの後にある、コマンドではない語の数
    let start = skip_options(args, valued, usize::from(matches!(verb, "timeout" | "flock" | "chroot")));
    let logs = |a: &Arg| a.text.starts_with("-o") || a.text.starts_with("--output");
    let writes_log = verb == "start" || verb == "time" && args[..start].iter().any(logs);
    let folder = match verb {
        "env" => chosen_folder(&args[..start], &ENV_FOLDER_RE),
        "sudo" => chosen_folder(&args[..start], &SUDO_FOLDER_RE),
        _ => None,
    };
    inner_plan(&args[start..], !writes_log, folder)
}

pub(super) fn inner_plan(body: &[Arg], delegated: bool, folder: Option<Arg>) -> Plan {
    let inner = if body.is_empty() { Vec::new() } else { vec![body.to_vec()] };
    Plan { delegated: delegated && !inner.is_empty(), inner, folder, ..Plan::default() }
}

/// コマンドが実行する中身を返す。ほかのコマンドを実行しないものは空。
pub fn expand(cmd: &Command) -> Plan {
    let (verb, args) = (cmd.name(), &cmd.args);
    if let Some(dialect) = shell_dialect(verb) {
        return shell_plan(cmd, dialect);
    }
    if matches!(verb, "su" | "script" | "flock" | "npm" | "npx" | "runuser") {
        if let Some(found) = option_script(cmd) {
            return found;
        }
    }
    if let Some(valued) = wrapper_values(verb) {
        return wrapper_plan(cmd, verb, valued);
    }
    if let Some(words) = runner_words(verb).filter(|w| w.is_empty() || args.first().is_some_and(|a| w.contains(&a.text.as_str()))) {
        let body = &args[usize::from(!words.is_empty())..];
        let start = skip_options(body, RUNNER_VALUES, 0);
        let options: Vec<Arg> = args.iter().take(1).chain(&body[..start]).cloned().collect();
        return inner_plan(&body[start..], true, chosen_folder(&options, &RUN_FOLDER_RE));
    }
    match verb {
        "watch" => bash(vec![joined(&args[skip_options(args, &["-n", "--interval"], 0)..])]),
        "trap" if args.first().is_some_and(|a| !a.is_option()) => Plan { delegated: args[0].values.is_some(), ..bash(texts(args.first())) },
        "eval" => bash(vec![joined(args)]),
        "source" | "." if args.iter().any(|a| matches!(a.text.as_str(), "/dev/stdin" | "/dev/fd/0")) => {
            let bodies: Vec<_> = cmd.stdin.iter().flat_map(|b| texts(Some(b))).collect();
            bash(if bodies.is_empty() { vec![cmd.piped.last().and_then(|p| produced_text(p))] } else { bodies })
        }
        "xargs" => inner_plan(&xargs_inner(cmd), true, None),
        "find" => Plan { inner: exec_clauses(cmd).into_iter().filter(|c| !c.is_empty()).collect(), ..Plan::default() },
        _ => Plan::default(),
    }
}
