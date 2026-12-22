// src/engine/verbs.rs
//! コマンド名の分類。読み取りだけのもの、コピー、破壊、プログラムの実行など。

use super::nested::exec_clauses;
use super::read::{calls_method, evaluates_text, is_json_view, options_are_read, sed_is_read};
use super::rx::{group, Rx};
use super::scope::{verb_name, Arg, Command};
use crate::rx;

const READ_VERBS: &[&str] = &[
    "", ":", "true", "false", "exit", "return", "break", "continue", "shift", "sleep", "wait", "set", "cd", "chdir", "pushd", "popd", "pwd", "cat", "bat", "batcat", "tac", "head", "tail",
    "less", "more", "grep", "egrep", "fgrep", "rg", "ls", "dir", "diff", "cmp", "comm", "wc", "nl", "od", "xxd", "hexdump", "strings", "type", "stat", "file", "du", "df", "tree", "md5sum",
    "sha1sum", "sha256sum", "cksum", "echo", "printf", "cut", "sort", "uniq", "tr", "column", "fold", "rev", "basename", "dirname", "realpath", "readlink", "which", "where", "whereis", "whoami",
    "date", "seq", "test", "[", "[[", "((", "read", "jq", "sed", "find", "git", "awk", "gawk", "unset", "select-string", "sls", "get-content", "gc", "get-childitem", "gci", "get-item", "gi",
    "get-itemproperty", "test-path", "resolve-path", "split-path", "join-path", "get-filehash", "get-acl", "measure-object", "select-object", "where-object", "foreach-object", "sort-object",
    "group-object", "format-table", "format-list", "format-hex", "out-string", "out-null", "write-output", "write-host", "compare-object", "convertfrom-json", "convertto-json", "get-location",
    "set-location", "sl", "push-location", "pop-location", "get-date", "foreach", "%", "?", "if", "-not",
];
const GIT_READ: &[&str] = &[
    "status", "diff", "log", "show", "ls-files", "ls-tree", "grep", "blame", "rev-parse", "rev-list", "cat-file", "describe", "shortlog", "check-ignore", "merge-base", "name-rev", "for-each-ref",
    "diff-tree", "diff-index", "--version",
];
const PS_COPY_VALUES: &[&str] = &["-erroraction", "-ea", "-errorvariable", "-ev", "-warningaction", "-wa", "-filter", "-exclude", "-include", "-credential"];

rx! {
    FIND_WRITE_RE = r"^-(?:delete|fprint\w*|fls)$";
    AWK_WRITE_RE = r"[>|]|\bsystem\s*\(|\bgetline\b|@(?:include|load)|\bclose\s*\(";
    PYTHON_C_RE = r"(?s)^-[bBdEhiIOPqsSuvVx?]*c(.*)$";
    NODE_E_RE = r"(?s)^(?:-p?e|-p|--(?:eval|print)(?:=|$))(.*)$";
    PERL_E_RE = r"(?s)^-[a-zA-Z0]*?[eE](.*)$";
    PHP_R_RE = r"(?s)^-[rBRE](.*)$";
    RUBY_E_RE = r"(?s)^-[a-zA-Z0]*?e(.*)$";
    OTHER_E_RE = r"(?s)^(?:-e|-p|--eval|--print)(?:=(.*))?$";
    STDIN_C_RE = r"^(?:-\w*c|-c\w+|/{1,2}[ck])$";
    MESSAGE_FLAG_RE = r"^(?:-[a-z]*m|--message|--body|--title|--notes|-b|-t)$";
    MESSAGE_ATTACHED_RE = r"(?s)^(?:-m.|--(?:message|body|title|notes)=)";
    TARGET_RE = r"^(?:-t|--target-directory|-dest\w*)$";
    TARGET_BUNDLED_RE = r"^(?:-t|--target-directory|-dest\w*|-[a-z]*t)$";
    TARGET_ATTACHED_RE = r"^(?:-t.|--t[\w-]*=|--remove-source|-dest\w*:|/mov)";
    COPY_OPTION_RE = r"^(?:-|/[a-z]+(?::\S*)?$)";
    NO_TARGET_RE = r"^-\w*T|^--no-target";
    CONTENTS_RE = r"[/\\](?:\.|\*)?$";
}

pub fn is_copy(verb: &str) -> bool {
    matches!(verb, "cp" | "copy" | "copy-item" | "cpi" | "install" | "rsync" | "scp" | "xcopy" | "robocopy")
}

pub fn is_move(verb: &str) -> bool {
    matches!(verb, "mv" | "move" | "move-item" | "mi")
}

pub fn is_destructive(verb: &str) -> bool {
    matches!(verb, "rm" | "rmdir" | "rd" | "del" | "erase" | "ri" | "remove-item" | "unlink" | "shred" | "ren" | "rename" | "rename-item" | "rni")
}

/// プログラムの本文を受け取るインタープリタか。
pub fn is_code(verb: &str) -> bool {
    matches!(verb, "python" | "python3" | "py" | "pythonw" | "node" | "deno" | "bun" | "perl" | "ruby" | "php" | "osascript" | "lua" | "luajit")
}

pub fn is_awk(verb: &str) -> bool {
    matches!(verb, "awk" | "gawk" | "mawk" | "nawk")
}

pub fn is_shell(verb: &str) -> bool {
    matches!(verb, "bash" | "sh" | "zsh" | "dash" | "ksh" | "pwsh" | "powershell" | "cmd" | "source" | "." | "iex")
}

/// 引数に、パスではなく文章を取るもの。
pub fn has_messages(verb: &str) -> bool {
    matches!(verb, "git" | "gh" | "glab")
}

/// 削除や書き出しがなく、-exec の中身がすべて読み取りか。
fn find_is_read(cmd: &Command, texts: &[String]) -> bool {
    if texts.iter().any(|t| FIND_WRITE_RE.starts(t)) {
        return false;
    }
    exec_clauses(cmd).iter().all(|clause| {
        let Some(verb) = clause.first().and_then(|a| a.sure().first()) else { return false };
        is_read_only(&Command::plain(verb_name(verb), clause[1..].to_vec(), &cmd.cwds, cmd.cwd_unknown))
    })
}

/// git の下位コマンドの位置。これより前が、git 全体へのオプション。
pub fn git_global_end(texts: &[String]) -> usize {
    let mut index = 0;
    while let Some(text) = texts.get(index).map(String::as_str) {
        if matches!(text, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env") {
            index += 2;
        } else if !text.starts_with('-') || text == "--version" {
            break;
        } else {
            index += 1;
        }
    }
    index
}

pub fn git_subcommand(texts: &[String]) -> String {
    texts.get(git_global_end(texts)).map(|t| t.to_lowercase()).unwrap_or_default()
}

fn git_is_read(texts: &[String]) -> bool {
    let end = git_global_end(texts).min(texts.len());
    let starts = |t: &String, heads: &[&str]| heads.iter().any(|h| t.starts_with(h));
    let injected = texts[..end].iter().any(|t| starts(t, &["-c", "--config-env", "--exec-path"]));
    let risky = texts.iter().skip(end + 1).any(|t| starts(t, &["--output", "--ext-diff", "--open-files-in-pager", "-O"]));
    GIT_READ.contains(&git_subcommand(texts).as_str()) && !injected && !risky
}

/// 引数のファイルを変更しないコマンドか。リダイレクト先は別に調べる。
pub fn is_read_only(cmd: &Command) -> bool {
    if cmd.delegated.get() {
        return true;
    }
    let Some(verb) = cmd.verb.as_deref() else { return false };
    let texts = cmd.texts();
    if matches!(verb, "python" | "python3" | "py") {
        return is_json_view(&texts);
    }
    if !READ_VERBS.contains(&verb) || !options_are_read(verb, &texts) || evaluates_text(verb, &texts) {
        return false;
    }
    match verb {
        "find" => find_is_read(cmd, &texts),
        "sed" => sed_is_read(&texts) && !cmd.args.iter().any(|a| a.values.is_none() && a.is_option()),
        "awk" | "gawk" => cmd.stdin.is_empty() && cmd.args.iter().all(|a| a.values.is_some()) && !texts.iter().any(|t| AWK_WRITE_RE.is_match(t)),
        "git" => git_is_read(&texts),
        "foreach-object" | "%" => !calls_method(&texts),
        "rg" => !texts.iter().any(|t| t.starts_with("--pre")),
        "date" => !texts.iter().any(|t| t.starts_with("-s") || t.starts_with("--set")),
        _ => true,
    }
}

/// python3 や pythonw を python にそろえる。
pub fn language(verb: &str) -> &str {
    match verb {
        "python3" | "py" | "pythonw" => "python",
        "luajit" => "lua",
        other => other,
    }
}

/// インタープリタごとの、本文を渡すオプションと、値を取るオプション。
fn code_flags(lang: &str) -> (&'static Rx, &'static [&'static str]) {
    match lang {
        "python" => (&PYTHON_C_RE, &["-X", "-W", "-Q", "--check-hash-based-pycs"]),
        "node" => (&NODE_E_RE, &["-r", "--require", "--import", "--input-type", "--loader", "--experimental-loader", "-C", "--conditions", "--env-file", "--title"]),
        "perl" => (&PERL_E_RE, &[]),
        "php" => (&PHP_R_RE, &["-d", "-c"]),
        "ruby" => (&RUBY_E_RE, &["-r", "-I", "-C"]),
        "lua" => (&OTHER_E_RE, &["-l"]),
        _ => (&OTHER_E_RE, &[]),
    }
}

/// python -c や標準入力で渡されたプログラム本文。
pub fn code_args(cmd: &Command) -> Vec<Arg> {
    let verb = cmd.name();
    if is_awk(verb) {
        return cmd.stdin.iter().chain(&cmd.args).cloned().collect();
    }
    if !is_code(verb) {
        return Vec::new();
    }
    let (lang, mut found, mut index) = (language(verb), cmd.stdin.clone(), 0);
    let (pattern, valued) = code_flags(lang);
    while let Some(arg) = cmd.args.get(index) {
        let caps = pattern.matched(&arg.text);
        if caps.is_some() || matches!(lang, "deno" | "bun") && arg.text == "eval" {
            match caps.as_ref().and_then(|c| group(&arg.text, c, 1)).filter(|r| !r.is_empty()) {
                Some(rest) => found.push(Arg { text: rest.into(), values: arg.values.as_ref().map(|_| vec![rest.into()]), patterns: arg.patterns.clone() }),
                None => {
                    index += 1;
                    found.extend(cmd.args.get(index).cloned());
                }
            }
            if lang == "python" {
                break;
            }
        } else if valued.contains(&arg.text.as_str()) {
            index += 1;
        } else if lang == "python" && arg.text == "-" {
            break; // 標準入力がプログラム本体。残りの引数は sys.argv[1:] に入る
        } else if !arg.is_option() || lang == "python" && arg.text.starts_with("-m") {
            return Vec::new(); // スクリプトやモジュールの実行。標準入力はプログラムではなくデータ
        }
        index += 1;
    }
    found
}

/// パイプで受け取った内容をプログラムとして実行し得るか。
pub fn reads_stdin_program(cmd: &Command) -> bool {
    if is_shell(cmd.name()) {
        return !cmd.args.iter().any(|a| STDIN_C_RE.starts(&a.text.to_lowercase()));
    }
    is_code(cmd.name()) && code_args(cmd).is_empty() && cmd.args.iter().all(Arg::is_option)
}

/// git commit -m や gh --body の本文なら false。
pub fn message_mask(args: &[Arg]) -> Vec<bool> {
    let previous = [""].into_iter().chain(args.iter().map(|a| a.text.as_str()));
    args.iter().zip(previous).map(|(a, before)| !MESSAGE_FLAG_RE.starts(before) && !MESSAGE_ATTACHED_RE.starts(&a.text)).collect()
}

/// メッセージの本文はパスではないので除く。
pub fn without_messages(args: &[Arg]) -> Vec<Arg> {
    args.iter().zip(message_mask(args)).filter(|(_, keep)| *keep).map(|(a, _)| a.clone()).collect()
}

/// cp -S .bak や Copy-Item -ErrorAction Stop の、値の語を除いた引数。
pub fn without_option_values(cmd: &Command) -> Vec<Arg> {
    let posix: &[&str] = match cmd.name() {
        "cp" | "mv" | "install" => &["-S", "--suffix", "-m", "--mode", "-o", "--owner", "-g", "--group"],
        "rsync" => &["-e", "--rsh"],
        _ => &[],
    };
    let previous = [""].into_iter().chain(cmd.args.iter().map(|a| a.text.as_str()));
    let kept = cmd.args.iter().zip(previous).filter(|(_, before)| !posix.contains(before) && !PS_COPY_VALUES.contains(&before.to_lowercase().as_str()));
    kept.map(|(a, _)| a.clone()).collect()
}

/// 書き込み・変更の対象になり得る引数。コピーはコピー先だけ、それ以外は全引数。
pub fn write_targets(cmd: &Command) -> Vec<Arg> {
    let verb = cmd.name();
    if matches!(verb, "gh" | "glab") || verb == "git" && matches!(git_subcommand(&cmd.texts()).as_str(), "commit" | "tag" | "stash" | "merge" | "notes") {
        return without_messages(&cmd.args);
    }
    if !is_copy(verb) && !is_move(verb) {
        return cmd.args.clone();
    }
    // cp -vt DIR。rsync の -t は別の意味
    let target: &Rx = if matches!(verb, "cp" | "mv" | "install") { &TARGET_BUNDLED_RE } else { &TARGET_RE };
    if let Some(at) = cmd.args.iter().position(|a| target.starts(&a.text.to_lowercase())) {
        return cmd.args.iter().skip(at + 1).take(1).cloned().collect();
    }
    if cmd.args.iter().any(|a| TARGET_ATTACHED_RE.starts(&a.text.to_lowercase())) {
        return cmd.args.clone();
    }
    let plain: Vec<Arg> = without_option_values(cmd).into_iter().filter(|a| !COPY_OPTION_RE.starts(&a.text.to_lowercase())).collect();
    if verb == "robocopy" {
        return plain.into_iter().skip(1).take(1).collect();
    }
    plain.into_iter().next_back().into_iter().collect()
}

/// コピー元（コピー先のフォルダ内にできる名前を求めるために使う）。
pub fn copy_sources(cmd: &Command) -> Vec<Arg> {
    if !is_copy(cmd.name()) && !is_move(cmd.name()) {
        return Vec::new();
    }
    let targets = write_targets(cmd);
    cmd.args.iter().filter(|a| !targets.contains(a) && !a.is_option()).cloned().collect()
}

/// コピー元フォルダの中身を、コピー先フォルダへ直接混ぜるコピーか。
pub fn merges_contents(cmd: &Command) -> bool {
    if !is_copy(cmd.name()) {
        return false;
    }
    let by_flag = matches!(cmd.name(), "rsync" | "robocopy" | "xcopy") || cmd.args.iter().any(|a| NO_TARGET_RE.starts(&a.text));
    by_flag || copy_sources(cmd).iter().any(|a| a.sure().iter().any(|v| CONTENTS_RE.is_match(v)))
}
