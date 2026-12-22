// src/engine/mention.rs
//! 最後の歯止め: 保護対象の名前が出てくるのに、読み取りとも安全な操作とも言い切れなければ確認する。

use crate::lang::pick;
use crate::tr;
use super::embed::{ask_unknown, Found};
use super::paths::{covers_home_gate, is_git_folder, is_protected, WITH_DIR};
use super::rx::{group, Rx};
use super::scope::{Arg, Command};
use super::verbs::{git_subcommand, has_messages, is_code, is_copy, is_move, is_read_only, without_messages, without_option_values};
use crate::rx;

rx! {
    MENTION_RE = r#"(?i)\.claude[/\\]+(?:hooks|settings|state)|\.(?:codex|agents|gemini(?:[/\\]+config)?)[/\\]+hooks|\.(?:claude|codex)[/\\]*(?:$|[:"'\s,;])|claude~\d|\.git[/\\]+hooks|\.githooks|managed-settings"#;
    SIMPLE_COPY_RE = r"-[rRafpPvnuidLhz]+|--(?:recursive|archive|force|verbose|update|no-clobber|preserve|interactive|delete|exclude|include|progress|checksum|human-readable|dry-run)(?:=.*)?|-(?i:recurse|force|path|literalpath|dest\w*|verbose|passthru|container)|/[a-zA-Z]+(?::\S*)?";
    TAR_FOLDER_RE = r"(?:-C|--directory)(?:=(.*))?";
    UNZIP_FOLDER_RE = r"-d(.*)";
    SEVEN_FOLDER_RE = r"-o(.+)";
    PS_FOLDER_RE = r"(?i)-dest\w*()";
    TAR_EXTRACT_RE = r"^(?:-?[a-zA-Z]*x|--(?:extract|get))";
}

/// アーカイブを展開するフォルダ。展開でなければ None。
fn extract_target(cmd: &Command) -> Option<Arg> {
    let pattern: &Rx = match cmd.name() {
        "tar" | "bsdtar" => {
            if !cmd.texts().iter().take(2).any(|t| TAR_EXTRACT_RE.starts(t)) {
                return None;
            }
            &TAR_FOLDER_RE
        }
        "unzip" => &UNZIP_FOLDER_RE,
        "7z" => &SEVEN_FOLDER_RE,
        "expand-archive" => &PS_FOLDER_RE,
        _ => return None,
    };
    for (index, arg) in cmd.args.iter().enumerate() {
        let Some(caps) = pattern.full(&arg.text) else { continue };
        if let Some(folder) = group(&arg.text, &caps, 1).filter(|f| !f.is_empty()) {
            return Some(Arg::known(folder));
        }
        if let Some(next) = cmd.args.get(index + 1) {
            return Some(next.clone());
        }
    }
    let second = cmd.args.iter().filter(|a| !a.is_option()).nth(1).filter(|_| cmd.name() == "expand-archive");
    Some(second.cloned().unwrap_or_else(|| Arg::known(".")))
}

/// ホームや .claude への展開。中のファイル名が分からないため確認する。
pub fn judge_extract(cmd: &Command) -> Found {
    let target = extract_target(cmd)?;
    let risky = is_protected(&target, &cmd.cwds, WITH_DIR) || covers_home_gate(&target, &cmd.cwds) || is_git_folder(&target, &cmd.cwds);
    risky.then(|| ask_unknown(pick("保護対象を含むフォルダへの展開", "Extracting into a folder that holds protected files")))
}

fn mentions(args: &[Arg], cwds: &[String]) -> bool {
    args.iter().any(|a| a.shapes().iter().any(|s| MENTION_RE.is_match(s)) || is_protected(a, cwds, WITH_DIR) || is_git_folder(a, cwds))
}

/// 保護対象の名前を渡しても、中身を書き換えない git の操作（書き換えるものは、対象のパスで別に判定する）。
fn is_plain_git(sub: &str) -> bool {
    matches!(sub, "add" | "commit" | "tag" | "push" | "fetch" | "stash" | "notes" | "merge" | "branch" | "remote")
}

/// ほかの判定で問題がなかったコマンドを、保護対象の名前の有無で見直す。
pub fn judge_mention(cmd: &Command) -> Found {
    let verb = cmd.verb.as_deref()?;
    if cmd.delegated.get() || is_code(verb) || is_read_only(cmd) {
        return None;
    }
    let mut args = if has_messages(verb) { without_messages(&cmd.args) } else { cmd.args.clone() };
    // 標準入力の命令でファイルを書けるもの
    if matches!(verb, "ed" | "ex" | "vi" | "vim" | "sqlite3" | "psql" | "patch") {
        args.extend(cmd.stdin.iter().cloned());
    }
    let texts: Vec<String> = args.iter().flat_map(Arg::texts).collect();
    if verb == "git" && is_plain_git(&git_subcommand(&texts)) || matches!(verb, "gh" | "glab") || !mentions(&args, &cmd.cwds) {
        return None;
    }
    let simple = |a: &Arg| !a.is_option() || a.text == "-" || SIMPLE_COPY_RE.is_full(&a.text);
    if (is_copy(verb) || is_move(verb)) && without_option_values(cmd).iter().all(simple) {
        return None;
    }
    Some(ask_unknown(&tr!("保護対象の名前を渡す、影響を確定できない操作（{verb}）", "Operation with unknown effect on a protected name ({verb})")))
}
