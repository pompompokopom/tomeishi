// src/engine/track_info.rs
//! 記録に使う、コマンドの性質。どのフォルダで動くか、ファイルを変え得るか。

use super::scope::{Arg, Command};
use super::tokens::{unique, Dialect};
use super::verbs::{git_global_end, git_subcommand, is_read_only};
use super::walk::walk_command;

const RESTORES: &[&str] = &["stash", "checkout", "switch", "merge", "pull", "cherry-pick", "revert", "rebase", "restore", "reset", "fetch", "am"];

fn moves_folder(cmd: &Command) -> bool {
    matches!(cmd.name(), "cd" | "chdir" | "pushd" | "popd" | "set-location" | "sl" | "push-location" | "pop-location")
}

/// 既にある内容を持ってくるだけの git か。別名などを定義できる -c 付きは除く。
fn only_restores(cmd: &Command) -> bool {
    let texts: Vec<String> = cmd.args.iter().flat_map(Arg::texts).collect();
    let end = git_global_end(&texts).min(texts.len());
    let plain = !texts[..end].iter().any(|t| t.starts_with("-c") || t.starts_with("--config"));
    cmd.name() == "git" && plain && RESTORES.contains(&git_subcommand(&texts).as_str())
}

/// シェルの種類が分からないツールは、両方の文法で調べる。
pub fn dialects(tool: &str) -> &'static [Dialect] {
    match tool {
        "Bash" => &[Dialect::Bash],
        "PowerShell" => &[Dialect::PowerShell],
        _ => &[Dialect::Bash, Dialect::PowerShell],
    }
}

/// (コマンドが作業し得るフォルダ, 既にある内容を持ってくるだけの操作か)。
pub fn command_scope(command: &str, tool: &str, cwd: &str) -> (Vec<String>, bool) {
    let (mut folders, mut restoring) = (vec![cwd.to_string()], true);
    for dialect in dialects(tool) {
        let (more, only) = scope_in(command, *dialect, cwd);
        folders.extend(more);
        restoring &= only;
    }
    (unique(folders), restoring)
}

fn scope_in(command: &str, dialect: Dialect, cwd: &str) -> (Vec<String>, bool) {
    let Ok(commands) = walk_command(command, dialect, cwd) else { return (Vec::new(), false) };
    let folders: Vec<String> = commands.iter().flat_map(|c| c.cwds.iter().cloned()).collect();
    let acting: Vec<_> = commands.iter().filter(|c| !moves_folder(c) && !is_read_only(c)).collect();
    (folders, !acting.is_empty() && acting.iter().all(|c| only_restores(c)))
}

/// ファイルを変えないと分かるコマンドか。解釈できなければ false。
pub fn is_read_only_text(command: &str, tool: &str, cwd: &str) -> bool {
    dialects(tool).iter().all(|d| walk_command(command, *d, cwd).is_ok_and(|all| all.iter().all(|c| is_read_only(c) && c.writes.is_empty())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_reads_from_restores() {
        assert!(is_read_only_text("ls -la | head -3", "Bash", "."));
        assert!(!is_read_only_text("python gen.py", "Bash", "."));
        assert!(!is_read_only_text("ls > out.txt", "Bash", "."));
        assert!(command_scope("git stash pop", "Bash", ".").1);
        assert!(!command_scope("git -c alias.reset='!python g.py' reset", "Bash", ".").1);
        assert!(!command_scope("git checkout -b x && python g.py", "Bash", ".").1);
    }
}
