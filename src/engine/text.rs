// src/engine/text.rs
//! コマンドのうち「実際に使われる文字列」だけを取り出す。機密名と難読化の検査で、説明文への誤反応を防ぐ。

use super::fsutil;
use super::paths::secrets_in;
use super::rx::{group, Rx, Table};
use super::scope::{native_path, Arg, Command};
use super::tokens::{WILD, WILD_TEXT};
use super::verbs::{has_messages, is_code, message_mask};
use super::walk::INJECTED;
use crate::rx;
use once_cell::sync::Lazy;
use std::collections::HashSet;
use std::rc::Rc;

rx! {
    DOCUMENT_RE = r"(?i)\.(?:md|markdown|txt|rst|adoc)$";
    // -eKEY や --rege のように、パターンの位置を確定できない書き方
    PATTERN_GIVEN_RE = r"-[a-zA-Z]*e[^\s-]|--reg";
    PATH_OPTION_RE = r"(?i)-(?:pat?h?|li\w*)";
    PATTERN_FLAG_RE = r"-\w*e|--regexp|-pattern";
    FILE_GIVEN_RE = r"^-(?:\w*f$|-file)";
    JQ_FILE_RE = r"-\w*f|--from";
    ITEM_RE = r#"(?:'([^'\\]*)'|"([^"\\]*)")"#;
    FIND_LIMIT_RE = r"^-i?(?:name|path|regex|wholename)$";
    LS_ALL_RE = r"^-\w*[aA]";
    PRINTS_NAMES_RE = r"^[\u{e000}./]+$";
    // 正規表現などで候補を並べた語。A|B|C の形で、パイプでつないだコマンドではない
    CHOICES_RE = r"(?<![\w|$])\w+(?:\|\w+){2,}(?![\w|])";
    // 本文から別のプログラムを起動し得る書き方
    STARTS_RE = r"(?i)system|popen|spawn|exec|subprocess|process|shell\s*=|getoutput|getstatusoutput|check_|\brun\b|\bcall\b|\bqx\b|`|import_|importlib";
}
const STRING: &str = r#"(?:'([^'\\]*)'|"([^"\\]*)")"#;
static CONCAT_RE: Table = Lazy::new(|| Rx::new(&format!(r"{STRING}\s*\+\s*{STRING}")));
static JOIN_RE: Table = Lazy::new(|| Rx::new(&format!(r#"\[?((?:{STRING}\s*,\s*)+{STRING})\s*\]?\s*(?:\.join\(\s*(?:''|"")\s*\)|-join\s*(?:''|""))"#)));

type Piped = HashSet<*const Command>;

fn piped_set(commands: &[Rc<Command>]) -> Piped {
    commands.iter().flat_map(|c| &c.piped).map(Rc::as_ptr).collect()
}

/// grep などの検索パターンの位置。見分けられなければ空（すべてファイルとみなす）。
fn search_words(args: &[Arg]) -> Vec<usize> {
    let mut named: Vec<usize> = (1..args.len()).filter(|i| PATTERN_FLAG_RE.is_full(&args[i - 1].text.to_lowercase())).collect();
    named.extend((0..args.len()).filter(|i| args[*i].text.starts_with("--regexp=")));
    if !named.is_empty() || args.iter().any(|a| PATTERN_GIVEN_RE.starts(&a.text)) {
        return named;
    }
    let is_file = |i: usize| i > 0 && PATH_OPTION_RE.is_full(&args[i - 1].text);
    (0..args.len()).find(|i| !args[*i].is_option() && !is_file(*i)).into_iter().collect()
}

/// 操作の内容ではなく、文章や検索語として渡しているだけの引数の位置。
fn spoken(cmd: &Rc<Command>, piped: &Piped) -> Vec<usize> {
    let (verb, args) = (cmd.name(), &cmd.args);
    let prints = matches!(verb, "echo" | "printf" | "write-output" | "write-host" | "write-error" | "write-warning" | "write-verbose");
    if verb == INJECTED || prints && !piped.contains(&Rc::as_ptr(cmd)) {
        return (0..args.len()).collect();
    }
    if has_messages(verb) {
        let kept = message_mask(args);
        return (0..args.len()).filter(|i| !kept[*i] || ["--grep=", "-S", "-G"].iter().any(|h| args[*i].text.starts_with(h))).collect();
    }
    let searches = matches!(verb, "grep" | "egrep" | "fgrep" | "rg" | "select-string" | "sls");
    if searches && !args.iter().any(|a| FILE_GIVEN_RE.starts(&a.text.to_lowercase())) { search_words(args) } else { Vec::new() }
}

/// ファイル名ではないと分かる引数。spoken に、jq が取り出す項目名を加える。
fn names(cmd: &Rc<Command>, piped: &Piped) -> Vec<usize> {
    if cmd.name() == "jq" && !cmd.args.iter().any(|a| JQ_FILE_RE.starts(&a.text)) {
        return cmd.args.iter().position(|a| !a.is_option()).into_iter().collect();
    }
    spoken(cmd, piped)
}

/// 文章や検索語の引数に印を付ける。展開で複数になる値や不明な値は、ファイルかもしれないので付けない。
pub fn mark_spoken(commands: &[Rc<Command>]) {
    let piped = piped_set(commands);
    for cmd in commands.iter().filter(|c| c.name() != INJECTED) {
        let single = |i: &usize| cmd.args[*i].sure().len() == 1 && !cmd.args[*i].text.contains(['*', '?', '[', '{']);
        *cmd.spoken.borrow_mut() = names(cmd, &piped).into_iter().filter(single).collect();
    }
}

/// 危険な操作の検査に使う文字列。元のコマンドから文章と検索語を除き、実際に動くコマンドの一覧を加える。
pub fn without_speech(raw: &str, commands: &[Rc<Command>]) -> String {
    let piped = piped_set(commands);
    let mut text = raw.to_string();
    let mut lines = Vec::new();
    for cmd in commands {
        let hidden = if cmd.writes.is_empty() { spoken(cmd, &piped) } else { Vec::new() };
        for arg in hidden.iter().map(|i| &cmd.args[*i].text) {
            let word = if arg.starts_with("--") { arg.split_once('=').map_or(arg.as_str(), |p| p.1) } else { arg };
            let forms = [format!("'{word}'"), format!("\"{word}\""), if arg.contains('=') { arg.clone() } else { "\0".into() }];
            if let Some(form) = forms.iter().find(|f| word.chars().count() > 2 && text.contains(*f)) {
                text = text.replacen(form, "''", 1);
            }
        }
        for body in cmd.stdin.iter().filter(|b| is_code(cmd.name()) && CHOICES_RE.is_match(&b.text) && !STARTS_RE.is_match(&b.text)) {
            text = text.replacen(&body.text, &CHOICES_RE.replace(&body.text, |_| String::new()), 1);
        }
        let saves = matches!(cmd.name(), "cat" | "tee") && !cmd.writes.is_empty() && cmd.writes.iter().all(|w| DOCUMENT_RE.is_match(&w.text));
        for body in cmd.stdin.iter().filter(|b| !b.text.is_empty() && (saves || has_messages(cmd.name()))) {
            text = text.replacen(&body.text, "", 1);
        }
        if cmd.name() != INJECTED {
            let verb = cmd.verb.as_deref().filter(|v| !v.is_empty()).unwrap_or(&cmd.raw_verb);
            let shown = cmd.args.iter().enumerate().filter(|(i, _)| !hidden.contains(i)).flat_map(|(_, a)| a.texts());
            lines.push([verb.to_string()].into_iter().chain(shown).collect::<Vec<_>>().join(" ").replace('\n', " "));
        }
    }
    [text].into_iter().chain(lines).collect::<Vec<_>>().join("\n").replace(WILD, "?")
}

/// コマンドごとに1行。画面に出すだけの文字列、検索パターン、コミットメッセージ、保存する本文は除く。
pub fn visible_text(commands: &[Rc<Command>]) -> String {
    let piped = piped_set(commands);
    let line = |cmd: &Rc<Command>| {
        let hidden = names(cmd, &piped);
        let saves = matches!(cmd.name(), "cat" | "tee") || has_messages(cmd.name());
        let args = cmd.args.iter().enumerate().filter(|(i, _)| !hidden.contains(i)).map(|(_, a)| a);
        let used = args.chain(&cmd.writes).chain(&cmd.reads).chain(if saves { &[][..] } else { &cmd.stdin[..] });
        let texts = used.flat_map(|a| if a.sure().is_empty() { [a.text.clone()].into_iter().chain(a.patterns.clone()).collect() } else { a.sure().to_vec() });
        [cmd.raw_verb.clone()].into_iter().chain(texts).collect::<Vec<_>>().join(" ")
    };
    commands.iter().map(line).collect::<Vec<_>>().join("\n").replace(WILD, "\u{1}")
}

/// プログラム本文と PowerShell の式の中で、分割した文字列をつないだもの。つなぐ所がなければ空文字。
pub fn folded_code(commands: &[Rc<Command>], powershell_text: &str) -> String {
    let codes = commands.iter().filter(|c| is_code(c.name())).flat_map(|c| c.args.iter().chain(&c.stdin)).flat_map(Arg::texts);
    let texts: Vec<String> = [powershell_text.to_string()].into_iter().chain(codes).filter(|t| CONCAT_RE.is_match(t) || JOIN_RE.is_match(t)).collect();
    fold_strings(&texts.join("\n"))
}

/// 'a' + 'b' と ['a','b'].join('') を、つないだ文字列に置き換える。
fn fold_strings(text: &str) -> String {
    let glue = |source: &str| {
        let items = ITEM_RE.all(source);
        let joined: String = items.iter().filter_map(|c| group(source, c, 1).or_else(|| group(source, c, 2))).collect();
        format!("'{joined}'")
    };
    let mut text = JOIN_RE.replace(text, |caps| glue(group(text, caps, 1).unwrap_or("")));
    for _ in 0..8 {
        let folded = CONCAT_RE.replace(&text, |caps| glue(group(&text, caps, 0).unwrap_or("")));
        if folded == text {
            break;
        }
        text = folded;
    }
    text
}

/// 名前を絞らずに一覧を出すコマンドなら、その起点。
fn listed_roots(cmd: &Command) -> Vec<String> {
    let texts = cmd.texts();
    let plain: Vec<String> = texts.iter().filter(|t| !t.starts_with('-')).cloned().collect();
    let or_here = |found: Vec<String>| if found.is_empty() { vec![".".to_string()] } else { found };
    match cmd.name() {
        "find" => {
            if texts.iter().any(|t| FIND_LIMIT_RE.starts(t)) || plain.iter().skip(1).any(|t| t == "d") {
                return Vec::new();
            }
            or_here(texts.into_iter().take_while(|t| !t.starts_with('-')).collect())
        }
        "ls" if texts.iter().any(|t| LS_ALL_RE.starts(t)) => or_here(plain),
        "get-childitem" | "gci" if texts.iter().any(|t| t.to_lowercase().starts_with("-fo")) => or_here(plain),
        _ => Vec::new(),
    }
}

/// gci -Force | Get-Content のように、PowerShell の一覧をパイプで受けて中身を表示するか。
fn shows_pipeline(cmd: &Command) -> bool {
    matches!(cmd.name(), "get-content" | "gc" | "cat" | "type") && cmd.args.iter().all(Arg::is_option) && cmd.piped.iter().any(|p| matches!(p.name(), "get-childitem" | "gci"))
}

fn shows_unknown(cmd: &Command) -> bool {
    let shows = matches!(
        cmd.name(),
        "cat" | "bat" | "batcat" | "tac" | "head" | "tail" | "less" | "more" | "nl" | "od" | "xxd" | "hexdump" | "strings" | "base64" | "paste" | "get-content" | "gc"
    );
    shows && cmd.args.iter().filter(|a| a.values.is_none()).any(|a| a.shapes().iter().any(|s| s == WILD_TEXT || s.is_empty() || PRINTS_NAMES_RE.is_match(s)))
}

/// 一覧した名前をそのまま表示コマンドへ渡し、フォルダ直下の機密ファイルまで表示し得るか。
pub fn shows_listed_secrets(commands: &[Rc<Command>]) -> bool {
    if !commands.iter().any(|c| shows_pipeline(c) || shows_unknown(c)) {
        return false;
    }
    commands.iter().any(|c| listed_roots(c).iter().any(|root| c.cwds.iter().any(|cwd| !secrets_in(&fsutil::join(cwd, &native_path(root))).is_empty())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_are_told_from_programs_that_start_others() {
        assert!(CHOICES_RE.is_match("re.compile(r'GIT|SHELL|NET')") && !CHOICES_RE.is_match("a | b | c") && !CHOICES_RE.is_match("x|y"));
        assert!(!STARTS_RE.is_match("import re\nrows = re.findall(r'GIT|SHELL|NET', text)\nprint(len(rows))"));
        for starts in ["s.run(c)", "from os import system as f", "os.popen(c)", "require('child_process')", "print `ls`;", "importlib.import_module(n)"] {
            assert!(STARTS_RE.is_match(starts), "{starts}");
        }
    }
}
