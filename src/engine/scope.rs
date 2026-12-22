// src/engine/scope.rs
//! シェルの変数と現在地の簡易追跡。決められない部分は WILD の印にして残す（許可側へは倒さない）。

use super::fsutil;
use super::parse::tokenize;
use super::tokens::{expand_braces, format_printf, unique, Dialect, Part, PartKind, Token, TokenKind, MAX_EXPANSIONS, MAX_VALUE_CHARS, WILD, WILD_TEXT};
use crate::common::home_dir;
use crate::rx;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

rx! {
    ECHO_CALL_RE = r"(?i)\s*(?:echo|printf|write-output)\s";
    ECHO_FLAG_RE = r"-[neE]+";
    DRIVE_RE = r"^/([A-Za-z])(/|$)";
}

/// 1つの引数。values は取り得る値の一覧で、確定できなければ None。patterns は不明な部分を WILD にした値。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    pub text: String,
    pub values: Option<Vec<String>>,
    pub patterns: Vec<String>,
}

impl Arg {
    /// 値が1つに決まっている引数。
    pub fn known(text: impl Into<String>) -> Self {
        let text = text.into();
        Self { values: Some(vec![text.clone()]), text, patterns: Vec::new() }
    }

    /// WILD を含む値から引数を作る。
    pub fn new(text: impl Into<String>, raw: Vec<String>) -> Self {
        if raw.iter().any(|v| v.contains(WILD)) {
            return Self { text: text.into(), values: None, patterns: raw };
        }
        Self { text: text.into(), values: Some(raw), patterns: Vec::new() }
    }

    /// 確定した値か、WILD を含む値。
    pub fn shapes(&self) -> Vec<String> {
        if !self.patterns.is_empty() {
            return self.patterns.clone();
        }
        self.values.clone().unwrap_or_else(unknown)
    }

    /// 確定した値。なければ、元の文字列。
    pub fn texts(&self) -> Vec<String> {
        match &self.values {
            Some(v) if !v.is_empty() => v.clone(),
            _ => vec![self.text.clone()],
        }
    }

    pub fn sure(&self) -> &[String] {
        self.values.as_deref().unwrap_or(&[])
    }

    pub fn is_option(&self) -> bool {
        self.text.starts_with('-')
    }
}

/// 実行され得る1つのコマンド。verb が None のときは、何が実行されるか確定できない。
#[derive(Debug, Clone, Default)]
pub struct Command {
    pub verb: Option<String>,
    pub args: Vec<Arg>,
    pub writes: Vec<Arg>,
    pub stdin: Vec<Arg>,
    pub cwds: Vec<String>,
    pub cwd_unknown: bool,
    pub piped: Vec<Rc<Command>>,
    pub raw_verb: String,
    pub reads: Vec<Arg>,
    /// 中身を別の Command として調べ済みで、これ自体はファイルを変更しない。
    pub delegated: Cell<bool>,
    /// 検索語や表示する文章の位置。ファイル名として扱わない。
    pub spoken: RefCell<Vec<usize>>,
}

impl Command {
    pub fn plain(verb: impl Into<String>, args: Vec<Arg>, cwds: &[String], cwd_unknown: bool) -> Self {
        Self { verb: Some(verb.into()), args, cwds: cwds.to_vec(), cwd_unknown, ..Self::default() }
    }

    pub fn name(&self) -> &str {
        self.verb.as_deref().unwrap_or("")
    }

    pub fn texts(&self) -> Vec<String> {
        self.args.iter().flat_map(Arg::texts).collect()
    }
}

pub fn unknown() -> Vec<String> {
    vec![WILD_TEXT.to_string()]
}

pub fn home() -> String {
    home_dir().to_string_lossy().into_owned()
}

/// Git Bash の /c/... を c:/... に直し、先頭の ~ を展開する。
pub fn native_path(path: &str) -> String {
    let expanded = if path == "~" || path.starts_with("~/") || path.starts_with("~\\") { format!("{}{}", home(), &path[1..]) } else { path.to_string() };
    if !cfg!(windows) {
        return expanded;
    }
    DRIVE_RE.replace(&expanded, |caps| {
        let (at, _) = caps[1].unwrap_or((0, 0));
        let slash = if caps[2].is_some_and(|(s, e)| e > s) { "/" } else { "" };
        format!("{}:/{slash}", &expanded[at..=at])
    })
}

/// /usr/bin/rm や RM.EXE を rm にそろえる。
pub fn verb_name(value: &str) -> String {
    let slashed = value.replace('\\', "/");
    let base = slashed.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_lowercase();
    [".exe", ".cmd", ".bat", ".com"].iter().find_map(|s| base.strip_suffix(s)).unwrap_or(&base).to_string()
}

/// 変数と現在地。確実な変更だけを置き換え、条件付きの変更は両方の可能性を残す。
#[derive(Debug, Clone)]
pub struct Scope {
    pub dialect: Dialect,
    pub cwds: Vec<String>,
    pub cwd_unknown: bool,
    previous: Option<Vec<String>>,
    env: HashMap<String, Vec<String>>,
}

impl Scope {
    pub fn new(dialect: Dialect, cwd: &str) -> Self {
        Self { dialect, cwds: vec![cwd.to_string()], cwd_unknown: false, previous: None, env: HashMap::new() }
    }

    fn key(&self, name: &str) -> String {
        if self.dialect == Dialect::PowerShell { name.to_lowercase() } else { name.to_string() }
    }

    /// 変数の取り得る値。未定義・不明なら WILD。
    pub fn lookup(&self, name: &str) -> Vec<String> {
        let key = self.key(name);
        if let Some(found) = self.env.get(&key) {
            return found.clone();
        }
        let low = key.to_lowercase();
        let ps = self.dialect == Dialect::PowerShell;
        match low.as_str() {
            "pwd" => return if self.cwd_unknown { unknown() } else { self.cwds.clone() },
            "oldpwd" => return self.previous.clone().filter(|p| !p.is_empty()).unwrap_or_else(unknown),
            "null" if ps => return vec![String::new()],
            "home" | "env:home" => return vec![home()],
            _ => {}
        }
        if ps && !low.starts_with("env:") {
            return unknown();
        }
        let wanted = low.strip_prefix("env:").map_or(key, str::to_uppercase);
        std::env::var(wanted).map_or_else(|_| unknown(), |v| vec![v])
    }

    /// 語の構成要素をつなげる。不明な部分は WILD にし、値が多すぎる要素も WILD にまとめる。
    pub fn raw(&self, parts: &[Part]) -> Vec<String> {
        let mut choices: Vec<Vec<String>> = Vec::new();
        let mut total = 1;
        for part in parts {
            let mut got = match part.kind {
                PartKind::Lit => vec![part.text.clone()],
                PartKind::Var => self.lookup(&part.text),
                PartKind::Sub => self.substituted(&part.text),
                PartKind::Unknown => unknown(),
            };
            if total * got.len().max(1) > MAX_EXPANSIONS {
                got = unknown();
            }
            total *= got.len().max(1);
            choices.push(got);
        }
        let longest = |got: &Vec<String>| got.iter().map(|v| v.chars().count()).max().unwrap_or(0);
        if choices.iter().map(longest).sum::<usize>() > MAX_VALUE_CHARS {
            return unknown();
        }
        let joined = choices.iter().fold(vec![String::new()], |done, got| done.iter().flat_map(|d| got.iter().map(move |g| format!("{d}{g}"))).collect());
        unique(joined)
    }

    /// $(echo x) と $(printf ...) だけは結果を求める。ほかは WILD。
    fn substituted(&self, text: &str) -> Vec<String> {
        if text.chars().count() > 1000 || !ECHO_CALL_RE.starts(text) {
            return unknown();
        }
        let Ok(tokens) = tokenize(text, self.dialect) else { return unknown() };
        let mut words = Vec::new();
        for token in tokens.iter().filter(|t| t.text != "\n") {
            let mut got = self.raw(&token.parts);
            if token.kind != TokenKind::Word || got.len() != 1 {
                return unknown();
            }
            words.append(&mut got);
        }
        let Some((verb, rest)) = words.split_first() else { return unknown() };
        echoed(&verb.to_lowercase(), rest).map_or_else(unknown, |v| vec![v])
    }

    /// トークンを引数に変える。bash ではブレース展開と ~- の展開も行う。
    pub fn arg(&self, token: &Token) -> Arg {
        let mut raw = self.raw(&token.parts);
        if self.dialect == Dialect::Bash && token.kind == TokenKind::Word {
            // 空白を含む語は引用符で囲んだ本文なので、中の {a,b} は展開されない
            let expanded: Result<Vec<_>, _> = raw.iter().map(|v| if v.contains(char::is_whitespace) { Ok(vec![v.clone()]) } else { expand_braces(v) }).collect();
            raw = expanded.map_or_else(|_| unknown(), |v| unique(v.into_iter().flatten()));
            raw = raw.iter().flat_map(|v| self.tilde(v)).collect();
        }
        if raw.is_empty() {
            raw.push(String::new());
        }
        Arg::new(token.text.clone(), raw)
    }

    fn tilde(&self, value: &str) -> Vec<String> {
        let rest = value.strip_prefix("~-").map(|r| (r, "OLDPWD")).or_else(|| value.strip_prefix("~+").map(|r| (r, "PWD")));
        match rest {
            Some((rest, name)) if rest.is_empty() || rest.starts_with('/') => self.lookup(name).iter().map(|b| format!("{b}{rest}")).collect(),
            _ => vec![value.to_string()],
        }
    }

    /// 変数を設定する。確実でない代入は、以前の値も残す。
    pub fn assign(&mut self, name: &str, raw: Vec<String>, certain: bool) {
        let before = self.lookup(name);
        let merged = if !certain && before != unknown() { unique(before.into_iter().chain(raw)) } else { raw };
        let kept = if (1..=MAX_EXPANSIONS).contains(&merged.len()) { merged } else { unknown() };
        self.env.insert(self.key(name), kept);
    }

    /// cd の結果を反映する。移動が確実なら true。
    pub fn change_dir(&mut self, cmd: &Command, mut certain: bool) -> bool {
        let target = cmd.args.iter().find(|a| (!a.is_option() || a.text == "-") && !(a.text.eq_ignore_ascii_case("/d") && cmd.args.len() > 1));
        let mut values = target.map_or_else(|| Some(vec!["~".to_string()]), |a| a.values.clone());
        // 積んだ場所との入れ替え
        let rotates = target.is_none_or(|a| a.text.strip_prefix('+').is_some_and(|r| r.starts_with(char::is_numeric)));
        if cmd.name() == "pushd" && rotates {
            values = None;
        }
        if values.as_deref() == Some(&["-".to_string()]) {
            values = self.previous.clone();
        }
        let Some(values) = values.filter(|_| !matches!(cmd.name(), "popd" | "pop-location")) else {
            self.cwd_unknown = true;
            self.previous = None;
            return false;
        };
        let before = self.cwds.clone();
        let mut joined: Vec<String> = before.iter().flat_map(|c| values.iter().map(move |v| fsutil::join(c, &native_path(v)))).collect();
        if values.iter().any(|v| fsutil::has_magic(v)) {
            let mut hits: Vec<String> = joined.iter().flat_map(|p| fsutil::glob(p)).collect();
            certain = certain && hits.len() == 1;
            hits.truncate(MAX_EXPANSIONS);
            joined = if hits.is_empty() { joined } else { hits };
        }
        let new = unique(joined);
        let moved = certain && new.len() == 1 && fsutil::is_dir(&new[0]);
        let both = unique(before.iter().cloned().chain(new.iter().cloned()));
        self.previous = Some(if moved { before } else { unique(self.previous.clone().unwrap_or_default().into_iter().chain(both.iter().cloned())) });
        self.cwds = if moved { new } else { both.into_iter().take(MAX_EXPANSIONS).collect() };
        self.cwd_unknown = self.cwd_unknown && !moved;
        moved
    }
}

/// echo / printf が出力する文字列。求められなければ None。
pub fn echoed(verb: &str, values: &[String]) -> Option<String> {
    if matches!(verb, "echo" | "write-output") {
        let flags = values.iter().take_while(|v| ECHO_FLAG_RE.is_full(v)).count();
        return Some(values[flags..].join(" "));
    }
    let (first, rest) = values.split_first()?;
    if verb == "printf" && !first.starts_with('-') { format_printf(first, rest) } else { None }
}

/// パイプの前のコマンドが出力する内容。echo / printf / 標準入力付きの cat だけを求める。
pub fn produced_text(cmd: &Command) -> Option<String> {
    let one = |a: &Arg| a.values.as_ref().filter(|v| v.len() == 1).map(|v| v[0].clone());
    let args: Vec<String> = cmd.args.iter().map(one).collect::<Option<_>>()?;
    let stdin: Vec<String> = cmd.stdin.iter().map(one).collect::<Option<_>>()?;
    if cmd.name() == "cat" && !stdin.is_empty() && args.is_empty() {
        return Some(stdin.join("\n"));
    }
    echoed(cmd.name(), &args)
}
