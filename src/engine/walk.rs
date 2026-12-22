// src/engine/walk.rs
//! トークン列をたどり、実行され得るコマンドの一覧を作る。入れ子のコマンドも含める。

use crate::lang::pick;
use super::budget;
use super::nested::expand;
use super::parse::tokenize;
use super::scope::{echoed, produced_text, unknown, verb_name, Arg, Command, Scope};
use super::tokens::{Dialect, Part, PartKind, Shell, ShellError, Token, TokenKind};
use crate::rx;
use std::rc::Rc;

pub(super) const MAX_DEPTH: usize = 6;
pub(super) const MAX_COMMANDS: usize = 2000;
/// 環境変数としてコマンドへ渡る値を表す、仮のコマンド名。
pub const INJECTED: &str = "(assign)";
pub const PASSED: &str = "(passed)";

rx! {
    ASSIGN_RE = r"^([A-Za-z_]\w*)(\+?)=";
    PROPERTY_RE = r"^\$?\w+(?:\.\w+)*$";
    GATE_WORD_RE = r"(?i)\.claude|githooks|\.git/";
    NAME_RE = r"\w+";
}

pub(super) struct Walker {
    pub(super) scope: Scope,
    pub(super) depth: usize,
    pub(super) commands: Vec<Rc<Command>>,
    pub(super) pipe: Vec<Rc<Command>>,
    pub(super) reads: Vec<Token>,
    pub(super) compound: usize,
    pub(super) prev_op: String,
    pub(super) last_certain: bool,
}

/// 語を集める先。
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Bucket {
    Words,
    Writes,
    Stdin,
    Reads,
}

/// コマンド文字列から、実行され得るコマンドの一覧を返す。
pub fn walk_command(text: &str, dialect: Dialect, cwd: &str) -> Shell<Vec<Rc<Command>>> {
    Walker::new(Scope::new(dialect, cwd), 0)?.walk(text)
}

impl Walker {
    pub(super) fn new(scope: Scope, depth: usize) -> Shell<Self> {
        if depth > MAX_DEPTH {
            return Err(ShellError::Limit(pick("シェルの入れ子が深すぎます", "Shells are nested too deeply")));
        }
        Ok(Self { scope, depth, commands: Vec::new(), pipe: Vec::new(), reads: Vec::new(), compound: 0, prev_op: "\n".into(), last_certain: false })
    }

    pub(super) fn walk(mut self, text: &str) -> Shell<Vec<Rc<Command>>> {
        let (mut words, mut writes, mut stdin) = (Vec::new(), Vec::new(), Vec::new());
        let mut stack: Vec<Scope> = Vec::new();
        let mut bucket = Bucket::Words;
        let mut tokens = tokenize(text, self.scope.dialect)?;
        tokens.push(Token::new(TokenKind::Op, "\n", Vec::new()));
        for token in tokens {
            for part in token.parts.iter().filter(|p| p.kind == PartKind::Sub) {
                self.child(self.scope.dialect, &part.text)?;
            }
            match token.kind {
                TokenKind::Word => {
                    match bucket {
                        Bucket::Words => words.push(token),
                        Bucket::Writes => writes.push(token),
                        Bucket::Stdin => stdin.push(token),
                        Bucket::Reads => self.reads.push(token),
                    }
                    bucket = Bucket::Words;
                }
                TokenKind::Redir => bucket = match token.text.as_str() {
                    ">" => Bucket::Writes,
                    "<<<" => Bucket::Stdin,
                    _ => Bucket::Reads,
                },
                TokenKind::Heredoc => stdin.push(token),
                TokenKind::Op => {
                    self.finish(std::mem::take(&mut words), std::mem::take(&mut writes), std::mem::take(&mut stdin), &token.text)?;
                    bucket = Bucket::Words;
                    self.enter_or_leave(&token.text, &mut stack);
                }
            }
        }
        Ok(self.commands)
    }

    pub(super) fn enter_or_leave(&mut self, op: &str, stack: &mut Vec<Scope>) {
        match op {
            "(" => stack.push(self.scope.clone()),
            ")" => {
                if let Some(outer) = stack.pop() {
                    self.scope = outer;
                }
            }
            "{" => self.compound += 1,
            "}" => self.compound = self.compound.saturating_sub(1),
            _ => {}
        }
        if matches!(op, "\n" | ";" | "&&" | "||" | "&" | ";;") {
            self.pipe.clear();
        }
        self.prev_op = op.to_string();
    }

    pub(super) fn child(&mut self, dialect: Dialect, text: &str) -> Shell<()> {
        let mut scope = self.scope.clone();
        scope.dialect = dialect;
        self.commands.extend(Self::new(scope, self.depth + 1)?.walk(text)?);
        self.check_count()
    }

    pub(super) fn check_count(&self) -> Shell<()> {
        if self.commands.len() > MAX_COMMANDS {
            return Err(ShellError::Limit(pick("コマンドの数が多すぎます", "Too many commands")));
        }
        if budget::spent() { Err(ShellError::Limit(pick("判定の制限時間を超えました", "the time limit was exceeded"))) } else { Ok(()) }
    }

    pub(super) fn here(&self, verb: &str, args: Vec<Arg>) -> Command {
        Command::plain(verb, args, &self.scope.cwds, self.scope.cwd_unknown)
    }

    pub(super) fn finish(&mut self, words: Vec<Token>, writes: Vec<Token>, stdin: Vec<Token>, op: &str) -> Shell<()> {
        let rest = self.strip_keywords(words);
        let chained = self.prev_op == "&&" && self.last_certain;
        let certain = self.compound == 0 && !matches!(op, "|" | "|&" | "&") && (matches!(self.prev_op.as_str(), "\n" | ";" | "(") || chained);
        self.last_certain = false;
        if self.loop_variable(&rest) {
            return Ok(());
        }
        let mut rest = self.assignments(rest, op, certain);
        let ps = self.scope.dialect == Dialect::PowerShell;
        if !self.reads.is_empty() {
            let reads = std::mem::take(&mut self.reads).iter().map(|t| self.scope.arg(t)).collect();
            let cmd = Command { reads, ..self.here("", Vec::new()) };
            self.commands.push(Rc::new(cmd));
        }
        if self.is_ps_expression(&rest, op) {
            rest.clear();
        }
        if rest.is_empty() && writes.is_empty() {
            return Ok(());
        }
        if op == "(" && ps && !rest.is_empty() {
            // 引数が式なので、対象は確定できない
            rest.push(Token::new(TokenKind::Word, "(expr)", vec![Part::new(PartKind::Unknown, "")]));
        }
        let all = |tokens: &[Token]| tokens.iter().map(|t| self.scope.arg(t)).collect::<Vec<_>>();
        let (args, writes, stdin) = (all(&rest), all(&writes), all(&stdin));
        self.emit(args, writes, stdin, certain, None)
    }

    /// PowerShell の $x や $_.Name だけの文。値を出力するだけで、何も実行しない。
    pub(super) fn is_ps_expression(&self, rest: &[Token], op: &str) -> bool {
        self.scope.dialect == Dialect::PowerShell
            && rest.len() == 1
            && self.prev_op != "&"
            && op != "("
            && rest[0].parts.first().is_some_and(|p| p.kind == PartKind::Var)
            && PROPERTY_RE.starts(&rest[0].text)
    }

    /// 実行され得るコマンドを登録する。outer は sudo などの前置きで、パイプの入力を引き継ぐ。
    pub(super) fn emit(&mut self, args: Vec<Arg>, writes: Vec<Arg>, stdin: Vec<Arg>, certain: bool, outer: Option<&Command>) -> Shell<()> {
        let verbs: Vec<Option<String>> = match args.first() {
            None => vec![Some(String::new())],
            Some(first) => first.values.as_ref().map_or_else(|| vec![None], |v| v.iter().cloned().map(Some).collect()),
        };
        let rest: Vec<Arg> = args.into_iter().skip(1).collect();
        for verb in &verbs {
            self.check_count()?;
            let name = verb.as_deref().map(verb_name);
            let piped = outer.map_or_else(|| self.pipe.clone(), |o| o.piped.clone());
            let mut given = stdin.clone();
            if matches!(name.as_deref(), Some("python" | "python3" | "py" | "node" | "perl" | "ruby" | "php")) {
                if let Some(text) = piped.last().and_then(|p| produced_text(p)).filter(|t| !t.is_empty()) {
                    given.push(Arg { text: "(pipe)".into(), values: Some(vec![text]), patterns: Vec::new() });
                }
            }
            let cmd = Rc::new(Command {
                verb: name,
                args: rest.clone(),
                writes: writes.clone(),
                stdin: given,
                cwds: self.scope.cwds.clone(),
                cwd_unknown: self.scope.cwd_unknown,
                piped,
                raw_verb: verb.clone().unwrap_or_default(),
                ..Command::default()
            });
            self.commands.push(Rc::clone(&cmd));
            self.pipe.push(Rc::clone(&cmd));
            self.follow(&cmd, certain && verbs.len() == 1)?;
        }
        Ok(())
    }

    /// コマンドの種類に応じて、現在地・変数・入れ子の内容を反映する。
    pub(super) fn follow(&mut self, cmd: &Rc<Command>, certain: bool) -> Shell<()> {
        match cmd.name() {
            "cd" | "chdir" | "pushd" | "popd" | "set-location" | "sl" | "push-location" | "pop-location" => {
                self.last_certain = self.scope.change_dir(cmd, certain);
                return Ok(());
            }
            "read" | "mapfile" | "readarray" | "getopts" | "printf" | "unset" | "set-variable" | "sv" | "new-variable" | "nv" => {
                self.read_into_vars(cmd);
                return Ok(());
            }
            _ => {}
        }
        let plan = expand(cmd);
        cmd.delegated.set(plan.delegated);
        let outside = self.scope.clone();
        if let Some(folder) = plan.folder {
            let step = self.here("cd", vec![folder]);
            self.scope.change_dir(&step, true);
        }
        for (dialect, text) in plan.scripts {
            match text {
                Some(text) => self.child(dialect, &text)?,
                None => self.commands.push(Rc::new(Command {
                    verb: None,
                    args: cmd.args.clone(),
                    stdin: cmd.stdin.clone(),
                    piped: cmd.piped.clone(),
                    ..Command::plain("", Vec::new(), &cmd.cwds, cmd.cwd_unknown)
                })),
            }
        }
        for inner in plan.inner {
            self.emit(inner, Vec::new(), cmd.stdin.clone(), false, Some(cmd))?;
        }
        self.scope = outside;
        Ok(())
    }

    /// read X や printf -v X で設定される変数。printf は結果を求められることがある。
    pub(super) fn read_into_vars(&mut self, cmd: &Command) {
        if cmd.name() == "printf" {
            let values: Vec<Option<String>> = cmd.args.iter().map(|a| a.values.as_ref().filter(|v| v.len() == 1).map(|v| v[0].clone())).collect();
            if values.len() > 2 && values[0].as_deref() == Some("-v") {
                let rest: Option<Vec<String>> = values[2..].iter().cloned().collect();
                let text = rest.and_then(|r| echoed("printf", &r));
                self.scope.assign(&cmd.args[1].text, text.map_or_else(unknown, |t| vec![t]), true);
            }
            return;
        }
        for arg in cmd.args.iter().filter(|a| NAME_RE.is_full(&a.text)) {
            self.scope.assign(&arg.text, unknown(), true);
        }
    }
}
