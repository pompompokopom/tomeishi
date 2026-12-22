// src/engine/parse.rs
//! bash と PowerShell の字句解析。引用符・置換・ヒアドキュメントを読み、語と演算子の列にする。

use super::tokens::{Dialect, Part, PartKind, Shell, ShellError, Token, TokenKind, MAX_COMMAND_CHARS};

pub(super) struct Heredoc {
    pub(super) index: usize,
    pub(super) delimiter: String,
    pub(super) literal: bool,
    pub(super) tabs: bool,
}

pub struct Lexer {
    pub(super) s: Vec<char>,
    pub(super) ps: bool,
    pub(super) escape: char,
    pub(super) i: usize,
    pub(super) tokens: Vec<Token>,
    pub(super) parts: Vec<Part>,
    pub(super) in_word: bool,
    pub(super) heredocs: Vec<Heredoc>,
}

/// PowerShell は、曲がった引用符・長いダッシュ・Unicode の空白を、ASCII の同じ記号として扱う。
pub(super) fn same_in_powershell(c: char) -> char {
    match c {
        '\u{2018}'..='\u{201b}' => '\'',
        '\u{201c}'..='\u{201e}' => '"',
        '\u{2013}'..='\u{2015}' => '-',
        '\u{a0}' | '\u{85}' | '\u{b}' | '\u{c}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{2000}'..='\u{200a}' => ' ',
        other => other,
    }
}

pub(super) fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// 変数名（env: 付きを含む）の終わりの位置。変数名でなければ None。
pub(super) fn variable_end(s: &[char], start: usize) -> Option<usize> {
    let name = |at: usize| s.get(at).is_some_and(|c| c.is_ascii_alphabetic() || *c == '_');
    let prefixed = s.get(start..start + 4).is_some_and(|p| p.iter().collect::<String>().eq_ignore_ascii_case("env:")) && name(start + 4);
    let first = if prefixed { start + 4 } else { start };
    name(first).then(|| first + s[first..].iter().take_while(|c| is_word(**c)).count())
}

/// 文字列を語と演算子の列にする。
pub fn tokenize(text: &str, dialect: Dialect) -> Shell<Vec<Token>> {
    let mut lexer = Lexer::new(text, dialect)?;
    while lexer.i < lexer.s.len() {
        lexer.step()?;
    }
    lexer.flush();
    if lexer.heredocs.is_empty() {
        Ok(lexer.tokens)
    } else {
        Err(ShellError::Syntax)
    }
}

impl Lexer {
    pub(super) fn new(text: &str, dialect: Dialect) -> Shell<Self> {
        let ps = dialect == Dialect::PowerShell;
        let s: Vec<char> = text.chars().map(|c| if ps { same_in_powershell(c) } else { c }).collect();
        if s.len() > MAX_COMMAND_CHARS {
            return Err(ShellError::Syntax);
        }
        let escape = if ps { '`' } else { '\\' };
        Ok(Self { s, ps, escape, i: 0, tokens: Vec::new(), parts: Vec::new(), in_word: false, heredocs: Vec::new() })
    }

    pub(super) fn at(&self, offset: usize) -> Option<char> {
        self.s.get(self.i + offset).copied()
    }

    pub(super) fn sees(&self, text: &str) -> bool {
        text.chars().enumerate().all(|(n, c)| self.at(n) == Some(c))
    }

    pub(super) fn slice(&self, from: usize, to: usize) -> String {
        self.s[from..to].iter().collect()
    }

    pub(super) fn find(&self, text: &str, from: usize) -> Option<usize> {
        let want: Vec<char> = text.chars().collect();
        (from..=self.s.len().saturating_sub(want.len())).find(|at| self.s[*at..].starts_with(&want))
    }

    pub(super) fn add(&mut self, kind: PartKind, text: &str) {
        self.in_word = true;
        match self.parts.last_mut() {
            Some(last) if kind == PartKind::Lit && last.kind == PartKind::Lit => last.text.push_str(text),
            _ => self.parts.push(Part::new(kind, text)),
        }
    }

    pub(super) fn push(&mut self, c: char) {
        self.add(PartKind::Lit, c.encode_utf8(&mut [0; 4]));
    }

    pub(super) fn flush(&mut self) {
        let parts = std::mem::take(&mut self.parts);
        if self.in_word {
            let text: String = parts.iter().map(|p| if p.kind == PartKind::Lit { p.text.clone() } else { format!("${}", p.text) }).collect();
            self.tokens.push(Token::new(TokenKind::Word, text, parts));
        }
        self.in_word = false;
    }

    pub(super) fn op(&mut self, length: usize) {
        self.flush();
        self.tokens.push(Token::new(TokenKind::Op, self.slice(self.i, self.i + length), Vec::new()));
        self.i += length;
    }

    pub(super) fn step(&mut self) -> Shell<()> {
        let c = self.s[self.i];
        if matches!(c, ' ' | '\t' | '\r') {
            self.flush();
            self.i += 1;
        } else if c == '\n' {
            self.op(1);
            self.read_heredocs()?;
        } else if self.ps && self.sees("<#") {
            let end = self.find("#>", self.i).ok_or(ShellError::Syntax)?;
            self.flush();
            self.i = end + 2;
        } else if c == '#' && !self.in_word {
            self.i = self.find("\n", self.i).unwrap_or(self.s.len());
        } else if matches!(c, '<' | '>') || self.sees("&>") {
            self.redirect()?;
        } else if matches!(c, ';' | '|' | '&' | '(' | ')') || self.is_brace_op(c) {
            let pair = ["&&", "||", ";;", "|&"].iter().any(|p| self.sees(p));
            self.op(if pair { 2 } else { 1 });
        } else {
            self.word_char(c)?;
        }
        Ok(())
    }

    pub(super) fn word_char(&mut self, c: char) -> Shell<()> {
        if self.ps && !self.in_word && (self.sees("@'") || self.sees("@\"")) {
            return self.here_string();
        }
        match c {
            '\'' => self.single_quote(),
            '"' => {
                self.i += 1;
                self.double_quoted()
            }
            _ if c == self.escape => {
                self.escaped();
                Ok(())
            }
            '`' => self.backtick(),
            '$' => self.dollar(false),
            _ => {
                self.push(c);
                self.i += 1;
                Ok(())
            }
        }
    }

    pub(super) fn is_brace_op(&self, c: char) -> bool {
        if !matches!(c, '{' | '}') {
            return false;
        }
        self.ps || !self.in_word && self.at(1).is_none_or(|n| " \t\r\n;".contains(n))
    }

    pub(super) fn escaped(&mut self) {
        match self.at(1) {
            Some('\r') if self.at(2) == Some('\n') => self.i += 1,
            None | Some('\n') => {}
            Some(c) => self.push(c),
        }
        self.i = (self.i + 2).min(self.s.len());
    }

    pub(super) fn single_quote(&mut self) -> Shell<()> {
        let end = self.find("'", self.i + 1).ok_or(ShellError::Syntax)?;
        let body = self.slice(self.i + 1, end);
        self.add(PartKind::Lit, &body);
        self.i = end + 1;
        if self.ps && self.sees("'") {
            self.push('\'');
        }
        Ok(())
    }

    /// 開始の引用符を読んだ後から、閉じる引用符までを読む。
    pub(super) fn double_quoted(&mut self) -> Shell<()> {
        self.add(PartKind::Lit, "");
        while let Some(c) = self.at(0) {
            if c != '"' {
                self.quoted_char(c)?;
                continue;
            }
            self.i += 1;
            if !(self.ps && self.sees("\"")) {
                return Ok(());
            }
            self.push('"');
            self.i += 1;
        }
        Err(ShellError::Syntax)
    }

    pub(super) fn quoted_char(&mut self, c: char) -> Shell<()> {
        if c == self.escape && (self.ps || self.at(1).is_some_and(|n| "$`\"\\\n".contains(n))) {
            self.escaped();
        } else if c == '$' {
            self.dollar(true)?;
        } else if c == '`' && !self.ps {
            self.backtick()?;
        } else {
            self.push(c);
            self.i += 1;
        }
        Ok(())
    }

    pub(super) fn here_string(&mut self) -> Shell<()> {
        let quote = self.s[self.i + 1];
        let end = self.find(&format!("\n{quote}@"), self.i).ok_or(ShellError::Syntax)?;
        let body = self.slice((self.i + 2).min(end), end);
        self.i = end + 3;
        self.add_body(&body, quote == '"')
    }

    pub(super) fn add_body(&mut self, body: &str, expand: bool) -> Shell<()> {
        if !expand {
            self.add(PartKind::Lit, body);
            return Ok(());
        }
        let mut inner = Self::new(body, if self.ps { Dialect::PowerShell } else { Dialect::Bash })?;
        while let Some(c) = inner.at(0) {
            inner.quoted_char(c)?;
        }
        for part in inner.parts {
            self.add(part.kind, &part.text);
        }
        Ok(())
    }
}
