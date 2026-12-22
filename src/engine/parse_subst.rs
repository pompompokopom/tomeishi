// src/engine/parse_subst.rs
//! 字句解析のうち、置換・変数・リダイレクト・ヒアドキュメントの読み取り。

use super::parse::*;
use super::tokens::*;

impl Lexer {
    pub(super) fn backtick(&mut self) -> Shell<()> {
        let end = self.find("`", self.i + 1).ok_or(ShellError::Syntax)?;
        let body = self.slice(self.i + 1, end);
        self.add(PartKind::Sub, &body);
        self.i = end + 1;
        Ok(())
    }

    /// $'...' の終わりの引用符の位置。
    pub(super) fn ansi_end(&self) -> Option<usize> {
        let mut at = self.i + 2;
        while let Some(c) = self.s.get(at) {
            match c {
                '\'' => return Some(at),
                '\\' => at += 2,
                _ => at += 1,
            }
        }
        None
    }

    pub(super) fn dollar(&mut self, quoted: bool) -> Shell<()> {
        let next = self.at(1);
        let ansi = if next == Some('\'') && !self.ps && !quoted { self.ansi_end() } else { None };
        if next == Some('(') {
            let end = self.match_close(self.i + 1, '(', ')')?;
            let body = self.slice(self.i + 2, end);
            self.add(PartKind::Sub, &body);
            self.i = end + 1;
        } else if next == Some('{') {
            self.braced_var()?;
        } else if let Some(end) = ansi {
            let body = decode_ansi(&self.slice(self.i + 2, end));
            self.add(PartKind::Lit, &body);
            self.i = end + 1;
        } else if let Some(end) = variable_end(&self.s, self.i + 1) {
            let whole = self.slice(self.i + 1, end);
            let name = if self.ps { whole.as_str() } else { whole.split(':').next().unwrap_or("") };
            self.add(PartKind::Var, name);
            self.i += 1 + name.chars().count();
        } else if let Some(c) = next.filter(|c| "@*#?$!-0123456789".contains(*c)) {
            self.add(PartKind::Unknown, c.encode_utf8(&mut [0; 4]));
            self.i += 2;
        } else {
            self.push('$');
            self.i += 1;
        }
        Ok(())
    }

    pub(super) fn braced_var(&mut self) -> Shell<()> {
        let start = self.i + 2;
        let end = self.match_close(self.i + 1, '{', '}')?;
        let inner = self.slice(start, end);
        self.i = end + 1;
        if variable_end(&self.s[..end], start) == Some(end) {
            self.add(PartKind::Var, &inner);
            return Ok(());
        }
        self.add(PartKind::Unknown, &inner);
        if inner.contains("$(") || inner.contains('`') {
            self.add_body(&inner, true)?;
        }
        Ok(())
    }

    pub(super) fn match_close(&self, start: usize, opener: char, closer: char) -> Shell<usize> {
        let (mut depth, mut at, mut quote) = (0i32, start, None);
        while let Some(&c) = self.s.get(at) {
            if c == self.escape && quote != Some('\'') {
                at += 1;
            } else if quote.is_some() {
                quote = quote.filter(|q| *q != c);
            } else if matches!(c, '\'' | '"') {
                quote = Some(c);
            } else if c == opener {
                depth += 1;
            } else if c == closer {
                depth -= 1;
                if depth == 0 {
                    return Ok(at);
                }
            }
            at += 1;
        }
        Err(ShellError::Syntax)
    }

    /// リダイレクト。直前の数字だけの語（2> の 2 など）はファイル番号として捨てる。
    pub(super) fn redirect(&mut self) -> Shell<()> {
        let is_fd = |t: &str| t == "*" || !t.is_empty() && t.chars().all(char::is_numeric);
        if self.in_word && self.parts.len() == 1 && is_fd(&self.parts[0].text) {
            self.parts.clear();
            self.in_word = false;
        }
        if self.sees("<(") || self.sees(">(") {
            let end = self.match_close(self.i + 1, '(', ')')?;
            let body = self.slice(self.i + 2, end);
            self.add(PartKind::Sub, &body);
            self.i = end + 1;
            return Ok(());
        }
        self.flush();
        if self.sees("<<") && !self.sees("<<<") && !self.ps {
            return self.start_heredoc();
        }
        if matches!(self.at(0), Some('<' | '>')) && self.at(1) == Some('&') {
            let digits = self.s[self.i + 2..].iter().take_while(|c| c.is_numeric()).count();
            if digits > 0 || self.at(2) == Some('-') {
                self.i += 2 + digits.max(1);
                return Ok(());
            }
        }
        let op = ["<<<", "&>>", "&>", ">>", ">|", ">&", "<>", "<&", "<", ">"].into_iter().find(|o| self.sees(o)).unwrap_or(">");
        self.i += op.len();
        let kind = if op == "<<<" { op } else if matches!(op, "<" | "<&") { "<" } else { ">" };
        self.tokens.push(Token::new(TokenKind::Redir, kind, Vec::new()));
        Ok(())
    }

    pub(super) fn start_heredoc(&mut self) -> Shell<()> {
        let tabs = self.sees("<<-");
        let mut at = self.i + if tabs { 3 } else { 2 };
        let char_at = |at: usize| self.s.get(at).copied();
        while matches!(char_at(at), Some(' ' | '\t')) {
            at += 1;
        }
        let quote = char_at(at).filter(|c| matches!(c, '\'' | '"'));
        at += usize::from(quote.is_some());
        let escaped = char_at(at) == Some('\\');
        at += usize::from(escaped);
        let start = at;
        while char_at(at).is_some_and(|c| is_word(c) || c == '.' || c == '-') {
            at += 1;
        }
        let closed = quote.is_none() || char_at(at) == quote;
        let end = at + usize::from(quote.is_some());
        let bounded = char_at(end).is_none_or(|c| c.is_whitespace() || ";&|<>()".contains(c));
        if at == start || !closed || !bounded {
            return Err(ShellError::Syntax);
        }
        let delimiter = self.slice(start, at);
        self.heredocs.push(Heredoc { index: self.tokens.len(), delimiter, literal: quote.is_some() || escaped, tabs });
        self.tokens.push(Token::new(TokenKind::Heredoc, "", Vec::new()));
        self.i = end;
        Ok(())
    }

    /// 終端の行の (始まり, 終わり)。
    pub(super) fn heredoc_end(&self, doc: &Heredoc) -> Option<(usize, usize)> {
        let mut start = self.i;
        while start <= self.s.len() {
            let end = self.find("\n", start).unwrap_or(self.s.len());
            let line = self.slice(start, end);
            let bare = if doc.tabs { line.trim_start_matches('\t') } else { &line };
            if bare.strip_suffix('\r').unwrap_or(bare) == doc.delimiter {
                return Some((start, end));
            }
            start = end + 1;
        }
        None
    }

    pub(super) fn read_heredocs(&mut self) -> Shell<()> {
        for doc in std::mem::take(&mut self.heredocs) {
            let (start, end) = self.heredoc_end(&doc).ok_or(ShellError::Syntax)?;
            let body = self.slice(self.i, start);
            self.i = (end + 1).min(self.s.len());
            self.add_body(&body, !doc.literal)?;
            self.tokens[doc.index] = Token::new(TokenKind::Heredoc, body, std::mem::take(&mut self.parts));
            self.in_word = false;
        }
        Ok(())
    }
}
