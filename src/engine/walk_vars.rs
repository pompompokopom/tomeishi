// src/engine/walk_vars.rs
//! 予約語・ループ変数・代入の取り込み。

use super::scope::*;
use super::tokens::*;
use super::walk::*;
use std::rc::Rc;

impl Walker {
    pub(super) fn strip_keywords(&mut self, words: Vec<Token>) -> Vec<Token> {
        let mut start = 0;
        while let Some(word) = words.get(start) {
            match word.text.as_str() {
                "if" | "while" | "until" | "case" | "select" => self.compound += 1,
                "fi" | "done" | "esac" => self.compound = self.compound.saturating_sub(1),
                "then" | "do" | "else" | "elif" | "!" | "function" => {}
                _ => break,
            }
            start += 1;
        }
        words[start..].to_vec()
    }

    /// for X in a b c / foreach ($x in ...) のループ変数を登録する。
    pub(super) fn loop_variable(&mut self, words: &[Token]) -> bool {
        let is_for = words.first().is_some_and(|w| w.text == "for") && self.scope.dialect == Dialect::Bash;
        let is_foreach = self.scope.dialect == Dialect::PowerShell && words.len() > 1 && words[0].text.starts_with('$') && words[1].text.eq_ignore_ascii_case("in");
        if !is_for && !is_foreach {
            return false;
        }
        self.compound += usize::from(is_for);
        let words = &words[usize::from(is_for)..];
        let Some(first) = words.first() else { return true };
        let shapes: Vec<String> = words.iter().skip(2).flat_map(|t| self.scope.arg(t).shapes()).collect();
        self.scope.assign(first.text.trim_start_matches('$'), if shapes.is_empty() { unknown() } else { shapes }, false);
        true
    }

    /// 先頭の代入を取り込み、残りの語を返す。
    pub(super) fn assignments(&mut self, words: Vec<Token>, op: &str, certain: bool) -> Vec<Token> {
        if self.scope.dialect == Dialect::PowerShell {
            return self.ps_assignment(words, op, certain);
        }
        if words.first().is_some_and(|w| matches!(w.text.as_str(), "export" | "declare" | "local" | "readonly" | "typeset")) {
            for token in &words[1..] {
                self.bash_assign(token, op, certain);
            }
            return Vec::new();
        }
        let mut start = 0;
        while start < words.len() && self.bash_assign(&words[start], op, certain && words.len() - start == 1) {
            start += 1;
            // P=~/.claude/... cmd のように、コマンドへ渡る値
            if start < words.len() && GATE_WORD_RE.is_match(&words[start - 1].text) {
                let value = self.scope.arg(&words[start - 1]);
                self.commands.push(Rc::new(self.here(INJECTED, vec![Arg::known(PASSED), value])));
            }
        }
        words[start..].to_vec()
    }

    pub(super) fn bash_assign(&mut self, token: &Token, op: &str, certain: bool) -> bool {
        let Some(head) = token.parts.first().filter(|p| p.kind == PartKind::Lit) else { return false };
        let Some(caps) = ASSIGN_RE.matched(&head.text) else { return false };
        let span = |n: usize| caps[n].unwrap_or((0, 0));
        let (name, end) = (&head.text[..span(1).1], span(0).1);
        let mut parts = token.parts.clone();
        parts[0].text = head.text[end..].to_string();
        let mut raw = self.scope.raw(&parts);
        if span(2).1 > span(2).0 {
            raw = self.scope.lookup(name).iter().flat_map(|old| raw.iter().map(move |new| format!("{old}{new}"))).collect();
        }
        self.scope.assign(name, if op == "(" { unknown() } else { raw.clone() }, certain);
        // コマンドとして実行される環境変数に備え、後で調べる
        if name.starts_with("GIT_CONFIG") || token.text.contains(char::is_whitespace) {
            let value = Arg::new(&token.text[end..], raw);
            self.commands.push(Rc::new(self.here(INJECTED, vec![Arg::known(name), value])));
        }
        self.last_certain = certain;
        true
    }

    pub(super) fn ps_assignment(&mut self, words: Vec<Token>, op: &str, certain: bool) -> Vec<Token> {
        let Some(head) = words.first().and_then(|w| w.parts.first()).filter(|p| p.kind == PartKind::Var) else { return words };
        let tail = &words[0].parts[1..];
        let appended = words.get(1).is_some_and(|w| w.text == "+=");
        let attached = tail.first().filter(|p| p.kind == PartKind::Lit).and_then(|p| p.text.strip_prefix('='));
        let values: Vec<Token> = if let Some(rest) = attached {
            let mut parts = tail.to_vec();
            parts[0].text = rest.to_string();
            [Token::new(TokenKind::Word, words[0].text.clone(), parts)].into_iter().chain(words[1..].iter().cloned()).collect()
        } else if tail.is_empty() && (appended || words.get(1).is_some_and(|w| w.text == "=")) {
            words[2..].to_vec()
        } else {
            return words;
        };
        let single = values.len() == 1 && !matches!(op, "(" | "|" | "{") && !appended;
        let raw = if single { self.scope.raw(&values[0].parts) } else { unknown() };
        self.scope.assign(&head.text, raw, certain);
        if single { Vec::new() } else { values }
    }
}
