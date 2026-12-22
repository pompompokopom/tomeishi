// src/engine/py_text.rs
//! Python の文字列のエスケープと、f 文字列の分解。

use super::tokens::WILD;

/// エスケープを文字に戻す。桁の足りない \x・\u・\U は Python でも構文エラー。表せない文字は WILD にする。
pub(super) fn unescape(body: &[char]) -> Option<String> {
    let mut out = String::new();
    let mut i = 0;
    while i < body.len() {
        let c = body[i];
        i += 1;
        if c != '\\' || i >= body.len() {
            out.push(c);
            continue;
        }
        let e = body[i];
        i += 1;
        let digits = match e {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => 0,
        };
        if digits > 0 {
            let hex: String = body.get(i..i + digits)?.iter().collect();
            i += digits;
            let code = u32::from_str_radix(&hex, 16).ok().filter(|c| *c <= 0x10_ffff)?;
            out.push(char::from_u32(code).unwrap_or(WILD));
        } else if e.is_digit(8) {
            let octal: String = body[i - 1..].iter().take(3).take_while(|c| c.is_digit(8)).collect();
            i += octal.len() - 1;
            out.extend(u32::from_str_radix(&octal, 8).ok().and_then(char::from_u32));
        } else if e == 'N' {
            if body.get(i) != Some(&'{') {
                return None;
            }
            i += body[i..].iter().position(|c| *c == '}')? + 1;
            out.push(WILD);
        } else {
            simple_escape(e, &mut out);
        }
    }
    Some(out)
}

fn simple_escape(e: char, out: &mut String) {
    match e {
        '\n' => {}
        'n' => out.push('\n'),
        't' => out.push('\t'),
        'r' => out.push('\r'),
        'a' => out.push('\u{7}'),
        'b' => out.push('\u{8}'),
        'f' => out.push('\u{c}'),
        'v' => out.push('\u{b}'),
        '\\' | '\'' | '"' => out.push(e),
        other => out.extend(['\\', other]),
    }
}

/// { の次から読み、中の式を parts に加えて、} の次の位置を返す。
pub(super) fn read_field(s: &[char], start: usize, parts: &mut Vec<(bool, String)>, nest: usize) -> Option<usize> {
    let end = expression_end(s, start)?;
    let code: String = s[start..end].iter().collect();
    let code = code.trim();
    // {x=} の = は、値と一緒に式も表示する指定
    let shown = code.strip_suffix('=').filter(|c| !c.ends_with(['=', '!', '<', '>'])).unwrap_or(code).trim();
    if shown.is_empty() || nest > 4 {
        return None;
    }
    parts.push((true, shown.to_string()));
    let mut i = end;
    if s.get(i) == Some(&'!') {
        i += s[i..].iter().position(|c| matches!(c, ':' | '}'))?;
    }
    if s.get(i) == Some(&':') {
        i += 1;
        while *s.get(i)? != '}' {
            i = if s[i] == '{' { read_field(s, i + 1, parts, nest + 1)? } else { i + 1 };
        }
    }
    Some(i + 1)
}

/// 式が終わる位置（!r、:書式、} の前）。
fn expression_end(s: &[char], start: usize) -> Option<usize> {
    let (mut depth, mut i) = (0_usize, start);
    loop {
        match *s.get(i)? {
            '\'' | '"' => {
                i = string_end(s, i)?;
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            '}' | ':' if depth == 0 => return Some(i),
            '!' if depth == 0 && s.get(i + 1) != Some(&'=') => return Some(i),
            ')' | ']' | '}' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        i += 1;
    }
}

/// 引用符で始まる文字列の、次の位置。
fn string_end(s: &[char], start: usize) -> Option<usize> {
    let quote = s[start];
    let triple = s.get(start + 1) == Some(&quote) && s.get(start + 2) == Some(&quote);
    let size = if triple { 3 } else { 1 };
    let mut i = start + size;
    loop {
        let c = *s.get(i)?;
        if c == '\\' {
            i += 2;
        } else if c == quote && (!triple || s.get(i + 1) == Some(&quote) && s.get(i + 2) == Some(&quote)) {
            return Some(i + size);
        } else {
            i += 1;
        }
    }
}
