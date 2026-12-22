// src/engine/gate.rs
//! シェルコマンドの総合判定。機密の読み取り、保護対象への書き込み、危険な操作の順に調べる。

use crate::lang::pick;
use crate::tr;
use super::budget;
use super::embed::Found;
use super::expand::expand_user;
use super::fsutil;
use super::protect::protected_shell_decision;
use super::rx::{group, Rx};
use super::labels::*;
use super::tables::*;
use super::text::{folded_code, shows_listed_secrets, visible_text, without_speech};
use super::tokens::{Dialect, ShellError};
use crate::common::{canonicalize_text, is_allowed_env_sample, is_sensitive_path, Decision, GateResult};

/// 1つのコマンドの解析結果。
struct Analysis {
    decision: Found,
    /// 実際に使われる文字列。
    text: String,
    /// 分割をつないだプログラム本文。
    folded: String,
    lists_secrets: bool,
    /// 文章と検索語を除いた、危険な操作の検査用の文字列。
    actions: String,
}

/// 正規化したものと、引用符・エスケープを外したもの。
type Views = [String; 2];
type Checked<T> = Result<T, String>;

/// 修正案がない理由に、一般的な修正案を付ける。
pub fn with_fix(result: GateResult) -> GateResult {
    if result.is_allow() || result.reason.contains('→') {
        return result;
    }
    let fix = pick("理由をユーザーに示し、別の方法を相談する", "Tell the user why and discuss another way");
    GateResult { reason: format!("{} → {fix}", result.reason), ..result }
}

/// 解釈できない入力の拒否。
pub fn unreadable(message: &str) -> GateResult {
    GateResult::deny(tr!("GATE-01 解釈できない入力（{message}） → 制御文字を除き、短く単純な形に分ける", "GATE-01 Cannot interpret the input ({message}) → Remove control characters and split it into short, simple steps"))
}

fn shell_views(raw: &str) -> Checked<Views> {
    let canon = canonicalize_text(raw)?;
    let decoded = ESCAPE_RE.replace(&canon, |caps| {
        let digits = [(1, 16), (2, 8), (3, 16)].iter().find_map(|(n, radix)| group(&canon, caps, *n).and_then(|t| u32::from_str_radix(t, *radix).ok()));
        digits.and_then(char::from_u32).map(String::from).unwrap_or_default()
    });
    let bare = decoded.chars().filter(|c| !matches!(c, '"' | '\'' | '\\' | '`')).collect();
    Ok([canon, bare])
}

fn weak_token_exists(text: &str, pos: usize, cwd: &str) -> bool {
    let start = text[..pos].rfind([' ', '\t', '\n', ';', '&', '|', '<', '>', '(', ')']).map_or(0, |i| i + 1);
    let rest = &text[start..];
    let word = WORD_RE.matched(rest).and_then(|c| group(rest, &c, 0)).unwrap_or("");
    UNSURE_WORD_RE.is_match(word) || fsutil::exists(&fsutil::join(cwd, &expand_user(word)))
}

/// 機密ファイルの名前が含まれていれば、その名前。
fn named_secret(text: &str, cwd: &str) -> Option<String> {
    let strong = STRONG_TOKEN_RE.all(text).iter().filter_map(|c| group(text, c, 1)).find(|n| !(n.to_lowercase().contains(".env") && is_allowed_env_sample(n))).map(String::from);
    strong.or_else(|| {
        let found = WEAK_TOKEN_RE.all(text);
        let hit = found.iter().find(|c| c[1].is_some_and(|(at, _)| weak_token_exists(text, at, cwd)))?;
        group(text, hit, 1).map(String::from)
    })
}

fn secret_reason(views: &Views, cwd: &str, parsed: bool) -> Option<String> {
    for text in views {
        if OBFUSCATION_RE.is_match(text) || !parsed && BACKTICK_RE.is_match(text) {
            return Some(tr!("難読化・動的実行（base64 -d / eval / iex など） → コマンドを平文で直接書く", "Obfuscated or dynamic execution (base64 -d / eval / iex etc.) → Write the command in plain text"));
        }
        if DYNAMIC_READ_RE.is_match(text) {
            return Some(tr!("文字列連結による動的な機密読み取り → パスを組み立てず、そのまま書く", "Building a secret path by joining strings → Write the path as is"));
        }
        if let Some(name) = named_secret(text, cwd) {
            return Some(tr!("機密ファイル（{name}）へのアクセス → 値は読まず、.env.example などの見本を使う", "Access to a secret file ({name}) → Do not read the values; use a sample such as .env.example"));
        }
    }
    DOT_GLOB_RE.all(&views[1]).iter().filter_map(|c| group(&views[1], c, 1)).find_map(|pattern| {
        let hits = fsutil::glob_hidden(&fsutil::join(cwd, &expand_user(pattern)));
        hits.iter().any(|h| is_sensitive_path(h, true).is_some()).then(|| tr!("機密ファイルに一致するワイルドカード指定（{pattern}） → 値は読まず、.env.example などの見本を使う", "Wildcard that matches secret files ({pattern}) → Do not read the values; use a sample such as .env.example"))
    })
}

/// 解析結果。構文を解釈できなければ None。上限を超えた入力は、確認が必要な判定にする。
fn analyze(raw: &str, dialect: Dialect, cwd: &str) -> Checked<Option<Analysis>> {
    match protected_shell_decision(raw, dialect, cwd) {
        Ok((decision, commands)) => Ok(Some(Analysis {
            decision,
            text: visible_text(&commands),
            folded: folded_code(&commands, if dialect == Dialect::PowerShell { raw } else { "" }),
            lists_secrets: shows_listed_secrets(&commands),
            actions: without_speech(raw, &commands),
        })),
        Err(ShellError::Limit(what)) => {
            let found = legacy_decision(&shell_views(raw)?, cwd);
            Ok(Some(Analysis {
                decision: found.or_else(|| Some(GateResult::ask(tr!("SELF-03 {what} → 短いコマンドに分ける", "SELF-03 {what} → Split it into shorter commands")))),
                text: raw.to_string(),
                folded: String::new(),
                lists_secrets: false,
                actions: raw.to_string(),
            }))
        }
        Err(ShellError::Syntax) => Ok(None),
    }
}

fn analyze_all(raw: &str, tool_name: &str, cwd: &str) -> Checked<Vec<Option<Analysis>>> {
    super::track_info::dialects(tool_name).iter().map(|d| analyze(raw, *d, cwd)).collect()
}

/// deny を優先し、なければ最初の ask。
fn protected(raw: &str, looks: &[Option<Analysis>], cwd: &str) -> Checked<Found> {
    let mut found = Vec::new();
    for seen in looks {
        found.extend(match seen {
            Some(seen) => seen.decision.clone(),
            None => legacy_decision(&shell_views(raw)?, cwd),
        });
    }
    let at = found.iter().position(|r| r.decision == Decision::Deny).unwrap_or(0);
    Ok(found.into_iter().nth(at))
}

/// 保護対象の判定だけを行う。
pub fn protected_decision(raw: &str, tool_name: &str, cwd: &str) -> GateResult {
    let found = analyze_all(raw, tool_name, cwd).and_then(|looks| protected(raw, &looks, cwd));
    capped(found.map_or_else(|m| unreadable(&m), |r| r.unwrap_or_else(GateResult::allow)))
}

/// 構文を解釈できないコマンドにだけ使う、名前ベースの厳しい判定。
fn legacy_decision(views: &Views, cwd: &str) -> Found {
    let place = cwd.replace('\\', "/").to_lowercase();
    let in_gate_dir = ["/.claude", "/.git/hooks", "/.githooks"].iter().any(|n| place.contains(n));
    let text = views[1].replace('\\', "/");
    let scan = HARMLESS_REDIRECT_RE.replace(&text, |_| String::new());
    let writes = WRITE_HINT_RE.is_match(&scan);
    let indirect = GATE_NAME_RE.is_match(&text) && HOME_HINT_RE.is_match(&text) && writes;
    if PROTECTED_MENTION_RE.is_match(&text) || in_gate_dir || indirect {
        let marked = SEGMENT_RE.replace(&scan, |_| "\0".into());
        let mut verbs = marked.split('\0').filter_map(|s| s.split_whitespace().next()).peekable();
        let reads = verbs.peek().is_some() && verbs.all(|v| READONLY_VERBS.contains(&v.to_lowercase().as_str()));
        if reads && !writes {
            return None;
        }
        return Some(GateResult::deny(pick("SELF-03 構文を解釈できず、ゲート・設定に触れる可能性があるコマンド → 引用符を閉じ、短いコマンドに分ける", "SELF-03 Cannot parse a command that may touch the gate or its settings → Close the quotes and split it into shorter commands")));
    }
    (RULES_PATH_RE.is_match(&text) && writes).then(|| GateResult::ask(pick("RULE-01 規約ファイル（CLAUDE.md / rules）への書き込み → 変更内容を示して承認を得る", "RULE-01 Writing to a rule file (CLAUDE.md / rules) → Show the change and get approval")))
}

fn deny_reason(view: &str, tool_name: &str, venv_ok: bool) -> Option<&'static Label> {
    let acts = without_passed_env(view);
    if let Some((label, _)) = DENY_PATTERNS.iter().find(|(_, p)| p.is_match(&acts)) {
        return Some(label);
    }
    let is_bash = tool_name == "Bash";
    if (!is_bash || POWERSHELL_NAME_RE.is_match(view)) && PS_RECURSE_RE.is_match(view) {
        return Some(&DEL_FORCED);
    }
    if is_bash && !view.contains("<<") && BASH_NUL_RE.is_match(view) {
        return Some(&BASH_NUL);
    }
    (!venv_ok && PIP_INSTALL_RE.is_match(view)).then_some(&PKG_NO_VENV)
}

/// 確認が必要な理由をすべて集め、自動承認できない理由を先に示す（通信の陰に削除を隠さない）。
fn ask_reason(views: &[String]) -> Option<&'static Label> {
    let mut found: Vec<&'static Label> = Vec::new();
    for view in views {
        if PIP_INSTALL_RE.is_match(view) {
            found.push(&PKG_VENV);
        }
        let view = &ABOUT_RE.replace(view, |_| "true".into());
        let cleaned = COMMIT_MSG_RE.replace(view, |c| format!("{}''", group(view, c, 1).unwrap_or("")));
        found.extend(ASK_PATTERNS.iter().filter(|(_, p): &&(&Label, Rx)| p.is_match(&cleaned)).map(|(label, _)| *label));
    }
    let manual = |label: &&&Label| !label.auto;
    found.iter().find(manual).or_else(|| found.first()).copied()
}

/// 機密の読み取りと難読化。解析できたコマンドは、実際に使われる文字列だけを調べる。
fn secret_decision(raw: &str, looks: &[Option<Analysis>], cwd: &str) -> Checked<Found> {
    let mut asked: Found = None;
    for seen in looks {
        let views = shell_views(seen.as_ref().map_or(raw, |s| &s.text))?;
        let mut reason = secret_reason(&views, cwd, seen.is_some());
        if let Some(seen) = seen.as_ref().filter(|_| reason.is_none()) {
            reason = named_secret(&canonicalize_text(&seen.folded)?, cwd).map(|name| tr!("機密ファイル（{name}）へのアクセス → 値は読まず、.env.example などの見本を使う", "Access to a secret file ({name}) → Do not read the values; use a sample such as .env.example"));
        }
        if let Some(reason) = reason {
            return Ok(Some(GateResult::deny(format!("SEC-01 {reason}"))));
        }
        if seen.as_ref().is_some_and(|s| s.lists_secrets) {
            asked = Some(GateResult::ask(pick("SEC-02 一覧したファイルをまとめて表示すると、機密ファイルの中身も出る → 表示するファイル名を指定する", "SEC-02 Printing every listed file would also print secret files → Name the files to print")));
        }
    }
    Ok(asked)
}

/// すべての deny を ask より先に調べる（ask の陰に deny を隠さない）。
fn checked_command(raw: &str, tool_name: &str, cwd: &str) -> Checked<GateResult> {
    let looks = analyze_all(raw, tool_name, cwd)?;
    // 文法ごとに、検索語や説明文を除いた内容を調べる。解釈できない文法があれば、元の文字列も調べる
    let mut texts: Vec<&str> = looks.iter().map(|s| s.as_ref().map_or(raw, |s| s.actions.as_str())).collect();
    texts.dedup();
    let views = texts.into_iter().map(shell_views).collect::<Checked<Vec<Views>>>()?.concat();
    let is_deny = |r: &GateResult| r.decision == Decision::Deny;
    let secret = secret_decision(raw, &looks, cwd)?;
    if let Some(found) = secret.clone().filter(is_deny) {
        return Ok(found);
    }
    let prot = protected(raw, &looks, cwd)?;
    if let Some(found) = prot.clone().filter(is_deny) {
        return Ok(found);
    }
    let venv_ok = views.iter().any(|v| VENV_PIP_RE.is_match(v));
    if let Some(reason) = views.iter().find_map(|v| deny_reason(v, tool_name, venv_ok)) {
        return Ok(reason.deny());
    }
    if let Some(found) = prot.or(secret) {
        return Ok(found);
    }
    Ok(ask_reason(&views).map_or_else(GateResult::allow, |label| label.ask("")))
}

/// 途中で時間を使い切った判定は、許可にも確認にもしない。
fn capped(found: GateResult) -> GateResult {
    if budget::exceeded() { unreadable(pick("判定の制限時間を超えました", "the time limit was exceeded")) } else { found }
}

/// シェルコマンドを判定する。
pub fn check_shell_command(raw: &str, tool_name: &str, cwd: &str) -> GateResult {
    capped(checked_command(raw, tool_name, cwd).unwrap_or_else(|m| unreadable(&m)))
}
