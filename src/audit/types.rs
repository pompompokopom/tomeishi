// src/audit/types.rs
//! コード監査の規則表と、指摘の型。修正案は規則ごとに1行で持つ。

use crate::lang::pick;
use crate::tr;
use crate::common::Decision;
use std::collections::HashMap;

/// exemptable は、人間の承認で免除できるか。
pub struct Rule {
    pub id: &'static str,
    pub decision: Decision,
    pub exemptable: bool,
    title: [&'static str; 2],
    fix: [&'static str; 2],
}

const fn deny(id: &'static str, exemptable: bool, title: &'static str, title_en: &'static str, fix: &'static str, fix_en: &'static str) -> Rule {
    Rule { id, decision: Decision::Deny, exemptable, title: [title, title_en], fix: [fix, fix_en] }
}

const fn ask(id: &'static str, exemptable: bool, title: &'static str, title_en: &'static str, fix: &'static str, fix_en: &'static str) -> Rule {
    Rule { id, decision: Decision::Ask, exemptable, title: [title, title_en], fix: [fix, fix_en] }
}

const RULES: &[Rule] = &[
    deny("PY-SYNTAX-01", false, "Python の構文エラー", "Python syntax error", "構文を直してから書き込む", "Fix the syntax before writing"),
    deny("PY-EXEC-01", false, "危険な API", "Dangerous API", "subprocess.run([\"cmd\", \"引数\"], check=True, timeout=30) や json / ast.literal_eval を使う", "Use subprocess.run([\"cmd\", \"arg\"], check=True, timeout=30), json or ast.literal_eval"),
    ask("PY-RISK-01", true, "実行や復元につながる API", "API that can run or restore code", "渡す値を固定の候補に限るか、json など実行を伴わない形式を使う", "Allow only fixed values, or use a format that does not run code, such as json"),
    deny("PY-DYN-01", false, "危険な API の動的な呼び出し", "Dynamic call to a dangerous API", "動的に組み立てず、安全な API を直接呼ぶ", "Call a safe API directly"),
    ask("PY-DYN-02", false, "呼び出し先を確定できない動的アクセス", "Dynamic access with an unknown target", "許可する名前の辞書を作り、そこから選ぶ", "Choose from a dictionary of allowed names"),
    deny("PY-EXC-01", true, "例外の握りつぶし", "Swallowed exception", "例外型を絞り、logging で記録するか raise で再送出する", "Narrow the exception type, then log it or re-raise"),
    deny("PY-STUB-01", true, "空の関数", "Empty function", "処理を実装する。抽象メソッドなら @abstractmethod を付ける", "Implement it. For an abstract method, add @abstractmethod"),
    deny("WEB-XSS-01", true, "HTML の直接挿入", "Raw HTML insertion", "textContent か createElement を使う", "Use textContent or createElement"),
    deny("WEB-EXEC-01", true, "文字列をコードとして実行", "Running a string as code", "関数を直接渡すか、JSON.parse / execFile（引数の配列）を使う", "Pass a function, or use JSON.parse / execFile with an argument array"),
    deny("WEB-CDN-01", false, "外部 CDN の読み込み", "Loading from an external CDN", "ファイルを vendor/ に保存し、相対パスで読み込む", "Save the file in vendor/ and load it with a relative path"),
    deny("WEB-EXC-01", true, "空の catch", "empty catch", "console.warn などで記録するか、throw で再送出する", "Log it (console.warn etc.) or re-throw"),
    deny("GEN-STUB-01", true, "未実装マーカー", "Unfinished-work marker", "実装を終えてから書き込む", "Finish the implementation before writing"),
    deny("GEN-SIZE-01", true, "行数の上限超過", "Too many lines", "責務ごとにファイルか関数を分ける", "Split the file or function by responsibility"),
    deny("TEST-SKIP-01", true, "テストのスキップ・限定実行", "Skipped or focused test", "スキップを外し、失敗の原因を直す", "Remove the skip and fix the cause of the failure"),
    deny("NET-URL-01", true, "外部 URL の追加", "Added external URL", "ローカルのファイルか localhost を使う", "Use a local file or localhost"),
    deny("SEC-KEY-01", false, "秘密鍵・トークンの直書き", "Hard-coded key or token", "環境変数から読み、値は書かない", "Read it from an environment variable; do not write the value"),
];
const UNKNOWN: Rule = deny("GATE-02", false, "規則表にない指摘", "Finding with no matching rule", "ユーザーに相談する", "Ask the user");

/// 規則。表にない名前は、免除できない拒否として扱う。
pub fn rule(id: &str) -> &'static Rule {
    RULES.iter().find(|r| r.id == id).unwrap_or(&UNKNOWN)
}

/// 1件の指摘。
///
/// mark は行番号に依存しない照合用の文字列、size は行数系の比較に使う。
/// context は免除の対象範囲（try 文全体、スキップする関数の名前など）で、変わると承認が失効する。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Finding {
    pub rule: &'static str,
    pub detail: String,
    pub line: usize,
    pub end_line: usize,
    pub mark: String,
    pub size: usize,
    pub context: String,
}

impl Finding {
    /// 修正案付きの1行にする。
    pub fn describe(&self, path: &str) -> String {
        let rule = rule(self.rule);
        tr!("{} {path}:{} {}（{}） → {}", "{} {path}:{} {} ({}) → {}", self.rule, self.line, pick(rule.title[0], rule.title[1]), self.detail, pick(rule.fix[0], rule.fix[1]))
    }
}

/// 空白の違いを無視して比べるため、連続する空白を1つにする。
pub fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Python の str.splitlines と同じ行の分け方。
pub fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(at) = rest.find(['\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}']) else {
            lines.push(rest);
            break;
        };
        lines.push(&rest[..at]);
        let size = if rest[at..].starts_with("\r\n") { 2 } else { rest[at..].chars().next().map_or(1, char::len_utf8) };
        rest = &rest[at + size..];
    }
    lines
}

/// 共通の字下げを取り除く（Python の textwrap.dedent と同じ）。
pub fn dedent(text: &str) -> String {
    let indent = |line: &str| line.chars().take_while(|c| matches!(c, ' ' | '\t')).collect::<String>();
    let filled = |line: &&str| !line.trim_matches([' ', '\t']).is_empty();
    let common = text.split('\n').filter(filled).map(indent).reduce(|a, b| a.chars().zip(b.chars()).take_while(|(x, y)| x == y).map(|(x, _)| x).collect()).unwrap_or_default();
    text.split('\n').map(|l| if filled(&l) { &l[common.len()..] } else { "" }).collect::<Vec<_>>().join("\n")
}

/// 編集前にない指摘だけを返す。同じ指摘が増えた場合は、増えた数だけ返す（多重集合の差）。
pub fn new_findings(before: &[Finding], after: &[Finding]) -> Vec<Finding> {
    let mut remaining: HashMap<(&str, &str), (usize, usize)> = HashMap::new();
    for f in before {
        let entry = remaining.entry((f.rule, &f.mark)).or_default();
        *entry = (entry.0 + 1, f.size);
    }
    let mut added = Vec::new();
    for f in after {
        match remaining.get_mut(&(f.rule, f.mark.as_str())) {
            Some((count, size)) if *count > 0 => {
                *count -= 1;
                if f.size > *size {
                    added.push(f.clone());
                }
            }
            _ => added.push(f.clone()),
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(mark: &str, size: usize) -> Finding {
        Finding { rule: "GEN-SIZE-01", mark: mark.into(), size, ..Finding::default() }
    }

    #[test]
    fn only_added_findings_remain() {
        let before = [finding("a", 0), finding("big", 400)];
        assert!(new_findings(&before, &before).is_empty());
        assert_eq!(new_findings(&before, &[finding("a", 0), finding("a", 0)]).len(), 1);
        assert_eq!(new_findings(&before, &[finding("big", 401)]).len(), 1);
    }

    #[test]
    fn lines_like_python() {
        assert_eq!(split_lines("a\r\nb\u{2028}c\n"), ["a", "b", "c"]);
        assert!(split_lines("").is_empty());
    }
}
