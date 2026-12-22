// src/lang.rs
//! 表示する言語。判定には使わない。
//!
//! 文言は、日本語と英語を必ず隣り合わせに書く（tr! と pick）。片方だけの文言は、下のテストが見つける。

use std::env;
use std::sync::OnceLock;

const NAME: &str = "TOMEISHI_LANG";

/// 英語で表示するか。未設定と不正な値は日本語。
pub fn english() -> bool {
    static CHOSEN: OnceLock<bool> = OnceLock::new();
    *CHOSEN.get_or_init(|| env::var(NAME).is_ok_and(|v| v.trim().eq_ignore_ascii_case("en")))
}

pub fn pick(ja: &'static str, en: &'static str) -> &'static str {
    if english() { en } else { ja }
}

/// 値を埋め込む文言。使い方は format! と同じで、書式を日本語、英語の順に2つ渡す。
#[macro_export]
macro_rules! tr {
    ($ja:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::lang::english() { format!($en $(, $arg)*) } else { format!($ja $(, $arg)*) }
    };
}

#[cfg(test)]
mod tests {
    use regex::Regex;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;
    use walkdir::WalkDir;

    /// コメントとテストを除いたコード。
    fn code_of(path: &Path) -> String {
        let text = fs::read_to_string(path).expect("ソース");
        let body = text.split("#[cfg(test)]").next().unwrap_or("").to_string();
        body.lines().filter(|l| !l.trim_start().starts_with("//")).map(|l| l.split(" // ").next().unwrap_or(l)).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn every_message_has_both_languages() {
        let japanese = Regex::new(r"[ぁ-んァ-ヶ一-龠、。「」【】（）]").expect("式");
        let literal = Regex::new(r#""((?:[^"\\]|\\.)*)""#).expect("式");
        let gap = Regex::new(r"^\s*,\s*$").expect("式");
        let mut wrong = Vec::new();
        for entry in WalkDir::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).into_iter().flatten() {
            if entry.path().extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let code = code_of(entry.path());
            let found: Vec<_> = literal.find_iter(&code).collect();
            for (at, one) in found.iter().enumerate().filter(|(_, m)| japanese.is_match(m.as_str())) {
                let paired = found.get(at + 1).is_some_and(|next| !japanese.is_match(next.as_str()) && gap.is_match(&code[one.end()..next.start()]));
                if !paired {
                    wrong.push(format!("{}: {}", entry.path().display(), one.as_str()));
                }
            }
        }
        assert!(wrong.is_empty(), "英語の組がない文言:\n{}", wrong.join("\n"));
    }

    /// 番号の過不足に加え、規則表にあるものは文言と、止めるか確認するかも照らし合わせる。
    #[test]
    fn readme_lists_every_rule() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sources = WalkDir::new(root.join("src")).into_iter().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "rs"));
        let code = sources.map(|e| code_of(e.path())).collect::<Vec<_>>().join("\n");
        let id = Regex::new(r"\b[A-Z]+(?:-[A-Z]+)*-\d\d\b").expect("式");
        let titled = Regex::new(r#"\b(\w+)\("([A-Z]+(?:-[A-Z]+)*-\d\d)", (?:(?:true|false), )?\[?"([^"]*)", "([^"]*)""#).expect("式");
        let used: BTreeSet<&str> = id.find_iter(&code).map(|m| m.as_str()).collect();
        for (name, column, words) in [("README.ja.md", 3, ["止める", "確認"]), ("README.md", 4, ["Block", "Ask"])] {
            let text = fs::read_to_string(root.join(name)).expect("README");
            let rows: BTreeMap<&str, Vec<&str>> = text.lines().filter_map(|l| Some((l.strip_prefix("| `")?.split('`').next()?, l.trim_matches('|').split('|').map(str::trim).collect()))).filter(|(k, _)| id.is_match(k)).collect();
            assert_eq!(rows.keys().copied().collect::<BTreeSet<_>>(), used, "{name} の一覧とコードの番号が違う");
            for rule in titled.captures_iter(&code) {
                let row = &rows[&rule[2]];
                assert_eq!(row[2], &rule[column], "{name} {}", &rule[2]);
                let action = match &rule[1] {
                    "deny" => words[0],
                    "ask" => words[1],
                    _ => row[1],
                };
                assert_eq!(row[1], action, "{name} {}", &rule[2]);
            }
        }
        assert!(titled.captures_iter(&code).count() > 30, "規則表を読めていない");
    }
}
