// src/audit/size.rs
//! 行数の上限。新しいファイルと関数だけを止め、前からあるものは大きく増えたときに人間へ知らせる。
//!
//! 前からあるものまで止めると、小さな修正のたびに、本題と関係のない分割を求めることになる。

use super::python::audit_tree;
use super::types::Finding;
use super::{code_ext, is_python};
use crate::tr;
use std::collections::HashMap;

pub const RULE: &str = "GEN-SIZE-01";
pub const FILE_MARK: &str = "file-size";
const MAX_FILE_LINES: usize = 300;
const MAX_FUNC_LINES: usize = 50;
/// 前からあるものが、これ以上増えたら知らせる。
const FILE_GROWTH: usize = 100;
const FUNC_GROWTH: usize = 30;

/// 編集前からあったファイルと関数の行数。構文を読めず分からなければ None。
pub type Known = Option<HashMap<String, usize>>;

pub fn limit(mark: &str) -> usize {
    if mark == FILE_MARK { MAX_FILE_LINES } else { MAX_FUNC_LINES }
}

pub fn known_sizes(path: &str, before: &str) -> Known {
    if before.trim().is_empty() || !is_python(&code_ext(path, before)) {
        return Some(HashMap::new());
    }
    Some(audit_tree(before, true, false)?.into_iter().filter(|f| f.rule == RULE).map(|f| (f.mark, f.size)).collect())
}

/// 新しく作られたものか。行数以外の指摘は、常に新しいものとして扱う。
pub fn is_new(finding: &Finding, known: &Known) -> bool {
    finding.rule != RULE || known.as_ref().is_some_and(|k| !k.contains_key(&finding.mark))
}

/// 前からあるものが大きく増えていれば、知らせる文を返す。
pub fn grown(path: &str, finding: &Finding, known: &Known) -> Option<String> {
    let before = *known.as_ref()?.get(&finding.mark)?;
    let step = if finding.mark == FILE_MARK { FILE_GROWTH } else { FUNC_GROWTH };
    (finding.size >= before + step).then(|| tr!("{path}:{} 行数が大きく増えた（{before}行 → {}行）", "{path}:{} grew a lot ({before} -> {} lines)", finding.line, finding.size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(mark: &str, size: usize) -> Finding {
        Finding { rule: RULE, mark: mark.into(), size, ..Finding::default() }
    }

    #[test]
    fn only_new_parts_are_blocked() {
        let known = known_sizes("a.py", "def f():\n    return 1\n");
        assert!(!is_new(&found(FILE_MARK, 301), &known) && !is_new(&found("|size:f", 51), &known));
        assert!(is_new(&found("|size:g", 51), &known));
        assert!(is_new(&found(FILE_MARK, 301), &known_sizes("a.py", "")));
        let other = Finding { rule: "PY-EXC-01", ..Finding::default() };
        assert!(is_new(&other, &known) && is_new(&other, &None));
    }

    #[test]
    fn unreadable_before_is_not_blamed() {
        let known = known_sizes("a.py", "def f(:\n");
        assert!(known.is_none() && !is_new(&found(FILE_MARK, 301), &known));
    }

    #[test]
    fn tells_only_about_large_growth() {
        let known = Some(HashMap::from([(FILE_MARK.to_string(), 250), ("|size:f".to_string(), 45)]));
        assert!(grown("a.py", &found(FILE_MARK, 349), &known).is_none() && grown("a.py", &found(FILE_MARK, 350), &known).is_some());
        assert!(grown("a.py", &found("|size:f", 74), &known).is_none() && grown("a.py", &found("|size:f", 75), &known).is_some());
    }
}
