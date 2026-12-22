// src/track/diff.rs
//! 改名の判定に使う、行単位の一致量。Python の difflib.SequenceMatcher（autojunk なし）と同じ数え方。

use crate::audit::types::split_lines;
use crate::engine::budget;
use std::collections::HashMap;

/// 調べる範囲 (前の始まり, 前の終わり, 後の始まり, 後の終わり)。
type Range = (usize, usize, usize, usize);

/// before の行のうち、順序を保って after にも残っている割合。時間内に数えきれなければ None。
pub fn kept_ratio(before: &str, after: &str) -> Option<f64> {
    let (a, b) = (split_lines(before), split_lines(after));
    let total = a.len() + b.len();
    if a.is_empty() || b.is_empty() || 2.0 * a.len().min(b.len()) as f64 / total as f64 <= 0.1 {
        return Some(0.0);
    }
    let mut places: HashMap<&str, Vec<usize>> = HashMap::new();
    for (at, line) in b.iter().enumerate() {
        places.entry(line).or_default().push(at);
    }
    let mut kept = 0;
    let mut queue = vec![(0, a.len(), 0, b.len())];
    while let Some(range) = queue.pop() {
        let (i, j, size) = longest(&a, &places, range);
        if size > 0 {
            kept += size;
            queue.push((range.0, i, range.2, j));
            queue.push((i + size, range.1, j + size, range.3));
        }
    }
    (!budget::exceeded()).then(|| kept as f64 / a.len() as f64)
}

/// 範囲の中で、最も長く続けて一致する部分。
fn longest(a: &[&str], places: &HashMap<&str, Vec<usize>>, range: Range) -> (usize, usize, usize) {
    let mut best = (range.0, range.2, 0);
    let mut lengths: HashMap<usize, usize> = HashMap::new();
    for (i, line) in a.iter().enumerate().take(range.1).skip(range.0) {
        let mut next = HashMap::new();
        for &j in places.get(line).into_iter().flatten().filter(|j| (range.2..range.3).contains(*j)) {
            if budget::spent() {
                return best;
            }
            let size = j.checked_sub(1).and_then(|p| lengths.get(&p)).copied().unwrap_or(0) + 1;
            next.insert(j, size);
            if size > best.2 {
                best = (i + 1 - size, j + 1 - size, size);
            }
        }
        lengths = next;
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_what_survives() {
        let near = |before: &str, after: &str, want: f64| kept_ratio(before, after).is_some_and(|got| (got - want).abs() < 1e-9);
        assert!(near("a\nb\nc\nd\n", "a\nb\nx\nc\nd\n", 1.0) && near("a\nb\nc\nd\n", "a\nb\n", 0.5) && near("", "a\n", 0.0));
    }
}
