// src/engine/rx_back.rs
//! 先読み・後読み・後方参照を扱う、小さな後戻り式の照合器。手数の上限を超えたら打ち切りの印を残し、判定全体を拒否にする。

use super::budget;
use super::rx::Caps;
use super::rx_parse::*;
use regex::Regex;

pub struct Back {
    root: Node,
    groups: usize,
    fold: bool,
}

pub(super) struct Run<'a> {
    pub(super) text: &'a [char],
    pub(super) fold: bool,
}

pub(super) type Marks = Vec<Option<(usize, usize)>>;
pub(super) type Next<'n> = &'n mut dyn FnMut(usize, &mut Marks) -> bool;

impl Run<'_> {
    /// 1文字だけを読む節なら、その文字に一致するか。
    pub(super) fn single(&self, node: &Node, at: usize) -> Option<bool> {
        let found = self.text.get(at).copied();
        Some(match node {
            Node::Char(want) => found.is_some_and(|c| c == *want || self.fold && low(c) == low(*want)),
            Node::Any(all) => found.is_some_and(|c| *all || c != '\n'),
            Node::Set(items, negative) => found.is_some_and(|c| self.in_set(items, c) != *negative),
            _ => return None,
        })
    }

    pub(super) fn in_set(&self, items: &[Item], c: char) -> bool {
        let (small, big) = (low(c), c.to_ascii_uppercase());
        items.iter().any(|item| match item {
            Item::Range(a, b) => (*a..=*b).contains(&c) || self.fold && ((*a..=*b).contains(&small) || (*a..=*b).contains(&big)),
            Item::Class(class) => in_class(*class, c),
        })
    }

    pub(super) fn go(&self, node: &Node, at: usize, marks: &mut Marks, next: Next) -> bool {
        if budget::spent() {
            return false;
        }
        if let Some(hit) = self.single(node, at) {
            return hit && next(at + 1, marks);
        }
        match node {
            Node::Start(lines) => (at == 0 || *lines && self.text[at - 1] == '\n') && next(at, marks),
            Node::End(lines) => (at == self.text.len() || *lines && self.text[at] == '\n') && next(at, marks),
            Node::Edge(wanted) => {
                let before = at > 0 && word(self.text[at - 1]);
                let after = self.text.get(at).is_some_and(|c| word(*c));
                ((before != after) == *wanted) && next(at, marks)
            }
            Node::Group(inner, None) => self.go(inner, at, marks, next),
            Node::Group(inner, Some(index)) => {
                let old = marks[*index];
                let found = self.go(inner, at, marks, &mut |end, m| {
                    let kept = m[*index];
                    m[*index] = Some((at, end));
                    next(end, m) || {
                        m[*index] = kept;
                        false
                    }
                });
                if !found {
                    marks[*index] = old;
                }
                found
            }
            Node::Cat(items) => self.cat(items, at, marks, next),
            Node::Alt(options) => options.iter().any(|o| self.go(o, at, marks, next)),
            Node::Rep(inner, min, max, greedy) => self.rep(inner, (*min, *max, *greedy), 0, at, marks, next),
            Node::Look(inner, ahead, wanted) => {
                self.look(inner, *ahead, at, &mut marks.clone()) == *wanted && next(at, marks)
            }
            Node::Same(index) => {
                let Some((from, to)) = marks.get(*index).copied().flatten() else { return false };
                let length = to - from;
                self.text.get(at..at + length) == Some(&self.text[from..to]) && next(at + length, marks)
            }
            Node::Char(_) | Node::Any(_) | Node::Set(..) => false,
        }
    }

    /// 先読みと後読み。
    fn look(&self, inner: &Node, ahead: bool, at: usize, marks: &mut Marks) -> bool {
        if ahead {
            return self.go(inner, at, marks, &mut |_, _| true);
        }
        (0..=at).rev().take(300).any(|from| self.go(inner, from, marks, &mut |end, _| end == at))
    }

    pub(super) fn cat(&self, items: &[Node], at: usize, marks: &mut Marks, next: Next) -> bool {
        match items.split_first() {
            None => next(at, marks),
            Some((first, rest)) => self.go(first, at, marks, &mut |end, m| self.cat(rest, end, m, next)),
        }
    }

    pub(super) fn rep(&self, inner: &Node, rule: (usize, usize, bool), count: usize, at: usize, marks: &mut Marks, next: Next) -> bool {
        let (min, max, greedy) = rule;
        if self.single(inner, at).is_some() {
            return self.rep_single(inner, rule, at, marks, next);
        }
        let again = |marks: &mut Marks, next: Next| {
            count < max && self.go(inner, at, marks, &mut |end, m| end > at && self.rep(inner, rule, count + 1, end, m, next))
        };
        greedy && again(marks, next) || count >= min && next(at, marks) || !greedy && again(marks, next)
    }

    /// 1文字の繰り返しは、再帰せずに数えてから後ろを試す。
    pub(super) fn rep_single(&self, inner: &Node, (min, max, greedy): (usize, usize, bool), at: usize, marks: &mut Marks, next: Next) -> bool {
        if !greedy {
            let mut count = 0;
            loop {
                let done = count >= min && next(at + count, marks);
                if done || count >= max || self.single(inner, at + count) != Some(true) || budget::spent() {
                    return done;
                }
                count += 1;
            }
        }
        let mut count = 0;
        while count < max && self.single(inner, at + count) == Some(true) {
            count += 1;
        }
        count >= min && (min..=count).rev().any(|n| next(at + n, marks))
    }
}

impl Back {
    pub fn new(source: &str) -> Option<Self> {
        let (flags, body) = match source.strip_prefix("(?").and_then(|r| r.split_once(')')) {
            Some((f, rest)) if !f.is_empty() && f.chars().all(|c| "ims".contains(c)) => (f, rest),
            _ => ("", source),
        };
        let mut reader = Reader {
            s: body.chars().collect(),
            i: 0,
            groups: 0,
            fold: flags.contains('i'),
            lines: flags.contains('m'),
            dot: flags.contains('s'),
        };
        let root = reader.alternatives()?;
        (reader.i == reader.s.len()).then_some(Self { root, groups: reader.groups, fold: reader.fold })
    }

    /// 最初の一致を返す。loose は、必ず元より広く一致する式。次の候補まで飛ばすために使う。
    pub fn search(&self, text: &str, from: usize, loose: Option<&Regex>) -> Option<Caps> {
        let jump = |at: usize| loose.map_or(Some(at), |l| l.find_at(text, at).map(|m| m.start()));
        let mut start = jump(from)?;
        let offsets: Vec<usize> = text.char_indices().map(|(i, _)| i).chain([text.len()]).collect();
        let chars: Vec<char> = text.chars().collect();
        let run = Run { text: &chars, fold: self.fold };
        let anchored = matches!(&self.root, Node::Cat(items) if matches!(items.first(), Some(Node::Start(false))));
        loop {
            let at = offsets.partition_point(|o| *o < start);
            if let Some(marks) = self.matched(&run, at) {
                return Some(marks.into_iter().map(|m| m.map(|(a, b)| (offsets[a], offsets[b]))).collect());
            }
            if anchored || at + 1 >= offsets.len() || budget::spent() {
                return None;
            }
            start = jump(offsets[at + 1])?;
        }
    }

    fn matched(&self, run: &Run, at: usize) -> Option<Marks> {
        let mut marks: Marks = vec![None; self.groups + 1];
        let mut end = None;
        let found = run.go(&self.root, at, &mut marks, &mut |e, _| {
            end = Some(e);
            true
        });
        marks[0] = end.map(|e| (at, e));
        found.then_some(marks)
    }
}
