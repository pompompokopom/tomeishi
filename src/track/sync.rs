// src/track/sync.rs
//! リポジトリ全体の変化を調べ、AI の分とそれ以外に分けて記録する。

use crate::lang::pick;
use crate::tr;
use super::diff::kept_ratio;
use super::git::{committed_changes, file_at, head_commit, path_key, reflog_size, repo_root, working_changes, Changes};
use super::store::{read_code, signature, Store};
use crate::audit::{is_code_ext, suffix};
use crate::engine::budget;
use crate::rx;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, MAIN_SEPARATOR};

const MAX_FILES: usize = 300;
pub const MAX_ROOTS: usize = 6;
const SAME_CONTENT: f64 = 0.6;
/// 改名の元として照合する候補数。
const MAX_CANDIDATES: usize = 20;
const MAX_NAMES: usize = 2000;

rx! {
    TEST_NAME_RE = r"(?i)(?:^|/)(?:test_[^/]*|[^/]*_test\.(?:py|go)|[^/]*\.(?:test|spec)\.[^/]*)$";
}

/// 変更の出どころ。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Origin {
    Baseline,
    Foreign,
    #[default]
    Ai,
    /// stash pop や checkout のように、既にある内容を持ってくるだけの操作。
    Restored,
}

type Outcome<T> = Result<T, String>;

/// 編集前の内容。空文字は「存在しなかった」、None は「確認できない」。
pub fn known_before(store: &Store, path: &str, root: &str, commit: &str, rel: &str) -> Outcome<Option<String>> {
    match store.known(path) {
        None if rel.is_empty() => Ok(Some(String::new())),
        None => file_at(root, commit, rel).map(Some),
        Some((sig, body)) => Ok(if sig.is_empty() { Some(String::new()) } else { body }),
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// 同じ操作で消えたファイルのうち、内容が最も近いもの。改名を新規ファイルと誤らないために使う。
fn renamed_from(store: &mut Store, path: &str, root: &str, commit: &str, gone: &BTreeSet<String>) -> Outcome<String> {
    let mut best = (String::new(), SAME_CONTENT);
    let Some(after) = read_code(path).filter(|t| !t.is_empty() && !gone.is_empty()) else { return Ok(best.0) };
    let mut candidates: Vec<&String> = gone.iter().collect();
    candidates.sort_by_key(|rel| base_name(rel) != base_name(path));
    budget::start();
    for rel in candidates.into_iter().take(MAX_CANDIDATES) {
        let known = store.known(&path_key(rel, root)).and_then(|k| k.1).filter(|b| !b.is_empty());
        let body = known.map_or_else(|| file_at(root, commit, rel), Ok)?;
        // 改名してから中身を増やした場合も、元の内容の大部分が残っていれば改名とみなす
        let Some(kept) = kept_ratio(&body, &after) else {
            store.put("note:rename", pick("改名かどうかを時間内に確かめられないファイルがあり、以前からの指摘を含む可能性がある", "Could not tell in time whether some files were renamed; older problems may be included"));
            break;
        };
        if kept > best.1 {
            best = (body, kept);
        }
    }
    Ok(best.0)
}

pub fn record(store: &mut Store, path: &str, origin: Origin, before: Option<&str>) -> Outcome<()> {
    if origin == Origin::Ai {
        return store.attribute(path, before);
    }
    if origin != Origin::Baseline {
        store.mark_foreign(path);
    }
    store.remember(path, None)
}

/// 前回の確認にはなかった名前。
fn since_last(store: &mut Store, key: &str, names: &BTreeSet<String>) -> BTreeSet<String> {
    let old: BTreeSet<String> = store.get(key).and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default();
    let kept: Vec<&String> = names.iter().take(MAX_NAMES).collect();
    store.put(key, serde_json::to_string(&kept).unwrap_or_default());
    names.difference(&old).cloned().collect()
}

/// 前回の確認より後に消えたファイル（Git に未登録のものを含む）。テストの削除は人間へ知らせる。
fn gone_files(store: &mut Store, root: &str, deleted: &BTreeSet<String>, known: &HashMap<String, String>, origin: Origin) -> BTreeSet<String> {
    let mut gone = since_last(store, &format!("deleted:{root}"), deleted);
    let tests: Vec<&str> = gone.iter().filter(|r| TEST_NAME_RE.is_match(r)).map(String::as_str).collect();
    if origin == Origin::Ai && !tests.is_empty() {
        let shown = tests.iter().take(3).copied().collect::<Vec<_>>().join(pick("、", ","));
        store.put("note:deleted", tr!("テストファイルの削除 {}件（{shown} など）を確認してください", "Please check {} deleted test file(s) ({shown})", tests.len()));
    }
    let base = format!("{}{MAIN_SEPARATOR}", path_key(root, ""));
    let missing = known.iter().filter(|(p, sig)| !sig.is_empty() && p.starts_with(&base) && !Path::new(p).exists());
    let missing = missing.map(|(p, _)| p[base.len()..].to_string()).collect();
    gone.extend(since_last(store, &format!("missing:{root}"), &missing));
    gone
}

/// 前回の確認より後に作られたコミットの変化。元のブランチへ戻っていても、移動の記録から見つける。
fn committed(store: &mut Store, root: &str, origin: Origin, heads: (&str, &str), first: bool) -> Outcome<Changes> {
    let key = format!("reflog:{root}");
    let size = reflog_size(root);
    let before: usize = store.get(&key).and_then(|t| t.parse().ok()).unwrap_or(0);
    store.put(&key, size.to_string());
    if first || heads.0 == heads.1 && size == before {
        return Ok(Changes::default());
    }
    if origin != Origin::Ai {
        return Ok(Changes { moved: origin == Origin::Restored && heads.0 != heads.1, ..Changes::default() });
    }
    committed_changes(root, heads.0, size.saturating_sub(before))
}

/// 入れ子のリポジトリ。操作中に新しくできたものは、中身もすべてその操作の変更として扱う。
fn sync_nested(store: &mut Store, root: &str, inners: &[String], origin: Origin, first: bool) -> Outcome<()> {
    let fresh = since_last(store, &format!("nested:{root}"), &inners.iter().cloned().collect());
    for inner in inners {
        let target = repo_root(inner)?.unwrap_or_else(|| inner.clone());
        let created = !first && fresh.contains(inner);
        let unknown = store.get(&format!("head:{target}")).is_none() && !created;
        sync_one(store, &target, if unknown { Origin::Baseline } else { origin }, created)?;
    }
    Ok(())
}

/// リポジトリ全体の変化を調べ、前回の確認時から変わったファイルを origin の変更として記録する。
pub fn sync_repo(store: &mut Store, root: &str, origin: Origin) -> Outcome<()> {
    let first = store.get(&format!("head:{root}")).is_none();
    let nested = sync_one(store, root, origin, false)?;
    sync_nested(store, root, &nested[..nested.len().min(MAX_ROOTS)], origin, first)
}

/// 1つのリポジトリを調べ、入れ子のリポジトリの一覧を返す。
fn sync_one(store: &mut Store, root: &str, origin: Origin, created: bool) -> Outcome<Vec<String>> {
    let head_key = format!("head:{root}");
    let first = store.get(&head_key).is_none() && !created;
    let (old_head, new_head) = (store.get(&head_key).unwrap_or("").to_string(), head_commit(root)?);
    let (now, known) = (working_changes(root)?, store.known_signatures());
    let prefix = format!("{}{MAIN_SEPARATOR}", path_key(root, ""));
    let mut files = now.files;
    for path in known.keys().filter(|p| p.starts_with(&prefix)) {
        files.entry(path.clone()).or_default();
    }
    let made = committed(store, root, origin, (&old_head, &new_head), first)?;
    for (path, rel) in made.files {
        let entry = files.entry(path).or_default();
        if entry.is_empty() {
            *entry = rel;
        }
    }
    let deleted = now.deleted.union(&made.deleted).cloned().collect();
    let gone = gone_files(store, root, &deleted, &known, origin);
    let is_changed = |path: &String| {
        let sig = signature(path);
        !sig.is_empty() && known.get(path) != Some(&sig)
    };
    let mut changed: Vec<(String, String)> = files.into_iter().filter(|(p, _)| is_changed(p)).collect();
    changed.sort_by_key(|(p, _)| !is_code_ext(&suffix(p))); // 上限に達しても、コードは先に調べる
    if origin == Origin::Ai && changed.len() > MAX_FILES {
        store.put("note:many", tr!("一度に {}件のファイルが変わったため、{MAX_FILES}件を超えた分は未検査", "{} files changed at once; those over {MAX_FILES} were not checked", changed.len()));
    }
    for (number, (path, rel)) in changed.iter().enumerate() {
        let over = origin == Origin::Ai && number >= MAX_FILES;
        let actual = if first { Origin::Baseline } else if over { Origin::Foreign } else { origin };
        let mut before = None;
        if actual == Origin::Ai {
            before = known_before(store, path, root, &old_head, rel)?;
            if before.as_deref() == Some("") {
                before = Some(renamed_from(store, path, root, &old_head, &gone)?);
            }
        }
        record(store, path, actual, before.as_deref())?;
    }
    if made.moved || !changed.is_empty() && origin == Origin::Restored && !first {
        store.put("note:history", pick("コミットの切り替え・取り込みで変わったファイルは未検査", "Files changed by switching or merging commits were not checked"));
    }
    store.put(&head_key, new_head);
    Ok(now.nested)
}
