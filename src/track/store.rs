// src/track/store.rs
//! セッションごとの記録。1つのファイルに保存し、OS のファイルロックで同時の書き換えを防ぐ。
//!
//! - known: 最後に確認した時点のファイルの状態（更新時刻・サイズ・検査対象なら内容）
//! - touched / contrib: AI が変更したファイルと、AI の操作で増えた指摘
//! - foreign: AI の操作の外で変わったファイル（差し戻しには使わない）
//!
//! 機密ファイルの内容は保存しない。

use crate::tr;
use super::files::{lock, open_lock, write_whole};
use crate::audit::size::{known_sizes, Known};
use crate::audit::types::{new_findings, Finding};
use crate::audit::weaken::weakened;
use crate::audit::{all_findings, is_audited_ext, is_code_ext, suffix};
use crate::auto::{now_secs, session_name, sha256_hex, state_dir};
use crate::common::is_sensitive_path;
use crate::engine::budget;
use crate::engine::fsutil::is_reachable;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

const KEEP_SECS: u64 = 7 * 24 * 60 * 60;
/// 完了の通知が来ない操作を、実行中とみなす上限。
const OPEN_SECS: u64 = 15 * 60;
const MAX_BLOB: u64 = 1_000_000;

/// 増えた数と、最初に増えたときの元の行数。
type Added = (i64, usize);

#[derive(Default, Serialize, Deserialize)]
struct Data {
    known: BTreeMap<String, (String, Option<String>)>,
    touched: BTreeMap<String, bool>,
    contrib: BTreeMap<String, BTreeMap<String, Added>>,
    foreign: BTreeSet<String>,
    meta: BTreeMap<String, (String, u64)>,
    /// 保存のたびに増える番号。検証の間に、ほかの操作が記録を変えたかを見分ける。
    #[serde(default)]
    revision: u64,
}

pub struct Store {
    pub session: String,
    data: Data,
    path: PathBuf,
    bodies: PathBuf,
    _lock: File,
}

/// 更新時刻とサイズ。存在しなければ空文字。
pub fn signature(path: &str) -> String {
    let Some(info) = fs::metadata(path).ok().filter(|_| is_reachable(path)) else { return String::new() };
    let at = info.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    format!("{at}:{}", info.len())
}

/// 検査する形式なのに大きすぎるか、ネットワーク先にあって、内容を調べられないファイルか。
fn is_oversized(path: &str) -> bool {
    let ext = suffix(path);
    !is_reachable(path) || (is_code_ext(&ext) || ext == ".ipynb") && fs::metadata(path).is_ok_and(|m| m.len() > MAX_BLOB)
}

/// 検査対象のファイルの内容。対象外・大きすぎる・機密・存在しない場合は None。
pub fn read_code(path: &str) -> Option<String> {
    if !is_reachable(path) {
        return None;
    }
    let info = fs::metadata(path).ok().filter(fs::Metadata::is_file)?;
    let ext = suffix(path);
    let audited = if ext.is_empty() { starts_with_shebang(path) } else { is_audited_ext(&ext) };
    if info.len() > MAX_BLOB || !audited || is_sensitive_path(path, false).is_some() {
        return None;
    }
    let data = fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&data);
    Some(text.strip_prefix('\u{feff}').unwrap_or(&text).replace("\r\n", "\n").replace('\r', "\n"))
}

fn starts_with_shebang(path: &str) -> bool {
    let mut head = [0; 2];
    File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head == *b"#!"
}

/// 指摘の照合用の名前。コードの内容は残さない。
fn print(finding: &Finding) -> String {
    format!("{}|{}", finding.rule, &sha256_hex(finding.mark.as_bytes())[..24])
}

fn broken_record() -> Data {
    let note = (tr!("記録が壊れていたため、それまでの変更は未検証", "The record was damaged, so earlier changes are unverified"), now_secs());
    Data { meta: BTreeMap::from([("note:failure".to_string(), note)]), ..Data::default() }
}

impl Store {
    pub fn open(session: &str) -> Result<Self, String> {
        let session = if session.is_empty() { "unknown" } else { session };
        let name = session_name(session);
        let path = state_dir().join(format!("rs-session-{name}.json"));
        let _lock = lock(&path.with_extension("lock"))?;
        let mut data = Data::default();
        if path.exists() {
            let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            data = serde_json::from_str(&text).unwrap_or_else(|_| broken_record());
        }
        let bodies = state_dir().join(format!("rs-bodies-{name}"));
        Ok(Self { session: session.to_string(), data, path, bodies, _lock })
    }

    /// 変更を保存する。呼ばなければ、何も変わらない。
    pub fn save(mut self) -> Result<u64, String> {
        self.data.revision += 1;
        write_whole(&self.path, &serde_json::to_string(&self.data).map_err(|e| e.to_string())?)?;
        Ok(self.data.revision)
    }

    pub fn revision(&self) -> u64 {
        self.data.revision
    }

    // --- 付随情報 ---
    pub fn get(&self, key: &str) -> Option<&str> {
        self.data.meta.get(key).map(|v| v.0.as_str())
    }

    pub fn put(&mut self, key: &str, value: impl Into<String>) {
        self.data.meta.insert(key.to_string(), (value.into(), now_secs()));
    }

    pub fn drop_key(&mut self, key: &str) {
        self.data.meta.remove(key);
    }
    /// 完了の通知がまだ来ていない操作の (名前, 記録)。始まった順。
    pub fn open_marks(&self, recent_only: bool) -> Vec<(String, String)> {
        let limit = if recent_only { now_secs().saturating_sub(OPEN_SECS) } else { 0 };
        let mut found: Vec<_> = self.data.meta.iter().filter(|(k, v)| k.starts_with("open:") && v.1 >= limit).collect();
        found.sort_by_key(|(_, v)| v.1);
        found.into_iter().map(|(k, v)| (k.clone(), v.0.clone())).collect()
    }

    pub fn notes(&self) -> Vec<String> {
        self.data.meta.iter().filter(|(k, _)| k.starts_with("note:")).map(|(_, v)| v.0.clone()).collect()
    }

    /// 作業の記録が1つでもあるか。
    pub fn has_records(&self) -> bool {
        !(self.data.meta.is_empty() && self.data.touched.is_empty() && self.data.foreign.is_empty())
    }

    /// 使われなくなった内容の控えと、古いセッションの記録を消す。
    pub fn cleanup(&self) {
        let used: BTreeSet<&String> = self.data.known.values().filter_map(|(_, body)| body.as_ref()).collect();
        for entry in fs::read_dir(&self.bodies).into_iter().flatten().flatten() {
            if !used.contains(&entry.file_name().to_string_lossy().into_owned()) {
                let _ = fs::remove_file(entry.path());
            }
        }
        for entry in fs::read_dir(state_dir()).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(session) = name.strip_prefix("rs-session-").and_then(|n| n.strip_suffix(".json")) else { continue };
            let is_old = || entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a.as_secs() > KEEP_SECS);
            if entry.path() == self.path || !is_old() {
                continue;
            }
            // 使用中なら見送る。ロックのファイルは、別の処理が同じ名前で待っている場合に備えて残す
            let Ok(held) = open_lock(&entry.path().with_extension("lock")) else { continue };
            if held.try_lock().is_ok() && is_old() {
                let _ = fs::remove_file(entry.path());
                let _ = fs::remove_dir_all(state_dir().join(format!("rs-bodies-{session}")));
            }
        }
    }

    // --- ファイルの状態 ---
    /// 最後に確認した状態（署名, 内容）。記録がなければ None。
    pub fn known(&self, path: &str) -> Option<(String, Option<String>)> {
        let (sig, body) = self.data.known.get(path)?;
        Some((sig.clone(), body.as_ref().and_then(|name| fs::read_to_string(self.bodies.join(name)).ok())))
    }

    /// 現在の状態を記録する。content を渡すと、その内容を使う。
    pub fn remember(&mut self, path: &str, content: Option<String>) -> Result<(), String> {
        let mut name = None;
        if let Some(body) = content.or_else(|| read_code(path)) {
            let hash = sha256_hex(body.as_bytes());
            let file = self.bodies.join(&hash);
            if !file.exists() {
                write_whole(&file, &body)?;
            }
            name = Some(hash);
        }
        self.data.known.insert(path.to_string(), (signature(path), name));
        Ok(())
    }

    pub fn known_signatures(&self) -> HashMap<String, String> {
        self.data.known.iter().map(|(path, (sig, _))| (path.clone(), sig.clone())).collect()
    }

    // --- 変更の帰属 ---
    pub fn mark_foreign(&mut self, path: &str) {
        self.data.foreign.insert(path.to_string());
    }

    /// AI の操作による変更として記録し、指摘の増減を積み上げる。before が None なら編集前は不明。
    pub fn attribute(&mut self, path: &str, before: Option<&str>) -> Result<(), String> {
        let mut after = read_code(path);
        let mut checked = if after.is_none() { !is_oversized(path) } else { before.is_some() };
        if let (Some(new), Some(old)) = (after.as_ref(), before) {
            budget::start();
            let sizes = format!("sizes:{path}");
            if self.get(&sizes).is_none() {
                self.put(&sizes, serde_json::to_string(&known_sizes(path, old)).unwrap_or_default());
            }
            let (was, found) = (all_findings(path, old), all_findings(path, new));
            checked = !budget::exceeded(); // 調べきれなければ、未検査として知らせる
            let broken: Vec<Finding> = found.iter().filter(|f| f.rule == "PY-SYNTAX-01").cloned().collect();
            self.count(path, &was, &found, &broken);
            if let Some(first) = weakened(path, old, new).first() {
                self.put(&format!("note:weaker:{path}"), first.clone());
            }
            if !broken.is_empty() {
                after = Some(old.to_string());
            }
        }
        let seen = self.data.touched.entry(path.to_string()).or_insert(true);
        *seen = *seen && checked;
        self.remember(path, after)
    }

    /// 増えた数を加減する（0未満にはしない）。
    fn count(&mut self, path: &str, was: &[Finding], found: &[Finding], broken: &[Finding]) {
        let sizes: HashMap<String, usize> = was.iter().map(|f| (print(f), f.size)).collect();
        let added = self.data.contrib.entry(path.to_string()).or_default();
        for finding in new_findings(was, if broken.is_empty() { found } else { broken }) {
            let key = print(&finding);
            let base = sizes.get(&key).copied().unwrap_or(0);
            added.entry(key).or_insert((0, base)).0 += 1;
        }
        // 構文が崩れている間は減った分を数えず、最後に読めた内容を比較の基準として残す
        for finding in new_findings(found, was).iter().filter(|f| broken.is_empty() && f.size == 0) {
            let entry = added.entry(print(finding)).or_insert((0, 0));
            entry.0 = (entry.0 - 1).max(0);
        }
    }

    /// AI が変更したファイルと、内容を確認できたかどうか。
    pub fn touched(&self) -> Vec<(String, bool)> {
        self.data.touched.iter().map(|(p, c)| (p.clone(), *c)).collect()
    }

    /// AI の操作の外で変わったファイル。
    pub fn foreign(&self) -> Vec<String> {
        self.data.foreign.iter().cloned().collect()
    }

    /// AI が増やした指摘のうち、いまも残っているもの。行数は、開始時以下に戻っていれば除く。
    pub fn remaining(&self, path: &str, everything: &[Finding]) -> Vec<Finding> {
        let mut quota = self.data.contrib.get(path).cloned().unwrap_or_default();
        let mut found = Vec::new();
        for finding in everything.iter().rev() {
            let Some((count, base)) = quota.get_mut(&print(finding)).filter(|q| q.0 > 0) else { continue };
            *count -= 1;
            if finding.size == 0 || finding.size > *base {
                found.push(finding.clone());
            }
        }
        found.sort_by_key(|f| f.line);
        found
    }

    /// 作業を始めたときの、ファイルと関数の行数。
    pub fn sizes_at_start(&self, path: &str) -> Known {
        self.get(&format!("sizes:{path}")).and_then(|t| serde_json::from_str(t).ok()).flatten()
    }

    /// 検証が終わった変更を忘れる（同じ指摘を次のターンへ持ち越さない）。
    pub fn reset_turn(&mut self) {
        self.data.touched.clear();
        self.data.contrib.clear();
        self.data.foreign.clear();
        self.data.meta.retain(|k, _| !k.starts_with("note:") && !k.starts_with("sizes:"));
        self.forget_denials();
    }

    pub fn forget_denials(&mut self) {
        self.data.meta.retain(|k, _| !k.starts_with("denied:"));
    }
}
