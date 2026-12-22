// src/track/lost.rs
//! 完了の記録が残らなかった操作の後始末。「実行中」のまま残さず、検査するか、未検証と知らせる。

use crate::lang::pick;
use crate::tr;
use super::events::{attribute_edit, load};
use super::files::lock;
use super::store::Store;
use super::sync::{sync_repo, Origin};
use crate::auto::{session_name, state_dir};
use serde_json::Value;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub fn lost_file(session: &str) -> PathBuf {
    let name = if session.is_empty() { "unknown" } else { session };
    state_dir().join(format!("rs-lost-{}.jsonl", session_name(name)))
}

/// 読み終えた失敗の印。記録を保存した後に消す。それまでは、ほかの処理に書き足させない。
pub struct Settled {
    path: PathBuf,
    _held: File,
}

impl Settled {
    pub fn finish(self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// 失敗の印を読む。(記録できなかった操作, 読めない行があったか)。
fn read_lost(store: &mut Store, path: &Path) -> Result<(Vec<String>, bool), String> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(tr!("失敗の印を読めません: {e}", "cannot read the failure notes: {e}")),
    };
    let (mut failed, mut broken) = (Vec::new(), false);
    for line in raw.split(|b| *b == b'\n').filter(|l| !l.trim_ascii().is_empty()) {
        let item: Value = serde_json::from_slice(line).unwrap_or_default();
        let (Some(marker), Some(text)) = (item.get("marker").and_then(Value::as_str), item.get("text").and_then(Value::as_str)) else {
            broken = true;
            continue;
        };
        failed.push(marker.to_string());
        store.put("note:failure", text);
    }
    if broken {
        store.put("note:broken", pick("失敗の印の一部が壊れていて、変更の一部は未検証", "Some failure notes are damaged, so some changes are unverified"));
    }
    Ok((failed, broken))
}

/// 完了の通知がない操作を片付ける。実行が許可された操作なら、その後の変化を AI のものとして検査する。
pub fn settle_lost(store: &mut Store) -> Result<Settled, String> {
    let path = lost_file(&store.session);
    let held = lock(&path.with_extension("lock"))?;
    let (failed, broken) = read_lost(store, &path)?;
    for (key, value) in store.open_marks(false) {
        let marker = load(Some(&value));
        let missed = failed.contains(&key);
        // 確認で断られた操作は、通知も変更もない。印が壊れていて区別できなければ、実行されたものとして扱う
        let refused = marker.asking && !missed && !broken;
        for edited in marker.paths.iter().filter(|_| !refused) {
            attribute_edit(store, edited)?;
        }
        for root in &marker.roots {
            sync_repo(store, root, if refused { Origin::Foreign } else { marker.origin })?;
        }
        if !refused && !missed {
            store.put("note:lost", pick("完了の通知が来なかった操作があり、その後の変化は AI の変更として検査した", "An operation never reported completion; later changes were checked as made by the AI"));
        }
        store.drop_key(&key);
    }
    Ok(Settled { path, _held: held })
}
