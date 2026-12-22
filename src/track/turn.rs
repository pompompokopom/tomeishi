// src/track/turn.rs
//! 人間の入力の区切り。

use super::store::Store;
use crate::auto::sha256_hex;

/// 人間の入力の始まりか。入力の通知がなく、モデルの呼び出しごとに直近の入力が届くツールのために使う。
#[derive(Debug, PartialEq, Eq)]
pub enum Turn {
    /// 同じ作業の途中。
    Same,
    /// 新しい入力。
    New,
    /// 作業は新しく始まったが、入力は前と同じ。人間の入力とは限らない（予約した作業の再開など）。
    Resumed,
}

pub fn begin_turn(session: &str, text: &str) -> Result<Turn, String> {
    let mut store = Store::open(session)?;
    let now = sha256_hex(text.as_bytes());
    if store.get("turn") == Some(now.as_str()) {
        return Ok(Turn::Same);
    }
    let turn = if store.get("input") == Some(now.as_str()) { Turn::Resumed } else { Turn::New };
    store.put("turn", now.clone());
    store.put("input", now);
    store.save()?;
    Ok(turn)
}

pub fn end_turn(session: &str) -> Result<(), String> {
    let mut store = Store::open(session)?;
    if store.get("turn").is_none() {
        return Ok(());
    }
    store.drop_key("turn");
    store.save().map(drop)
}
