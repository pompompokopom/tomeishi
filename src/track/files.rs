// src/track/files.rs
//! 記録用ファイルのロックと、途中で止まっても壊れない書き込み。

use crate::tr;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const BUSY: Duration = Duration::from_secs(8);

fn prepare(path: &Path) -> Result<(), String> {
    path.parent().map_or(Ok(()), fs::create_dir_all).map_err(|e| e.to_string())
}

/// ロック用のファイルを開く。ロックはまだ取らない。
pub fn open_lock(path: &Path) -> Result<File, String> {
    prepare(path)?;
    OpenOptions::new().create(true).truncate(false).read(true).write(true).open(path).map_err(|e| e.to_string())
}

/// ロックを取る。ほかの処理が終わるのを待ち、待ちきれなければ失敗にする。
pub fn lock(path: &Path) -> Result<File, String> {
    let file = open_lock(path)?;
    let until = Instant::now() + BUSY;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(why)) => return Err(tr!("記録をロックできません: {why}", "cannot lock the record: {why}")),
            Err(TryLockError::WouldBlock) if Instant::now() > until => return Err(tr!("記録がロックされています", "the record is locked")),
            Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(15)),
        }
    }
}

/// 別のファイルに書いてから置き換える。
pub fn write_whole(path: &Path, text: &str) -> Result<(), String> {
    prepare(path)?;
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temp, text).and_then(|()| fs::rename(&temp, path)).map_err(|e| {
        let _ = fs::remove_file(&temp);
        e.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_taken_and_released() {
        let path = std::env::temp_dir().join(format!("gate-lock-{}.lock", std::process::id()));
        let held = lock(&path).expect("ロック");
        assert!(open_lock(&path).is_ok_and(|f| f.try_lock().is_err()));
        drop(held);
        assert!(lock(&path).is_ok());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn failed_write_leaves_nothing_behind() {
        let folder = std::env::temp_dir().join(format!("gate-write-{}", std::process::id()));
        fs::create_dir_all(folder.join("taken.json")).expect("フォルダ");
        assert!(write_whole(&folder.join("taken.json"), "x").is_err());
        assert_eq!(fs::read_dir(&folder).map(Iterator::count).ok(), Some(1));
        let _ = fs::remove_dir_all(folder);
    }
}
