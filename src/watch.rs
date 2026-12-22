// src/watch.rs
//! hook と設定の書き換えを、操作の前後で中身を比べて見つける。
//!
//! - block: hook 本体と、hook・拒否一覧・環境変数の設定。変わったら次の操作を止め、人間の次の入力で解除する。
//! - notify: Git hook と、許可の一覧。正当に変わることがあるため、人間へ知らせるだけにする。
//!
//! 限界: 書き換えられた本体自身が検査を無効にすると、この仕組みも動かない。管理者だけが書ける場所に置いて補う。

use crate::lang::pick;
use crate::tr;
use crate::auto::{session_name, sha256_hex, state_dir};
use crate::common::home_dir;
use crate::rx;
use crate::engine::rx::Rx;
use crate::track::files::{lock, write_whole};
use crate::track::places::git_places;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MANAGED_DIRS: &[&str] = &[r"C:\Program Files\ClaudeCode", r"C:\ProgramData\ClaudeCode", "/etc/claude-code", "/Library/Application Support/ClaudeCode"];
/// 変わると検査が弱くなり得る設定。テーマや更新の設定は対象にしない。
const SETTING_KEYS: &[&str] = &["hooks", "disableAllHooks", "allowManagedHooksOnly", "env", "statusLine", "apiKeyHelper", "enabledPlugins", "extraKnownMarketplaces"];
const PERMISSION_KEYS: &[&str] = &["deny", "ask", "defaultMode", "disableBypassPermissionsMode"];
const MAX_ENTRIES: usize = 2000;
const MAX_SHOWN: usize = 5;
const KEEP_FILES: usize = 200;

rx! {
    CODEX_CONFIG_RE = r"(?im)^\s*(?:sandbox_mode|approval_policy|codex_hooks|hooks|network_access|notify)\s*=.*|^\s*\[+hooks\b.*";
    GIT_CONFIG_RE = r"(?im)^\s*(?:\[(?:include|filter|alias)[^\]]*\]|(?:hookspath|fsmonitor|sshcommand|worktree)\s*=.*)";
}

type Marks = BTreeMap<String, String>;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct State {
    cwd: String,
    block: Marks,
    notify: Marks,
    found: Vec<String>,
}

/// 内容。存在しなければ None。読めないことも変化として扱う。
fn read(path: &Path) -> Option<Vec<u8>> {
    match fs::read(path) {
        Ok(data) => Some(data),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => Some(format!("unreadable:{:?}", e.kind()).into_bytes()),
    }
}

fn add_file(path: &Path, marks: &mut Marks) {
    if let Some(data) = read(path) {
        marks.insert(path.to_string_lossy().into_owned(), sha256_hex(&data));
    }
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// 設定のうち、検査に関わる項目だけを比べる。読めない内容は、全体を比べる。
fn add_settings(path: &Path, block: &mut Marks, notify: &mut Marks) {
    let Some(raw) = read(path) else { return };
    let name = path.to_string_lossy().into_owned();
    let data: Option<Value> = serde_json::from_slice(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw)).ok();
    let Some(data) = data.filter(|d| d.is_object() && d.get("permissions").is_none_or(|p| p.is_object() || is_blank(p))) else {
        block.insert(name, sha256_hex(&raw));
        return;
    };
    let permissions = data.get("permissions").cloned().unwrap_or_default();
    let pick = |from: &Value, keys: &[&str]| -> Vec<Value> { keys.iter().map(|k| from.get(k).cloned().unwrap_or_default()).collect() };
    let strict = [pick(&data, SETTING_KEYS), pick(&permissions, PERMISSION_KEYS)];
    let loose = pick(&permissions, &["allow", "additionalDirectories"]);
    if !strict.iter().flatten().all(is_blank) {
        block.insert(name.clone(), sha256_hex(json!(strict).to_string().as_bytes()));
    }
    if !loose.iter().all(is_blank) {
        notify.insert(tr!("{name} の許可の一覧", "{name} (allow list)"), sha256_hex(json!(loose).to_string().as_bytes()));
    }
}

fn add_folder(folder: &Path, marks: &mut Marks, ext: &str) {
    let mut files: Vec<PathBuf> = WalkDir::new(folder).into_iter().filter_map(Result::ok).filter(|e| e.path().is_file()).map(|e| e.path().to_path_buf()).collect();
    files.retain(|p| !p.components().any(|c| c.as_os_str() == "__pycache__") && (ext.is_empty() || p.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext))));
    files.sort();
    files.iter().take(MAX_ENTRIES).for_each(|p| add_file(p, marks));
}

/// Codex と Antigravity の hook の設定。どのツールで作業していても見張る。
fn add_other_tools(home: &Path, bases: &[PathBuf], block: &mut Marks, notify: &mut Marks) {
    for folder in [".codex/hooks", ".gemini/hooks"] {
        add_folder(&home.join(folder), block, "");
    }
    add_file(&home.join(".gemini/config/hooks.json"), block);
    for base in bases {
        for name in [".codex/hooks.json", ".agents/hooks.json"] {
            add_file(&base.join(name), block);
        }
        // Codex が自分で書き換える項目も多いため、検査に関わる行だけを見て、知らせるだけにする
        add_lines(&base.join(".codex/config.toml"), &CODEX_CONFIG_RE, notify);
    }
}

/// パターンに一致する行だけを比べる。
fn add_lines(path: &Path, pattern: &Rx, marks: &mut Marks) {
    let text = String::from_utf8_lossy(&read(path).unwrap_or_default()).into_owned();
    let lines: Vec<&str> = pattern.all(&text).iter().filter_map(|c| c[0]).map(|(a, b)| &text[a..b]).collect();
    if !lines.is_empty() {
        marks.insert(path.to_string_lossy().into_owned(), sha256_hex(lines.join("\n").as_bytes()));
    }
}

/// (変わったら止めるもの, 知らせるもの) の現在の中身。
fn scan(cwd: &str) -> (Marks, Marks) {
    let (mut block, mut notify) = (Marks::new(), Marks::new());
    let home = home_dir();
    if let Ok(own) = env::current_exe() {
        add_file(&own, &mut block);
    }
    add_folder(&home.join(".claude/hooks"), &mut block, "");
    let git = git_places(cwd);
    let mut bases = vec![home.clone(), PathBuf::from(cwd)];
    if let Some(git) = &git {
        bases.push(git.top.clone());
        bases.extend(git.common.parent().map(Path::to_path_buf));
    }
    for base in &bases {
        for name in ["settings.json", "settings.local.json"] {
            add_settings(&base.join(".claude").join(name), &mut block, &mut notify);
        }
    }
    add_other_tools(&home, &bases, &mut block, &mut notify);
    for managed in MANAGED_DIRS.iter().map(Path::new) {
        add_settings(&managed.join("managed-settings.json"), &mut block, &mut notify);
        add_folder(&managed.join("managed-settings.d"), &mut block, "json");
    }
    if let Some(git) = git {
        let mut marks = Marks::new();
        add_folder(&git.common.join("hooks"), &mut marks, "");
        notify.extend(marks.into_iter().filter(|(k, _)| !k.ends_with(".sample")));
        add_lines(&git.common.join("config"), &GIT_CONFIG_RE, &mut notify);
    }
    (block, notify)
}

fn store_path(session: &str) -> PathBuf {
    state_dir().join(format!("rs-watch-{}.json", session_name(session)))
}

fn load(session: &str) -> Option<State> {
    let raw = read(&store_path(session))?;
    Some(serde_json::from_slice(&raw).unwrap_or_else(|_| State { found: vec![tr!("監視の記録（破損）", "tamper record (damaged)")], ..State::default() }))
}

fn save(session: &str, state: &State) -> Result<(), String> {
    write_whole(&store_path(session), &serde_json::to_string(state).map_err(|e| e.to_string())?)
}

fn changes(old: &Marks, new: &Marks) -> Vec<String> {
    let added = new.keys().filter(|k| !old.contains_key(*k)).map(|k| tr!("{k}（追加）", "{k} (added)"));
    let gone = old.keys().filter(|k| !new.contains_key(*k)).map(|k| tr!("{k}（削除）", "{k} (deleted)"));
    let edited = old.iter().filter(|(k, v)| new.get(*k).is_some_and(|n| n != *v)).map(|(k, _)| tr!("{k}（変更）", "{k} (changed)"));
    added.chain(gone).chain(edited).collect()
}

fn message(changed: &[String]) -> String {
    let shown = changed.iter().take(MAX_SHOWN).cloned().collect::<Vec<_>>().join(pick("、", ","));
    let rest = if changed.len() > MAX_SHOWN { tr!(" ほか{}件", " and {} more", changed.len() - MAX_SHOWN) } else { String::new() };
    tr!("WATCH-01 hook か設定が書き換わりました: {shown}{rest}", "WATCH-01 A hook or setting was modified: {shown}{rest}")
}

/// 現在地が変わった場合の基準。共通の対象は前の基準のまま比べ、新しく対象に入ったものだけを加える。
fn rebased(old: State, cwd: &str, block: &Marks, notify: &Marks) -> State {
    let homes = [".claude", ".codex", ".gemini"].map(|n| home_dir().join(n));
    let own = env::current_exe().unwrap_or_default();
    let mut merged = State { cwd: cwd.to_string(), block: block.clone(), notify: notify.clone(), found: old.found };
    merged.block.extend(old.block.into_iter().filter(|(k, _)| block.contains_key(k) || homes.iter().any(|h| Path::new(k).starts_with(h)) || Path::new(k) == own));
    merged.notify.extend(old.notify.into_iter().filter(|(k, _)| notify.contains_key(k)));
    merged
}

/// 書き換えがあれば、その説明を返す。最初の呼び出しでは、現在の中身を基準にする。
pub fn check(session: &str, cwd: &str) -> Result<Option<String>, String> {
    if session.is_empty() {
        return Ok(None); // 番号がなければ、どの入力からの変化かを決められない（Claude Code は必ず番号を付ける）
    }
    let _held = lock(&store_path(session).with_extension("lock"))?;
    let (block, notify) = scan(cwd);
    let old = load(session);
    let moved = old.as_ref().is_none_or(|s| s.cwd != cwd);
    let mut state = old.unwrap_or_default();
    if moved {
        state = rebased(state, cwd, &block, &notify);
        save(session, &state)?;
    }
    let changed = changes(&state.block, &block);
    if !changed.is_empty() && changed != state.found {
        state.found = changed;
        save(session, &state)?;
    }
    // 元に戻しても、人間が確認するまでは解除しない
    Ok((!state.found.is_empty()).then(|| tr!("{} → 作業を止め、変わった内容をユーザーに報告する（ユーザーの次の入力で解除）", "{} → Stop and report the change to the user (cleared by the user's next message)", message(&state.found))))
}

fn hint() -> &'static str {
    pick("心当たりがなければ、控えから戻してください", "If you did not expect this, restore it from a backup")
}

/// 終了時に人間へ知らせる変化。
pub fn notices(session: &str, cwd: &str) -> Vec<String> {
    let Some(state) = load(session) else { return Vec::new() };
    let (block, notify) = scan(cwd);
    let same_place = state.cwd == cwd;
    let mut changed = if same_place { changes(&state.block, &block) } else { Vec::new() };
    if changed.is_empty() {
        changed = state.found;
    }
    let mut found = Vec::new();
    if !changed.is_empty() {
        found.push(tr!("{}。{}", "{}. {}", message(&changed), hint()));
    }
    if same_place {
        found.extend(changes(&state.notify, &notify).iter().map(|c| tr!("Git hook か許可の一覧が変わりました: {c}", "A Git hook or allow list changed: {c}")));
    }
    found
}

/// 人間の入力時点の中身を新しい基準にする。前回から変わっていれば、その説明を返す。
pub fn restart(session: &str, cwd: &str) -> Result<Option<String>, String> {
    let _held = lock(&store_path(session).with_extension("lock"))?;
    let (block, notify) = scan(cwd);
    let changed = match load(session) {
        // 現在地が変わっていても、共通の対象は前の基準と比べる
        Some(state) if state.found.is_empty() => changes(&rebased(state, cwd, &block, &notify).block, &block),
        Some(state) => state.found,
        None => Vec::new(),
    };
    save(session, &State { cwd: cwd.to_string(), block, notify, found: Vec::new() })?;
    drop_old_files();
    Ok((!changed.is_empty()).then(|| tr!("{}。この入力で確認済みとして扱います。{}", "{}. Your message counts as having seen this. {}", message(&changed), hint())))
}

fn drop_old_files() {
    let entries = fs::read_dir(state_dir()).into_iter().flatten().flatten();
    let mut files: Vec<_> = entries.filter(|e| e.file_name().to_string_lossy().starts_with("rs-watch-") && e.path().extension().is_some_and(|x| x == "json")).filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path()))).collect();
    files.sort();
    let over = files.len().saturating_sub(KEEP_FILES);
    for (_, path) in files.into_iter().take(over) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_settings_that_weaken_checks_block() {
        let folder = env::temp_dir().join(format!("gate-watch-{}", std::process::id()));
        fs::create_dir_all(&folder).expect("作業フォルダ");
        let path = folder.join("settings.json");
        let marks = |text: &str| {
            fs::write(&path, text).expect("設定");
            let (mut block, mut notify) = (Marks::new(), Marks::new());
            add_settings(&path, &mut block, &mut notify);
            (block, notify)
        };
        let base = marks(r#"{"permissions":{"deny":["a"]},"theme":"auto"}"#);
        assert_eq!(base, marks(r#"{"theme":"dark","permissions":{"deny":["a"]}}"#));
        let allowed = marks(r#"{"permissions":{"deny":["a"],"allow":["b"]}}"#);
        assert!(base.0 == allowed.0 && base.1 != allowed.1);
        assert_ne!(base.0, marks(r#"{"permissions":{"deny":[]}}"#).0);
        assert_ne!(base.0, marks("{").0);
        let _ = fs::remove_dir_all(folder);
    }
}
