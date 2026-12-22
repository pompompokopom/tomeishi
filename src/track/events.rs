// src/track/events.rs
//! hook の呼び出しごとの記録。直前・直後・人間の入力を扱う。

use crate::lang::pick;
use crate::tr;
use super::files::lock;
use super::git::{path_key, repo_root};
use super::lost::lost_file;
use super::store::{signature, Store};
use super::sync::{known_before, record, sync_repo, Origin, MAX_ROOTS};
use crate::auto::sha256_hex;
use crate::engine::fsutil::is_dir;
use crate::engine::tools::{is_reading_tool, runs_shell, strings};
use crate::engine::track_info::{command_scope, is_read_only_text};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

type Outcome = Result<(), String>;

/// 実行中の操作の記録。
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Marker {
    pub(super) roots: Vec<String>,
    pub(super) origin: Origin,
    pub(super) asking: bool,
    pub(super) paths: Vec<String>,
    count: u32,
}

/// hook の入力のうち、記録に使う項目。
pub struct Event<'a> {
    payload: &'a Value,
    pub session: &'a str,
    tool: &'a str,
    cwd: &'a str,
}

fn is_write_tool(tool: &str) -> bool {
    matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "ApplyPatch")
}

pub(super) fn load(text: Option<&str>) -> Marker {
    text.and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default()
}

/// 編集の入力に書かれたファイル。
fn target_of(input: &Value) -> Option<&str> {
    ["file_path", "notebook_path"].iter().find_map(|k| input.get(k).and_then(Value::as_str).filter(|t| !t.is_empty()))
}

impl<'a> Event<'a> {
    pub fn new(payload: &'a Value) -> Self {
        let text = |key: &str| payload.get(key).and_then(Value::as_str).unwrap_or("");
        Self { payload, session: text("session_id"), tool: text("tool_name"), cwd: text("cwd") }
    }

    fn input(&self) -> &'a Value {
        self.payload.get("tool_input").unwrap_or(&Value::Null)
    }

    /// 番号のある操作か。
    fn number(&self) -> Option<&'a str> {
        self.payload.get("tool_use_id").and_then(Value::as_str).filter(|t| !t.is_empty())
    }

    /// 操作の記録の名前。番号のない操作は、入力の内容で区別する。
    fn key(&self) -> String {
        self.number().map_or_else(|| format!("open:{}", sha256_hex(self.input().to_string().as_bytes())), |n| format!("open:{n}"))
    }

    /// 編集ツールが書くファイル。パッチは、1つの操作で複数のファイルを書く。
    fn edited(&self) -> Vec<String> {
        let files = self.input().get("files").and_then(Value::as_array).filter(|_| self.tool == "ApplyPatch");
        let raw: Vec<&str> = files.map_or_else(|| target_of(self.input()).into_iter().collect(), |all| all.iter().filter_map(target_of).collect());
        raw.into_iter().filter(|_| is_write_tool(self.tool)).map(|p| path_key(p, self.cwd)).collect()
    }

    /// 直前の状態を記録しなくてよい操作か。中身の分からないツールは、変更し得るものとして扱う。
    fn is_read_only(&self) -> bool {
        if matches!(self.tool, "Read" | "Grep" | "Glob") {
            return true;
        }
        let mut items = Vec::new();
        strings(self.input(), "", 0, &mut items);
        let commands: Vec<&String> = items.iter().filter(|(k, _)| runs_shell(k)).map(|(_, v)| v).collect();
        if commands.is_empty() {
            return is_reading_tool(self.tool);
        }
        commands.iter().all(|c| is_read_only_text(c, self.tool, self.cwd))
    }

    fn mark(&self, store: &mut Store, mut marker: Marker) {
        let key = self.key();
        let before = if self.number().is_some() { 0 } else { load(store.get(&key)).count };
        marker.count = before + 1;
        store.put(&key, serde_json::to_string(&marker).unwrap_or_default());
    }

    /// 許可・確認になった操作の直前に呼ぶ。
    pub fn before(&self, asking: bool) -> Outcome {
        let paths = self.edited();
        if !paths.is_empty() {
            let mut store = Store::open(self.session)?;
            for path in &paths {
                match store.known(path) {
                    None => record(&mut store, path, Origin::Baseline, None)?,
                    Some((sig, _)) if sig != signature(path) => record(&mut store, path, Origin::Foreign, None)?,
                    Some(_) => {}
                }
            }
            self.mark(&mut store, Marker { asking, paths, ..Marker::default() });
            return store.save().map(drop);
        }
        if is_write_tool(self.tool) || self.is_read_only() {
            return Ok(());
        }
        let command = self.input().get("command").and_then(Value::as_str);
        let (folders, restoring) = command.map_or_else(|| (vec![self.cwd.to_string()], false), |c| command_scope(c, self.tool, self.cwd));
        let (roots, complete) = roots(&folders)?;
        let mut store = Store::open(self.session)?;
        let marks = store.open_marks(true);
        let busy: Vec<Marker> = marks.iter().map(|(_, v)| load(Some(v))).filter(|m| !m.asking).collect();
        for root in &roots {
            // 実行中の操作があれば、変化を人間のものと決めつけない
            if !busy.iter().any(|m| m.roots.contains(root)) {
                sync_repo(&mut store, root, Origin::Foreign)?;
            }
        }
        if roots.is_empty() {
            store.put("note:nogit", pick("Git 管理外のため、シェルや MCP 経由の変更は未検査", "Not a Git repository, so changes made through the shell or MCP were not checked"));
        }
        if !complete {
            store.put("note:roots", tr!("1つのコマンドで {MAX_ROOTS}件を超えるリポジトリを操作したため、超えた分は未検査", "One command touched more than {MAX_ROOTS} repositories; the rest were not checked"));
        }
        let origin = if restoring { Origin::Restored } else { Origin::Ai };
        self.mark(&mut store, Marker { roots, origin, asking, ..Marker::default() });
        store.save().map(drop)
    }

    /// 操作の直後に呼ぶ。直前の記録がある操作だけを AI の変更として扱う。
    pub fn after(&self) -> Outcome {
        let mut store = Store::open(self.session)?;
        let key = self.key();
        let mut marker = load(store.get(&key));
        for path in self.edited() {
            attribute_edit(&mut store, &path)?;
        }
        for root in &marker.roots {
            sync_repo(&mut store, root, marker.origin)?;
        }
        if marker.count > 1 {
            marker.count -= 1;
            store.put(&key, serde_json::to_string(&marker).unwrap_or_default());
        } else {
            store.drop_key(&key);
        }
        store.save().map(drop)
    }

    /// 入力時点の状態を基準にする。実行中の操作があれば、そこまでの変化は AI のものとして数える。
    pub fn prompt(&self) -> Outcome {
        let mut store = Store::open(self.session)?;
        store.put("stops", "0");
        store.put("digest", "");
        store.forget_denials();
        store.cleanup();
        store.save()?;
        let root = repo_root(self.cwd)?;
        let mut store = Store::open(self.session)?;
        let running: Vec<Marker> = store.open_marks(true).iter().map(|(_, v)| load(Some(v))).collect();
        for marker in &running {
            for busy in &marker.roots {
                sync_repo(&mut store, busy, if marker.asking { Origin::Foreign } else { marker.origin })?;
            }
        }
        if let Some(root) = root.filter(|r| !running.iter().any(|m| m.roots.contains(r))) {
            sync_repo(&mut store, &root, Origin::Baseline)?;
        }
        store.put("seen", "1");
        store.save().map(drop)
    }

    /// 記録できなかったことを残し、完了前検証で「未検証」と表示させる。記録がロック中でも残せるよう、別のファイルに書く。
    pub fn lost(&self, text: &str) -> Outcome {
        let path = lost_file(self.session);
        let _held = lock(&path.with_extension("lock"))?;
        let mut file = OpenOptions::new().create(true).append(true).open(path).map_err(|e| e.to_string())?;
        writeln!(file, "{}", json!({ "marker": self.key(), "text": text })).map_err(|e| e.to_string())
    }
}

/// 編集ツールで変わった1ファイルを、AI の変更として記録する。
pub(super) fn attribute_edit(store: &mut Store, path: &str) -> Outcome {
    let known = store.known(path);
    if known.as_ref().is_some_and(|k| k.0 == signature(path)) {
        return Ok(());
    }
    let before = if known.is_none() { None } else { known_before(store, path, "", "", "")? };
    store.attribute(path, before.as_deref())
}

/// git を起動せずに求めた、リポジトリの場所。同じ場所を何度も調べないために使う。
fn repo_mark(folder: &str) -> Option<PathBuf> {
    Path::new(folder).ancestors().find(|f| f.join(".git").exists()).map(Path::to_path_buf)
}

/// (操作が関わるリポジトリ, すべて調べたか)。
fn roots(folders: &[String]) -> Result<(Vec<String>, bool), String> {
    let mut marks: Vec<(PathBuf, &String)> = Vec::new();
    for folder in folders.iter().filter(|f| is_dir(f)) {
        if let Some(mark) = repo_mark(folder).filter(|m| !marks.iter().any(|(k, _)| k == m)) {
            marks.push((mark, folder));
        }
    }
    let mut found: Vec<String> = Vec::new();
    for (_, folder) in marks.iter().take(MAX_ROOTS) {
        found.extend(repo_root(folder)?.filter(|r| !found.contains(r)));
    }
    Ok((found, marks.len() <= MAX_ROOTS))
}
