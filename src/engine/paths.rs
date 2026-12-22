// src/engine/paths.rs
//! 引数が指し得るパスを求め、保護対象・機密に当たるかを調べる。
//!
//! 不明な部分（WILD）を含む値は、保護対象に一致し得るときだけ「可能性あり」とする。
//! "$X" のように手掛かりが何もない値は対象にしない（普段の操作をすべて確認にしないため）。

use super::fsutil;
use super::scope::{home, native_path, Arg};
use super::tokens::{unique, WILD};
use crate::common::{canonicalize_path, check_cage, canonicalize_text, is_sensitive_path, path_variants};
use crate::rx;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

const MAX_GLOB_HITS: usize = 200;
const MAX_VALUE: usize = 4096;
const GATE_FILES: [&str; 5] = [".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".gemini/config/hooks.json", ".agents/hooks.json"];

rx! {
    SELF_GATE_DENY_RE = r"(?i)/\.(?:claude|codex|gemini)/hooks(?:/|$)|/\.claude/settings[^/]*\.json$|/\.codex/hooks\.json$|/\.gemini/config/hooks\.json$|/\.agents/hooks\.json$|/(?:etc|openai)/codex/(?:hooks\.json|requirements\.toml)$|/claude-?code/managed-settings(?:\.json$|\.d(?:/|$))|/\.git/(?:(?:modules|worktrees)/(?:[^/]+/)+)?hooks(?:/|$)|/\.githooks(?:/|$)|/\.claude/state(?:/|$)";
    SELF_GATE_ASK_RE = r"(?i)/\.claude/(?:claude\.md|rules(?:_ondemand)?(?:/|$))|/\.codex/(?:config\.toml|agents\.md|rules(?:/|$)|rulebooks(?:/|$))|/\.gemini/(?:gemini\.md|rules(?:/|$)|config/(?:config|mcp_config)\.json$)|/\.git/(?:(?:modules|worktrees)/(?:[^/]+/)+)?(?:config(?:\.worktree)?|info/[^/]+)$|/\.gitconfig$|/\.config/git/|/\.claude\.json$|/\.husky(?:/|$)|/\.mcp\.json$|/\.claude/mcp\.json$";
    CLAUDE_DIR_RE = r"(?i)/\.(?:claude|codex|gemini(?:/config)?)/?$";
    ALIAS_HINT_RE = r"(?i)(?:claude|git|githoo|settin|manage)~\d";
    PLAIN_NAME_RE = r"[A-Za-z0-9_\-][A-Za-z0-9_.\-]*[A-Za-z0-9_]|[A-Za-z0-9_]";
}

type Cache = RefCell<HashMap<(String, Vec<String>), Rc<Vec<String>>>>;

thread_local! {
    static CANONICAL: Cache = RefCell::new(HashMap::new());
    static FORMS: RefCell<HashMap<String, Rc<Vec<String>>>> = RefCell::new(HashMap::new());
}

/// どこまでを保護対象とみなすか。
#[derive(Clone, Copy, Default)]
pub struct Reach {
    /// 保護対象を含むフォルダ（ホーム、.claude、.git など）も含める。
    pub ancestors: bool,
    /// .claude フォルダそのものも含める。
    pub claude_dir: bool,
}

pub const EXACT: Reach = Reach { ancestors: false, claude_dir: false };
pub const WITH_DIR: Reach = Reach { ancestors: false, claude_dir: true };

/// -ofile、--opt=path、key=path、PowerShell の a,b から、パスになり得る部分を取り出す。
fn spellings(value: &str) -> Vec<String> {
    let mut out = vec![value];
    out.extend(value.split_once('=').map(|p| p.1));
    if value.starts_with('-') && value.chars().count() > 2 {
        out.push(&value[value.char_indices().nth(2).map_or(value.len(), |(i, _)| i)..]);
        out.push(value.split_once(':').map_or(value, |p| p.1));
    }
    if value.contains(',') {
        out.extend(value.split(','));
    }
    out.into_iter().filter(|v| !v.is_empty() && v.len() < MAX_VALUE && !v.contains('\n')).map(|v| v.trim_matches(['"', '\'']).to_string()).collect()
}

fn safe_variants(path: &str) -> Vec<String> {
    // HEAD~1 や aux のような、パスではない引数もここに来る。保護対象の短縮名に見えるものだけ拒否側へ倒す
    path_variants(path).unwrap_or_else(|_| if ALIAS_HINT_RE.is_match(path) { vec!["/.claude/hooks/".into()] } else { Vec::new() })
}

fn folder_forms(folder: &str) -> Rc<Vec<String>> {
    if let Some(found) = FORMS.with(|f| f.borrow().get(folder).cloned()) {
        return found;
    }
    let made = Rc::new(safe_variants(folder));
    FORMS.with(|f| f.borrow_mut().insert(folder.to_string(), Rc::clone(&made)));
    made
}

/// 1つのパスの表記をそろえる。実在しないファイルは、フォルダの分だけを調べて使い回す。
fn forms(path: &str) -> Vec<String> {
    let cut = path.rfind(['/', '\\']).map_or(0, |i| i + 1);
    let (folder, name) = path.split_at(cut);
    let plain = !folder.is_empty() && PLAIN_NAME_RE.is_full(name);
    if !plain || fsutil::exists(path) {
        return safe_variants(path);
    }
    let bases = folder_forms(folder);
    if bases.is_empty() {
        return safe_variants(path);
    }
    bases.iter().map(|b| format!("{}/{}", b.trim_end_matches('/'), name.to_lowercase())).collect()
}

/// 値を、取り得るすべての現在地を基準に正規化する。先頭に / を付けて返す。
pub fn canonical_paths(value: &str, cwds: &[String]) -> Rc<Vec<String>> {
    let key = (value.to_string(), cwds.to_vec());
    if let Some(found) = CANONICAL.with(|c| c.borrow().get(&key).cloned()) {
        return found;
    }
    let mut found = Vec::new();
    for item in unique(spellings(value)) {
        let text = canonicalize_text(&item).unwrap_or(item);
        let path = native_path(&text).replace("[^", "[!"); // Bash の [^x] は [!x] と同じ
        for cwd in cwds {
            let joined = fsutil::join(cwd, &path);
            let hits = if fsutil::has_magic(&path) { fsutil::glob(&joined) } else { Vec::new() };
            for candidate in [joined].into_iter().chain(hits.into_iter().take(MAX_GLOB_HITS)) {
                found.extend(forms(&candidate));
            }
        }
    }
    let made = Rc::new(unique(found.iter().map(|p| format!("/{}", p.trim_start_matches('/')))));
    CANONICAL.with(|c| c.borrow_mut().insert(key, Rc::clone(&made)));
    made
}

fn any_path(arg: &Arg, cwds: &[String], test: impl Fn(&str) -> bool) -> bool {
    arg.sure().iter().any(|v| canonical_paths(v, cwds).iter().any(|p| test(p)))
}

/// 確定した値が保護対象か。
pub fn is_protected(arg: &Arg, cwds: &[String], reach: Reach) -> bool {
    any_path(arg, cwds, |p| SELF_GATE_DENY_RE.is_match(p) || reach.claude_dir && CLAUDE_DIR_RE.is_match(p) || reach.ancestors && is_ancestor(p, cwds))
}

/// テストを変えてはいけない役割で、テストに当たるか。
pub fn is_caged(arg: &Arg, cwds: &[String]) -> bool {
    any_path(arg, cwds, |p| check_cage(p, "").is_some())
}

/// 規約や Git の設定など、書き込みに確認が要るパスか。
pub fn needs_approval(arg: &Arg, cwds: &[String]) -> bool {
    any_path(arg, cwds, |p| SELF_GATE_ASK_RE.is_match(p))
}

/// .git フォルダそのものか。
pub fn is_git_folder(arg: &Arg, cwds: &[String]) -> bool {
    any_path(arg, cwds, |p| p.trim_end_matches('/').ends_with("/.git"))
}

fn contains(folder: &str, inner: &str) -> bool {
    inner.starts_with(&format!("{}/", folder.trim_end_matches('/')))
}

fn is_ancestor(path: &str, cwds: &[String]) -> bool {
    if CLAUDE_DIR_RE.is_match(path) || path.ends_with("/.git") {
        return true;
    }
    let mut roots: Vec<String> = [".claude/hooks", ".codex/hooks", ".gemini/hooks", ".gemini/config"].iter().map(|n| format!("{}/{n}", home())).collect();
    roots.extend(cwds.iter().flat_map(|c| [format!("{c}/.claude"), format!("{c}/.git/hooks")]));
    roots.iter().filter(|r| fsutil::is_dir(r)).any(|r| contains(path, &slashed(r)))
}

/// ホームか、その上のフォルダか。
pub fn covers_home_gate(arg: &Arg, cwds: &[String]) -> bool {
    let inner = slashed(&home()) + "/";
    any_path(arg, cwds, |p| contains(p, &inner))
}

fn slashed(path: &str) -> String {
    format!("/{}", canonicalize_path(path).unwrap_or_default().trim_start_matches('/'))
}

/// (保護されたフォルダ, 保護されたファイル)。
fn gate_samples(cwds: &[String]) -> (Vec<String>, Vec<String>) {
    let bases: Vec<String> = [home()].into_iter().chain(cwds.iter().cloned()).collect();
    let mut folders: Vec<String> = bases.iter().flat_map(|b| [".claude", ".claude/hooks", ".claude/state", ".codex", ".codex/hooks", ".gemini/hooks", ".gemini/config"].map(|s| slashed(&format!("{b}/{s}")))).collect();
    folders.extend(cwds.iter().flat_map(|c| [".git/hooks", ".githooks"].map(|s| slashed(&format!("{c}/{s}")))));
    let files = bases.iter().flat_map(|b| GATE_FILES.map(|s| slashed(&format!("{b}/{s}")))).collect();
    (folders, files)
}

/// WILD を「どんな文字列にもなり得る」として、全体が一致するか。
fn wild_fits(pattern: &str, target: &str) -> bool {
    let pieces: Vec<&str> = pattern.split(WILD).collect();
    let (Some(first), Some(last)) = (pieces.first(), pieces.last()) else { return false };
    if pieces.len() == 1 {
        return pattern == target;
    }
    let Some(mut rest) = target.strip_prefix(first) else { return false };
    for piece in &pieces[1..pieces.len() - 1] {
        let Some(at) = rest.find(piece) else { return false };
        rest = &rest[at + piece.len()..];
    }
    rest.ends_with(last)
}

fn shape_may_touch(shape: &str, cwds: &[String]) -> bool {
    let text = native_path(&canonicalize_text(shape).unwrap_or_else(|_| shape.to_string())).replace('\\', "/");
    let rooted = text.to_lowercase().starts_with(&format!("{}/", home().replace('\\', "/").to_lowercase()));
    let (folders, files) = gate_samples(cwds);
    let bases: Vec<&str> = if text.starts_with(WILD) { vec![""] } else { cwds.iter().map(String::as_str).collect() };
    for base in bases {
        let joined = if base.is_empty() { text.clone() } else { fsutil::join(base, &text) };
        let Ok(canon) = canonicalize_path(&joined) else { return true };
        let full = format!("/{}", canon.trim_start_matches('/'));
        let known = if fsutil::has_drive(&text) || base.is_empty() { String::new() } else { slashed(base) };
        let ends: Vec<usize> = full.match_indices('/').map(|(i, _)| i).skip(1).chain([full.len()]).collect();
        for end in ends {
            let prefix = &full[..end];
            let own = prefix.strip_prefix(known.as_str()).unwrap_or(prefix);
            if !prefix.contains(WILD) || !(rooted || own.chars().any(|c| c != WILD && c.is_alphanumeric())) {
                continue;
            }
            if folders.iter().any(|p| wild_fits(prefix, p)) || end == full.len() && files.iter().any(|p| wild_fits(prefix, p)) {
                return true;
            }
        }
    }
    false
}

/// 不明な部分を含む値が、保護対象に一致し得るか。
pub fn may_touch_gate(arg: &Arg, cwds: &[String]) -> bool {
    let pieces = arg.patterns.iter().filter(|s| s.len() < MAX_VALUE).flat_map(|s| spellings(s));
    pieces.filter(|p| p.contains(WILD)).any(|p| shape_may_touch(&p, cwds))
}

/// 確定した値が、実在する機密ファイルを指すか。
pub fn secret_target(value: &str, cwds: &[String]) -> bool {
    canonical_paths(value, cwds).iter().any(|path| {
        let real = if fsutil::has_drive(&path[1..]) { &path[1..] } else { path };
        fsutil::is_file(real) && is_sensitive_path(real, true).is_some()
    })
}

/// フォルダの直下にある機密ファイルの名前。
pub fn secrets_in(folder: &str) -> Vec<String> {
    let mut names = fsutil::names_in(folder);
    names.sort();
    names.into_iter().take(2000).map(|n| (fsutil::join(folder, &n), n)).filter(|(p, _)| fsutil::is_file(p) && is_sensitive_path(p, true).is_some()).map(|(_, n)| n).collect()
}

/// 不明な部分を含む値が、実在する機密ファイルに一致し得るか。名前に手掛かりがあるときだけ調べる。
pub fn may_be_secret(arg: &Arg, cwds: &[String]) -> bool {
    arg.patterns.iter().filter(|s| s.len() < MAX_VALUE && !s.contains('\n')).any(|shape| {
        let text = native_path(&canonicalize_text(shape).unwrap_or_else(|_| shape.clone())).replace('\\', "/");
        let (folder, name) = text.rsplit_once('/').unwrap_or(("", &text));
        let hinted = name.starts_with('.') || name.chars().any(|c| c != WILD && c.is_alphanumeric());
        if folder.contains(WILD) || !name.contains(WILD) || !hinted {
            return false;
        }
        let pattern = name.to_lowercase();
        cwds.iter().any(|cwd| secrets_in(&fsutil::join(cwd, folder)).iter().any(|n| wild_fits(&pattern, &n.to_lowercase())))
    })
}
