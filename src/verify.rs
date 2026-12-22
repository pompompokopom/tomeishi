// src/verify.rs
//! Stop: 今回 AI が変更した分だけを検証する。
//!
//! - 以前からの未コミットファイルや、人間・別セッションの変更では差し戻さない（件数だけ知らせる）。
//! - 道具の未導入や時間切れは「未検証」として知らせ、合格とは表示しない。
//! - 同じ指摘が2回続くか、差し戻しが上限に達したら、AI では直せないと判断して人間へ知らせる。

use crate::lang::pick;
use crate::tr;
use crate::audit::all_findings;
use crate::audit::size::{grown, is_new};
use crate::audit::weaken::breaks_cage;
use crate::auto::sha256_hex;
use crate::checks::check_files;
use crate::client::{Answer, BACK_MARK, BACK_MARK_EN};
use crate::common::file_name;
use crate::engine::budget;
use crate::exemptions::settle;
use crate::track::events::Event;
use crate::track::git::repo_root;
use crate::track::lost::{settle_lost, Settled};
use crate::track::store::{read_code, Store};
use crate::track::sync::{sync_repo, Origin};
use crate::watch;
use serde_json::Value;
use std::env;
use std::path::Path;

const MAX_BLOCKS: u32 = 3;
const MAX_SHOWN: usize = 20;
/// 検証の間にほかの操作が記録を変えた場合に、やり直す回数。
const MAX_ROUNDS: usize = 3;

#[derive(Default)]
struct Collected {
    files: Vec<String>,
    errors: Vec<String>,
    notes: Vec<String>,
    root: Option<String>,
    settled: Option<Settled>,
}

/// AI の操作で増え、いまも残っている指摘だけを、修正案付きで返す。2つ目は、止めずに知らせるもの。
fn audit_touched(store: &Store, files: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut errors, mut notes) = (Vec::new(), Vec::new());
    for path in files {
        errors.extend(breaks_cage(path));
        let Some(content) = read_code(path) else { continue };
        budget::start();
        let everything = all_findings(path, &content);
        if budget::exceeded() {
            errors.push(tr!("GATE-01 {path}: 検査が時間内に終わらない → ファイルを分ける", "GATE-01 {path}: The check did not finish in time → Split the file"));
        }
        let known = store.sizes_at_start(path);
        let (new, old): (Vec<_>, Vec<_>) = store.remaining(path, &everything).into_iter().partition(|f| is_new(f, &known));
        notes.extend(old.iter().filter_map(|f| grown(path, f, &known)));
        for (finding, number) in settle(&store.session, path, &content, new, &everything) {
            let note = number.map(|n| tr!("（免除には、ユーザーが入力欄の先頭に [Allow {n}] と書く承認が必要）", " (To exempt it, the user must start a message with [Allow {n}])")).unwrap_or_default();
            errors.push(finding.describe(path) + &note);
        }
    }
    (errors, notes)
}

fn collect(store: &mut Store, cwd: &str) -> Collected {
    let mut found = Collected::default();
    let mut look = || -> Result<(), String> {
        found.root = repo_root(cwd)?;
        found.settled = Some(settle_lost(store)?);
        // 最後の操作の後に変わった分は AI の変更に含めない
        found.root.as_ref().map_or(Ok(()), |root| sync_repo(store, root, Origin::Foreign))
    };
    if let Err(why) = look() {
        // 記録済みの変更の検証は続け、確認できなかったことを知らせる
        found.notes.push(tr!("Git の状態を読めず、最後の操作の後の変化は未検証（{why}）", "Cannot read the Git state, so changes after the last operation are unverified ({why})"));
    }
    let touched = store.touched();
    found.files = touched.iter().map(|t| t.0.clone()).filter(|p| Path::new(p).is_file()).collect();
    let (errors, grown) = audit_touched(store, &found.files);
    found.errors = errors;
    found.notes.extend(grown);
    found.notes.extend(touched.iter().filter(|t| !t.1).map(|t| tr!("{}: 内容を確認できず、差分は未検査", "{}: could not be read, so its changes were not checked", file_name(&t.0))));
    let others: Vec<String> = store.foreign().into_iter().filter(|p| !touched.iter().any(|t| t.0 == *p)).collect();
    if !others.is_empty() {
        let names = others.iter().take(3).map(|p| file_name(p)).collect::<Vec<_>>().join(pick("、", ","));
        found.notes.push(tr!("AI の操作以外で変わったファイル {}件（{names} など）は対象外", "Not checked: {} file(s) changed by someone other than the AI ({names})", others.len()));
    }
    // 差し戻し中は消さず、終了するときに reset_turn でまとめて消す
    found.notes.extend(store.notes());
    if !found.files.is_empty() && store.get("seen").is_none() {
        found.notes.push(tr!("作業開始時点の記録がないため、変更の一部を確認できていない可能性がある", "There is no record of the starting state, so some changes may have been missed"));
    }
    found
}

/// 人間への通知。
fn notify(title: &str, lines: &[String]) -> Answer {
    let mut shown: Vec<String> = lines.iter().take(MAX_SHOWN).map(|s| format!("- {s}")).collect();
    if lines.len() > MAX_SHOWN {
        shown.push(tr!("- ほか {}件", "- {} more", lines.len() - MAX_SHOWN));
    }
    Answer::Note(tr!("[検証ゲート] {title}\n{}", "[Stop check] {title}\n{}", shown.join("\n")))
}

/// 差し戻しの回数を数え、結果を決める。
fn conclude(store: &mut Store, errors: Vec<String>, notes: Vec<String>) -> Answer {
    if errors.is_empty() {
        store.put("stops", "0");
        store.put("digest", "");
        store.reset_turn();
        return if notes.is_empty() { Answer::Pass } else { notify(pick("未検証・対象外の項目があります", "Some items were not verified or not covered"), &notes) };
    }
    let mut sorted = errors.clone();
    sorted.sort();
    let digest = sha256_hex(sorted.join("\n").as_bytes());
    let count = store.get("stops").and_then(|t| t.parse::<u32>().ok()).unwrap_or(0) + 1;
    let repeated = store.get("digest") == Some(digest.as_str());
    if !repeated && count <= MAX_BLOCKS {
        store.put("stops", count.to_string());
        store.put("digest", digest);
        let shown = errors.iter().take(MAX_SHOWN).cloned().collect::<Vec<_>>().join("\n");
        let rest = if errors.len() > MAX_SHOWN { tr!("\nほか {}件", "\n{} more", errors.len() - MAX_SHOWN) } else { String::new() };
        return Answer::Block(tr!("{BACK_MARK}: 差し戻し {count}/{MAX_BLOCKS}】今回の変更で増えた次の問題を直してください。\n{shown}{rest}", "{BACK_MARK_EN} {count}/{MAX_BLOCKS}] Fix these problems added by this change.\n{shown}{rest}"));
    }
    store.put("stops", "0");
    store.put("digest", "");
    store.reset_turn();
    let reason = if repeated { tr!("同じ指摘が続いたため", "the same problems came back") } else { tr!("差し戻しが{MAX_BLOCKS}回を超えたため", "more than {MAX_BLOCKS} attempts") };
    notify(&tr!("不合格のまま終了（{reason}、人間の確認が必要）", "Ended without passing ({reason}; a person needs to check)"), &[errors, notes].concat())
}

/// 終了してよいかを判定する。
pub fn evaluate_stop(payload: &Value) -> Result<Answer, String> {
    let session = Event::new(payload).session;
    let given = payload.get("cwd").and_then(Value::as_str).unwrap_or("");
    let cwd = if given.is_empty() { env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default() } else { given.to_string() };
    let mut last = Vec::new();
    for _ in 0..MAX_ROUNDS {
        let mut notes = watch::notices(session, given);
        let mut store = Store::open(session)?;
        if !store.has_records() {
            notes.push(tr!("このセッションの作業記録がないため、変更を確認していない", "There is no record of this session, so changes were not checked"));
            return Ok(notify(pick("未検証", "Not verified"), &notes));
        }
        let mut found = collect(&mut store, &cwd);
        let seen = store.save()?;
        if let Some(settled) = found.settled {
            settled.finish(); // 記録に取り込んで保存した後で消す
        }
        notes.append(&mut found.notes);
        if !found.files.is_empty() {
            // テストの実行には時間がかかるため、記録を閉じてから行う（同じセッションのほかの記録を待たせない）
            let report = check_files(&found.files, found.root.as_deref().unwrap_or(&cwd));
            found.errors.extend(report.errors);
            notes.extend(report.unverified);
        }
        let mut store = Store::open(session)?;
        if store.revision() == seen {
            let answer = conclude(&mut store, found.errors, notes);
            store.save()?;
            return Ok(answer);
        }
        last = [found.errors, notes].concat();
    }
    // 記録は消さず、次の終了時に検査する
    last.insert(0, tr!("検証の間も変更が続いたため、最後の変更は未検証（次の終了時に検査する）", "Files kept changing during the check, so the latest changes are unverified (they will be checked next time)"));
    Ok(notify(pick("未検証", "Not verified"), &last))
}

/// 判定できなかった場合。止め続けず、2回目は未検証として人間へ知らせる。
pub fn give_up(payload: &Value, why: &str) -> Answer {
    if payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false) {
        notify(pick("未検証", "Not verified"), &[tr!("検証ゲートの異常: {why}", "Stop check error: {why}")])
    } else {
        Answer::Block(tr!("【検証ゲートの異常: {why}】変更は未検証です。", "[Stop check error: {why}] The changes are unverified."))
    }
}
