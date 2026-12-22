// src/main.rs
//! hook の入口。判定できない入力・時間切れ・異常終了は、許可せずに終える。
//!
//! 使い方: tomeishi <pre-tool|post-tool|stop|prompt> [--client claude|codex|antigravity]

mod audit;
mod auto;
mod checks;
mod client;
mod common;
mod engine;
mod exemptions;
mod lang;
mod patch;
mod pre_tool;
mod track;
mod verify;
mod watch;

use crate::lang::pick;
use crate::client::{Answer, Client, Phase, Reply};
use crate::common::Decision;
use crate::track::denials;
use crate::track::events::Event;
use crate::track::turn::{begin_turn, end_turn, Turn};
use serde_json::Value;
use std::env;
use std::io::{self, Read, Write};
use std::process::{self, ExitCode};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// 深い入れ子の入力でも、スタック不足で異常終了しないための大きさ。
const STACK: usize = 256 * 1024 * 1024;
const MAX_INPUT: u64 = 64 * 1024 * 1024;

type Work = fn(Client, &Value) -> Answer;
type Failed = fn(&Value, &str) -> Answer;

fn finish(reply: Reply) -> ExitCode {
    if let Some(text) = reply.out {
        let _ = writeln!(io::stdout(), "{text}");
    }
    if let Some(text) = reply.err {
        let _ = writeln!(io::stderr(), "{text}");
    }
    ExitCode::from(reply.code)
}

fn read_payload(client: Client) -> Result<Value, String> {
    let mut raw = Vec::new();
    io::stdin().take(MAX_INPUT + 1).read_to_end(&mut raw).map_err(|e| format!("stdin read error: {e}"))?;
    if raw.len() as u64 > MAX_INPUT {
        return Err("Hook stdin payload is too large".to_string());
    }
    if raw.trim_ascii().is_empty() {
        return Err("Empty hook stdin payload (Fail-Closed)".to_string());
    }
    let value: Value = serde_json::from_slice(&raw).map_err(|e| format!("invalid JSON: {e}"))?;
    if !value.is_object() {
        return Err("Hook stdin payload must be a JSON object".to_string());
    }
    client.normalize(value)
}

/// 別のスレッドで処理する。hook の制限時間より前に自分で終え、時間切れと異常終了は failed に任せる。
fn guarded(client: Client, phase: Phase, seconds: u64, work: Work, failed: Failed) -> ExitCode {
    let payload = match read_payload(client) {
        Ok(payload) => payload,
        Err(why) => return finish(client.render(phase, Answer::Block(format!("[TOMEISHI_FAIL_CLOSED] {why}")))),
    };
    let (send, receive) = mpsc::channel();
    let copy = payload.clone();
    let worker = thread::Builder::new().stack_size(STACK).spawn(move || {
        let _ = send.send(work(client, &copy));
    });
    let why = match worker.map(|_| receive.recv_timeout(Duration::from_secs(seconds))) {
        Ok(Ok(answer)) => return finish(client.render(phase, answer)),
        Ok(Err(mpsc::RecvTimeoutError::Timeout)) => pick("判定が時間内に終わりません", "The check did not finish in time"),
        _ => pick("判定中に異常終了しました", "The check crashed"),
    };
    let reply = client.render(phase, failed(&payload, why));
    let code = i32::from(reply.code);
    let _ = finish(reply);
    process::exit(code) // 残ったスレッドを待たずに終える
}

fn text<'a>(payload: &'a Value, key: &str) -> &'a str {
    payload.get(key).and_then(Value::as_str).unwrap_or("")
}

fn pre_tool(client: Client, payload: &Value) -> Answer {
    if !matches!(text(payload, "hook_event_name"), "" | "PreToolUse") {
        return Answer::Pass;
    }
    let session = text(payload, "session_id");
    match watch::check(session, text(payload, "cwd")) {
        Ok(None) => {}
        Ok(Some(tamper)) => return Answer::Block(format!("[TOMEISHI_DENY] {tamper}")),
        Err(why) => return Answer::Block(tr!("[TOMEISHI_FAIL_CLOSED] 書き換えの監視に失敗: {why}", "[TOMEISHI_FAIL_CLOSED] Tamper check failed: {why}")),
    }
    let result = pre_tool::evaluate_pre_tool_with_session(payload, session);
    let answer = match result.decision {
        Decision::Deny => {
            if let Err(why) = denials::count(session, &result.reason) {
                let _ = writeln!(io::stderr(), "[GATE_TRACK_ERROR] {why}");
            }
            return Answer::Block(format!("[TOMEISHI_DENY] {}", denials::with_advice(&result.reason)));
        }
        Decision::Allow => Answer::Pass,
        Decision::Ask if auto::approve_if_active(payload, &result) => Answer::Approve(tr!("[Auto] 自動承認: {}", "[Auto] Approved: {}", result.reason)),
        Decision::Ask if client == Client::Codex => match exemptions::take_action(payload, &result.reason) {
            Ok(None) => Answer::Pass,
            Ok(Some(number)) => {
                return Answer::Block(tr!(
                    "[TOMEISHI_DENY] [要承認] {}\nユーザーが入力欄の先頭に [Allow {number}] と書いて承認した後、同じ操作をもう一度行う（承認は1回だけ有効）", "[TOMEISHI_DENY] [Approval needed] {}\nRepeat the same operation after the user approves it by starting a message with [Allow {number}] (valid once)",
                    result.reason
                ))
            }
            Err(why) => return Answer::Block(tr!("[TOMEISHI_DENY] [要承認] {}（承認を受け付けられません: {why}）", "[TOMEISHI_DENY] [Approval needed] {} (approval is not available: {why})", result.reason)),
        },
        Decision::Ask => Answer::Ask(tr!("[要承認] {}", "[Approval needed] {}", result.reason)),
    };
    let recorded = if session.is_empty() { Ok(()) } else { Event::new(payload).before(result.decision == Decision::Ask && client != Client::Codex) };
    if let Err(why) = recorded {
        // 記録の失敗は判定を変えず、未検証として残す
        let left = Event::new(payload).lost(&tr!("操作直前の記録に失敗（{why}）", "Could not record the state before an operation ({why})")).err().map(|e| tr!("、失敗の印も残せません: {e}", "; could not note the failure either: {e}"));
        let _ = writeln!(io::stderr(), "{}", tr!("[GATE_TRACK_ERROR] 直前の状態を記録できません（変更は未検証になります）: {why}{}", "[GATE_TRACK_ERROR] Cannot record the state before the operation (the change will be unverified): {why}{}", left.unwrap_or_default()));
    }
    answer
}

fn pre_tool_failed(_: &Value, why: &str) -> Answer {
    Answer::Block(tr!("[TOMEISHI_FAIL_CLOSED] {why} → 操作を短く分けるか、内容をユーザーに示して相談する", "[TOMEISHI_FAIL_CLOSED] {why} → Split the operation, or show it to the user and discuss"))
}

/// 操作の直後。変更を記録し、hook や設定が操作中に書き換わっていれば、その場で知らせる。
fn post_tool(_: Client, payload: &Value) -> Answer {
    let mut lines: Vec<String> = Vec::new();
    match watch::check(text(payload, "session_id"), text(payload, "cwd")) {
        Ok(found) => lines.extend(found),
        Err(why) => lines.push(tr!("書き換えの監視に失敗: {why}", "Tamper check failed: {why}")),
    }
    if let Err(why) = Event::new(payload).after() {
        lines.push(record_failure(payload, &why));
    }
    if lines.is_empty() { Answer::Pass } else { Answer::Block(lines.join("\n")) }
}

fn record_failure(payload: &Value, why: &str) -> String {
    let left = Event::new(payload).lost(&tr!("操作直後の記録に失敗したため、変更の一部は未検証（{why}）", "Some changes are unverified because recording after an operation failed ({why})")).err();
    tr!("[track_edits] 変更の記録に失敗しました（未検証になります）: {why}{}", "[track_edits] Could not record the change (it will be unverified): {why}{}", left.map(|e| tr!("、失敗の印も残せません: {e}", "; could not note the failure either: {e}")).unwrap_or_default())
}

fn post_tool_failed(payload: &Value, why: &str) -> Answer {
    Answer::Block(record_failure(payload, why))
}

fn stop(client: Client, payload: &Value) -> Answer {
    // 人間の中断やエラーでの終了では、作業を続けさせない
    let interrupted = !matches!(text(payload, "termination"), "" | "NO_TOOL_CALL");
    let answer = if interrupted { Answer::Pass } else { verify::evaluate_stop(payload).unwrap_or_else(|why| verify::give_up(payload, &why)) };
    if client == Client::Claude || matches!(answer, Answer::Block(_)) {
        return answer;
    }
    auto::on_stop(payload);
    if client == Client::Antigravity {
        if let Err(why) = end_turn(text(payload, "session_id")) {
            let _ = writeln!(io::stderr(), "{}", tr!("[GATE_TRACK_ERROR] 作業の終わりを記録できません: {why}", "[GATE_TRACK_ERROR] Cannot record the end of the turn: {why}"));
        }
    }
    answer
}

fn prompt(client: Client, payload: &Value) -> Answer {
    let note = |message: Option<String>| message.map_or(Answer::Pass, Answer::Note);
    if client == Client::Codex && client::is_echo(text(payload, "prompt")) {
        return Answer::Pass;
    }
    if client != Client::Antigravity {
        return note(auto::on_prompt(payload));
    }
    // 入力の通知がないので、モデルの呼び出しごとに届く直近の入力から、新しい入力を見分ける
    let by_human = payload.get("by_human").and_then(Value::as_bool).unwrap_or(false);
    match begin_turn(text(payload, "session_id"), text(payload, "prompt")) {
        Ok(Turn::Same) => Answer::Pass,
        Ok(Turn::New) if by_human => note(auto::on_prompt(payload)),
        Ok(_) => Event::new(payload).prompt().err().map_or(Answer::Pass, |why| prompt_failed(payload, &why)),
        Err(why) => prompt_failed(payload, &why),
    }
}

fn prompt_failed(_: &Value, why: &str) -> Answer {
    Answer::Note(tr!("[検証ゲート] 作業開始時点を記録できず、このターンの検証は不完全になります（{why}）", "[Stop check] Could not record the starting state, so checks for this turn will be incomplete ({why})"))
}

fn auto_stop(_: Client, payload: &Value) -> Answer {
    auto::on_stop(payload);
    Answer::Pass
}

/// --client の値。書き間違いを Claude Code とみなすと止め方を誤るため、知らない名前は None。
fn chosen_client(args: &[String]) -> Option<Client> {
    match args.iter().position(|a| a == "--client") {
        None => Some(Client::Claude),
        Some(at) => args.get(at + 1).and_then(|n| Client::parse(n)),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let name = args.first().map_or("pre-tool", String::as_str);
    let Some(client) = chosen_client(&args) else {
        let why = pick("[TOMEISHI_FAIL_CLOSED] --client には claude、codex、antigravity のどれかを指定する", "[TOMEISHI_FAIL_CLOSED] --client must be claude, codex or antigravity");
        return finish(Client::Claude.render(Phase::Pre, Answer::Block(why.to_string())));
    };
    let quiet: Failed = |_, _| Answer::Pass;
    let soft = |code: ExitCode| if code == ExitCode::from(2) { ExitCode::SUCCESS } else { code };
    match (name, args.get(1).map(String::as_str)) {
        ("pre-tool", _) => guarded(client, Phase::Pre, 12, pre_tool, pre_tool_failed),
        ("post-tool", _) => guarded(client, Phase::Post, 26, post_tool, post_tool_failed),
        ("stop", _) => guarded(client, Phase::Stop, 170, stop, verify::give_up),
        // 失敗しても、人間の入力や終了は止めない
        ("prompt", _) | ("auto", Some("prompt")) => soft(guarded(client, Phase::Prompt, 9, prompt, prompt_failed)),
        ("auto", Some("stop")) => soft(guarded(client, Phase::Post, 9, auto_stop, quiet)),
        ("version", _) => finish(Reply { out: Some(format!("tomeishi {}", env!("CARGO_PKG_VERSION"))), ..Reply::default() }),
        (other, _) => finish(client.render(Phase::Pre, Answer::Block(format!("[TOMEISHI_FAIL_CLOSED] unknown subcommand: {other}")))),
    }
}
