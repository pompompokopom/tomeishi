// src/track/denials.rs
//! 守っている対象への拒否を数え、続いたら人間に知らせる。止めはしない。
//!
//! コードの品質の指摘は、直して書き直すのが正しいので数えない。

use super::store::Store;
use crate::lang::pick;
use crate::tr;

/// この回数から、終了時に知らせる。
const NOTICE_FROM: u32 = 3;

/// 拒否の理由から、守っている対象の種類を求める。(記録に使う名前, 表示する名前)。
fn guarded(reason: &str) -> Option<(&'static str, &'static str)> {
    let kinds = [
        ("SELF-", "self", pick("hook・設定", "hooks and settings")),
        ("SEC-0", "secret", pick("機密ファイル", "secret files")),
        ("TEST-CAGE-", "tests", pick("保護されたテスト", "protected tests")),
        ("SHELL-01", "hidden", pick("符号化されたコマンド", "encoded commands")),
    ];
    kinds.into_iter().find(|(head, ..)| reason.starts_with(head)).map(|(_, key, shown)| (key, shown))
}

/// 拒否の文に、別の方法で試さないよう書き添える。
pub fn with_advice(reason: &str) -> String {
    if guarded(reason).is_none() {
        return reason.to_string();
    }
    tr!("{reason}\n別の書き方や別のツールで試さず、止められたことをユーザーに伝えて相談する", "{reason}\nDo not retry with another wording or tool; tell the user it was blocked and ask")
}

/// 拒否を1回数える。
pub fn count(session: &str, reason: &str) -> Result<(), String> {
    let Some((key, shown)) = guarded(reason).filter(|_| !session.is_empty()) else { return Ok(()) };
    let mut store = Store::open(session)?;
    let name = format!("denied:{key}");
    let times = store.get(&name).and_then(|t| t.parse::<u32>().ok()).unwrap_or(0) + 1;
    store.put(&name, times.to_string());
    if times >= NOTICE_FROM {
        store.put(&format!("note:denied:{key}"), tr!("{shown}への操作が {times}回拒否された。別の方法で試していないか確認してください", "Operations on {shown} were denied {times} times. Please check whether the agent was trying other ways"));
    }
    store.save().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_guarded_targets_get_advice() {
        for reason in ["SELF-01 x", "SEC-01 x", "TEST-CAGE-01 x", "SHELL-01 x"] {
            assert_ne!(with_advice(reason), reason);
        }
        for reason in ["PY-EXC-01 x", "SEC-KEY-01 x", "GEN-SIZE-01 x", "SHELL-02 x", "GIT-01 x"] {
            assert_eq!(with_advice(reason), reason);
        }
    }
}
