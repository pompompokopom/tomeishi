// src/engine/budget.rs
//! 1回の判定に使える時間。超えたら印を残し、途中の結果がどうであっても許可しない。

use std::cell::Cell;
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(5);
const STEPS_PER_CHECK: u32 = 8192;

thread_local! {
    static UNTIL: Cell<Option<Instant>> = const { Cell::new(None) };
    static STEPS: Cell<u32> = const { Cell::new(0) };
    static SPENT: Cell<bool> = const { Cell::new(false) };
}

/// 計測を始める。
pub fn start() {
    UNTIL.with(|u| u.set(Some(Instant::now() + LIMIT)));
    SPENT.with(|s| s.set(false));
}

/// 時間を超えていれば true。時計は、決まった手数ごとに見る。
pub fn spent() -> bool {
    let steps = STEPS.with(|s| {
        s.set(s.get().wrapping_add(1));
        s.get()
    });
    if steps.is_multiple_of(STEPS_PER_CHECK) && UNTIL.with(Cell::get).is_some_and(|until| Instant::now() > until) {
        SPENT.with(|s| s.set(true));
    }
    exceeded()
}

/// 途中で打ち切ったか。
pub fn exceeded() -> bool {
    SPENT.with(Cell::get)
}
