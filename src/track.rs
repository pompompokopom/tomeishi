// src/track.rs
//! 操作の記録。AI の操作の直前と直後を比べ、AI が増やした指摘だけを積み上げる。

pub mod denials;
pub mod diff;
pub mod events;
pub mod files;
pub mod git;
pub mod lost;
pub mod places;
pub mod process;
pub mod store;
pub mod sync;
pub mod turn;
