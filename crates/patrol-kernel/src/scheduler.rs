//! Pure per-harness dispatch planning for pending candidate turns.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::value::js_utf16_cmp;

/// One pending candidate turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub card_id: String,
    pub order: i64,
    pub reviewer: bool,
    pub slot: String,
    pub harness: String,
}

fn map_get(map: &[(String, i64)], key: &str) -> Option<i64> {
    map.iter()
        .find(|(entry_key, _)| entry_key == key)
        .map(|(_, value)| *value)
}

/// Which pending turns may start now, respecting harness limits, active cap, blocked harnesses
/// and deterministic ordering.
pub fn plan_dispatch(
    pending: &[Pending],
    running: &[(String, i64)],
    limits: &[(String, i64)],
    max_active: i64,
    active: i64,
    blocked: &[String],
) -> Vec<Pending> {
    let mut used: Vec<(String, i64)> = running.to_vec();
    let mut out: Vec<Pending> = Vec::new();
    let mut ordered: Vec<Pending> = pending.to_vec();
    ordered.sort_by(|left, right| {
        left.order
            .cmp(&right.order)
            .then_with(|| js_utf16_cmp(&left.card_id, &right.card_id))
            .then_with(|| {
                let left_reviewer = if left.reviewer { 1 } else { 0 };
                let right_reviewer = if right.reviewer { 1 } else { 0 };
                left_reviewer.cmp(&right_reviewer)
            })
            .then_with(|| js_utf16_cmp(&left.slot, &right.slot))
    });
    for item in ordered {
        if active as i128 + out.len() as i128 >= max_active as i128 {
            break;
        }
        let harness_used = map_get(&used, &item.harness).unwrap_or(0);
        let harness_limit = map_get(limits, &item.harness).unwrap_or(1);
        if blocked.iter().any(|harness| harness == &item.harness) || harness_used >= harness_limit {
            continue;
        }
        if let Some(entry) = used.iter_mut().find(|(key, _)| key == &item.harness) {
            entry.1 += 1;
        } else {
            used.push((item.harness.clone(), 1));
        }
        out.push(item);
    }
    let _ = Ordering::Equal;
    out
}
