//! Monotonic wall-clock time for interval math.
//!
//! The Pi 3B+ has no RTC: it boots with the wall clock at (or near) the Unix
//! epoch until NTP sets it, and NTP can then step the clock forward or
//! backward. Interval bookkeeping (pool `min_dwell`/cooldowns, Xray backoff,
//! grace windows) is always `now - then`, so a wall clock that starts at 0 or
//! takes a step makes every cooldown look instantly elapsed (rotation/restart
//! storms) or stalls one for hours.
//!
//! [`monotonic_now_ms`] anchors once to the wall clock, then advances by a
//! monotonic `Instant`. Interval deltas are therefore immune to RTC/NTP steps.
//! The absolute value is only as good as the clock at first call, so it is
//! intended for *deltas*, not for display timestamps (those keep `SystemTime`).

use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Monotonic wall-clock milliseconds, safe for interval arithmetic.
pub fn monotonic_now_ms() -> i64 {
    static ANCHOR: OnceLock<(Instant, i64)> = OnceLock::new();
    let (base_instant, base_ms) = ANCHOR.get_or_init(|| {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        (Instant::now(), wall)
    });
    base_ms + base_instant.elapsed().as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advances_monotonically() {
        let a = monotonic_now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = monotonic_now_ms();
        assert!(b >= a, "must never go backwards: {a} -> {b}");
        assert!(b - a >= 4, "must advance by ~real elapsed time: {a} -> {b}");
    }

    #[test]
    fn is_stable_across_calls() {
        // The anchor is process-wide: repeated calls stay on one timeline.
        let first = monotonic_now_ms();
        for _ in 0..1000 {
            assert!(monotonic_now_ms() >= first);
        }
    }
}
