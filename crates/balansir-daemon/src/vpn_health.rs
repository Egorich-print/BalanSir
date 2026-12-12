//! VPN probe health model (M9 G2): explicit, separated levels.
//!
//! The pre-M9 model conflated three different properties of an endpoint:
//!
//! * **L1** — endpoint reachable at TCP layer (`TcpConnectProbe`);
//! * **L2** — TLS/Reality handshake actually works ([`crate::l2_probe`]);
//! * **L3** — the proxy is actually usable end-to-end (real traffic).
//!
//! A TCP connect success was reported as `Healthy`, and one failed L2 attempt
//! flipped a working profile to `unreachable`. Both directions were wrong.
//!
//! This module defines the contract:
//!
//! ```text
//! ProbeHealth::Unreachable      L1 failed (refused / timeout / no DNS)
//! ProbeHealth::TcpReachable     L1 ok; L2 not applicable or not yet run
//! ProbeHealth::HandshakeTimeout L2 sent ClientHello, nothing came back
//! ProbeHealth::HandshakeFailed  server actively rejected the handshake
//! ProbeHealth::ServerClosed     server closed right after the ClientHello
//!                               (classic broken-Reality signature)
//! ProbeHealth::ProtocolMismatch endpoint alive but not speaking the
//!                               expected protocol shape
//! ProbeHealth::Healthy          protocol exchange succeeded
//! ```
//!
//! Pool feeding policy ([`ProbeHealth::feeds_failure`]): only states that
//! make the endpoint genuinely unusable produce a `PathSample::failure()`.
//! Transient/suspect states are recorded for diagnostics without killing the
//! profile — retry handling decides fatality upstream (see `health_cycle`).

use crate::l2_probe::L2Result;
use std::collections::HashMap;

/// Why a probe concluded what it concluded (operator-facing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeHealth {
    /// L1 failed: TCP connect refused/timed out/DNS dead.
    Unreachable,
    /// L1 succeeded; L2 not applicable (no SNI) or not yet performed.
    TcpReachable,
    /// L2: ClientHello written, no bytes ever came back within the budget.
    HandshakeTimeout,
    /// L2: the server responded with a TLS alert / rejected the handshake.
    /// Carries the short detail string.
    HandshakeFailed(String),
    /// L2: the server closed the connection immediately after our data —
    /// for Reality endpoints this is the wrong-credentials/broken-decoy
    /// signature.
    ServerClosed,
    /// Endpoint answered, but not with the expected protocol shape.
    ProtocolMismatch(String),
    /// A recognizable protocol exchange completed.
    Healthy,
}

impl ProbeHealth {
    /// Which plane this verdict belongs to ("L1", "L2", or "ok").
    pub fn level(&self) -> &'static str {
        match self {
            Self::Unreachable => "L1",
            Self::TcpReachable => "L1",
            Self::HandshakeTimeout
            | Self::HandshakeFailed(_)
            | Self::ServerClosed
            | Self::ProtocolMismatch(_) => "L2",
            Self::Healthy => "ok",
        }
    }

    /// Short stable label for APIs/dashboards.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::TcpReachable => "tcp_reachable",
            Self::HandshakeTimeout => "handshake_timeout",
            Self::HandshakeFailed(_) => "handshake_failed",
            Self::ServerClosed => "server_closed",
            Self::ProtocolMismatch(_) => "protocol_mismatch",
            Self::Healthy => "healthy",
        }
    }

    /// Human-readable reason line (goes into profile health reasons).
    pub fn reason(&self) -> String {
        match self {
            Self::Unreachable => "TCP unreachable".into(),
            Self::TcpReachable => "TCP reachable (no protocol check)".into(),
            Self::HandshakeTimeout => "TLS handshake timed out".into(),
            Self::HandshakeFailed(d) => format!("handshake rejected: {d}"),
            Self::ServerClosed => "server closed connection after ClientHello".into(),
            Self::ProtocolMismatch(d) => format!("protocol mismatch: {d}"),
            Self::Healthy => "protocol alive".into(),
        }
    }

    /// Whether this verdict alone proves the endpoint unusable (a dead
    /// endpoint must never be selected; a suspect one must not be killed on
    /// first sight).
    pub fn feeds_failure(&self) -> bool {
        matches!(self, Self::Unreachable | Self::ServerClosed)
    }

    /// Classify an L2 probe outcome.
    pub fn from_l2(result: &L2Result) -> Self {
        match result {
            L2Result::Alive => Self::Healthy,
            L2Result::ImmediateEof => Self::ServerClosed,
            L2Result::Reset => Self::ServerClosed,
            L2Result::Refused => Self::Unreachable,
            L2Result::TlsFailure(detail) => Self::HandshakeFailed(detail.clone()),
            L2Result::UnexpectedResponse(detail) => Self::ProtocolMismatch(detail.clone()),
            L2Result::Timeout => Self::HandshakeTimeout,
        }
    }
}

/// Last probe observation for one profile (diagnostics + retry bookkeeping).
#[derive(Debug, Clone)]
pub struct ProbeRecord {
    pub health: ProbeHealth,
    /// Unix ms of the observation.
    pub at_ms: i64,
    /// Measured L1 latency when available.
    pub latency_ms: Option<f64>,
    /// Consecutive cycles this profile has been observed in a NON-healthy L2
    /// state (drives the fatal threshold for suspect-but-not-proven states).
    pub consecutive_bad: u32,
}

impl ProbeRecord {
    pub fn new(health: ProbeHealth, at_ms: i64, latency_ms: Option<f64>) -> Self {
        Self {
            health,
            at_ms,
            latency_ms,
            consecutive_bad: 0,
        }
    }

    /// Whether enough consecutive bad observations accumulated to declare the
    /// endpoint dead despite unproven (suspect) classifications.
    pub fn bad_streak_fatal(&self, threshold: u32) -> bool {
        self.consecutive_bad >= threshold
    }
}

/// Per-profile probe records keyed by profile_id.
#[derive(Debug, Default)]
pub struct ProbeLedger {
    records: HashMap<String, ProbeRecord>,
}

impl ProbeLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, profile_id: &str) -> Option<&ProbeRecord> {
        self.records.get(profile_id)
    }

    /// Record an observation, maintaining the consecutive-bad streak.
    /// `bad` marks classifications that count toward the fatal threshold.
    pub fn observe(&mut self, profile_id: &str, mut rec: ProbeRecord) {
        let prev_bad = self
            .records
            .get(profile_id)
            .map(|p| {
                if rec.health == p.health {
                    p.consecutive_bad
                } else {
                    0
                }
            })
            .unwrap_or(0);
        if rec.health.feeds_failure()
            || matches!(
                rec.health,
                ProbeHealth::HandshakeTimeout | ProbeHealth::HandshakeFailed(_)
            )
        {
            rec.consecutive_bad = prev_bad + 1;
        } else {
            rec.consecutive_bad = 0;
        }
        self.records.insert(profile_id.to_string(), rec);
    }

    /// Drop records for profiles that vanished (subscription refresh).
    pub fn retain_ids(&mut self, ids: &[String]) {
        self.records.retain(|k, _| ids.iter().any(|id| id == k));
    }
}

/// How many consecutive bad L2 observations mark an endpoint dead. One bad
/// probe is weather; three in a row across separate cycles is the endpoint.
pub const FATAL_BAD_STREAK: u32 = 3;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_do_not_mix_planes() {
        assert_eq!(ProbeHealth::Unreachable.level(), "L1");
        assert_eq!(ProbeHealth::TcpReachable.level(), "L1");
        assert_eq!(ProbeHealth::HandshakeTimeout.level(), "L2");
        assert_eq!(ProbeHealth::Healthy.level(), "ok");
    }

    #[test]
    fn only_proven_dead_states_feed_failure() {
        // Proven unusable:
        assert!(ProbeHealth::Unreachable.feeds_failure());
        assert!(ProbeHealth::ServerClosed.feeds_failure());
        // Suspect/transient: recorded, not fatal by themselves.
        assert!(!ProbeHealth::HandshakeTimeout.feeds_failure());
        assert!(!ProbeHealth::HandshakeFailed("alert".into()).feeds_failure());
        assert!(!ProbeHealth::TcpReachable.feeds_failure());
        assert!(!ProbeHealth::Healthy.feeds_failure());
    }

    #[test]
    fn l2_classification_maps_onto_contract() {
        assert_eq!(ProbeHealth::from_l2(&L2Result::Alive), ProbeHealth::Healthy);
        assert_eq!(
            ProbeHealth::from_l2(&L2Result::ImmediateEof),
            ProbeHealth::ServerClosed
        );
        assert_eq!(
            ProbeHealth::from_l2(&L2Result::Reset),
            ProbeHealth::ServerClosed
        );
        // Refused connect is an L1 fact, not a handshake failure.
        assert_eq!(
            ProbeHealth::from_l2(&L2Result::Refused),
            ProbeHealth::Unreachable
        );
        assert_eq!(
            ProbeHealth::from_l2(&L2Result::TlsFailure("alert x".into())),
            ProbeHealth::HandshakeFailed("alert x".into())
        );
        assert_eq!(
            ProbeHealth::from_l2(&L2Result::UnexpectedResponse("HTTP".into())),
            ProbeHealth::ProtocolMismatch("HTTP".into())
        );
        assert_eq!(
            ProbeHealth::from_l2(&L2Result::Timeout),
            ProbeHealth::HandshakeTimeout
        );
    }

    #[test]
    fn ledger_tracks_consecutive_bad_streaks() {
        let mut ledger = ProbeLedger::new();
        let id = "p1";
        for _ in 0..FATAL_BAD_STREAK - 1 {
            ledger.observe(id, ProbeRecord::new(ProbeHealth::HandshakeTimeout, 1, None));
        }
        let rec = ledger.get(id).unwrap();
        assert!(!rec.bad_streak_fatal(FATAL_BAD_STREAK), "two bad ≠ dead");

        ledger.observe(id, ProbeRecord::new(ProbeHealth::HandshakeTimeout, 2, None));
        assert!(
            ledger.get(id).unwrap().bad_streak_fatal(FATAL_BAD_STREAK),
            "three consecutive bad observations are fatal"
        );

        // Recovery resets the streak.
        ledger.observe(id, ProbeRecord::new(ProbeHealth::Healthy, 3, Some(12.0)));
        assert_eq!(ledger.get(id).unwrap().consecutive_bad, 0);
    }

    #[test]
    fn streak_requires_same_state_in_a_row() {
        let mut ledger = ProbeLedger::new();
        let id = "p2";
        ledger.observe(id, ProbeRecord::new(ProbeHealth::HandshakeTimeout, 1, None));
        ledger.observe(id, ProbeRecord::new(ProbeHealth::Healthy, 2, None));
        ledger.observe(id, ProbeRecord::new(ProbeHealth::HandshakeTimeout, 3, None));
        assert_eq!(ledger.get(id).unwrap().consecutive_bad, 1);
    }

    #[test]
    fn retain_drops_vanished_profiles() {
        let mut ledger = ProbeLedger::new();
        ledger.observe("a", ProbeRecord::new(ProbeHealth::Healthy, 1, None));
        ledger.observe("b", ProbeRecord::new(ProbeHealth::Healthy, 1, None));
        ledger.retain_ids(&["a".to_string()]);
        assert!(ledger.get("a").is_some());
        assert!(ledger.get("b").is_none());
    }
}
