//! M9 G2: L2 probe behavior against REAL sockets — healthy, broken,
//! misconfigured and transient endpoints — all served by local mocks.
//!
//! No external service (no Fornex) is referenced anywhere: production code
//! must not be bound to any specific endpoint, and neither may tests.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use balansir_daemon::l2_probe::{l2_tls_probe, l2_tls_probe_retry, L2Result};
use balansir_daemon::vpn_health::{ProbeHealth, ProbeLedger, ProbeRecord, FATAL_BAD_STREAK};

const SHORT: Duration = Duration::from_millis(700);

/// A ServerHello-shaped record (record type 0x16 + version + length).
fn server_hello() -> Vec<u8> {
    vec![
        0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x03,
    ]
}

/// A fatal TLS alert record: handshake_failure.
fn tls_alert() -> Vec<u8> {
    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
}

/// Spawn a mock endpoint. Returns its port. The handler gets the stream after
/// accepting; it is expected to read the ClientHello and answer per scenario.
async fn mock_endpoint<F, Fut>(handler: F) -> u16
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(handler(stream));
        }
    });
    port
}

/// Drain the ClientHello so the write side of the probe completes.
async fn read_hello(stream: &mut tokio::net::TcpStream) -> usize {
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    n
}

// ---------------------------------------------------------------------------
// Endpoint scenarios
// ---------------------------------------------------------------------------

#[tokio::test]
async fn healthy_reality_endpoint_is_alive() {
    let port = mock_endpoint(|mut stream| async move {
        let _ = read_hello(&mut stream).await;
        let mut s = stream;
        let _ = s.write_all(&server_hello()).await;
        let _ = s.flush().await;
        // Hold the connection briefly so the probe reads before EOF.
        tokio::time::sleep(Duration::from_millis(150)).await;
    })
    .await;

    let result = l2_tls_probe("127.0.0.1", port, "reality.example.net", SHORT).await;
    assert_eq!(result, L2Result::Alive);
    assert_eq!(ProbeHealth::from_l2(&result), ProbeHealth::Healthy);
}

#[tokio::test]
async fn tcp_only_silent_endpoint_times_out_at_l2() {
    // Accepts TCP (L1 ok) but never answers the ClientHello.
    let port = mock_endpoint(|mut stream| async move {
        let _ = read_hello(&mut stream).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    })
    .await;

    let result = l2_tls_probe("127.0.0.1", port, "tcp.example.net", SHORT).await;
    assert_eq!(result, L2Result::Timeout);
    assert_eq!(ProbeHealth::from_l2(&result), ProbeHealth::HandshakeTimeout);
    // Suspect, not proven dead:
    assert!(!ProbeHealth::HandshakeTimeout.feeds_failure());
}

#[tokio::test]
async fn broken_reality_credentials_close_after_client_hello() {
    // The classic wrong-pbk/short-id signature: accept, read, slam shut.
    let port = mock_endpoint(|mut stream| async move {
        let _ = read_hello(&mut stream).await; // read then drop → EOF for the peer
    })
    .await;

    let result = l2_tls_probe("127.0.0.1", port, "reality.example.net", SHORT).await;
    assert_eq!(result, L2Result::ImmediateEof);
    assert_eq!(ProbeHealth::from_l2(&result), ProbeHealth::ServerClosed);
    assert!(ProbeHealth::ServerClosed.feeds_failure(), "proven dead");
}

#[tokio::test]
async fn strict_tls_server_rejecting_our_hello_gives_alert() {
    let port = mock_endpoint(|mut stream| async move {
        let _ = read_hello(&mut stream).await;
        let mut s = stream;
        let _ = s.write_all(&tls_alert()).await;
        let _ = s.flush().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    })
    .await;

    let result = l2_tls_probe("127.0.0.1", port, "strict.example.net", SHORT).await;
    match result {
        L2Result::TlsFailure(d) => {
            assert!(d.contains("handshake_failure"), "{d}");
        }
        other => panic!("expected TlsFailure, got {other:?}"),
    }
    assert_eq!(
        ProbeHealth::from_l2(&L2Result::TlsFailure(
            "tls_alert(level=2,desc=40) handshake_failure".into()
        ))
        .label(),
        "handshake_failed"
    );
    // Active rejection is suspect-but-unproven by itself:
    assert!(!ProbeHealth::HandshakeFailed("x".into()).feeds_failure());
}

#[tokio::test]
async fn refused_port_is_unreachable_not_reset() {
    // Bind and immediately release a port so connect gets ECONNREFUSED.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let result = l2_tls_probe("127.0.0.1", port, "dead.example.net", SHORT).await;
    assert_eq!(result, L2Result::Refused);
    assert_eq!(ProbeHealth::from_l2(&result), ProbeHealth::Unreachable);
}

#[tokio::test]
async fn decoy_http_answer_is_protocol_mismatch() {
    let port = mock_endpoint(|mut stream| async move {
        let _ = read_hello(&mut stream).await;
        let mut s = stream;
        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
        let _ = s.flush().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    })
    .await;

    let result = l2_tls_probe("127.0.0.1", port, "decoy.example.net", SHORT).await;
    assert!(matches!(result, L2Result::UnexpectedResponse(_)));
    assert!(matches!(
        ProbeHealth::from_l2(&result),
        ProbeHealth::ProtocolMismatch(_)
    ));
}

#[tokio::test]
async fn connect_timeout_on_blackholed_port() {
    // 10.255.255.1 is RFC1918 blackhole space: SYN goes nowhere.
    let result = l2_tls_probe("10.255.255.1", 443, "blackhole.example", SHORT).await;
    assert_eq!(result, L2Result::Timeout);
}

// ---------------------------------------------------------------------------
// Retry policy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn retry_recovers_from_transient_timeout() {
    // First connection lands on a silent endpoint, retry lands on a hello.
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let hits2 = hits.clone();
    let port = mock_endpoint(move |mut stream| {
        let hits = hits2.clone();
        async move {
            let n = hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = read_hello(&mut stream).await;
            if n == 0 {
                // First attempt: stay silent past the per-attempt budget.
                tokio::time::sleep(Duration::from_secs(10)).await;
            } else {
                let mut s = stream;
                let _ = s.write_all(&server_hello()).await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await;

    let result = l2_tls_probe_retry(
        "127.0.0.1",
        port,
        "transient.example.net",
        Duration::from_millis(400),
        3,
    )
    .await;
    assert_eq!(
        result,
        L2Result::Alive,
        "one transient timeout must not decide the verdict"
    );
}

#[tokio::test]
async fn retry_does_not_mask_definitive_rejection() {
    // The endpoint always slams the door: retries must NOT manufacture
    // health (and must not even re-dial more than needed).
    let dials = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let dials2 = dials.clone();
    let port = mock_endpoint(move |mut stream| {
        let dials = dials2.clone();
        async move {
            dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = read_hello(&mut stream).await;
        }
    })
    .await;

    let result = l2_tls_probe_retry(
        "127.0.0.1",
        port,
        "closed.example.net",
        Duration::from_millis(500),
        3,
    )
    .await;
    assert_eq!(result, L2Result::ImmediateEof);
    assert_eq!(
        dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "definitive answers are not retried"
    );
}

// ---------------------------------------------------------------------------
// Ledger escalation across cycles
// ---------------------------------------------------------------------------

#[test]
fn ledger_escalates_only_after_consecutive_bad_cycles() {
    let mut ledger = ProbeLedger::new();
    let id = "profile";

    // Two bad cycles: still tolerated (weather).
    for at in 1..FATAL_BAD_STREAK {
        ledger.observe(
            id,
            ProbeRecord::new(ProbeHealth::HandshakeTimeout, at as i64, None),
        );
        assert!(!ledger.get(id).unwrap().bad_streak_fatal(FATAL_BAD_STREAK));
    }

    // Third consecutive bad cycle: fatal.
    ledger.observe(
        id,
        ProbeRecord::new(ProbeHealth::HandshakeTimeout, FATAL_BAD_STREAK as i64, None),
    );
    assert!(ledger.get(id).unwrap().bad_streak_fatal(FATAL_BAD_STREAK));
}
