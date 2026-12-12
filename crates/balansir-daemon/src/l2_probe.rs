//! Protocol-aware L2 probe for VPN endpoints.
//!
//! The existing [`super::vpn_manager::TcpConnectProbe`] verifies TCP
//! reachability only. Reality servers accept TCP but immediately close the
//! connection when the Reality handshake fails (wrong key, expired short-id,
//! server reconfigured). This module adds a second-stage probe that sends a
//! TLS ClientHello with the profile's SNI and classifies the response:
//!
//! - ServerHello / TLS alert / recognizable non-TLS answer → endpoint is
//!   protocol-alive at some level (classified, see `L2Result`);
//! - immediate EOF after ClientHello → server rejected the connection;
//! - RST → server or middlebox actively reset it;
//! - no response within the budget → timeout.
//!
//! M9 G2 hardening:
//! * the ClientHello is a REAL TLS 1.3 hello — supported_groups + a genuine
//!   X25519 key_share + signature_algorithms + ALPN. A minimal hello without
//!   key_share makes strict TLS 1.3 servers abort with `handshake_failure`,
//!   which systematically marked working profiles dead (false negatives).
//! * ONE deadline budget covers connect+write+read; the old code stacked two
//!   hardcoded 5 s inner timeouts on top of the caller's connect timeout.
//! * [`l2_tls_probe_retry`] retries only TRANSIENT outcomes (timeouts);
//!   definitive answers (EOF/RST/alert) are never retried into fake health.
use std::time::{Duration, Instant};

/// Result of a single L2 probe attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2Result {
    /// Endpoint completed a recognizable protocol exchange.
    Alive,
    /// TCP connected but server closed without sending data.
    ImmediateEof,
    /// TCP connected but server sent RST after our data.
    Reset,
    /// TCP connect was actively refused (nothing listening — L1-level fact).
    Refused,
    /// TLS handshake started but failed (alert, malformed response).
    TlsFailure(String),
    /// Endpoint answered but not in the expected protocol shape.
    UnexpectedResponse(String),
    /// No response within the probe budget.
    Timeout,
}

impl L2Result {
    /// Whether retrying this outcome can plausibly change the verdict.
    /// Definitive answers (the server SAID something) are not weather.
    fn transient(&self) -> bool {
        matches!(self, Self::Timeout)
    }
}

/// Perform an L2 protocol-aware probe: send a minimal TLS ClientHello with
/// `sni` to `server:port` and classify the server's reaction.
///
/// This is NOT a full VLESS/Reality handshake — it is a liveness check that
/// distinguishes "TCP port open" from "protocol actually works". The whole
/// exchange (connect + write + read) shares one `timeout` budget.
pub async fn l2_tls_probe(server: &str, port: u16, sni: &str, timeout: Duration) -> L2Result {
    let addr = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };
    let deadline = Instant::now() + timeout;

    let remaining = || deadline.saturating_duration_since(Instant::now());

    // --- L1 within budget: connect ---
    let stream =
        match tokio::time::timeout(remaining(), tokio::net::TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return L2Result::Refused
            }
            _ => return L2Result::Timeout,
        };

    let mut stream = stream;

    // --- write ClientHello within budget ---
    let client_hello = build_client_hello(sni);
    {
        use tokio::io::AsyncWriteExt;
        let write_fut = async {
            stream.write_all(&client_hello).await?;
            stream.flush().await?;
            Ok::<(), std::io::Error>(())
        };
        match tokio::time::timeout(remaining(), write_fut).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                return L2Result::Reset
            }
            _ => return L2Result::Timeout,
        }
    }

    // --- read first response bytes within budget ---
    let mut buf = [0u8; 256];
    let read_fut = async {
        use tokio::io::AsyncReadExt;
        stream.read(&mut buf).await
    };
    match tokio::time::timeout(remaining(), read_fut).await {
        Ok(Ok(0)) => L2Result::ImmediateEof,
        Ok(Ok(n)) => classify_response(&buf[..n]),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => L2Result::Reset,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => L2Result::Reset,
        _ => L2Result::Timeout,
    }
}

/// Classify the server's first response bytes.
fn classify_response(resp: &[u8]) -> L2Result {
    if resp.len() >= 3 && resp[0] == 0x16 {
        // TLS handshake record — ServerHello (or a HelloRetryRequest); the
        // endpoint speaks TLS, which is what we're checking.
        L2Result::Alive
    } else if resp.len() >= 7 && resp[0] == 0x15 {
        // TLS alert record: content_type(1) ver(2) len(2) | level(1) desc(1).
        // The endpoint speaks TLS but rejected OUR hello.
        let level = resp[5];
        let desc = resp[6];
        L2Result::TlsFailure(format!(
            "tls_alert(level={level},desc={desc}) {}",
            alert_name(desc)
        ))
    } else {
        // Non-TLS response (HTTP error page from a decoy, plain text, ...):
        // the endpoint answered, but not in the expected protocol shape.
        L2Result::UnexpectedResponse(format!("{:02x?}", &resp[..resp.len().min(8)]))
    }
}

/// Human name for common TLS alert descriptions (diagnostics only).
fn alert_name(desc: u8) -> &'static str {
    match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        80 => "internal_error",
        112 => "unrecognized_name",
        116 => "certificate_required",
        _ => "other",
    }
}

/// Retry an L2 probe across transient failures. Only timeouts are retried —
/// a server that ANSWERED (EOF/RST/alert/hello) has spoken; retrying cannot
/// turn its answer into health and would only mask systematic rejection.
pub async fn l2_tls_probe_retry(
    server: &str,
    port: u16,
    sni: &str,
    per_attempt_timeout: Duration,
    attempts: u32,
) -> L2Result {
    let mut last = L2Result::Timeout;
    for attempt in 0..attempts.max(1) {
        let result = l2_tls_probe(server, port, sni, per_attempt_timeout).await;
        if !result.transient() || attempt + 1 >= attempts.max(1) {
            return result;
        }
        last = result;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    last
}

/// Build a realistic TLS 1.3 ClientHello with one SNI extension.
///
/// Structurally complete for modern servers: supported_versions (TLS 1.3),
/// supported_groups (x25519), key_share carrying a REAL X25519 public key
/// (deterministically derived once — liveness probes do not need forward
/// secrecy), signature_algorithms and ALPN. Without key_share/sig_algs,
/// strict TLS 1.3 servers abort with handshake_failure and working profiles
/// looked dead.
pub(crate) fn build_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();

    // --- SNI extension payload ---
    let entry_len = 3 + sni_bytes.len();
    let list_content_len = entry_len;
    let sni_ext_data_len = 2 + list_content_len;
    let sni_ext_wire = 4 + sni_ext_data_len;

    // --- supported_groups: x25519 ---
    const GROUPS_EXT: &[u8] = &[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d];

    // --- key_share: x25519 with a real public key ---
    let pubkey = probe_x25519_public();
    let mut keyshare_ext = Vec::with_capacity(4 + 42);
    keyshare_ext.extend_from_slice(&0x0033u16.to_be_bytes());
    keyshare_ext.extend_from_slice(&38u16.to_be_bytes()); // ext len: len(2)+group(2)+klen(2)+key(32)
    keyshare_ext.extend_from_slice(&36u16.to_be_bytes()); // client_shares length
    keyshare_ext.extend_from_slice(&0x001du16.to_be_bytes()); // group x25519
    keyshare_ext.extend_from_slice(&32u16.to_be_bytes()); // key length
    keyshare_ext.extend_from_slice(&pubkey);

    // --- signature_algorithms ---
    const SIG_ALGS_EXT: &[u8] = &[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ];

    // --- ALPN: h2, http/1.1 ---
    const ALPN_EXT: &[u8] = &[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ];

    // --- supported versions (TLS 1.3) ---
    const SUPPORTED_VERSIONS_EXT: &[u8] = &[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];

    let extensions_data_len = sni_ext_wire
        + GROUPS_EXT.len()
        + keyshare_ext.len()
        + SIG_ALGS_EXT.len()
        + ALPN_EXT.len()
        + SUPPORTED_VERSIONS_EXT.len();

    // --- ClientHello body ---
    let body_len = 2   /* legacy_version */
        + 32  /* random */
        + 1   /* session_id_len (empty) */
        + 12  /* cipher_suites (incl. 2-byte length) */
        + 2   /* compression (incl. 1-byte length) */
        + 2   /* extensions_len field */
        + extensions_data_len;

    let handshake_body_len = 4 + body_len;
    let record_body_len = handshake_body_len;

    let mut out = Vec::with_capacity(5 + record_body_len);

    // --- TLS record header ---
    out.push(0x16);
    out.extend_from_slice(&[0x03, 0x01]);
    out.extend_from_slice(&(record_body_len as u16).to_be_bytes());

    // --- Handshake header ---
    out.push(0x01);
    let hb = (body_len as u32).to_be_bytes();
    out.extend_from_slice(&hb[1..]);

    // --- ClientHello body ---
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(0x42)));
    out.push(0x00); // empty session id
    out.extend_from_slice(&[
        0x00, 0x0a, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f, 0xc0, 0x30, 0xff, 0x01,
    ]);
    out.extend_from_slice(&[0x01, 0x00]); // null compression only

    out.extend_from_slice(&(extensions_data_len as u16).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]); // SNI ext type
    out.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    out.extend_from_slice(&(list_content_len as u16).to_be_bytes());
    out.push(0x00); // host_name
    out.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(sni_bytes);
    out.extend_from_slice(GROUPS_EXT);
    out.extend_from_slice(&keyshare_ext);
    out.extend_from_slice(SIG_ALGS_EXT);
    out.extend_from_slice(ALPN_EXT);
    out.extend_from_slice(SUPPORTED_VERSIONS_EXT);

    out
}

/// Deterministic X25519 keypair public half for the probe's key_share.
/// Derived once per process; a fixed valid curve point is all strict servers
/// need to proceed past key-share parsing.
fn probe_x25519_public() -> [u8; 32] {
    use std::sync::OnceLock;
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(|| {
        let secret = x25519_dalek::StaticSecret::from([0x2bu8; 32]);
        let public: [u8; 32] = *x25519_dalek::PublicKey::from(&secret).as_bytes();
        public
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_has_valid_structure() {
        let hello = build_client_hello("example.com");
        assert_eq!(hello[0], 0x16); // handshake record
        assert_eq!(hello[1], 0x03); // version major
        assert!(hello[3] != 0 || hello[4] != 0); // non-zero length
        assert_eq!(hello[5], 0x01); // client_hello
    }

    #[test]
    fn client_hello_contains_sni() {
        let hello = build_client_hello("test.example.org");
        let text = String::from_utf8_lossy(&hello);
        assert!(text.contains("test.example.org"));
    }

    #[test]
    fn client_hello_length_is_consistent() {
        for sni in [
            "a.io",
            "medium.example.com",
            "very.long.domain.name.for.testing.example.org",
        ] {
            let hello = build_client_hello(sni);
            let rec_len = u16::from_be_bytes([hello[3], hello[4]]) as usize + 5;
            assert_eq!(hello.len(), rec_len, "record length mismatch for sni={sni}");
        }
    }

    /// The hello must parse as a real ClientHello by the production SNI
    /// parser (cross-crate sanity: balansir-b4 parses what we emit).
    #[test]
    fn production_sni_parser_understands_our_hello() {
        assert_eq!(
            balansir_b4::packet::extract_tls_sni(&build_client_hello("reality.example.net"))
                .as_deref(),
            Some("reality.example.net")
        );
    }

    /// Key share must be present with a NON-identity X25519 point (strict
    /// servers reject all-zero/invalid points outright).
    #[test]
    fn key_share_carries_real_point() {
        let hello = build_client_hello("x.example");
        let text = hello.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert!(text.contains("003300260024"), "key_share ext wire bytes");
        let zero = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(!text.contains(zero));
    }

    #[test]
    fn alert_responses_classify_with_detail() {
        // record(0x15) ver(03 03) len(00 02) level(02 fatal) desc(28 = unrecognized_name? 40 dec=0x28 handshake_failure)
        let resp = [0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        match classify_response(&resp) {
            L2Result::TlsFailure(d) => {
                assert!(d.contains("handshake_failure"), "{d}");
                assert!(d.contains("fatal") || d.contains("level=2"), "{d}");
            }
            other => panic!("expected TlsFailure, got {other:?}"),
        }
    }

    #[test]
    fn non_tls_answer_is_unexpected_not_alive() {
        let resp = b"HTTP/1.1 403 Forbidden\r\n";
        assert!(matches!(
            classify_response(resp),
            L2Result::UnexpectedResponse(_)
        ));
    }
}
