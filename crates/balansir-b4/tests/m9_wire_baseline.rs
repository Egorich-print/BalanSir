//! M9 wire-level diagnostics baseline (G1).
//!
//! Establishes, with an INDEPENDENT checksum verifier (`balansir_b4::wire`),
//! what the mutation path puts on the wire. The invariant every test here
//! pins:
//!
//! > Mutation must never alter a packet such that the wire-level IP/TCP
//! > packet becomes invalid.
//!
//! Forensic history: `fix_tcp_checksum` used to fold the packet's STALE
//! checksum field into its pseudo-header sum. Every real wire packet arrives
//! with a VALID checksum (0xFFFF folded), so recomputation yielded
//! `!0xFFFF = 0x0000` and the engine wrote a dead checksum into every packet
//! it mutated. Synthetic fixtures started with a zeroed checksum field, which
//! is why self-referential tests never saw it. The three regression tests at
//! the bottom were red before the fix, green after — they are the permanent
//! guard against recurrence.

use balansir_b4::packet::{tcp_opt, TcpPacket};
use balansir_b4::strategies::Strategy;
use balansir_b4::wire::{
    build_syn_with_options, client_hello_record, data_segment, inspect, is_wire_valid,
    realistic_syn, verify_ipv4_checksum, verify_tcp_checksum,
};

#[test]
fn realistic_syn_fixture_is_wire_valid() {
    // The fixture itself must be valid before it can indict anything else.
    let raw = realistic_syn(1460);
    assert!(is_wire_valid(&raw), "fixture SYN must be wire-valid");
    let v = inspect(&raw).unwrap();
    assert_eq!(v.mss(), Some(1460));
    assert!(v.has_sack_permitted());
    // MSS + SACK-permitted + Timestamps + WindowScale (NOPs are padding, not
    // option entries).
    assert_eq!(v.options.len(), 4);
    assert_eq!(v.flags & 0x02, 0x02);
}

#[test]
fn data_segment_fixture_is_wire_valid() {
    let hello = client_hello_record("www.google.com", 600);
    let seg = data_segment(&hello);
    assert!(is_wire_valid(&seg));
    let v = inspect(&seg).unwrap();
    assert_eq!(v.payload_len(), hello.len());
    assert_eq!(v.dst_port, 443);
}

#[test]
fn verifier_rejects_corrupted_packets() {
    // Negative control: the independent verifier must actually reject broken
    // packets (otherwise every other assertion in this suite is decorative).
    let raw = realistic_syn(1460);

    // Flip one MSS byte → TCP checksum invalid, IP header checksum still fine.
    let mut bad = raw.clone();
    let v = inspect(&bad).unwrap();
    let mss_off = v.tcp_offset + 20 + 2;
    bad[mss_off] ^= 0xff;
    assert!(!verify_tcp_checksum(&bad));
    assert!(verify_ipv4_checksum(&bad));

    // Corrupt the IP header (TTL) → IP checksum invalid.
    let mut bad2 = raw.clone();
    bad2[8] = 17;
    assert!(!verify_ipv4_checksum(&bad2));

    // Truncated packet → unparseable.
    assert!(!is_wire_valid(&raw[..raw.len() - 4]));

    // A buffer carrying trailing bytes beyond ip_total_len: the verifier
    // bounds by total length and still accepts (padding hazard is a parser
    // concern, not a validity one).
    let mut padded = raw.clone();
    padded.extend_from_slice(&[0xde, 0xad]);
    assert!(verify_tcp_checksum(&padded));
}

/// FORENSIC RED TEST (M9 fault line #1) — ignored until the fix lands, then
/// un-ignored by the fix commit so it becomes a permanent regression guard.
///
/// Demonstrates: mutating a WIRE-VALID SYN through the production path
/// (`Strategy::Mss::mutate`, exactly what legacy profiles and the catch-all
/// fallback execute per packet) produces a packet whose TCP checksum no longer
/// verifies. This is the root cause of "any MSS below 1460 breaks
/// connections": every mutated SYN is dropped by the server stack.
#[test]
fn mss_mutation_of_wire_valid_syn_produces_wire_valid_packet() {
    for mss in [1400u16, 1360] {
        let original = realistic_syn(1460);
        assert!(is_wire_valid(&original));
        let mutated = Strategy::Mss { mss }.mutate(&TcpPacket::parse(&original).unwrap());
        let bytes = mutated.expect("MSS strategy must mutate");
        assert!(
            is_wire_valid(&bytes),
            "MSS {mss}: mutated SYN must remain wire-valid"
        );
        let v = inspect(&bytes).unwrap();
        assert_eq!(
            v.mss(),
            Some(mss),
            "MSS {mss}: option value must be rewritten"
        );
        // Neighbouring TCP options survive.
        assert!(v.has_sack_permitted());
        assert_eq!(v.options.len(), 4);
        assert_eq!(v.ip_total_len, original.len(), "packet length unchanged");
        assert_eq!(v.payload_len(), 0);
    }
}

/// FORENSIC RED TEST (M9 fault line #1b): even a NO-OP rewrite (set_mss with
/// the value already present) followed by the production checksum pass alters
/// the wire bytes — the engine counts it as `mutated` and re-sends the packet
/// with a zeroed TCP checksum. Post-fix, a no-op rewrite must be byte-identical
/// AND not reported as a change.
#[test]
fn noop_mss_rewrite_is_byte_identity_and_not_reported_as_change() {
    let original = realistic_syn(1460);
    let mut pkt = TcpPacket::parse(&original).unwrap();
    let changed = tcp_opt::set_mss(&mut pkt, 1460);
    assert!(
        !changed,
        "rewriting MSS to its existing value is not a change"
    );
    assert_eq!(&pkt.raw, &original, "no-op rewrite must not alter any byte");
}

/// FORENSIC RED TEST (M9 fault line #1c): the TTL strategy applied to a data
/// segment (ClientHello) — reachable when a set matches mid-flow — must keep
/// payload and validity.
#[test]
fn ttl_mutated_data_segment_stays_wire_valid() {
    let hello = client_hello_record("www.google.com", 600);
    let seg = data_segment(&hello);
    let mut pkt = TcpPacket::parse(&seg).unwrap();
    assert!(Strategy::Ttl { ttl: 61 }.apply(&mut pkt));
    crate_mutate_fix(&mut pkt);
    assert!(
        is_wire_valid(&pkt.raw),
        "mutated data segment must stay valid"
    );
    let v = inspect(&pkt.raw).unwrap();
    assert_eq!(v.payload_len(), hello.len());
    assert_eq!(&pkt.raw[v.tcp_offset + v.tcp_header_len..], &hello[..]);
}

fn crate_mutate_fix(pkt: &mut TcpPacket) {
    balansir_b4::packet::fix_ipv4_checksum(pkt);
    balansir_b4::packet::fix_tcp_checksum(pkt);
}

#[test]
fn syn_with_ip_options_parses() {
    // A client behind some tunnels emits IPv4 options (IHL>5); parsing must
    // stay bounded (mutation correctness is covered post-fix).
    let opts = [2u8, 4, 0x05, 0xb4];
    let mut raw = build_syn_with_options(&opts, 1460);
    raw[0] = 0x47; // IHL=7 → 28-byte IP header
    for _ in 0..8 {
        raw.insert(20, 0x01); // IPOPT_NOP filler
    }
    let total = raw.len() as u16;
    raw[2..4].copy_from_slice(&total.to_be_bytes());
    let pkt = TcpPacket::parse(&raw).unwrap();
    assert_eq!(pkt.ip_header_len, 28);
    assert_eq!(pkt.tcp_header_len, 24);
}
