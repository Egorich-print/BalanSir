//! M9 wire-level regression coverage: the fragmentation plane.
//!
//! Deterministic, no kernel required. Pins the packet-level invariants the
//! pre-M9 code violated:
//!
//! 1. Both fragments reassemble to the EXACT original datagram bytes
//!    (payload identity — the old engine discarded the tail fragment).
//! 2. Fragment offsets are in 8-byte units of the data region.
//! 3. frag1 has MF set / DF clear / offset 0; frag2 has MF clear.
//! 4. Datagram identity (id, TTL, ToS) is preserved across both fragments.
//! 5. The TCP checksum field is untouched (verified after reassembly).
//! 6. Each fragment carries a correct IPv4 header checksum.

use balansir_b4::packet::{fragment_tcp_payload, TcpPacket};
use balansir_b4::wire::{
    client_hello_record, data_segment, inspect, realistic_syn, verify_ipv4_checksum,
};

fn fragmentable_segment() -> Vec<u8> {
    // A realistic data segment: ClientHello ~600 bytes on a plain TCP header
    // (doff=5 → split must land on (20+s)%8==0 boundaries).
    let hello = client_hello_record("www.youtube.com", 600);
    let seg = data_segment(&hello);
    assert!(TcpPacket::parse(&seg).is_some());
    seg
}

#[test]
fn fragments_reassemble_to_the_original_datagram() {
    let seg = fragmentable_segment();
    let pkt = TcpPacket::parse(&seg).unwrap();
    // thl=20 → minimal aligned split is 4.
    let (f1, f2) = fragment_tcp_payload(&pkt, 4).expect("segment large enough");

    // Reassemble: strip each IP header, concatenate data regions in offset
    // order, prepend the original TCP header from frag1's data.
    let v1 = inspect(&f1).unwrap();
    let f1_data = &f1[v1.ip_header_len..v1.ip_total_len];
    let f2_data = &f2[20..]; // frag2 has no parseable TCP header; IHL=20

    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(f1_data); // includes original TCP header bytes
    rebuilt.extend_from_slice(f2_data);

    let orig_tcp = &seg[20..];
    assert_eq!(rebuilt.len(), orig_tcp.len());
    assert_eq!(rebuilt, orig_tcp, "reassembly must be byte-exact");
}

#[test]
fn fragment_encoding_is_wire_correct() {
    let seg = fragmentable_segment();
    let pkt = TcpPacket::parse(&seg).unwrap();
    let (f1, f2) = fragment_tcp_payload(&pkt, 12).expect("aligned split exists");

    // --- frag1 ---
    assert_eq!(f1[6] & 0x20, 0x20, "frag1 must set MF");
    assert_eq!(f1[6] & 0x40, 0, "frag1 must clear DF");
    assert_eq!(f1[7], 0, "frag1 offset must be 0");
    let total1 = u16::from_be_bytes([f1[2], f1[3]]) as usize;
    assert_eq!(total1, f1.len(), "frag1 declared length matches buffer");
    assert!(verify_ipv4_checksum(&f1), "frag1 IP checksum valid");
    let v1 = inspect(&f1).unwrap();
    assert_eq!(
        v1.tcp_header_len, 20,
        "TCP header carried whole inside frag1"
    );

    // --- frag2 ---
    let off = ((f2[6] as u16 & 0x1f) << 8) | f2[7] as u16;
    assert_eq!(
        off,
        ((20 + 12) / 8) as u16,
        "offset = (tcp_header_len+split)/8 in 8-byte units"
    );
    assert_eq!(f2[6] & 0x20, 0, "frag2 is final: MF clear");
    let total2 = u16::from_be_bytes([f2[2], f2[3]]) as usize;
    assert_eq!(total2, f2.len(), "frag2 declared length matches buffer");
    assert!(verify_ipv4_checksum(&f2), "frag2 IP checksum valid");
    assert_eq!(f2[9], 6, "fragment keeps proto=TCP");
}

#[test]
fn fragments_preserve_datagram_identity() {
    let seg = fragmentable_segment();
    let pkt = TcpPacket::parse(&seg).unwrap();
    let (f1, f2) = fragment_tcp_payload(&pkt, 4).unwrap();

    for f in [&f1, &f2] {
        assert_eq!(&f[4..6], &seg[4..6], "IP id preserved");
        assert_eq!(f[8], seg[8], "TTL preserved");
        assert_eq!(f[1], seg[1], "ToS preserved");
        assert_eq!(&f[12..20], &seg[12..20], "addresses preserved");
    }
}

#[test]
fn tcp_checksum_field_survives_fragmentation() {
    // The receiver verifies the ORIGINAL TCP checksum over the REASSEMBLED
    // datagram; fragmentation must not touch any TCP byte.
    let seg = fragmentable_segment();
    let pkt = TcpPacket::parse(&seg).unwrap();
    let (f1, _) = fragment_tcp_payload(&pkt, 12).unwrap();
    let v1 = inspect(&f1).unwrap();
    let f1_data = &f1[v1.ip_header_len..v1.ip_total_len];
    assert_eq!(&f1_data[..20], &seg[20..40], "TCP header bytes identical");
}

#[test]
fn unaligned_split_is_rejected_not_corrupted() {
    let seg = fragmentable_segment();
    let pkt = TcpPacket::parse(&seg).unwrap();
    // thl=20: split must satisfy (20+s)%8==0 → s ∈ {4,12,20,...}.
    for bad in [1usize, 2, 3, 5, 7, 11] {
        assert!(
            fragment_tcp_payload(&pkt, bad).is_none(),
            "unaligned split {bad} must be rejected"
        );
    }
}

#[test]
fn syn_and_tiny_segments_are_never_fragmented() {
    let syn = realistic_syn(1460);
    let pkt = TcpPacket::parse(&syn).unwrap();
    // No payload at all.
    assert!(fragment_tcp_payload(&pkt, 4).is_none());

    // Two-byte payload: nothing meaningful to split.
    let tiny = data_segment(&[0x16, 0x03]);
    let pkt = TcpPacket::parse(&tiny).unwrap();
    assert!(fragment_tcp_payload(&pkt, 1).is_none());
}

// ---------------------------------------------------------------------------
// Split-point alignment helper (unit-tested inside set_apply)
// ---------------------------------------------------------------------------
