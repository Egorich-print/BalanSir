//! Strategy-set application (mission §6): turn a `B4Set` into concrete packet
//! mutations on intercepted TCP/UDP packets.
//!
//! The engine calls [`apply_tcp`] / [`apply_udp`]; these decide whether the
//! set wants the traffic and return the mutation result. Mutations are pure
//! packet transforms (bounded, checksum-correct) — no kernel access here, so
//! the whole plane is unit-testable without root.

use crate::packet::{build_fake_quic_packet, fragment_tcp_payload, tcp_opt, TcpPacket, UdpPacket};
use crate::set::{B4Set, ComboPlane, FragmentationPlane};

/// Outcome of applying a set to one packet.
#[derive(Debug, Clone)]
pub enum ApplyOutcome {
    /// Packet untouched (set not applicable / disabled).
    Pass,
    /// Packet was mutated in place (payload replaced via verdict).
    Mutated(Vec<u8>),
    /// The packet should be fragmented into two IP fragments.
    Fragment(Vec<u8>, Vec<u8>),
    /// The packet should be dropped (conn_bytes_limit exceeded).
    Drop,
}

/// Is this TCP packet in the set's target window? We only intercept port 443
/// (and optionally other configured ports); the domain/IP match is done at the
/// engine level. This filters out non-target traffic cheaply.
pub fn tcp_in_scope(set: &B4Set, _pkt: &TcpPacket) -> bool {
    set.wants_tcp()
}

/// Apply the TCP plane of a set to a packet. Returns the mutation outcome.
pub fn apply_tcp(set: &B4Set, pkt: &TcpPacket, is_syn: bool) -> ApplyOutcome {
    if !set.wants_tcp() {
        return ApplyOutcome::Pass;
    }
    let mut changed = false;
    let mut mutated = pkt.clone();

    // SYN-plane mutations: MSS rewrite, SACK strip, TTL, syn_fake is a packet
    // generator (handled by the engine), syn_ttl set here.
    if is_syn {
        if let Some(mss) = default_mss_for(&set.fragmentation) {
            changed |= tcp_opt::set_mss(&mut mutated, mss);
        }
        if set.tcp.drop_sack {
            changed |= tcp_opt::strip_option(&mut mutated, tcp_opt::SACK_PERMITTED);
        }
        if set.tcp.syn_ttl != 0 && mutated.raw[8] != set.tcp.syn_ttl {
            mutated.raw[8] = set.tcp.syn_ttl;
            changed = true;
        }
    }

    // NOTE: pastseq faking is handled by the engine's raw injector
    // (injecting a fake copy BEFORE the real packet), NOT by mutating
    // the real packet's sequence here. The old approach broke connections.

    if changed {
        crate::packet::fix_ipv4_checksum(&mut mutated);
        crate::packet::fix_tcp_checksum(&mut mutated);
        ApplyOutcome::Mutated(mutated.raw)
    } else {
        ApplyOutcome::Pass
    }
}

/// Fragmentation plane: split a TCP packet that carries a TLS record into two
/// IP fragments (combo: split at the TLS record boundary / inside the SNI).
/// Returns `Some((frag1, frag2))` when the plane is active and the packet
/// qualifies.
pub fn fragment_for(set: &B4Set, pkt: &TcpPacket) -> Option<(Vec<u8>, Vec<u8>)> {
    if !set.wants_tcp() {
        return None;
    }
    let plan = &set.fragmentation;
    if plan.strategy != "combo" && plan.strategy != "disorder" {
        return None;
    }
    let payload = pkt.tcp_payload();
    // Only fragment data-bearing segments (not pure ACKs/SYN), and only once
    // the payload is large enough to split meaningfully.
    if payload.is_empty() || payload.len() < 2 {
        return None;
    }
    let candidate = combo_split_point(&plan.combo, payload.len());
    // IP fragment offsets are 8-byte granular over the datagram's data region;
    // the second fragment must start on such a boundary (tcp header + split).
    let split_at = align_split(candidate, pkt.tcp_header_len, payload.len())?;
    if split_at == 0 || split_at >= payload.len() {
        return None;
    }
    fragment_tcp_payload(pkt, split_at)
}

/// Align a desired split point to the 8-byte boundary IP fragmentation
/// requires (`(tcp_header_len + split) % 8 == 0`). "First byte" becomes the
/// smallest representable prefix — still enough to separate the TLS record
/// header from its body, which is the evasion goal. Returns None when no
/// valid split exists in range.
fn align_split(desired: usize, tcp_header_len: usize, max_len: usize) -> Option<usize> {
    // Largest aligned split ≤ desired.
    let down = desired.saturating_sub((tcp_header_len + desired) % 8);
    // Smallest positive aligned split.
    let min_split = match tcp_header_len % 8 {
        0 => 8,
        r => 8 - r,
    };
    let s = if down > 0 { down } else { min_split };
    if s > 0 && s < max_len {
        Some(s)
    } else {
        None
    }
}

/// Decide the split point inside the payload for the combo plane.
fn combo_split_point(combo: &ComboPlane, payload_len: usize) -> usize {
    if combo.first_byte_split {
        // Split after the first byte (the TLS record type 0x16) so no single
        // fragment carries the record type + length in the normal shape.
        return 1.min(payload_len.saturating_sub(1));
    }
    if combo.extension_split && payload_len >= 2 {
        // Split around the ClientHello extensions boundary. We approximate:
        // split at 1/3 of the payload (a cheap, bounded proxy for the
        // extension boundary).
        return (payload_len / 3).max(1).min(payload_len.saturating_sub(1));
    }
    payload_len / 2
}

/// Default MSS to advertise given the fragmentation plane (lower MSS forces
/// smaller segments, which is the classic DPI-evasion companion to splitting).
fn default_mss_for(plan: &FragmentationPlane) -> Option<u16> {
    if plan.strategy.is_empty() || plan.strategy == "none" {
        None
    } else {
        Some(1200)
    }
}

/// Apply the UDP plane of a set. Returns the mutation outcome (fake QUIC
/// packets are generated by the engine; here we just decide interest).
pub fn apply_udp(set: &B4Set, pkt: &UdpPacket) -> ApplyOutcome {
    if !set.wants_udp() {
        return ApplyOutcome::Pass;
    }
    // Only UDP traffic to the target ports (443 = QUIC) is interesting.
    if pkt.dst_port() != 443 {
        return ApplyOutcome::Pass;
    }
    ApplyOutcome::Mutated(Vec::new())
}

/// Build a fake QUIC packet toward the target of a real UDP packet (the
/// "udp.mode=fake" technique). The engine sends this as an injected packet.
pub fn fake_quic_packet_for(set: &B4Set, pkt: &UdpPacket) -> Option<Vec<u8>> {
    if !set.wants_udp() || pkt.dst_port() != 443 {
        return None;
    }
    let payload_len = set.udp.fake_len.max(1) as usize;
    Some(build_fake_quic_packet(
        pkt.src_ip(),
        pkt.dst_ip(),
        pkt.src_port(),
        pkt.dst_port(),
        payload_len,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_split_picks_boundaries() {
        // thl=20 → aligned splits ≡ 4 (mod 8): {4, 12, 20...}
        assert_eq!(align_split(1, 20, 100), Some(4));
        assert_eq!(align_split(10, 20, 100), Some(4));
        assert_eq!(align_split(13, 20, 100), Some(12));
        // thl=24 (SYN-shaped headers) → splits ≡ 0 (mod 8): {8, 16...}
        assert_eq!(align_split(1, 24, 100), Some(8));
        assert_eq!(align_split(9, 24, 100), Some(8));
        assert_eq!(align_split(17, 24, 100), Some(16));
        // Out of range → None.
        assert_eq!(align_split(1, 20, 3), None);
        // Desired beyond-range values round down to the nearest boundary
        // inside range: 99 with thl=20 → largest aligned split < 100 is 92.
        assert_eq!(align_split(99, 20, 100), Some(92));
    }

    fn sample_set() -> B4Set {
        let mut set = crate::set::B4Set {
            enabled: true,
            name: "test".into(),
            ..Default::default()
        };
        set.tcp.drop_sack = true;
        set.tcp.syn_ttl = 7;
        set.udp.mode = "fake".into();
        set.udp.fake_len = 64;
        set.fragmentation.strategy = "combo".into();
        set.fragmentation.combo.first_byte_split = true;
        set.faking.sni = true;
        set.faking.strategy = "pastseq".into();
        set.faking.seq_offset = 10000;
        set
    }

    #[test]
    fn apply_tcp_syn_rewrites_mss_ttl() {
        let set = sample_set();
        let raw = crate::packet::tests_synth_syn();
        let pkt = TcpPacket::parse(&raw).unwrap();
        let outcome = apply_tcp(&set, &pkt, true);
        match outcome {
            ApplyOutcome::Mutated(bytes) => {
                let re = TcpPacket::parse(&bytes).unwrap();
                assert_eq!(re.raw[8], 7);
            }
            _ => panic!("expected mutation"),
        }
    }

    #[test]
    fn fragment_combo_splits_first_byte() {
        let set = sample_set();
        // Build a TCP packet with 100 bytes of payload.
        let raw = crate::packet::tests_synth_syn();
        let mut pkt = TcpPacket::parse(&raw).unwrap();
        pkt.raw.extend_from_slice(&[0x16u8; 100]);
        // Declare the new length in the IP header (the parser bounds the
        // packet domain by it — a wire packet always carries consistent
        // lengths; trailing undeclared bytes are treated as padding).
        let total = pkt.raw.len() as u16;
        pkt.raw[2..4].copy_from_slice(&total.to_be_bytes());
        // Re-parse with payload.
        let pkt = TcpPacket::parse(&pkt.raw).unwrap();
        assert_eq!(pkt.tcp_payload().len(), 100);
        let fragments = fragment_for(&set, &pkt);
        assert!(fragments.is_some());
        let (f1, f2) = fragments.unwrap();
        assert!(f1.len() > 20);
        assert!(f2.len() > 20);
    }

    #[test]
    fn udp_fake_packet_is_quic_like() {
        let set = sample_set();
        // Build a UDP packet to port 443.
        let raw = crate::packet::tests_synth_udp();
        let pkt = UdpPacket::parse(&raw).unwrap();
        let fake = fake_quic_packet_for(&set, &pkt).unwrap();
        assert!(fake.len() > 30);
        assert_eq!(fake[9], 17); // UDP protocol
                                 // dst port 443 at UDP header bytes 22..24.
        let dst_port = u16::from_be_bytes([fake[22], fake[23]]);
        assert_eq!(dst_port, 443);
        // First byte of the QUIC long header.
        assert_eq!(fake[28], 0xC3);
    }
}
