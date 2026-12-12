//! IP/TCP packet parsing and mutation for DPI-bypass strategies.
//!
//! Operates on raw IP packets as delivered by NFQUEUE (COPY_PACKET). Only IPv4
//! is handled for now (IPv6 is a documented limitation). All parsing is
//! bounds-checked and defensive — a malformed packet is returned as-is.

/// A parsed IPv4 header + TCP header (when present).
#[derive(Debug, Clone)]
pub struct TcpPacket {
    pub raw: Vec<u8>,
    pub ip_header_len: usize,
    pub ip_total_len: usize,
    pub tcp_offset: usize,
    pub tcp_header_len: usize,
    pub tcp_doff_field: usize, // offset of the 4-bit data offset byte
    pub checksum_offsets: (usize, usize),
}

impl TcpPacket {
    /// Try to parse `raw` as IPv4+TCP. Returns None if not TCP or malformed.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 {
            return None;
        }
        // IPv4 version/ihl
        let ver_ihl = raw[0];
        if ver_ihl >> 4 != 4 {
            return None;
        }
        let ip_header_len = ((ver_ihl & 0x0f) as usize) * 4;
        if ip_header_len < 20 || raw.len() < ip_header_len {
            return None;
        }
        let proto = raw[9];
        if proto != 6 {
            // TCP only
            return None;
        }
        let ip_total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if ip_total_len < ip_header_len || raw.len() < ip_total_len {
            return None;
        }
        // M9 padding hazard: bound the packet domain by the IP total-length
        // field. NFQUEUE payloads can carry trailing bytes (link-layer
        // padding); leaving them in would extend the TCP checksum and payload
        // domain past what the wire declares.
        let mut bounded = raw.to_vec();
        bounded.truncate(ip_total_len);
        let tcp_offset = ip_header_len;
        if bounded.len() < tcp_offset + 20 {
            return None;
        }
        // TCP data offset (in 32-bit words) is the high nibble of byte 12.
        let tcp_doff_field = tcp_offset + 12;
        let tcp_header_len = ((bounded[tcp_doff_field] >> 4) as usize) * 4;
        if tcp_header_len < 20 || bounded.len() < tcp_offset + tcp_header_len {
            return None;
        }
        // IPv4 header checksum is bytes 10..12; TCP checksum is bytes 16..18
        // of the TCP header.
        Some(Self {
            raw: bounded,
            ip_header_len,
            ip_total_len,
            tcp_offset,
            tcp_header_len,
            tcp_doff_field,
            checksum_offsets: (10, tcp_offset + 16),
        })
    }

    /// Destination port (big-endian bytes 2..4 of TCP header).
    pub fn dst_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[self.tcp_offset + 2], self.raw[self.tcp_offset + 3]])
    }

    /// Source port.
    pub fn src_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[self.tcp_offset], self.raw[self.tcp_offset + 1]])
    }

    /// Full packet length (including IP header).
    pub fn len(&self) -> usize {
        self.raw.len()
    }

    /// Whether the packet has no payload bytes.
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// IPv4 source address (big-endian bytes 12..16 of the IP header).
    pub fn src_ip(&self) -> [u8; 4] {
        [self.raw[12], self.raw[13], self.raw[14], self.raw[15]]
    }

    /// IPv4 destination address (big-endian bytes 16..20 of the IP header).
    pub fn dst_ip(&self) -> [u8; 4] {
        [self.raw[16], self.raw[17], self.raw[18], self.raw[19]]
    }

    /// TCP sequence number of the first payload byte (bytes 4..8 of the TCP
    /// header).
    pub fn tcp_seq(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[self.tcp_offset + 4],
            self.raw[self.tcp_offset + 5],
            self.raw[self.tcp_offset + 6],
            self.raw[self.tcp_offset + 7],
        ])
    }

    /// Set the TCP sequence number in place.
    pub fn set_tcp_seq(&mut self, seq: u32) {
        self.raw[self.tcp_offset + 4..self.tcp_offset + 8].copy_from_slice(&seq.to_be_bytes());
    }

    /// TCP flags byte (byte 13 of the TCP header). Lower bits are FIN/SYN/RST/
    /// PSH/ACK/URG/ECE/CWR.
    pub fn tcp_flags(&self) -> u8 {
        self.raw[self.tcp_offset + 13]
    }

    /// The TCP payload (application data), i.e. everything after the TCP header.
    pub fn tcp_payload(&self) -> &[u8] {
        &self.raw[self.tcp_offset + self.tcp_header_len..]
    }
}

/// TCP header option manipulation.
pub mod tcp_opt {
    use super::TcpPacket;

    /// The TCP MSS option kind.
    pub const MSS: u8 = 2;
    /// The TCP SACK-permitted option kind.
    pub const SACK_PERMITTED: u8 = 4;

    /// Set the TCP MSS option value in place. Returns whether the packet
    /// CHANGED (best-effort: if absent, unchanged). Rewriting the value it
    /// already carries is not a change — reporting it as one made the engine
    /// re-send (and re-checksum) packets for nothing.
    pub fn set_mss(pkt: &mut TcpPacket, mss: u16) -> bool {
        let start = pkt.tcp_offset + 20;
        let end = pkt.tcp_offset + pkt.tcp_header_len;
        let mut i = start;
        while i + 1 < end {
            let kind = pkt.raw[i];
            if kind == 0 {
                break; // EOL
            }
            if kind == 1 {
                i += 1;
                continue; // NOP
            }
            let len = pkt.raw[i + 1] as usize;
            if len < 2 || i + len > end {
                break;
            }
            if kind == MSS && len >= 4 {
                let cur = u16::from_be_bytes([pkt.raw[i + 2], pkt.raw[i + 3]]);
                if cur == mss {
                    return false;
                }
                pkt.raw[i + 2..i + 4].copy_from_slice(&mss.to_be_bytes());
                return true;
            }
            i += len;
        }
        false
    }

    /// Strip a TCP option kind in place (e.g. SACK-permitted). Rebuilds the
    /// TCP header so the option bytes are removed. Returns true if changed.
    pub fn strip_option(pkt: &mut TcpPacket, kind: u8) -> bool {
        let start = pkt.tcp_offset + 20;
        let end = pkt.tcp_offset + pkt.tcp_header_len;
        let mut kept = Vec::new();
        let mut changed = false;
        let mut i = start;
        while i < end {
            let k = pkt.raw[i];
            if k == 0 {
                // EOL: copy the rest (including EOL + padding)
                kept.extend_from_slice(&pkt.raw[i..end]);
                break;
            }
            if k == 1 {
                kept.push(1);
                i += 1;
                continue;
            }
            let len = pkt.raw[i + 1] as usize;
            if len < 2 || i + len > end {
                kept.extend_from_slice(&pkt.raw[i..end]);
                break;
            }
            if k == kind {
                changed = true;
            } else {
                kept.extend_from_slice(&pkt.raw[i..i + len]);
            }
            i += len;
        }
        if !changed {
            return false;
        }
        // Pad to 4-byte alignment with NOPs (kind 1).
        while kept.len() % 4 != 0 {
            kept.push(1);
        }
        // Rebuild the packet: copy IP header + fixed TCP header (20 bytes) +
        // new options + original payload.
        let tcp_start = pkt.tcp_offset;
        let payload = pkt.raw[tcp_start + pkt.tcp_header_len..].to_vec();
        let mut out = Vec::new();
        out.extend_from_slice(&pkt.raw[..tcp_start]);
        out.extend_from_slice(&pkt.raw[tcp_start..tcp_start + 20]);
        out.extend_from_slice(&kept);
        out.extend_from_slice(&payload);
        // Update TCP data offset field.
        let new_tcp_header_len = (20 + kept.len() + 3) & !3;
        let dof = (new_tcp_header_len / 4) as u8;
        // The data offset is the high nibble of the byte at tcp_start+12.
        out[tcp_start + 12] = (dof << 4) | (out[tcp_start + 12] & 0x0f);
        // Update IP total length.
        let new_total = out.len();
        out[2..4].copy_from_slice(&(new_total as u16).to_be_bytes());
        pkt.raw = out;
        pkt.tcp_header_len = new_tcp_header_len;
        pkt.ip_total_len = new_total;
        true
    }
}

/// Recompute and write the IPv4 header checksum.
pub fn fix_ipv4_checksum(pkt: &mut TcpPacket) {
    let mut sum: u32 = 0;
    for i in 0..pkt.ip_header_len {
        if i == 10 || i == 11 {
            continue; // skip checksum field
        }
        let b = pkt.raw[i] as u32;
        sum += if i % 2 == 0 { b << 8 } else { b };
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt.raw[10..12].copy_from_slice(&csum.to_be_bytes());
}

/// A parsed IPv4+UDP packet (used by the UDP faking plane).
#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub raw: Vec<u8>,
    pub ip_header_len: usize,
    pub udp_offset: usize,
    pub udp_len: usize,
}

impl UdpPacket {
    /// Try to parse `raw` as IPv4+UDP. Returns None if not UDP or malformed.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 {
            return None;
        }
        let ver_ihl = raw[0];
        if ver_ihl >> 4 != 4 {
            return None;
        }
        let ip_header_len = ((ver_ihl & 0x0f) as usize) * 4;
        if ip_header_len < 20 || raw.len() < ip_header_len {
            return None;
        }
        let proto = raw[9];
        if proto != 17 {
            return None; // UDP only
        }
        let ip_total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        if ip_total_len < ip_header_len || raw.len() < ip_total_len {
            return None;
        }
        let udp_offset = ip_header_len;
        if raw.len() < udp_offset + 8 {
            return None;
        }
        let udp_len = u16::from_be_bytes([raw[udp_offset + 4], raw[udp_offset + 5]]) as usize;
        if udp_len < 8 || raw.len() < udp_offset + udp_len {
            return None;
        }
        Some(Self {
            raw: raw.to_vec(),
            ip_header_len,
            udp_offset,
            udp_len,
        })
    }

    /// Destination port.
    pub fn dst_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[self.udp_offset + 2], self.raw[self.udp_offset + 3]])
    }

    /// Source port.
    pub fn src_port(&self) -> u16 {
        u16::from_be_bytes([self.raw[self.udp_offset], self.raw[self.udp_offset + 1]])
    }

    /// IPv4 source address.
    pub fn src_ip(&self) -> [u8; 4] {
        [self.raw[12], self.raw[13], self.raw[14], self.raw[15]]
    }

    /// IPv4 destination address.
    pub fn dst_ip(&self) -> [u8; 4] {
        [self.raw[16], self.raw[17], self.raw[18], self.raw[19]]
    }

    /// UDP payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.raw[self.udp_offset + 8..self.udp_offset + self.udp_len]
    }
}

/// Build a fake UDP packet (QUIC-looking) toward `dst` on port 443. The fake
/// carries the QUIC public header (long header, initial packet) with random
/// bytes so DPI's QUIC fingerprinting is confused. This is the "udp.mode=fake"
/// technique: when DPI sees malformed/random QUIC it stops tracking the flow,
/// and the client's real traffic is often passed (or forced back to TCP).
pub fn build_fake_quic_packet(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
) -> Vec<u8> {
    // IP header (20) + UDP header (8) + QUIC-like payload.
    let len = 20 + 8 + payload_len.max(1);
    let mut pkt = vec![0u8; len];
    // IPv4 header.
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    // UDP header.
    let u = 20;
    pkt[u..u + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[u + 2..u + 4].copy_from_slice(&dst_port.to_be_bytes());
    let udp_len = 8 + payload_len.max(1);
    pkt[u + 4..u + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // QUIC public header (long header): first byte 0xC3 (header form + type),
    // version, 8-byte connection ID, then random payload.
    let p = u + 8;
    pkt[p] = 0xC3;
    if payload_len > 1 {
        pkt[p + 1..p + 5].copy_from_slice(&0x00000001u32.to_be_bytes()); // QUIC v1
        if payload_len > 5 {
            pkt[p + 5] = 0x00; // first byte of DCID length = 0
            for b in &mut pkt[p + 6..] {
                *b = (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos()
                    >> 3) as u8;
            }
        }
    }
    // The packet is UDP, so a `TcpPacket` cannot be parsed from it — build the
    // minimal view `fix_ipv4_checksum` needs, then copy the result into the
    // packet we actually return (recomputing into a discarded value would ship
    // a zeroed IP checksum).
    let mut tmp = TcpPacket {
        raw: pkt.clone(),
        ip_header_len: 20,
        ip_total_len: len,
        tcp_offset: u,
        tcp_header_len: 8,
        tcp_doff_field: 0,
        checksum_offsets: (10, u + 6),
    };
    fix_ipv4_checksum(&mut tmp);
    pkt[10..12].copy_from_slice(&tmp.raw[10..12]);
    // Fix UDP checksum via a manual pseudo-header sum.
    fix_udp_checksum(&mut pkt, src, dst, u, udp_len);
    pkt
}

/// Compute the UDP checksum (with IPv4 pseudo-header).
pub fn fix_udp_checksum(
    pkt: &mut [u8],
    src: [u8; 4],
    dst: [u8; 4],
    udp_offset: usize,
    udp_len: usize,
) {
    // Set checksum field to 0 first.
    pkt[udp_offset + 6..udp_offset + 8].copy_from_slice(&[0, 0]);
    let mut sum: u32 = 0;
    for i in (0..4).step_by(2) {
        sum += ((src[i] as u32) << 8) | (src[i + 1] as u32);
    }
    for i in (0..4).step_by(2) {
        sum += ((dst[i] as u32) << 8) | (dst[i + 1] as u32);
    }
    sum += 17; // UDP protocol
    sum += udp_len as u32;
    for i in (0..udp_len).step_by(2) {
        let hi = pkt[udp_offset + i] as u32;
        let lo = if i + 1 < udp_len {
            pkt[udp_offset + i + 1] as u32
        } else {
            0
        };
        sum += (hi << 8) | lo;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[udp_offset + 6..udp_offset + 8].copy_from_slice(&csum.to_be_bytes());
}

/// Split a TCP packet's payload into two IPv4 fragments (mission §6
/// fragmentation plane). Returns the two raw IP packets, each wire-correct:
///
/// * fragment offset is in 8-byte units of the ORIGINAL datagram's data region
///   (everything after the IP header), so `split_at` is aligned to keep both
///   offsets representable;
/// * frag1 carries MF (more fragments) with DF cleared; frag2 carries the
///   final offset with MF clear;
/// * TCP bytes are NOT touched: the receiver reassembles the original segment
///   and verifies the ORIGINAL TCP checksum against it. Recomputing a TCP
///   checksum over a truncated body would corrupt reassembly.
pub fn fragment_tcp_payload(pkt: &TcpPacket, split_at: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let payload = pkt.tcp_payload();
    if split_at == 0 || split_at >= payload.len() {
        return None;
    }
    // Offsets are 8-byte granular over the data region (IP header excluded).
    // The second fragment's data starts at tcp_header_len + split_at within
    // that region; it must land on an 8-byte boundary.
    if !(pkt.tcp_header_len + split_at).is_multiple_of(8) {
        return None;
    }

    let ihl = pkt.ip_header_len;
    let id = u16::from_be_bytes([pkt.raw[4], pkt.raw[5]]);
    let ttl = pkt.raw[8];
    let tos = pkt.raw[1];

    let head_len = ihl + pkt.tcp_header_len + split_at;
    let mut frag1 = pkt.raw[..head_len].to_vec();
    let tail_start = ihl + pkt.tcp_header_len + split_at;
    let mut frag2 = Vec::with_capacity(ihl + pkt.raw.len() - tail_start);
    frag2.extend_from_slice(&pkt.raw[..ihl]);
    frag2.extend_from_slice(&pkt.raw[tail_start..]);

    // Frag1: offset 0, MF=1, DF cleared.
    let f1_len = frag1.len() as u16;
    frag1[2..4].copy_from_slice(&f1_len.to_be_bytes());
    frag1[6] = 0x20; // MF set, DF clear, reserved clear
    frag1[7] = 0x00; // offset 0

    // Frag2: offset = (tcp_header_len + split_at)/8, MF=0 (final fragment).
    let unit_offset = ((pkt.tcp_header_len + split_at) / 8) as u16;
    let f2_len = frag2.len() as u16;
    frag2[2..4].copy_from_slice(&f2_len.to_be_bytes());
    frag2[6] = ((unit_offset >> 8) & 0x1f) as u8; // high 5 bits of the 13-bit offset
    frag2[7] = (unit_offset & 0xff) as u8;

    // Shared header fields stay identical (same datagram identity).
    for f in [&mut frag1, &mut frag2] {
        f[1] = tos;
        f[4..6].copy_from_slice(&id.to_be_bytes());
        f[8] = ttl;
    }

    // Only the IP header checksum changes on each fragment; the TCP checksum
    // belongs to the REASSEMBLED datagram and must remain the original.
    fix_ip_header_checksum_only(&mut frag1);
    fix_ip_header_checksum_only(&mut frag2);
    Some((frag1, frag2))
}

/// Recompute ONLY the IPv4 header checksum of a buffer that may not parse as
/// a complete TCP packet (e.g. a non-first IP fragment). Bounded by IHL.
fn fix_ip_header_checksum_only(buf: &mut [u8]) {
    if buf.len() < 20 {
        return;
    }
    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if ihl < 20 || buf.len() < ihl {
        return;
    }
    buf[10..12].copy_from_slice(&[0, 0]);
    let mut sum: u32 = 0;
    for i in (0..ihl).step_by(2) {
        sum += ((buf[i] as u32) << 8) | buf[i + 1] as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());
}

/// Recompute and write the TCP checksum (with pseudo-header).
///
/// M9 invariant: the checksum FIELD must be excluded from the sum (zeroed
/// first), exactly like `fix_ipv4_checksum` skips its own checksum bytes.
/// Folding the packet's STALE field into the sum corrupts every wire-valid
/// packet: its old field folds to 0xFFFF, so the complement written back is
/// 0x0000 — a dead checksum that servers silently drop. That was the root
/// cause of "any MSS below 1460 breaks connections".
pub fn fix_tcp_checksum(pkt: &mut TcpPacket) {
    let src: [u8; 4] = [pkt.raw[12], pkt.raw[13], pkt.raw[14], pkt.raw[15]];
    let dst: [u8; 4] = [pkt.raw[16], pkt.raw[17], pkt.raw[18], pkt.raw[19]];
    let cs_pos = pkt.tcp_offset + 16;
    // Zero the field BEFORE summing (the fix for the M9 corruption bug).
    pkt.raw[cs_pos..cs_pos + 2].copy_from_slice(&[0, 0]);
    let tcp_len = pkt.len() - pkt.tcp_offset;
    let mut sum: u32 = 0;
    // pseudo-header
    for i in (0..4).step_by(2) {
        sum += ((src[i] as u32) << 8) | (src[i + 1] as u32);
    }
    for i in (0..4).step_by(2) {
        sum += ((dst[i] as u32) << 8) | (dst[i + 1] as u32);
    }
    sum += 6; // TCP protocol
    sum += tcp_len as u32;
    // TCP header + payload
    let tcp_start = pkt.tcp_offset;
    for i in (0..tcp_len).step_by(2) {
        let hi = pkt.raw[tcp_start + i] as u32;
        let lo = if i + 1 < tcp_len {
            pkt.raw[tcp_start + i + 1] as u32
        } else {
            0
        };
        sum += (hi << 8) | lo;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt.raw[cs_pos..cs_pos + 2].copy_from_slice(&csum.to_be_bytes());
    // after touching the TCP header the IPv4 checksum is also invalid
    fix_ipv4_checksum(pkt);
}

/// Test-only helper: a plain SYN with an MSS option. Lives outside `cfg(test)`
/// so integration/unit tests in sibling modules can construct packets.
#[cfg(test)]
pub fn tests_synth_syn() -> Vec<u8> {
    synth_syn_with_mss(1460, false)
}

/// Test-only helper: a minimal IPv4+UDP packet to port 443.
#[cfg(test)]
pub fn tests_synth_udp() -> Vec<u8> {
    let mut pkt = vec![0u8; 20 + 8 + 12];
    // IP header
    pkt[0] = 0x45;
    let pkt_len = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&pkt_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
    // UDP header
    pkt[20..22].copy_from_slice(&12345u16.to_be_bytes()); // src port
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes()); // dst port
    pkt[24..26].copy_from_slice(&(8 + 12u16).to_be_bytes()); // udp len
    pkt
}

/// Build a minimal valid IPv4+TCP SYN packet (test helper).
#[cfg(test)]
pub(crate) fn synth_syn_with_mss(mss: u16, with_sack: bool) -> Vec<u8> {
    let mut opts = Vec::new();
    opts.push(tcp_opt::MSS);
    opts.push(4);
    opts.extend_from_slice(&mss.to_be_bytes());
    if with_sack {
        opts.push(tcp_opt::SACK_PERMITTED);
        opts.push(2);
    }
    while opts.len() % 4 != 0 {
        opts.push(1);
    }
    let tcp_hdr_len = 20 + opts.len();
    let total = 20 + tcp_hdr_len;
    let mut pkt = vec![0u8; total];
    // IP header
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
    // TCP header
    pkt[20 + 12] = ((tcp_hdr_len / 4) as u8) << 4; // data offset
    pkt[20 + 14] = 0x50; // flags: SYN
    pkt[20 + 2..20 + 4].copy_from_slice(&0x01bbu16.to_be_bytes()); // dst 443
    pkt[20 + 20..20 + 20 + opts.len()].copy_from_slice(&opts);
    // fix checksums
    let mut p = TcpPacket::parse(&pkt).unwrap();
    fix_ipv4_checksum(&mut p);
    fix_tcp_checksum(&mut p);
    p.raw
}

/// Extract the TLS Server Name Indication (SNI) from a ClientHello payload.
///
/// `tcp_payload` must be the TCP stream data (after the TCP header). The
/// handshake/record framing is parsed defensively; returns None on any
/// malformed input.
pub fn extract_tls_sni(tcp_payload: &[u8]) -> Option<String> {
    // TLS record: type(1) version(2) length(2)
    if tcp_payload.len() < 5 {
        return None;
    }
    if tcp_payload[0] != 0x16 {
        // not a handshake record
        return None;
    }
    let rec_len = u16::from_be_bytes([tcp_payload[3], tcp_payload[4]]) as usize;
    // handshake: type(1) length(3)
    let hs = 5;
    if tcp_payload.len() < hs + 4 {
        return None;
    }
    if tcp_payload[hs] != 0x01 {
        // not ClientHello
        return None;
    }
    let hs_len = ((tcp_payload[hs + 1] as usize) << 16)
        | ((tcp_payload[hs + 2] as usize) << 8)
        | (tcp_payload[hs + 3] as usize);
    let hello = hs + 4;
    if hello + hs_len > tcp_payload.len() || hello + hs_len > 5 + rec_len {
        return None;
    }
    let body = &tcp_payload[hello..hello + hs_len];
    // ClientHello: legacy_version(2) random(32) session_id(1+len)
    if body.len() < 2 + 32 + 1 {
        return None;
    }
    let mut off = 2 + 32;
    let sid_len = body[off] as usize;
    off += 1 + sid_len;
    // cipher suites (2 + len)
    if body.len() < off + 2 {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2 + cs_len;
    // compression methods (1 + len)
    if body.len() < off + 1 {
        return None;
    }
    let comp_len = body[off] as usize;
    off += 1 + comp_len;
    // extensions (2 + total len)
    if body.len() < off + 2 {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if off + ext_total > body.len() {
        return None;
    }
    let exts = &body[off..off + ext_total];
    let mut e = 0;
    while e + 4 <= exts.len() {
        let ext_type = u16::from_be_bytes([exts[e], exts[e + 1]]);
        let ext_len = u16::from_be_bytes([exts[e + 2], exts[e + 3]]) as usize;
        if e + 4 + ext_len > exts.len() {
            break;
        }
        if ext_type == 0 {
            // server_name
            let data = &exts[e + 4..e + 4 + ext_len];
            return parse_sni_list(data);
        }
        e += 4 + ext_len;
    }
    None
}

/// Parse the server_name extension payload for the first host_name.
fn parse_sni_list(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list = &data[2..];
    if list.len() < list_len {
        return None;
    }
    let mut off = 0;
    while off + 3 <= list.len() {
        let name_type = list[off];
        let name_len = u16::from_be_bytes([list[off + 1], list[off + 2]]) as usize;
        if off + 3 + name_len > list.len() {
            break;
        }
        if name_type == 0 {
            return std::str::from_utf8(&list[off + 3..off + 3 + name_len])
                .ok()
                .map(|s| s.to_string());
        }
        off += 3 + name_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_syn_with_mss() {
        let raw = synth_syn_with_mss(1460, false);
        let pkt = TcpPacket::parse(&raw).unwrap();
        assert_eq!(pkt.dst_port(), 443);
        assert_eq!(pkt.tcp_header_len, 24); // 20 + 4 (mss, 4-byte aligned)
    }

    #[test]
    fn fake_quic_packet_has_valid_ip_checksum() {
        let pkt = build_fake_quic_packet([192, 168, 4, 2], [93, 184, 216, 34], 51234, 443, 32);
        assert!(
            crate::wire::verify_ipv4_checksum(&pkt),
            "fake QUIC decoy must carry a valid IP header checksum"
        );
    }

    #[test]
    fn sets_mss_in_place() {
        let raw = synth_syn_with_mss(1460, true);
        let mut pkt = TcpPacket::parse(&raw).unwrap();
        assert!(tcp_opt::set_mss(&mut pkt, 1200));
        // re-parse and confirm
        let re = TcpPacket::parse(&pkt.raw).unwrap();
        // find mss value
        let start = re.tcp_offset + 20;
        let end = re.tcp_offset + re.tcp_header_len;
        let mut i = start;
        let mut found = None;
        while i + 1 < end {
            let k = re.raw[i];
            if k == 0 {
                break;
            }
            if k == 1 {
                i += 1;
                continue;
            }
            let len = re.raw[i + 1] as usize;
            if k == tcp_opt::MSS && len >= 4 {
                found = Some(u16::from_be_bytes([re.raw[i + 2], re.raw[i + 3]]));
            }
            i += len;
        }
        assert_eq!(found, Some(1200));
    }

    #[test]
    fn strips_sack_permitted() {
        let raw = synth_syn_with_mss(1460, true);
        let mut pkt = TcpPacket::parse(&raw).unwrap();
        assert!(tcp_opt::strip_option(&mut pkt, tcp_opt::SACK_PERMITTED));
        // re-parse; no SACK option should remain
        let re = TcpPacket::parse(&pkt.raw).unwrap();
        let start = re.tcp_offset + 20;
        let end = re.tcp_offset + re.tcp_header_len;
        let mut i = start;
        let mut has_sack = false;
        while i + 1 < end {
            let k = re.raw[i];
            if k == 0 {
                break;
            }
            if k == 1 {
                i += 1;
                continue;
            }
            let len = re.raw[i + 1] as usize;
            if k == tcp_opt::SACK_PERMITTED {
                has_sack = true;
            }
            i += len;
        }
        assert!(!has_sack);
    }

    #[test]
    fn non_tcp_is_rejected() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 17; // UDP
        assert!(TcpPacket::parse(&pkt).is_none());
    }
}

/// M11: SNI-offset-aware TCP segmentation + fake packet builders.
///
/// These implement the b4-main DPI bypass strategies that require knowledge
/// of WHERE the SNI lives inside a TLS ClientHello payload, enabling precise
/// split points that break DPI reassembly without corrupting real traffic.
pub mod bypass {
    use super::TcpPacket;

    /// Locate byte offsets of the SNI extension inside a TLS ClientHello.
    /// Returns `(sni_start, sni_end)` relative to `payload`, or None if
    /// no parseable ClientHello with server_name extension is found.
    pub fn locate_sni_offsets(payload: &[u8]) -> Option<(usize, usize)> {
        // Reuse the proven extract_tls_sni parser to validate the ClientHello,
        // then locate the domain bytes in the raw payload.
        let domain = super::extract_tls_sni(payload);
        if domain.is_none() {
            #[cfg(test)]
            eprintln!(
                "DBG: extract_tls_sni returned None for {} bytes",
                payload.len()
            );
        }
        let domain = domain?;
        let db = domain.as_bytes();
        #[cfg(test)]
        eprintln!("DBG: searching {} bytes for {:?}", payload.len(), db);

        // Search for the hostname starting after the record header (offset 5).
        if let Some(pos) = payload.windows(db.len()).position(|w| w == db) {
            return Some((pos, pos + db.len()));
        }
        None
    }

    /// Build N TCP segments from one packet by splitting at given offsets.
    /// Each segment carries correct seq, IP ID increment, and checksums.
    /// PSH flag is cleared on all but the last segment.
    /// Returns raw wire bytes for each segment (inject in order).
    pub fn build_tcp_segments(pkt: &TcpPacket, split_points: &[usize]) -> Vec<Vec<u8>> {
        let payload = pkt.tcp_payload();
        let tcp_hdr = &pkt.raw[pkt.tcp_offset..pkt.tcp_offset + pkt.tcp_header_len];
        let ip_hdr = &pkt.raw[..pkt.ip_header_len];
        let base_seq = pkt.tcp_seq();
        let ip_id = u16::from_be_bytes([pkt.raw[4], pkt.raw[5]]);

        // Build sorted unique split points within bounds
        let mut points: Vec<usize> = split_points
            .iter()
            .filter(|&&p| p > 0 && p < payload.len())
            .copied()
            .collect();
        points.sort_unstable();
        points.dedup();

        if points.is_empty() {
            return vec![pkt.raw.clone()];
        }

        // Determine segment boundaries
        let mut boundaries = vec![0usize];
        boundaries.extend(points.iter());
        boundaries.push(payload.len());

        let mut segments = Vec::new();
        let n_seg = boundaries.len() - 1;

        for i in 0..n_seg {
            let start = boundaries[i];
            let end = boundaries[i + 1];
            let seg_payload = &payload[start..end];

            // Build segment: IP header + TCP header + payload slice
            let mut seg = Vec::with_capacity(ip_hdr.len() + tcp_hdr.len() + seg_payload.len());
            seg.extend_from_slice(ip_hdr);
            seg.extend_from_slice(tcp_hdr);
            seg.extend_from_slice(seg_payload);

            // Patch IP total length
            let total = seg.len() as u16;
            seg[2..4].copy_from_slice(&total.to_be_bytes());

            // Increment IP ID for each subsequent segment
            let new_id = ip_id.wrapping_add(i as u16);
            seg[4..6].copy_from_slice(&new_id.to_be_bytes());

            // Set sequence number
            let seq = base_seq.wrapping_add(start as u32);
            let toff = pkt.tcp_offset;
            seg[toff + 4..toff + 8].copy_from_slice(&seq.to_be_bytes());

            // Clear PSH on all but last segment
            if i < n_seg - 1 {
                seg[toff + 13] &= !0x08; // clear PSH
            }

            segments.push(seg);
        }

        // Fix checksums on each segment. Both the IP header (total length and
        // ID were patched above) and the TCP header (sequence number changed)
        // are invalid until recomputed — and the fix must be written back, not
        // applied to a discarded parse copy.
        for seg in &mut segments {
            if let Some(mut p) = TcpPacket::parse(seg) {
                super::fix_ipv4_checksum(&mut p);
                super::fix_tcp_checksum(&mut p);
                *seg = p.raw;
            }
        }

        segments
    }

    /// Build a fake TLS ClientHello packet from an original, with corrupted
    /// delivery mechanism so the server discards it but DPI accepts it.
    ///
    /// Strategy variants:
    /// * "pastseq" — seq shifted backwards by offset
    /// * "ttl" — TTL set below original (dies at hop before server)
    /// * "randseq" — completely random sequence number
    /// * "tcp_check" — checksums deliberately corrupted
    pub fn build_fake_sni_packet(
        pkt: &TcpPacket,
        strategy: &str,
        seq_offset: u32,
        ttl: u8,
    ) -> Vec<u8> {
        let mut fake = pkt.raw.clone();

        // Randomize 32-byte Session ID area to prevent fingerprint correlation
        let toff = pkt.tcp_offset;
        let payload_start = toff + pkt.tcp_header_len + 5 /*record*/ + 4 /*hs*/ + 2 /*ver*/;
        for b in fake.iter_mut().skip(payload_start).take(32) {
            *b = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
                >> 3) as u8;
        }

        match strategy {
            "pastseq" => {
                let orig_seq = pkt.tcp_seq();
                let new_seq = orig_seq.wrapping_sub(seq_offset.max(100));
                fake[toff + 4..toff + 8].copy_from_slice(&new_seq.to_be_bytes());
            }
            "ttl" => {
                fake[8] = ttl.min(pkt.raw[8].saturating_sub(1)).max(1);
            }
            "randseq" => {
                let rnd = fastrand_u32();
                fake[toff + 4..toff + 8].copy_from_slice(&rnd.to_be_bytes());
            }
            "tcp_check" => {
                // Fix checksums first, then corrupt
                fix_checksums_raw(&mut fake);
                let cp = toff + 16;
                fake[cp] ^= 0xFF;
                fake[cp + 1] ^= 0xFF;
                return fake;
            }
            _ => {}
        }

        fix_checksums_raw(&mut fake);
        fake
    }

    /// Build desync packets: RST/FIN/ACK fakes with corrupted checksums
    /// that poison DPI state machines but are discarded by endpoints.
    pub fn build_desync_packets(pkt: &TcpPacket, mode: &str, count: u32, ttl: u8) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let base_seq = pkt.tcp_seq();
        let toff = pkt.tcp_offset;

        for i in 0..count {
            let mut fake = pkt.raw[..toff + pkt.tcp_header_len].to_vec();
            fake[8] = ttl.saturating_sub(i as u8).max(1);

            let seq = match mode {
                "rst" | "combo" => base_seq.wrapping_sub(10000u32.wrapping_mul(i)),
                "fin" => base_seq.wrapping_sub(50000u32 + i * 10000),
                "ack" => base_seq ^ fastrand_u32(),
                _ => base_seq.wrapping_sub(10000),
            };
            fake[toff + 4..toff + 8].copy_from_slice(&seq.to_be_bytes());

            let flags = match mode {
                "rst" => {
                    if i % 2 == 0 {
                        0x04
                    } else {
                        0x14
                    }
                } // RST / RST+ACK
                "fin" => 0x11, // FIN+ACK
                "ack" => 0x10, // ACK
                _ => 0x04,
            };
            fake[toff + 13] = flags;

            // Corrupt TCP checksum
            let cp = toff + 16;
            fake[cp] ^= 0xFF;
            fake[cp + 1] ^= 0xFF;

            packets.push(fake);
        }

        packets
    }

    /// Fast pseudo-random u32 for sequence randomization.
    fn fastrand_u32() -> u32 {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos();
        nanos.rotate_left(13) ^ std::process::id()
    }

    /// Raw checksum corruption helper (both bytes XOR-flipped).
    fn fix_checksums_raw(raw: &mut [u8]) {
        let ihl = ((raw[0] & 0x0F) as usize) * 4;
        // Zero IP checksum then compute
        raw[10..12].copy_from_slice(&[0, 0]);
        let mut sum: u32 = 0;
        for chunk in raw[..ihl].as_chunks::<2>().0 {
            sum += u16::from_be_bytes(*chunk) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let c = !(sum as u16);
        raw[10..12].copy_from_slice(&c.to_be_bytes());

        // TCP checksum
        let toff = ihl;
        let tcp_len = raw.len() - ihl;
        raw[toff + 16..toff + 18].copy_from_slice(&[0, 0]);
        let mut t: u32 = 0;
        // Pseudo-header
        for k in (0..8).step_by(2) {
            t += ((raw[12 + k] as u32) << 8) | raw[13 + k] as u32;
        }
        t += 6 + tcp_len as u32;
        for chunk in raw[ihl..].as_chunks::<2>().0 {
            t += u16::from_be_bytes(*chunk) as u32;
        }
        while t >> 16 != 0 {
            t = (t & 0xFFFF) + (t >> 16);
        }
        let tc = !(t as u16);
        raw[toff + 16..toff + 18].copy_from_slice(&tc.to_be_bytes());
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sni_locator_finds_server_name_ext() {
            // Use the proven wire.rs ClientHello builder
            let payload = crate::wire::client_hello_record("example.com", 0);
            let result = locate_sni_offsets(&payload);
            assert!(
                result.is_some(),
                "SNI offsets should be found in {} bytes",
                payload.len()
            );
        }

        #[test]
        fn sni_locator_handles_no_sni() {
            let payload = [0u8; 64]; // Not a ClientHello
            assert!(locate_sni_offsets(&payload).is_none());
        }

        #[test]
        fn tcp_segments_preserve_payload() {
            let payload = vec![0xAA; 100];
            let raw = crate::wire::data_segment(&payload);
            let pkt = TcpPacket::parse(&raw).expect("data segment parses");

            let segments = super::build_tcp_segments(&pkt, &[30, 60]);
            assert_eq!(segments.len(), 3, "two split points yield three segments");

            // Concatenating the per-segment payloads reproduces the original.
            let reassembled: Vec<u8> = segments
                .iter()
                .flat_map(|seg| {
                    TcpPacket::parse(seg)
                        .expect("each segment parses")
                        .tcp_payload()
                        .to_vec()
                })
                .collect();
            assert_eq!(reassembled, payload, "payload must survive segmentation");

            // Every segment is wire-valid and its sequence advances by the
            // segment's payload offset.
            let base = pkt.tcp_seq();
            let seq_of = |seg: &[u8]| TcpPacket::parse(seg).unwrap().tcp_seq();
            for seg in &segments {
                assert!(crate::wire::is_wire_valid(seg), "segment checksums");
            }
            assert_eq!(seq_of(&segments[0]), base);
            assert_eq!(seq_of(&segments[1]), base.wrapping_add(30));
            assert_eq!(seq_of(&segments[2]), base.wrapping_add(60));
        }

        #[test]
        fn debug_sni_parse() {
            let payload = crate::wire::client_hello_record("example.com", 0);
            let sni = super::super::extract_tls_sni(&payload);
            assert!(sni.is_some(), "SNI must be extracted from a ClientHello");
        }
    }
}

#[cfg(test)]
mod bypass_debug {
    #[test]
    fn wire_ch_parses() {
        let ch = crate::wire::client_hello_record("test.com", 0);
        let sni = super::extract_tls_sni(&ch);
        assert!(sni.is_some(), "extract_tls_sni should parse wire CH");

        // Now check locate_sni_offsets with same input
        let offsets = super::bypass::locate_sni_offsets(&ch);
        assert!(offsets.is_some(), "locate should find SNI");
    }
}
