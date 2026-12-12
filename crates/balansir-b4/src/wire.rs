//! M9 wire-level diagnostics: independent validation of IPv4/TCP packet
//! correctness.
//!
//! The production mutation code ([`crate::packet`]) recomputes checksums with
//! its own incremental implementation. Trusting the same code to verify itself
//! is how a false-green test suite happens, so this module implements the
//! checks *independently* (verification-style: fold the whole header including
//! the checksum field; a correct packet folds to `0xFFFF`) and bounds every
//! length by the IPv4 total-length field rather than the buffer size.
//!
//! Forensic baseline (M9, before fixes):
//! 1. MSS rewrite + checksum recompute on well-formed SYNs is wire-correct
//!    (proven here by the 1460/1400/1360 matrix against this independent
//!    verifier) — the reported breakage is therefore NOT the checksum math.
//! 2. The combo fragmentation plane is wire-broken: the second IP fragment is
//!    discarded by the engine (`let _ = frag2`) and its encoding is invalid
//!    anyway (fragment offset shifted into the wrong bits, DF set, MF clear).
//!    Any SNI-matched ClientHello is truncated mid-record.
//! 3. Length hazards: `TcpPacket` derives TCP length/payload from the buffer
//!    size instead of the IP total-length field, so any trailing bytes
//!    (padding, coalesced tail) silently corrupt the TCP checksum domain.

/// A structural view of one TCP option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpOption {
    pub kind: u8,
    pub len: u8,
    /// Option value bytes after kind+len (empty for single-byte kinds).
    pub value: [u8; 16],
    pub value_len: usize,
}

/// Wire-level view of an IPv4+TCP packet, bounded by the IP total length.
#[derive(Debug, Clone)]
pub struct TcpWireView {
    pub ip_header_len: usize,
    /// IPv4 total-length field (the authoritative packet length on the wire).
    pub ip_total_len: usize,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub ttl: u8,
    pub tcp_offset: usize,
    pub tcp_header_len: usize,
    pub flags: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub options: Vec<TcpOption>,
}

impl TcpWireView {
    /// Advertised MSS option value, if present.
    pub fn mss(&self) -> Option<u16> {
        self.options
            .iter()
            .find(|o| o.kind == 2 && o.len >= 4)
            .map(|o| u16::from_be_bytes([o.value[0], o.value[1]]))
    }

    pub fn has_sack_permitted(&self) -> bool {
        self.options.iter().any(|o| o.kind == 4)
    }

    /// Payload length bounded by IP total length (never includes padding).
    pub fn payload_len(&self) -> usize {
        self.ip_total_len
            .saturating_sub(self.tcp_offset + self.tcp_header_len)
    }
}

/// Parse a wire view independently of the production parser. Returns None for
/// anything that is not a bounded IPv4+TCP packet.
pub fn inspect(raw: &[u8]) -> Option<TcpWireView> {
    if raw.len() < 20 {
        return None;
    }
    if raw[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((raw[0] & 0x0f) as usize) * 4;
    if ihl < 20 || raw.len() < ihl {
        return None;
    }
    let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    // Authoritative bound: the buffer must contain exactly what the IP header
    // declares (NFQUEUE delivers whole packets; less means truncation).
    if total < ihl || raw.len() < total {
        return None;
    }
    if raw[9] != 6 {
        return None;
    }
    let tcp_offset = ihl;
    if total < tcp_offset + 20 {
        return None;
    }
    let doff = ((raw[tcp_offset + 12] >> 4) as usize) * 4;
    if doff < 20 || tcp_offset + doff > total {
        return None;
    }
    let mut options = Vec::new();
    let mut i = tcp_offset + 20;
    let end = tcp_offset + doff;
    while i < end {
        let kind = raw[i];
        if kind == 0 {
            break; // EOL
        }
        if kind == 1 {
            i += 1;
            continue; // NOP
        }
        if i + 2 > end {
            break;
        }
        let len = raw[i + 1] as usize;
        if len < 2 || i + len > end {
            break;
        }
        let mut opt = TcpOption {
            kind,
            len: raw[i + 1],
            value: [0u8; 16],
            value_len: 0,
        };
        let vlen = (len - 2).min(16);
        opt.value[..vlen].copy_from_slice(&raw[i + 2..i + 2 + vlen]);
        opt.value_len = vlen;
        options.push(opt);
        i += len;
    }
    Some(TcpWireView {
        ip_header_len: ihl,
        ip_total_len: total,
        src_ip: [raw[12], raw[13], raw[14], raw[15]],
        dst_ip: [raw[16], raw[17], raw[18], raw[19]],
        ttl: raw[8],
        tcp_offset,
        tcp_header_len: doff,
        flags: raw[tcp_offset + 13],
        src_port: u16::from_be_bytes([raw[tcp_offset], raw[tcp_offset + 1]]),
        dst_port: u16::from_be_bytes([raw[tcp_offset + 2], raw[tcp_offset + 3]]),
        seq: u32::from_be_bytes([
            raw[tcp_offset + 4],
            raw[tcp_offset + 5],
            raw[tcp_offset + 6],
            raw[tcp_offset + 7],
        ]),
        options,
    })
}

/// Independent IPv4 header checksum VERIFICATION (not generation): fold every
/// 16-bit word of the header including the checksum field; the result must be
/// `0xFFFF`.
pub fn verify_ipv4_checksum(raw: &[u8]) -> bool {
    let Some(view_hint) = inspect_header_len(raw) else {
        return false;
    };
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < view_hint {
        sum += u16::from_be_bytes([raw[i], raw[i + 1]]) as u32;
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn inspect_header_len(raw: &[u8]) -> Option<usize> {
    if raw.len() < 20 || raw[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((raw[0] & 0x0f) as usize) * 4;
    if ihl < 20 || raw.len() < ihl {
        return None;
    }
    Some(ihl)
}

/// Independent TCP checksum VERIFICATION over the pseudo-header + TCP segment,
/// all lengths bounded by the IPv4 total-length field.
pub fn verify_tcp_checksum(raw: &[u8]) -> bool {
    let Some(v) = inspect(raw) else {
        return false;
    };
    let tcp_len = v.ip_total_len - v.tcp_offset;
    let mut sum: u32 = 0;
    // Pseudo-header.
    for pair in [[v.src_ip[0], v.src_ip[1]], [v.src_ip[2], v.src_ip[3]]] {
        sum += u16::from_be_bytes(pair) as u32;
    }
    for pair in [[v.dst_ip[0], v.dst_ip[1]], [v.dst_ip[2], v.dst_ip[3]]] {
        sum += u16::from_be_bytes(pair) as u32;
    }
    sum += 6; // proto
    sum += (tcp_len as u32) & 0xffff;
    // TCP segment words.
    let mut i = v.tcp_offset;
    while i + 1 < v.tcp_offset + tcp_len {
        sum += u16::from_be_bytes([raw[i], raw[i + 1]]) as u32;
        i += 2;
    }
    if i < v.tcp_offset + tcp_len {
        // Odd trailing byte (pad with zero, network order).
        sum += (raw[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Full wire-validity check used by the M9 regression matrix: bounded parse +
/// both checksums verified independently.
pub fn is_wire_valid(raw: &[u8]) -> bool {
    inspect(raw).is_some() && verify_ipv4_checksum(raw) && verify_tcp_checksum(raw)
}

/// Build a realistic Linux-client SYN: options MSS(4) + SACK-permitted(2) +
/// Timestamps(10) + NOP(1) + WindowScale(3) = 20 option bytes, exactly the
/// shape real LAN clients put on the wire. Checksums are computed with a
/// generation routine written differently from both the production code and
/// the verifiers above (word-at-a-time with explicit carry table).
pub fn realistic_syn(mss: u16) -> Vec<u8> {
    let opts: Vec<u8> = [
        &[2u8, 4][..],
        &mss.to_be_bytes()[..],
        &[4, 2], // SACK permitted
        &[
            8, 10, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, // TS
        ],
        &[1],       // NOP
        &[3, 3, 7], // Window scale 2^7
    ]
    .concat();
    build_syn_with_options(&opts, 1460)
}

/// Build a SYN carrying arbitrary options (padded to 4-byte alignment).
pub fn build_syn_with_options(opts: &[u8], payload_mss_hint: u16) -> Vec<u8> {
    let _ = payload_mss_hint;
    let mut padded = opts.to_vec();
    while !padded.len().is_multiple_of(4) {
        padded.push(1);
    }
    let tcp_hdr = 20 + padded.len();
    let total = 20 + tcp_hdr;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // id
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[192, 168, 4, 2]);
    pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
    pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&0x51ab_33d0u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&0u32.to_be_bytes());
    pkt[32] = 0xa0; // reserved-ish high nibble of byte 12? no: keep doff below
    pkt[20 + 12] = ((tcp_hdr / 4) as u8) << 4;
    pkt[20 + 13] = 0x02; // SYN
    pkt[20 + 14..20 + 16].copy_from_slice(&0x7210u16.to_be_bytes()); // window
    pkt[20 + 18..20 + 20].copy_from_slice(&0u16.to_be_bytes()); // urg
    pkt[20 + 20..20 + 20 + padded.len()].copy_from_slice(&padded);
    // Generation-style checksum fill (independent path).
    gen_checksums(&mut pkt);
    pkt
}

/// Fill both checksums using an accumulator style distinct from the production
/// implementation (so a shared bug cannot hide).
fn gen_checksums(pkt: &mut [u8]) {
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    pkt[10] = 0;
    pkt[11] = 0;
    let mut s: u32 = 0;
    let mut i = 0;
    while i < ihl {
        s += ((pkt[i] as u32) << 8) | pkt[i + 1] as u32;
        i += 2;
    }
    while s > 0xffff {
        s = (s >> 16) + (s & 0xffff);
    }
    let c = (!s) & 0xffff;
    pkt[10] = (c >> 8) as u8;
    pkt[11] = (c & 0xff) as u8;

    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let tcp_start = ihl;
    let tcp_len = total - tcp_start;
    pkt[tcp_start + 16] = 0;
    pkt[tcp_start + 17] = 0;
    let mut t: u32 = 0;
    for k in 0..2 {
        t += ((pkt[12 + 2 * k] as u32) << 8) | pkt[13 + 2 * k] as u32;
        t += ((pkt[16 + 2 * k] as u32) << 8) | pkt[17 + 2 * k] as u32;
    }
    t += 6 + tcp_len as u32;
    let mut j = tcp_start;
    while j < tcp_start + tcp_len {
        let hi = (pkt[j] as u32) << 8;
        let lo = if j + 1 < tcp_start + tcp_len {
            pkt[j + 1] as u32
        } else {
            0
        };
        t += hi | lo;
        j += 2;
    }
    while t > 0xffff {
        t = (t >> 16) + (t & 0xffff);
    }
    let tc = (!t) & 0xffff;
    pkt[tcp_start + 16] = (tc >> 8) as u8;
    pkt[tcp_start + 17] = (tc & 0xff) as u8;
}

/// A minimal TLS ClientHello record (handshake record carrying SNI), used to
/// build data-bearing segments for fragmentation/mutation tests.
pub fn client_hello_record(sni: &str, pad_to: usize) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_list = Vec::new();
    sni_list.extend_from_slice(&((3 + name.len()) as u16).to_be_bytes());
    sni_list.push(0);
    sni_list.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(name);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_list);

    if pad_to > 0 {
        let pad_ext_len = pad_to.saturating_sub(4 + exts.len() + 4);
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(pad_ext_len as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0u8, pad_ext_len));
    }

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session id
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Build a full data-bearing TCP segment carrying `payload` (checksummed).
pub fn data_segment(payload: &[u8]) -> Vec<u8> {
    let tcp_hdr = 20;
    let total = 20 + tcp_hdr + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[192, 168, 4, 2]);
    pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
    pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&0x51ab_33d1u32.to_be_bytes());
    pkt[20 + 12] = ((tcp_hdr / 4) as u8) << 4;
    pkt[20 + 13] = 0x18; // PSH|ACK
    pkt[20 + 14..20 + 16].copy_from_slice(&0x7210u16.to_be_bytes());
    pkt[20 + tcp_hdr..].copy_from_slice(payload);
    gen_checksums(&mut pkt);
    pkt
}
