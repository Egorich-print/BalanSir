//! M9 end-to-end wire harness: the REAL engine against REAL kernel NFQUEUE.
//!
//! Deterministic, hardware-equivalent reproduction of the B4 datapath without
//! a Raspberry Pi (runs on any Linux box with CAP_NET_ADMIN; on the Pi it is
//! THE hardware validation for G1):
//!
//! ```text
//! nft: table inet balansir_m9 { chain output { tcp dport 443 queue num 42 bypass } }
//! engine (queue 42, catch-all MSS profile)  ←  raw-socket injected SYN
//! AF_PACKET capture on lo                   →  post-verdict wire packet
//! ```
//!
//! The captured packet is validated with `balansir_b4::wire` (independent
//! verifier): mutation occurred AND packet stayed valid.
//!
//! Root-gated and Linux-only:
//!   sudo cargo test -p balansir-b4 --test m9_wire_netns -- --ignored --nocapture
#![cfg(all(target_os = "linux", test))]

use balansir_b4::packet::TcpPacket;
use balansir_b4::strategies::{EngineConfig, Profile, Strategy};
use balansir_b4::{wire, B4Engine};
use std::time::Duration;

const QUEUE_NUM: u16 = 42;
const TABLE: &str = "balansir_m9";

fn is_root() -> bool {
    unsafe { libc::getuid() == 0 }
}

fn nft(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// Install the interception rule in the OUTPUT chain of this namespace.
fn install_rule() -> Result<(), String> {
    // Fresh table per run (idempotent under retries).
    let _ = nft(&["delete", "table", "inet", TABLE]);
    nft(&["add", "table", "inet", TABLE])?;
    nft(&[
        "add",
        "chain",
        "inet",
        TABLE,
        "output",
        "{ type filter hook output priority -150; policy accept; }",
    ])?;
    nft(&[
        "add",
        "rule",
        "inet",
        TABLE,
        "output",
        "tcp dport 443 queue num",
        &QUEUE_NUM.to_string(),
        "bypass",
    ])
}

fn remove_rule() {
    let _ = nft(&["delete", "table", "inet", TABLE]);
}

/// A raw IPv4 send socket (for injecting the client SYN).
fn raw_send_socket() -> std::io::Result<std::os::fd::RawFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // IP_HDRINCL: we provide the full IP header.
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32,
        )
    };
    Ok(fd)
}

fn send_raw(fd: i32, pkt: &[u8], dst: [u8; 4]) -> std::io::Result<()> {
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(dst),
        },
        sin_zero: [0; 8],
    };
    let n = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as u32,
        )
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// An AF_PACKET capture socket bound to `lo` (post-netfilter wire view).
struct PacketCapture {
    fd: i32,
}

impl PacketCapture {
    fn bind_lo() -> std::io::Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0x0800u16.to_be() as i32) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // sll_ifindex of "lo" — resolve via libc if_nametoindex.
        let idx = unsafe { libc::if_nametoindex(b"lo\0".as_ptr() as *const libc::c_char) };
        if idx == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no lo interface",
            ));
        }
        let addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: 0x0800u16.to_be(),
            sll_ifindex: idx as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        Ok(Self { fd })
    }

    /// Receive one IPv4 frame with a bounded wait. Returns the IP payload
    /// (Ethernet/PAT header stripped by SOCK_DGRAM-less cooked header parse).
    fn recv_ip(&self, timeout: Duration) -> Option<Vec<u8>> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as i32) };
        if r <= 0 {
            return None;
        }
        let mut buf = vec![0u8; 65536];
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 20 {
            return None;
        }
        buf.truncate(n as usize);
        // Cooked AF_PACKET (SOCK_RAW): 14-byte sll header before the frame
        // (hardware type x2, htype, halen, ifindex x4... protocol). The L3
        // payload starts at the sll_halen-dependent link layer; on loopback
        // there is no Ethernet header, so the IP packet follows the 16-byte
        // sockaddr_ll prefix emitted by the kernel. Parse defensively: scan
        // the first 24 bytes for an IPv4 header start.
        for start in 0..buf.len().min(32) {
            if buf[start] >> 4 == 4 && buf.len() > start + 20 {
                return Some(buf[start..].to_vec());
            }
        }
        None
    }
}

impl Drop for PacketCapture {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

fn catch_all_engine_config(mss: u16) -> EngineConfig {
    EngineConfig {
        profiles: vec![Profile {
            name: "m9-catch-all".into(),
            domains: vec![],
            strategies: vec![Strategy::Mss { mss }],
        }],
    }
}

#[tokio::test]
#[ignore = "requires root + Linux (CAP_NET_ADMIN); run on device/VM: sudo cargo test -p balansir-b4 --test m9_wire_netns -- --ignored"]
async fn engine_mutated_syn_is_wire_valid_end_to_end() {
    if !is_root() {
        eprintln!("skipping: requires root");
        return;
    }
    install_rule().expect("nft rule install");
    // Safety: always remove the interception rule, even on assertion failure.
    let _guard = defer(remove_rule);

    let capture = PacketCapture::bind_lo().expect("AF_PACKET bind on lo");

    let engine = B4Engine::with_sets(
        QUEUE_NUM,
        catch_all_engine_config(1360),
        Vec::new(),
        vec![443],
        vec![443],
    );
    engine.run().await.expect("engine start");
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Craft a wire-valid SYN (as a LAN client would emit).
    let syn = realistic_client_syn();
    assert!(wire::is_wire_valid(&syn), "injected SYN must be valid");

    let tx = raw_send_socket().expect("raw socket");
    send_raw(tx, &syn, [127, 0, 0, 1]).expect("inject SYN");

    // Collect captured packets until we see our flow's SYN (or time out).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut found = None;
    while std::time::Instant::now() < deadline {
        let Some(bytes) = capture.recv_ip(Duration::from_millis(500)) else {
            continue;
        };
        let Some(view) = wire::inspect(&bytes) else {
            continue;
        };
        if view.src_port == 51234 && view.dst_port == 443 && view.flags & 0x02 != 0 {
            found = Some((bytes, view));
            break;
        }
    }
    engine.stop();

    let (bytes, view) = found.expect("engine must emit the mutated SYN onto the wire");

    // G1 invariant, proven at the WIRE level through the real kernel path:
    // 1. mutation occurred (MSS rewritten),
    assert_eq!(view.mss(), Some(1360), "MSS must be rewritten to 1360");
    assert!(view.has_sack_permitted(), "neighbouring options preserved");
    // 2. the packet remained valid per the independent verifier,
    assert!(
        wire::is_wire_valid(&bytes),
        "wire SYN after NFQUEUE verdict must be checksum-valid"
    );

    drop(capture);
}

fn realistic_client_syn() -> Vec<u8> {
    // Reuse the baseline fixture builder via the public wire API; the fixture
    // builder produces valid checksums (asserted by m9_wire_baseline).
    wire::realistic_syn(1460)
}

struct Defer<F: FnOnce()>(Option<F>);
impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

fn defer<F: FnOnce() + Send + 'static>(f: F) -> Defer<F> {
    Defer(Some(f))
}

// The manual-path helper documents the expected post-fix behavior for CI runs
// that lack root: pure-layer equivalence to what the harness asserts on wire.
#[test]
#[ignore = "covered by m9_wire_baseline; kept for parity reference"]
fn parity_reference() {
    let syn = realistic_client_syn();
    let mut pkt = TcpPacket::parse(&syn).unwrap();
    assert!(balansir_b4::packet::tcp_opt::set_mss(&mut pkt, 1360));
    balansir_b4::packet::fix_ipv4_checksum(&mut pkt);
    balansir_b4::packet::fix_tcp_checksum(&mut pkt);
    assert!(wire::is_wire_valid(&pkt.raw));
}
