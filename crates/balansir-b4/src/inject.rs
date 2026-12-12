//! Raw IPv4 packet injection (Linux).
//!
//! NFQUEUE verdicts can REPLACE the queued packet, but the fragmentation plane
//! needs to send a SECOND datagram (the tail fragment). Before M9 the engine
//! built both fragments and silently discarded the second one — every SNI-
//! matched ClientHello was truncated mid-record and the flow hung. This module
//! is the missing half: a tiny `SOCK_RAW/IPPROTO_RAW` sender with IP_HDRINCL.
//!
//! The socket is unbound (kernel routes each datagram); fragments toward a
//! non-first-fragment shape are not matched by nft `tcp dport` rules, so an
//! injected fragment cannot re-enter our own queue.

use std::io;

/// Sends fully-formed IPv4 datagrams.
pub trait PacketInjector: Send + Sync {
    fn send(&self, pkt: &[u8]) -> io::Result<()>;
}

/// Production injector over a raw IP socket.
pub struct RawIpInjector {
    fd: i32,
}

// Raw sockets are plain fds; the injector is used from the blocking engine
// thread. Send on a raw socket is a single syscall.
unsafe impl Send for RawIpInjector {}
unsafe impl Sync for RawIpInjector {}

impl RawIpInjector {
    /// Open the injection socket. Fails without CAP_NET_RAW (the engine then
    /// degrades: fragmentation strategies log and pass traffic unfragmented
    /// rather than truncating it).
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // We provide the complete IP header ourselves.
        let one: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as u32,
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(Self { fd })
    }
}

impl Drop for RawIpInjector {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl PacketInjector for RawIpInjector {
    fn send(&self, pkt: &[u8]) -> io::Result<()> {
        if pkt.len() < 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet shorter than an IPv4 header",
            ));
        }
        let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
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
                self.fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as u32,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Records injected packets (tests / dry runs).
#[derive(Default)]
pub struct RecordingInjector {
    pub packets: std::sync::Mutex<Vec<Vec<u8>>>,
    /// When set, send() fails with this many errors before succeeding.
    pub fail_first: std::sync::atomic::AtomicUsize,
}

impl PacketInjector for RecordingInjector {
    fn send(&self, pkt: &[u8]) -> io::Result<()> {
        let prev = self
            .fail_first
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        if prev > 0 {
            return Err(io::Error::other("injected failure"));
        }
        self.packets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(pkt.to_vec());
        Ok(())
    }
}
