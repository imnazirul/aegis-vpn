//! The node's packet sink: where decrypted inner packets go, and where replies come from.
//!
//! Mirrors `DataPlaneDevice` on the Windows client. Isolating it behind a trait means the
//! whole node — session table, handshake, anti-spoofing, routing decisions — is testable on
//! any platform, including the Windows machine this was developed on, with only [`LinuxTun`]
//! needing a Linux box.

use std::io;

/// A source and sink of bare IPv4/IPv6 packets.
pub trait PacketSink: Send {
    /// Write one inner packet towards the Internet.
    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<()>;

    /// Read one inner packet coming back. Blocks.
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// A name for logs.
    fn name(&self) -> &str;
}

/// A sink that discards writes and never produces reads.
///
/// Used by the integration tests and by `aegis-node --no-tun`, which is how the node is
/// exercised on a developer machine: everything except the final hop to the Internet runs
/// exactly as it does in production.
#[derive(Debug, Default)]
pub struct NullSink {
    /// Packets written, so a test can assert forwarding happened.
    pub written: usize,
    /// Total bytes written.
    pub bytes: usize,
}

impl PacketSink for NullSink {
    fn write_packet(&mut self, pkt: &[u8]) -> io::Result<()> {
        self.written += 1;
        self.bytes += pkt.len();
        Ok(())
    }

    fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        // Park rather than spin: a caller in a read loop must not burn a core.
        std::thread::sleep(std::time::Duration::from_millis(250));
        Err(io::Error::new(io::ErrorKind::WouldBlock, "null sink has no traffic"))
    }

    fn name(&self) -> &str {
        "null"
    }
}

#[cfg(target_os = "linux")]
pub use linux::LinuxTun;

#[cfg(target_os = "linux")]
mod linux {
    //! `/dev/net/tun` — the Linux kernel's own virtual interface. No third-party driver, no
    //! signing, no VPN implementation involved.

    #![allow(unsafe_code)] // ioctl boundary

    use std::ffi::CString;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::PacketSink;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFF_MULTI_QUEUE: libc::c_short = 0x0100;

    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IF_NAMESIZE],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// An open TUN queue.
    #[derive(Debug)]
    pub struct LinuxTun {
        file: std::fs::File,
        name: String,
    }

    impl LinuxTun {
        /// Open (creating if necessary) a TUN interface.
        ///
        /// `IFF_NO_PI` drops the 4-byte packet-information prefix so what we read is exactly
        /// an IP packet — the same shape Wintun gives us on the client, which is what lets the
        /// two ends share `aegis-proto` unchanged.
        ///
        /// `IFF_MULTI_QUEUE` lets several workers each hold their own queue, which is how the
        /// datapath scales past one core (`docs/04-vpn-server.md` §3).
        ///
        /// # Errors
        /// Fails without `CAP_NET_ADMIN`, or if the name is longer than `IFNAMSIZ`.
        pub fn open(name: &str, multi_queue: bool) -> io::Result<Self> {
            let dev = CString::new("/dev/net/tun").expect("no interior nul");
            // SAFETY: `dev` is a valid NUL-terminated path that outlives the call.
            let fd = unsafe { libc::open(dev.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a fresh, owned descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };

            let mut req = IfReq {
                name: [0; libc::IF_NAMESIZE],
                flags: IFF_TUN | IFF_NO_PI | if multi_queue { IFF_MULTI_QUEUE } else { 0 },
                _pad: [0; 22],
            };
            let bytes = name.as_bytes();
            if bytes.len() >= libc::IF_NAMESIZE {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
            }
            for (slot, b) in req.name.iter_mut().zip(bytes) {
                *slot = *b as libc::c_char;
            }

            // SAFETY: `req` matches the layout the kernel expects for TUNSETIFF, and `fd` is
            // an open handle to /dev/net/tun.
            if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF, &mut req) } < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(Self { file: std::fs::File::from(owned), name: name.to_owned() })
        }

        /// Another handle onto the *same* queue.
        ///
        /// This is not the same as opening the device again. A second `TUNSETIFF` attaches a
        /// second queue, and the kernel then spreads arriving packets across every attached
        /// queue — so packets delivered to a queue nobody reads are simply lost. Duplicating
        /// the descriptor gives the reader and the writer one queue between them, which is
        /// what we actually want.
        ///
        /// # Errors
        /// If the descriptor cannot be duplicated.
        pub fn try_clone(&self) -> io::Result<Self> {
            Ok(Self { file: self.file.try_clone()?, name: self.name.clone() })
        }
    }

    impl PacketSink for LinuxTun {
        fn write_packet(&mut self, pkt: &[u8]) -> io::Result<()> {
            self.file.write_all(pkt)
        }

        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.file.read(buf)
        }

        fn name(&self) -> &str {
            &self.name
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_sink_counts_writes() {
        let mut s = NullSink::default();
        s.write_packet(&[0u8; 40]).unwrap();
        s.write_packet(&[0u8; 60]).unwrap();
        assert_eq!(s.written, 2);
        assert_eq!(s.bytes, 100);
    }
}
