//! macOS `utun` — the kernel's own virtual interface.
//!
//! The counterpart to [`super::wintun`], and considerably less trouble. `utun` lives in the
//! XNU kernel already: there is no driver to ship, no kernel extension, no driver signing, and
//! nothing to install alongside the app. A `PF_SYSTEM` socket connected to the
//! `com.apple.net.utun_control` kernel control *is* the interface.
//!
//! What it costs instead:
//!
//! * **Root.** Creating a utun requires it, so the datapath cannot live in the UI process —
//!   which is the same conclusion Windows reached by a different route.
//! * **A four-byte prefix on every packet.** Unlike Linux's `IFF_NO_PI` or Wintun, macOS
//!   prepends the address family to each read and each write. That is handled here with
//!   `readv`/`writev` so the caller still sees exactly an IP packet and no copy is made.
//!
//! # Status
//!
//! Written against the XNU headers (`bsd/net/if_utun.h`, `bsd/sys/kern_control.h`) and **not
//! yet compiled on a Mac** — this repository has no macOS toolchain. Treat the first build as
//! part of the work, not as a surprise.

#![allow(unsafe_code)] // socket, ioctl and getsockopt boundary

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::{DataPlaneDevice, DataPlaneShutdown};

/// The kernel control that hands out utun interfaces.
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

/// `PF_SYSTEM` / `AF_SYSTEM`.
const PF_SYSTEM: libc::c_int = 32;
/// The same value in the width `sockaddr_ctl::sc_family` wants.
const AF_SYSTEM_U8: u8 = 32;
const _: () = assert!(PF_SYSTEM == AF_SYSTEM_U8 as libc::c_int);
/// `SYSPROTO_CONTROL`.
const SYSPROTO_CONTROL: libc::c_int = 2;
/// `AF_SYS_CONTROL`, the `ss_sysaddr` of a `sockaddr_ctl`.
const AF_SYS_CONTROL: u16 = 2;
/// `_IOWR('N', 3, struct ctl_info)`.
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
/// `getsockopt` name that reports the interface we were given.
const UTUN_OPT_IFNAME: libc::c_int = 2;
/// `_IOW('i', 52, struct ifreq)`.
const SIOCSIFMTU: libc::c_ulong = 0x8020_6934;

/// `MAX_KCTL_NAME`.
const MAX_KCTL_NAME: usize = 96;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; MAX_KCTL_NAME],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

#[repr(C)]
struct IfReqMtu {
    ifr_name: [libc::c_char; libc::IF_NAMESIZE],
    ifr_mtu: libc::c_int,
    _pad: [u8; 12],
}

/// A live utun interface.
#[derive(Debug)]
pub struct UtunDevice {
    fd: OwnedFd,
    name: String,
    index: u32,
    closed: Arc<AtomicBool>,
}

/// Wakes a reader parked in [`UtunDevice::read_packet`].
#[derive(Debug)]
pub struct UtunShutdown {
    fd: RawFd,
    closed: Arc<AtomicBool>,
}

impl DataPlaneShutdown for UtunShutdown {
    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        // `shutdown` rather than `close`: the reader still holds the descriptor, and closing it
        // from under them could see the number reused by another thread's `open` before they
        // notice. This wakes the blocked `read` and leaves the descriptor valid.
        // SAFETY: `fd` is owned by the `UtunDevice` this was taken from, which outlives us.
        unsafe { libc::shutdown(self.fd, libc::SHUT_RDWR) };
    }
}

impl UtunDevice {
    /// Create a utun interface.
    ///
    /// `unit` names a specific `utunN` (`Some(3)` for `utun3`); `None` lets the kernel pick the
    /// first free one, which is what a client should do — a fixed unit fails outright if
    /// anything else on the machine already holds it, and other VPNs commonly do.
    ///
    /// # Errors
    /// `PermissionDenied` without root, which is the overwhelmingly common failure and is
    /// reported as such so the caller can say something useful.
    pub fn create(unit: Option<u32>) -> io::Result<Self> {
        // SAFETY: a plain socket call with constant arguments.
        let raw = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh, owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut info = CtlInfo { ctl_id: 0, ctl_name: [0; MAX_KCTL_NAME] };
        for (slot, b) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME) {
            *slot = *b as libc::c_char;
        }
        // SAFETY: `info` matches `struct ctl_info`, and `fd` is an open kernel-control socket.
        if unsafe { libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, &raw mut info) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = SockaddrCtl {
            #[allow(clippy::cast_possible_truncation)] // 32 bytes, checked by the repr
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: AF_SYSTEM_U8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            // The kernel numbers units from 1; 0 means "any free one".
            sc_unit: unit.map_or(0, |u| u + 1),
            sc_reserved: [0; 5],
        };
        // SAFETY: `addr` is a correctly sized `sockaddr_ctl` for this socket family.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                u32::from(addr.sc_len),
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(libc::EPERM) {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "creating a utun interface requires root",
                )
            } else {
                e
            });
        }

        let name = Self::interface_name(fd.as_raw_fd())?;
        // SAFETY: `name` is a NUL-terminated interface name from the kernel.
        let index = unsafe {
            let c = std::ffi::CString::new(name.clone()).map_err(io::Error::other)?;
            libc::if_nametoindex(c.as_ptr())
        };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self { fd, name, index, closed: Arc::new(AtomicBool::new(false)) })
    }

    /// A handle that can wake this device's reader.
    #[must_use]
    pub fn shutdown_handle(&self) -> UtunShutdown {
        UtunShutdown { fd: self.fd.as_raw_fd(), closed: Arc::clone(&self.closed) }
    }

    /// The kernel index of this interface, which is what routing calls need.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    fn interface_name(fd: RawFd) -> io::Result<String> {
        let mut buf = [0u8; libc::IF_NAMESIZE];
        #[allow(clippy::cast_possible_truncation)] // IF_NAMESIZE is 16
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: `buf` is at least `len` bytes and `fd` is a connected utun control socket.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                buf.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        CStr::from_bytes_until_nul(&buf)
            .map_err(|_| io::Error::other("the kernel returned an unterminated interface name"))?
            .to_str()
            .map(ToOwned::to_owned)
            .map_err(|_| io::Error::other("the kernel returned a non-UTF-8 interface name"))
    }
}

/// Every read and write carries the address family in front of the packet, big-endian.
///
/// This is the one way utun is more awkward than Linux's `IFF_NO_PI` or Wintun, both of which
/// hand over a bare IP packet. `readv`/`writev` keep it from costing a copy: the prefix lands
/// in its own four bytes and the packet lands directly in the caller's buffer.
const AF_INET_BE: [u8; 4] = [0, 0, 0, 2];
const AF_INET6_BE: [u8; 4] = [0, 0, 0, 30];

// Written out rather than cast from `libc` so the width is obvious, and checked against
// `libc` at compile time so writing them out cannot drift. Sending the wrong family makes
// the kernel discard the packet in silence, which is close to undiagnosable at runtime.
const _: () = assert!(libc::AF_INET == AF_INET_BE[3] as libc::c_int);
const _: () = assert!(libc::AF_INET6 == AF_INET6_BE[3] as libc::c_int);

impl DataPlaneDevice for UtunDevice {
    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut family = [0u8; 4];
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
            }
            let mut iov = [
                libc::iovec { iov_base: family.as_mut_ptr().cast(), iov_len: family.len() },
                libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() },
            ];
            // SAFETY: both iovecs point at live buffers of the stated length.
            let n = unsafe { libc::readv(self.fd.as_raw_fd(), iov.as_mut_ptr(), 2) };
            if n < 0 {
                let e = io::Error::last_os_error();
                // A signal is not a failure; the caller is in a blocking read loop.
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(e);
            }
            // A zero-length read means the interface went away. Report it as a shutdown rather
            // than as an empty packet, which a caller could not distinguish from real traffic.
            let Ok(total) = usize::try_from(n) else {
                return Err(io::Error::other("negative read length"));
            };
            if total <= family.len() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun closed"));
            }
            return Ok(total - family.len());
        }
    }

    fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        // The family must match the packet, or the kernel drops it silently. Version nibble.
        let family = match pkt.first().map(|b| b >> 4) {
            Some(4) => AF_INET_BE,
            Some(6) => AF_INET6_BE,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an IP packet")),
        };
        let iov = [
            libc::iovec {
                iov_base: family.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: family.len(),
            },
            libc::iovec {
                iov_base: pkt.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: pkt.len(),
            },
        ];
        loop {
            // SAFETY: both iovecs point at live buffers of the stated length; `writev` does not
            // write through them.
            let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(e);
            }
            return Ok(());
        }
    }

    fn luid(&self) -> u64 {
        // macOS has no LUID. The interface index is what the routing socket and every
        // `SIOC*` call want, so it is what this carries — see the trait docs.
        u64::from(self.index)
    }

    fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        // SAFETY: a plain socket call with constant arguments.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sock` is a fresh, owned descriptor.
        let sock = unsafe { OwnedFd::from_raw_fd(sock) };

        let mut req = IfReqMtu {
            ifr_name: [0; libc::IF_NAMESIZE],
            ifr_mtu: libc::c_int::try_from(mtu)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mtu out of range"))?,
            _pad: [0; 12],
        };
        if self.name.len() >= libc::IF_NAMESIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
        }
        for (slot, b) in req.ifr_name.iter_mut().zip(self.name.as_bytes()) {
            *slot = *b as libc::c_char;
        }

        // SAFETY: `req` matches `struct ifreq` for SIOCSIFMTU and `sock` is an AF_INET socket.
        if unsafe { libc::ioctl(sock.as_raw_fd(), SIOCSIFMTU, &raw mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_control_name_is_nul_terminated_and_fits() {
        // It is copied into a fixed 96-byte field; a missing NUL would hand the kernel a name
        // that runs into whatever follows.
        assert!(UTUN_CONTROL_NAME.ends_with(b"\0"));
        assert!(UTUN_CONTROL_NAME.len() <= MAX_KCTL_NAME);
    }

    #[test]
    fn the_socket_address_is_exactly_what_the_kernel_expects() {
        // `sc_len` is sent to the kernel as the length of this struct. If the layout ever
        // drifts from `struct sockaddr_ctl`, connect fails in a way that says nothing.
        assert_eq!(std::mem::size_of::<SockaddrCtl>(), 32);
        assert_eq!(std::mem::size_of::<CtlInfo>(), 100);
    }

    #[test]
    fn the_family_prefix_matches_the_packet_version() {
        // Sending the wrong family makes the kernel drop the packet without a word, which is
        // the hardest kind of bug to find later.
        assert_eq!(AF_INET_BE, [0, 0, 0, 2]);
        assert_eq!(AF_INET6_BE, [0, 0, 0, 30]);
    }

    #[test]
    fn a_unit_number_is_offset_by_one() {
        // utun3 is sc_unit 4. Getting this wrong silently creates the wrong interface, and
        // every route then points at something that carries no traffic.
        let for_utun3 = Some(3u32).map_or(0, |u| u + 1);
        assert_eq!(for_utun3, 4);
        assert_eq!(None::<u32>.map_or(0, |u| u + 1), 0, "None must mean 'any free unit'");
    }
}
