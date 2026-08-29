//! [`DataPlaneDevice`] backed by the Wintun L3 miniport.
//!
//! Wintun is a *generic* TUN adapter: it contains no VPN protocol, no crypto and no
//! WireGuard logic. It is used here only as a way to exchange bare IP packets with the
//! Windows TCP/IP stack while the driver decision in `docs/00-overview.md` §1 is settled.
//! Nothing outside this file knows it exists.
//!
//! `wintun.dll` is **not** bundled in this repository. Place it next to the executable
//! (`target/debug/wintun.dll`) or pass an explicit path. The loader deliberately restricts
//! its search path so a DLL dropped in the working directory cannot be picked up.

#![allow(unsafe_code)] // FFI boundary. Every unsafe block carries a SAFETY note.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::core::{GUID, PCSTR, PCWSTR};
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, WAIT_FAILED,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::{DataPlaneDevice, DataPlaneShutdown};

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;

type FnCreateAdapter = unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> AdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(AdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH);
type FnStartSession = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type FnEndSession = unsafe extern "system" fn(SessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(SessionHandle) -> HANDLE;
type FnReceivePacket = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(SessionHandle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(SessionHandle, *const u8);
type FnGetRunningDriverVersion = unsafe extern "system" fn() -> u32;

/// Ring buffer capacity handed to `WintunStartSession`.
///
/// Must be a power of two between 128 KiB and 64 MiB. 4 MiB holds roughly 3000 MTU-sized
/// packets, which is enough to absorb a scheduling hiccup on the reader without dropping,
/// and small enough that a stalled reader does not add seconds of latency.
pub const RING_CAPACITY: u32 = 4 * 1024 * 1024;

/// How long a blocked reader waits before re-checking the shutdown flag.
const READ_POLL_MS: u32 = 250;

/// Resolved entry points of `wintun.dll`.
struct WintunApi {
    module: HMODULE,
    create_adapter: FnCreateAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    start_session: FnStartSession,
    end_session: FnEndSession,
    get_read_wait_event: FnGetReadWaitEvent,
    receive_packet: FnReceivePacket,
    release_receive_packet: FnReleaseReceivePacket,
    allocate_send_packet: FnAllocateSendPacket,
    send_packet: FnSendPacket,
    get_running_driver_version: FnGetRunningDriverVersion,
}

impl std::fmt::Debug for WintunApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WintunApi").finish_non_exhaustive()
    }
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// The last Win32 error, with its code intact.
///
/// Deliberately *not* wrapped in a message: `io::Error::new` discards the raw OS code, and
/// callers need it to tell "you are not Administrator" (5) apart from every other failure.
/// Context belongs at the layer that reports to a human, not here.
fn last_error() -> io::Error {
    // SAFETY: GetLastError reads thread-local state and has no preconditions.
    let code = unsafe { GetLastError() };
    io::Error::from_raw_os_error(code as i32)
}

impl WintunApi {
    /// Load `wintun.dll` and resolve every entry point we use.
    ///
    /// `explicit_path` overrides the restricted search. Without it the DLL must sit next to
    /// the executable or in `System32`; the current working directory is never searched,
    /// which removes a straightforward DLL-hijacking path against a service running as
    /// LocalSystem.
    fn load(explicit_path: Option<&str>) -> io::Result<Self> {
        let (name, flags) = match explicit_path {
            Some(p) => (wide(p), 0),
            None => (
                wide("wintun.dll"),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            ),
        };

        // SAFETY: `name` is a valid NUL-terminated wide string that outlives the call; the
        // reserved handle argument must be null, which it is.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), flags) };
        if module.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "could not load wintun.dll{}. Place it next to the executable. \
                     See docs/00-overview.md §1 for the driver decision this depends on. \
                     ({})",
                    explicit_path.map(|p| format!(" from {p}")).unwrap_or_default(),
                    last_error()
                ),
            ));
        }

        // SAFETY: `module` is a live library handle; each name is a NUL-terminated ASCII
        // literal. The transmute reinterprets a resolved FARPROC as the function pointer type
        // declared by wintun.h for that exact symbol.
        unsafe {
            let resolve = |name: PCSTR, human: &str| -> io::Result<*const c_void> {
                match GetProcAddress(module, name) {
                    Some(p) => Ok(p as *const c_void),
                    None => {
                        FreeLibrary(module);
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("wintun.dll is missing {human}; it is too old or corrupt"),
                        ))
                    }
                }
            };

            Ok(Self {
                module,
                create_adapter: std::mem::transmute::<*const c_void, FnCreateAdapter>(resolve(
                    c"WintunCreateAdapter".as_ptr().cast(),
                    "WintunCreateAdapter",
                )?),
                close_adapter: std::mem::transmute::<*const c_void, FnCloseAdapter>(resolve(
                    c"WintunCloseAdapter".as_ptr().cast(),
                    "WintunCloseAdapter",
                )?),
                get_adapter_luid: std::mem::transmute::<*const c_void, FnGetAdapterLuid>(
                    resolve(c"WintunGetAdapterLUID".as_ptr().cast(), "WintunGetAdapterLUID")?,
                ),
                start_session: std::mem::transmute::<*const c_void, FnStartSession>(resolve(
                    c"WintunStartSession".as_ptr().cast(),
                    "WintunStartSession",
                )?),
                end_session: std::mem::transmute::<*const c_void, FnEndSession>(resolve(
                    c"WintunEndSession".as_ptr().cast(),
                    "WintunEndSession",
                )?),
                get_read_wait_event: std::mem::transmute::<*const c_void, FnGetReadWaitEvent>(
                    resolve(
                        c"WintunGetReadWaitEvent".as_ptr().cast(),
                        "WintunGetReadWaitEvent",
                    )?,
                ),
                receive_packet: std::mem::transmute::<*const c_void, FnReceivePacket>(resolve(
                    c"WintunReceivePacket".as_ptr().cast(),
                    "WintunReceivePacket",
                )?),
                release_receive_packet: std::mem::transmute::<
                    *const c_void,
                    FnReleaseReceivePacket,
                >(resolve(
                    c"WintunReleaseReceivePacket".as_ptr().cast(),
                    "WintunReleaseReceivePacket",
                )?),
                allocate_send_packet: std::mem::transmute::<*const c_void, FnAllocateSendPacket>(
                    resolve(
                        c"WintunAllocateSendPacket".as_ptr().cast(),
                        "WintunAllocateSendPacket",
                    )?,
                ),
                send_packet: std::mem::transmute::<*const c_void, FnSendPacket>(resolve(
                    c"WintunSendPacket".as_ptr().cast(),
                    "WintunSendPacket",
                )?),
                get_running_driver_version: std::mem::transmute::<
                    *const c_void,
                    FnGetRunningDriverVersion,
                >(resolve(
                    c"WintunGetRunningDriverVersion".as_ptr().cast(),
                    "WintunGetRunningDriverVersion",
                )?),
            })
        }
    }
}

/// A live Wintun adapter and session.
pub struct WintunDevice {
    api: WintunApi,
    adapter: AdapterHandle,
    session: SessionHandle,
    read_event: HANDLE,
    luid: u64,
    name: String,
    closing: AtomicBool,
}

impl std::fmt::Debug for WintunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WintunDevice")
            .field("name", &self.name)
            .field("luid", &self.luid)
            .finish()
    }
}

// SAFETY: The Wintun session API is documented as safe for concurrent use from multiple
// threads, specifically one sender and one receiver, which is exactly how the datapath uses
// it. The handles are owned by this struct and are only closed in `Drop`, which requires
// exclusive ownership.
unsafe impl Send for WintunDevice {}
unsafe impl Sync for WintunDevice {}

impl WintunDevice {
    /// Create (or replace) an adapter named `name` and start a packet session on it.
    ///
    /// Requires Administrator/LocalSystem. `guid` should be a stable per-installation value so
    /// Windows recognises the adapter across restarts and does not accumulate ghost
    /// interfaces or reset its network profile; pass `None` to let Wintun derive one.
    ///
    /// # Errors
    /// Fails if `wintun.dll` cannot be loaded, the driver cannot be installed, or the process
    /// lacks the privileges to create an adapter.
    pub fn create(name: &str, tunnel_type: &str, guid: Option<GUID>) -> io::Result<Self> {
        Self::create_with_dll(name, tunnel_type, guid, None)
    }

    /// As [`WintunDevice::create`], but loading `wintun.dll` from an explicit path.
    ///
    /// # Errors
    /// See [`WintunDevice::create`].
    pub fn create_with_dll(
        name: &str,
        tunnel_type: &str,
        guid: Option<GUID>,
        dll_path: Option<&str>,
    ) -> io::Result<Self> {
        let api = WintunApi::load(dll_path)?;

        let wname = wide(name);
        let wtype = wide(tunnel_type);
        let guid_ptr = guid.as_ref().map_or(ptr::null(), |g| g as *const GUID);

        // SAFETY: both strings are NUL-terminated and outlive the call; `guid_ptr` is either
        // null (documented as "derive one") or points to a GUID that outlives the call.
        let adapter = unsafe { (api.create_adapter)(wname.as_ptr(), wtype.as_ptr(), guid_ptr) };
        if adapter.is_null() {
            return Err(last_error());
        }

        // SAFETY: `adapter` is a live handle returned above.
        let session = unsafe { (api.start_session)(adapter, RING_CAPACITY) };
        if session.is_null() {
            let err = last_error();
            // SAFETY: `adapter` is live and not yet consumed by any session.
            unsafe { (api.close_adapter)(adapter) };
            return Err(err);
        }

        // SAFETY: `session` is live; the returned event handle is owned by the session and
        // must not be closed by us.
        let read_event = unsafe { (api.get_read_wait_event)(session) };

        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `adapter` is live and `luid` is a valid, writable NET_LUID_LH.
        unsafe { (api.get_adapter_luid)(adapter, &mut luid) };
        // SAFETY: NET_LUID_LH is a union of a u64 and a bitfield view of the same bytes;
        // reading the u64 arm is always valid.
        let luid_value = unsafe { luid.Value };

        Ok(Self {
            api,
            adapter,
            session,
            read_event,
            luid: luid_value,
            name: name.to_owned(),
            closing: AtomicBool::new(false),
        })
    }

    /// Version of the running Wintun driver as `(major, minor)`.
    #[must_use]
    pub fn driver_version(&self) -> (u16, u16) {
        // SAFETY: no arguments, no preconditions.
        let v = unsafe { (self.api.get_running_driver_version)() };
        ((v >> 16) as u16, (v & 0xFFFF) as u16)
    }

    /// A handle that can unblock this device's reader from another thread.
    #[must_use]
    pub fn shutdown_handle(&self) -> WintunShutdown {
        WintunShutdown { flag: &self.closing as *const AtomicBool }
    }
}

impl DataPlaneDevice for WintunDevice {
    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closing.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "device is closing"));
            }

            let mut size: u32 = 0;
            // SAFETY: `session` is live for the lifetime of `self`; `size` is writable.
            let pkt = unsafe { (self.api.receive_packet)(self.session, &mut size) };

            if !pkt.is_null() {
                let len = size as usize;
                let result = if len > buf.len() {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("packet of {len} bytes exceeds the {} byte buffer", buf.len()),
                    ))
                } else {
                    // SAFETY: the driver guarantees `pkt` points to `size` readable bytes
                    // until we release it; source and destination cannot overlap because
                    // `buf` is caller-owned memory and `pkt` is in the driver's ring.
                    unsafe { ptr::copy_nonoverlapping(pkt, buf.as_mut_ptr(), len) };
                    Ok(len)
                };
                // SAFETY: `pkt` was returned by receive_packet on this session and has not
                // been released yet. It must be released even on the error path or the ring
                // leaks entries until the session stalls.
                unsafe { (self.api.release_receive_packet)(self.session, pkt) };
                return result;
            }

            // SAFETY: reads thread-local error state.
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_ITEMS {
                return Err(last_error());
            }

            // Ring is empty. Sleep on the driver's event, waking periodically so a shutdown
            // request is noticed without needing a second wait object.
            // SAFETY: `read_event` is a live event handle owned by the session.
            let rc = unsafe { WaitForSingleObject(self.read_event, READ_POLL_MS) };
            if rc == WAIT_FAILED {
                return Err(last_error());
            }
        }
    }

    fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        let len = u32::try_from(pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
        if len == 0 {
            return Ok(());
        }

        // SAFETY: `session` is live. A null return means the ring is full, which is reported
        // via GetLastError as ERROR_BUFFER_OVERFLOW.
        let slot = unsafe { (self.api.allocate_send_packet)(self.session, len) };
        if slot.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("send ring full ({})", last_error()),
            ));
        }

        // SAFETY: `slot` points to `len` writable bytes owned by the driver until we hand it
        // back with send_packet; the regions cannot overlap.
        unsafe { ptr::copy_nonoverlapping(pkt.as_ptr(), slot, pkt.len()) };
        // SAFETY: `slot` came from allocate_send_packet on this session and is released here
        // exactly once.
        unsafe { (self.api.send_packet)(self.session, slot) };
        Ok(())
    }

    fn luid(&self) -> u64 {
        self.luid
    }

    fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        crate::netcfg::set_interface_mtu(self.luid, mtu)
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::Release);
        // SAFETY: both handles are live and owned by this struct; `Drop` guarantees exclusive
        // access, and the documented teardown order is session before adapter before library.
        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close_adapter)(self.adapter);
            FreeLibrary(self.api.module);
        }
    }
}

/// Unblocks a [`WintunDevice`] reader.
///
/// Holds a raw pointer to the device's shutdown flag rather than an `Arc` so the device can
/// stay in a plain `Box<dyn DataPlaneDevice>`. The caller must not outlive the device; the
/// supervisor owns both and drops this first.
#[derive(Debug, Clone, Copy)]
pub struct WintunShutdown {
    flag: *const AtomicBool,
}

// SAFETY: the pointee is an AtomicBool, which is itself Sync; the only operation performed is
// an atomic store.
unsafe impl Send for WintunShutdown {}
unsafe impl Sync for WintunShutdown {}

impl DataPlaneShutdown for WintunShutdown {
    fn shutdown(&self) {
        // SAFETY: the caller contract is that the device outlives this handle.
        unsafe { (*self.flag).store(true, Ordering::Release) };
    }
}
