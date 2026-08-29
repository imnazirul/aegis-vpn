//! Windows network configuration.
//!
//! Everything here uses the IP Helper API directly rather than shelling out to `netsh`:
//! `netsh` is a process spawn per operation, its output is localised and unparseable, and it
//! reports failures as text. These calls return real error codes
//! (`docs/03-windows-client.md` §2).
//!
//! Nothing here is applied directly by the rest of the service: every change goes through
//! [`journal::Journal`], which records how to undo it and persists that record, so a crash
//! cannot leave the machine's routing or DNS permanently altered.

#![allow(unsafe_code)] // FFI boundary. Every unsafe block carries a SAFETY note.

pub mod dns;
pub mod journal;
pub mod routes;

use std::io;
use std::net::Ipv4Addr;

use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub(crate) fn check(rc: u32, context: &str) -> io::Result<()> {
    if rc == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::new(
            io::Error::from_raw_os_error(rc as i32).kind(),
            format!("{context} failed (win32 error {rc})"),
        ))
    }
}

/// Assign an IPv4 address to an interface.
///
/// Assigning with a real prefix length also gives us the on-link route for that prefix for
/// free, which is enough for the P1 prototype. Production uses a `/32` plus explicit routes so
/// that teardown is exact (`docs/03-windows-client.md` §4).
///
/// Re-assigning an address that is already present is treated as success, so this is safe to
/// call on reconnect.
///
/// # Errors
/// Returns the underlying Win32 error if the interface does not exist or the caller is not
/// elevated.
pub fn assign_ipv4(luid: u64, addr: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
    // SAFETY: the row is a plain C struct with no invariants beyond being zeroed before
    // Initialize fills in defaults.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is a valid, writable MIB_UNICASTIPADDRESS_ROW.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };

    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.OnLinkPrefixLength = prefix_len;
    // Skip duplicate address detection: this is a point-to-point virtual interface with an
    // address the server assigned, and DAD only adds a multi-second delay to every connect.
    row.DadState = windows_sys::Win32::Networking::WinSock::IpDadStatePreferred;

    // Writing the IPv4 arm of the SOCKADDR_INET union and tagging the family to match is the
    // documented way to populate this field. Union *writes* are safe in Rust; only reads need
    // `unsafe`, because only a read can observe a differently-typed active arm.
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_port = 0;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());

    // SAFETY: `row` is fully initialised above and outlives the call.
    let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
    if rc == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    check(rc, "CreateUnicastIpAddressEntry")
}

/// Set the interface MTU for both address families.
///
/// Applied to IPv4 unconditionally and to IPv6 on a best-effort basis: a machine with IPv6
/// disabled has no IPv6 interface entry, and failing the whole connect over that would be
/// wrong.
///
/// # Errors
/// Returns the underlying Win32 error if the IPv4 interface entry cannot be read or written.
pub fn set_interface_mtu(luid: u64, mtu: u32) -> io::Result<()> {
    set_family_mtu(luid, AF_INET, mtu)?;
    // IPv6 may legitimately be absent; a failure here is not fatal.
    let _ = set_family_mtu(luid, AF_INET6, mtu);
    Ok(())
}

fn set_family_mtu(luid: u64, family: u16, mtu: u32) -> io::Result<()> {
    // SAFETY: plain C struct, zeroed before the required fields are filled in.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = family;
    row.InterfaceLuid = NET_LUID_LH { Value: luid };

    // SAFETY: `row` has the two lookup keys set, which is what GetIpInterfaceEntry requires.
    check(unsafe { GetIpInterfaceEntry(&mut row) }, "GetIpInterfaceEntry")?;

    row.NlMtu = mtu;
    if family == AF_INET {
        // Documented quirk: GetIpInterfaceEntry returns SitePrefixLength = 0xFF for IPv4,
        // and SetIpInterfaceEntry then rejects the row. It must be zeroed before the set.
        row.SitePrefixLength = 0;
    }

    // SAFETY: `row` was populated by GetIpInterfaceEntry and only documented-writable fields
    // have been modified.
    check(unsafe { SetIpInterfaceEntry(&mut row) }, "SetIpInterfaceEntry")
}

/// Set the interface metric, or restore automatic metric assignment.
///
/// A low metric is what makes the tunnel's routes win against the physical NIC's. Windows
/// otherwise computes a metric from link speed, and a 1 Gbps Ethernet adapter will beat a
/// virtual one.
///
/// # Errors
/// Returns the underlying Win32 error if the interface entry cannot be read or written.
pub fn set_interface_metric(luid: u64, family: u16, metric: Option<u32>) -> io::Result<()> {
    // SAFETY: plain C struct, zeroed before the required fields are filled in.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = family;
    row.InterfaceLuid = NET_LUID_LH { Value: luid };

    // SAFETY: lookup keys are set.
    check(unsafe { GetIpInterfaceEntry(&mut row) }, "GetIpInterfaceEntry")?;

    match metric {
        Some(m) => {
            row.UseAutomaticMetric = 0;
            row.Metric = m;
        }
        None => row.UseAutomaticMetric = 1,
    }
    if family == AF_INET {
        row.SitePrefixLength = 0;
    }

    // SAFETY: as above.
    check(unsafe { SetIpInterfaceEntry(&mut row) }, "SetIpInterfaceEntry")
}
