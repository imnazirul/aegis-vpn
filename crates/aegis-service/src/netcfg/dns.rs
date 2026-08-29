//! DNS, and why it takes four mechanisms rather than one.
//!
//! Setting the tunnel adapter's DNS server is **not sufficient** to stop DNS leaking. Windows'
//! "smart multi-homed name resolution" sends the same query out of every interface in parallel
//! and uses whichever answers first, so the user's ISP resolver sees every lookup while the
//! VPN is connected. All four of these are needed (`docs/02-packet-flows.md` §2):
//!
//! 1. **Interface DNS** — the resolver to use on the tunnel.
//! 2. **An NRPT rule** for `.` — forces resolution of every namespace to that resolver
//!    regardless of which interface a query would otherwise have gone out of. This is the one
//!    that actually stops the leak.
//! 3. **`DisableSmartNameResolution`** — stops the parallel queries at source.
//! 4. **WFP blocks** on port 53/853 outside the tunnel, and on known DoH endpoints. That part
//!    lives in the kill switch, because it is a firewall rule rather than a DNS setting.
//!
//! Browsers with their own DoH bypass the OS resolver entirely, so (4) is not optional either.

use std::net::IpAddr;

use super::journal::SysMutation;

/// Registry path of the Name Resolution Policy Table.
pub const NRPT_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// Registry path of the DNS client policy.
pub const DNS_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";

/// The value that stops Windows querying every interface at once.
pub const SMART_RESOLUTION_VALUE: &str = "DisableSmartNameResolution";

/// The NRPT rule name this service owns.
pub const NRPT_RULE_NAME: &str = "AegisTunnel";

/// The mutations that together make DNS resolution go through the tunnel and only the tunnel.
///
/// Returned rather than applied so the caller can put them through the journal, which is what
/// guarantees they are undone even if the service dies.
#[must_use]
pub fn tunnel_dns_mutations(luid: u64, servers: &[IpAddr]) -> Vec<SysMutation> {
    vec![
        SysMutation::InterfaceDns { luid, servers: servers.to_vec() },
        SysMutation::NrptRule {
            name: NRPT_RULE_NAME.to_owned(),
            servers: servers.to_vec(),
        },
        SysMutation::PolicyDword {
            key: DNS_POLICY_KEY.to_owned(),
            value: SMART_RESOLUTION_VALUE.to_owned(),
            set_to: 1,
            // Filled in by the apply step, which reads what was there first.
            previous: None,
        },
    ]
}

#[cfg(windows)]
mod win {
    #![allow(unsafe_code)] // registry and IP Helper

    use super::{DNS_POLICY_KEY, NRPT_KEY, SMART_RESOLUTION_VALUE};
    use std::io;
    use std::net::IpAddr;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToGuid, SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS,
        DNS_SETTING_NAMESERVER,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE,
        REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    /// Version 1 of `DNS_INTERFACE_SETTINGS`, which is what `SetInterfaceDnsSettings` expects.
    const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A `REG_MULTI_SZ` value: each string NUL-terminated, the whole thing NUL-terminated.
    fn multi_wide(items: &[String]) -> Vec<u16> {
        let mut out = Vec::new();
        for item in items {
            out.extend(item.encode_utf16());
            out.push(0);
        }
        out.push(0);
        out
    }

    fn check(rc: u32, what: &str) -> io::Result<()> {
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::new(
                io::Error::from_raw_os_error(rc as i32).kind(),
                format!("{what} failed (win32 error {rc})"),
            ))
        }
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: an owned registry handle, closed exactly once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn create_key(path: &str) -> io::Result<Key> {
        let path = wide(path);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: `path` is NUL-terminated; `handle` is a valid out-parameter.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                std::ptr::null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut handle,
                std::ptr::null_mut(),
            )
        };
        check(rc, "RegCreateKeyExW")?;
        Ok(Key(handle))
    }

    fn set_string(key: &Key, name: &str, value: &str) -> io::Result<()> {
        let name = wide(name);
        let data = wide(value);
        let bytes = std::mem::size_of_val(data.as_slice()) as u32;
        // SAFETY: `data` is a valid wide string of `bytes` bytes that outlives the call.
        let rc = unsafe {
            RegSetValueExW(key.0, name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), bytes)
        };
        check(rc, "RegSetValueExW")
    }

    fn set_multi_string(key: &Key, name: &str, values: &[String]) -> io::Result<()> {
        let name = wide(name);
        let data = multi_wide(values);
        let bytes = std::mem::size_of_val(data.as_slice()) as u32;
        // SAFETY: `data` is a valid REG_MULTI_SZ buffer of `bytes` bytes.
        let rc = unsafe {
            RegSetValueExW(key.0, name.as_ptr(), 0, REG_MULTI_SZ, data.as_ptr().cast(), bytes)
        };
        check(rc, "RegSetValueExW")
    }

    fn set_dword(key: &Key, name: &str, value: u32) -> io::Result<()> {
        let name = wide(name);
        let data = value.to_ne_bytes();
        // SAFETY: `data` is four readable bytes, which is what REG_DWORD requires.
        let rc = unsafe {
            RegSetValueExW(key.0, name.as_ptr(), 0, REG_DWORD, data.as_ptr(), 4)
        };
        check(rc, "RegSetValueExW")
    }

    /// Read a DWORD, or `None` if the key or value does not exist.
    pub fn read_policy_dword(path: &str, name: &str) -> io::Result<Option<u32>> {
        let path_w = wide(path);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: `path_w` is NUL-terminated; `handle` is a valid out-parameter.
        let rc = unsafe {
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, path_w.as_ptr(), 0, KEY_READ, &mut handle)
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(rc, "RegOpenKeyExW")?;
        let key = Key(handle);

        let name_w = wide(name);
        let mut data = 0u32;
        let mut size = 4u32;
        let mut kind = 0u32;
        // SAFETY: `data` is four writable bytes and `size` says so.
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut kind,
                std::ptr::from_mut(&mut data).cast(),
                &mut size,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(rc, "RegQueryValueExW")?;
        Ok(Some(data))
    }

    /// Set a policy DWORD, returning whatever was there before.
    pub fn set_policy_dword(path: &str, name: &str, value: u32) -> io::Result<Option<u32>> {
        let previous = read_policy_dword(path, name)?;
        let key = create_key(path)?;
        set_dword(&key, name, value)?;
        Ok(previous)
    }

    /// Put a policy DWORD back the way it was, deleting it if it did not exist.
    pub fn restore_policy_dword(path: &str, name: &str, previous: Option<u32>) -> io::Result<()> {
        let key = create_key(path)?;
        match previous {
            Some(value) => set_dword(&key, name, value),
            None => {
                let name = wide(name);
                // SAFETY: `name` is NUL-terminated and the key handle is live.
                let rc = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
                if rc == ERROR_FILE_NOT_FOUND {
                    return Ok(());
                }
                check(rc, "RegDeleteValueW")
            }
        }
    }

    /// Create the NRPT rule that forces every namespace through the tunnel's resolver.
    pub fn add_nrpt_rule(name: &str, servers: &[IpAddr]) -> io::Result<()> {
        let path = format!(r"{NRPT_KEY}\{name}");
        let key = create_key(&path)?;

        // "." is the root namespace: every name matches it. Windows expects a leading dot for
        // a suffix match, and a bare "." for "everything".
        set_multi_string(&key, "Name", &[".".to_owned()])?;
        set_string(
            &key,
            "GenericDNSServers",
            &servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(";"),
        )?;
        // 8 = "use the listed servers" (DNSSEC validation off, DirectAccess off).
        set_dword(&key, "ConfigOptions", 8)?;
        set_dword(&key, "Version", 2)?;
        Ok(())
    }

    /// Remove the NRPT rule.
    pub fn remove_nrpt_rule(name: &str) -> io::Result<()> {
        let path = wide(&format!(r"{NRPT_KEY}\{name}"));
        // SAFETY: `path` is NUL-terminated and rooted at HKLM.
        let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check(rc, "RegDeleteTreeW")
    }

    fn interface_guid(luid: u64) -> io::Result<GUID> {
        let net_luid = NET_LUID_LH { Value: luid };
        // SAFETY: a zeroed GUID is a valid out-parameter.
        let mut guid: GUID = unsafe { std::mem::zeroed() };
        // SAFETY: both arguments are valid and outlive the call.
        let rc = unsafe { ConvertInterfaceLuidToGuid(&net_luid, &mut guid) };
        check(rc, "ConvertInterfaceLuidToGuid")?;
        Ok(guid)
    }

    /// Point an interface's resolver at `servers`.
    pub fn set_interface_dns(luid: u64, servers: &[IpAddr]) -> io::Result<()> {
        let guid = interface_guid(luid)?;
        let list = servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
        let mut name_server = wide(&list);

        // SAFETY: a plain C struct that must be zeroed before the fields we use are set.
        let mut settings: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = u64::from(DNS_SETTING_NAMESERVER);
        settings.NameServer = name_server.as_mut_ptr();

        // SAFETY: `settings` is initialised and `name_server` outlives the call.
        let rc = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        check(rc, "SetInterfaceDnsSettings")
    }

    /// Remove an interface's resolver override.
    pub fn clear_interface_dns(luid: u64) -> io::Result<()> {
        let guid = interface_guid(luid)?;
        // SAFETY: as above; a null NameServer with the NAMESERVER flag clears the setting.
        let mut settings: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = u64::from(DNS_SETTING_NAMESERVER);
        settings.NameServer = std::ptr::null_mut();

        // SAFETY: `settings` is initialised.
        let rc = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        check(rc, "SetInterfaceDnsSettings")
    }

    /// Stop Windows querying every interface's resolver in parallel.
    ///
    /// Returns the previous value so the journal can put it back.
    pub fn disable_smart_resolution() -> io::Result<Option<u32>> {
        set_policy_dword(DNS_POLICY_KEY, SMART_RESOLUTION_VALUE, 1)
    }
}

#[cfg(windows)]
pub use win::{
    add_nrpt_rule, clear_interface_dns, disable_smart_resolution, read_policy_dword,
    remove_nrpt_rule, restore_policy_dword, set_interface_dns, set_policy_dword,
};

#[cfg(not(windows))]
mod stub {
    use std::io;
    use std::net::IpAddr;

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "DNS configuration is Windows-only"))
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn set_interface_dns(_luid: u64, _servers: &[IpAddr]) -> io::Result<()> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn clear_interface_dns(_luid: u64) -> io::Result<()> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn add_nrpt_rule(_name: &str, _servers: &[IpAddr]) -> io::Result<()> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn remove_nrpt_rule(_name: &str) -> io::Result<()> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn restore_policy_dword(_k: &str, _v: &str, _p: Option<u32>) -> io::Result<()> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn set_policy_dword(_k: &str, _v: &str, _value: u32) -> io::Result<Option<u32>> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn read_policy_dword(_k: &str, _v: &str) -> io::Result<Option<u32>> {
        unsupported()
    }

    /// Windows-only.
    ///
    /// # Errors
    /// Always.
    pub fn disable_smart_resolution() -> io::Result<Option<u32>> {
        unsupported()
    }
}

#[cfg(not(windows))]
pub use stub::{
    add_nrpt_rule, clear_interface_dns, disable_smart_resolution, read_policy_dword,
    remove_nrpt_rule, restore_policy_dword, set_interface_dns, set_policy_dword,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn the_full_mutation_set_is_produced() {
        // All three DNS mechanisms, because any one alone still leaks.
        let servers = [IpAddr::V4(Ipv4Addr::new(10, 99, 0, 53))];
        let mutations = tunnel_dns_mutations(42, &servers);
        assert_eq!(mutations.len(), 3);

        assert!(matches!(&mutations[0], SysMutation::InterfaceDns { luid: 42, .. }));
        assert!(
            matches!(&mutations[1], SysMutation::NrptRule { name, .. } if name == NRPT_RULE_NAME)
        );
        assert!(matches!(
            &mutations[2],
            SysMutation::PolicyDword { key, value, .. }
                if key == DNS_POLICY_KEY && value == SMART_RESOLUTION_VALUE
        ));
    }

    #[test]
    fn registry_paths_are_the_documented_ones() {
        // These are load-bearing: a typo silently means no leak protection at all.
        assert_eq!(
            NRPT_KEY,
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
        );
        assert_eq!(DNS_POLICY_KEY, r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
        assert_eq!(SMART_RESOLUTION_VALUE, "DisableSmartNameResolution");
    }
}
