//! Machine-wide configuration and the device identity.
//!
//! Lives in `%ProgramData%\Aegis`, which the installer ACLs to SYSTEM and Administrators only
//! (`docs/10-build-deploy.md` §3). The UI never reads or writes it — everything goes through
//! the service, so there is one place that decides what a setting means.

use std::fs;
use std::io;
use std::path::PathBuf;

use aegis_crypto::identity::{StaticKeypair, StaticSecretKey};
use serde::{Deserialize, Serialize};

/// A node the client may connect to.
///
/// In production this arrives inside the Ed25519-signed catalogue from the control plane
/// (`docs/06-authentication.md` §3) and is verified before use. Until Phase 9 it is a local
/// file, which is fine for development and is exactly as trustworthy as the machine it sits
/// on — but it is **not** a substitute for the signature, because a local file gives no
/// protection against an attacker who can already write to `%ProgramData%`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEntry {
    /// Stable identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Two-letter country code.
    #[serde(default)]
    pub country: String,
    /// City, if known.
    #[serde(default)]
    pub city: Option<String>,
    /// `host:port` of the data plane.
    pub endpoint: String,
    /// The node's X25519 static public key, hex-encoded. **Pinned**: a handshake that does not
    /// complete against this key is refused.
    pub public_key: String,
}

/// User-adjustable settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Connect as soon as the service starts.
    #[serde(default)]
    pub auto_connect: bool,
    /// Block non-tunnel traffic while connected or reconnecting.
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    /// Permit local-subnet traffic while connected.
    #[serde(default)]
    pub allow_lan: bool,
    /// Preferred node, or `None` for automatic selection.
    #[serde(default)]
    pub preferred_node: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_connect: false,
            // Secure by default. A user who turns it off is making an informed choice; a user
            // who never opens settings should not be silently unprotected.
            kill_switch: true,
            allow_lan: false,
            preferred_node: None,
        }
    }
}

/// The whole on-disk configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Schema version, so a future format change can migrate rather than fail.
    #[serde(default)]
    pub version: u32,
    /// Known nodes.
    #[serde(default)]
    pub nodes: Vec<NodeEntry>,
    /// Settings.
    #[serde(default)]
    pub settings: Settings,
    /// The control plane, e.g. `https://aegis-vnd.vercel.app`.
    ///
    /// `None` runs standalone: no accounts, no limits, and the device key is the identity —
    /// which is what this client did before accounts existed and is still right for a
    /// single-user deployment.
    #[serde(default)]
    pub control_url: Option<String>,
}

/// The control plane a fresh install talks to.
///
/// Overridable per install by editing `control_url` in the config file, and set to `null` to
/// run without accounts at all.
pub const DEFAULT_CONTROL_URL: &str = "https://aegis-vnd.vercel.app";

/// The directory holding configuration, the device key and logs.
#[must_use]
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from(r"C:\ProgramData\Aegis"), |p| PathBuf::from(p).join("Aegis"))
    }
    #[cfg(target_os = "macos")]
    {
        // Where a macOS daemon's own state belongs, and where `launchd::install` already puts
        // the binary. `/var/lib` is a Linux convention that does not exist here.
        std::env::var_os("AEGIS_DATA_DIR")
            .map_or_else(|| PathBuf::from("/Library/Application Support/Aegis"), PathBuf::from)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::env::var_os("AEGIS_DATA_DIR")
            .map_or_else(|| PathBuf::from("/var/lib/aegis"), PathBuf::from)
    }
}

/// Path of the configuration file.
#[must_use]
pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

/// Path of the device key file.
#[must_use]
pub fn device_key_path() -> PathBuf {
    data_dir().join("device.key")
}

impl Config {
    /// Load the configuration, creating a default one if none exists.
    ///
    /// # Errors
    /// I/O failures, or a config file that exists but cannot be parsed — which is deliberately
    /// fatal rather than silently replaced, because silently discarding a user's node list and
    /// reverting their kill-switch setting would be worse than refusing to start.
    pub fn load_or_create() -> io::Result<Self> {
        let path = config_path();
        if !path.exists() {
            ensure_data_dir()?;
            let cfg = Self {
                version: 1,
                // A fresh install points at the shipped control plane, so accounts work
                // without anyone hand-editing a JSON file. Clearing it to `null` runs the
                // client standalone, with the device key as its identity.
                control_url: Some(DEFAULT_CONTROL_URL.to_owned()),
                ..Default::default()
            };
            cfg.save()?;
            return Ok(cfg);
        }
        let text = fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not valid configuration: {e}", path.display()),
            )
        })
    }

    /// Write the configuration back.
    ///
    /// Written to a temporary file and renamed, so a crash mid-write cannot leave a truncated
    /// config that the next start would refuse to parse.
    ///
    /// # Errors
    /// I/O failures.
    pub fn save(&self) -> io::Result<()> {
        ensure_data_dir()?;
        let path = config_path();
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &path)
    }

    /// Look up a node by id.
    #[must_use]
    pub fn node(&self, id: &str) -> Option<&NodeEntry> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// The node to use when the UI does not name one.
    #[must_use]
    pub fn default_node(&self) -> Option<&NodeEntry> {
        self.settings
            .preferred_node
            .as_deref()
            .and_then(|id| self.node(id))
            .or_else(|| self.nodes.first())
    }
}

/// Create the data directory, readable only by the account the service runs as.
///
/// The directory holds `device.key`, which is this machine's identity to the node. A key any
/// local user can read is a key any local user can connect with, so the mode is not incidental.
///
/// Unix only: on Windows the directory inherits the `ProgramData` ACL, and tightening that is a
/// separate change with its own failure modes.
fn ensure_data_dir() -> io::Result<()> {
    fs::create_dir_all(data_dir())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(data_dir(), fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write a file that only the service may read.
#[cfg(unix)]
fn write_private(path: &std::path::Path, contents: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::io::Write;

    // The mode is given to `open`, not applied afterwards: creating the file world-readable and
    // then narrowing it leaves a window in which the key is exposed.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, contents: &str) -> io::Result<()> {
    fs::write(path, contents)
}

/// Load the device identity, generating one on first run.
///
/// **Phase 9 replaces this** with a non-exportable TPM key via `NCryptCreatePersistedKey`
/// (`docs/06-authentication.md` §4). Until then the secret is a file: `0600` inside a `0700`
/// directory on Unix, and protected by the `ProgramData` ACL on Windows. That keeps other local
/// accounts out; it does not survive an attacker who is already root.
///
/// # Errors
/// I/O failures, or a key file that is not 32 bytes of hex.
pub fn load_or_create_device_key() -> io::Result<StaticKeypair> {
    let path = device_key_path();
    if path.exists() {
        let text = fs::read_to_string(&path)?;
        let bytes = decode_hex(text.trim()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "device key must be 64 hex characters")
        })?;
        let secret = StaticSecretKey::from_slice(&bytes).map_err(io::Error::other)?;
        return StaticKeypair::from_secret(secret).map_err(io::Error::other);
    }

    ensure_data_dir()?;
    let keys = StaticKeypair::generate().map_err(io::Error::other)?;
    write_private(&path, &encode_hex(keys.secret.expose()))?;
    Ok(keys)
}

/// Drop a UTF-8 byte-order mark if one is present.
///
/// Windows PowerShell's `Set-Content -Encoding utf8` writes a BOM, and so do Notepad and most
/// Windows editors. JSON parsers reject it with "expected value at line 1 column 1" — an error
/// that says nothing about three invisible bytes at the start of the file. Anyone editing this
/// config by hand on Windows will hit it, so tolerate it rather than making them find out.
#[must_use]
pub fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// Hex-encode bytes.
#[must_use]
pub fn encode_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex-decode a string, returning `None` if it is not valid hex of even length.
#[must_use]
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_byte_order_mark_does_not_break_parsing() {
        // Every Windows editor writes one, and PowerShell's `-Encoding utf8` does too. A
        // config the user typed by hand must still load.
        let with_bom = "\u{feff}{\"version\":1}";
        assert!(
            serde_json::from_str::<Config>(with_bom).is_err(),
            "a BOM really does break the parser — that is why stripping it matters"
        );
        let cfg: Config = serde_json::from_str(strip_bom(with_bom)).expect("parses once stripped");
        assert_eq!(cfg.version, 1);
    }

    #[test]
    fn text_without_a_bom_is_untouched() {
        assert_eq!(strip_bom("{\"version\":1}"), "{\"version\":1}");
    }

    #[test]
    fn hex_roundtrips() {
        let bytes = [0x00u8, 0x0f, 0xa5, 0xff];
        assert_eq!(encode_hex(&bytes), "000fa5ff");
        assert_eq!(decode_hex("000fa5ff").unwrap(), bytes);
    }

    #[test]
    fn bad_hex_is_rejected() {
        assert!(decode_hex("abc").is_none(), "odd length");
        assert!(decode_hex("zz").is_none(), "not hex");
    }

    #[test]
    fn the_kill_switch_defaults_on() {
        // Secure by default: a user who never opens settings must still be protected.
        assert!(Settings::default().kill_switch);
        let parsed: Settings = serde_json::from_str("{}").unwrap();
        assert!(parsed.kill_switch, "an absent field must not read as disabled");
    }

    #[test]
    fn a_fresh_config_points_at_the_control_plane() {
        // Otherwise a new install shows an Account tab that can never sign in, and the only
        // fix is hand-editing JSON in ProgramData.
        assert!(DEFAULT_CONTROL_URL.starts_with("https://"));

        // ...but an existing config without the field still parses, and stays standalone
        // rather than silently gaining an account system on upgrade.
        let existing: Config = serde_json::from_str(r#"{"version":1}"#).unwrap();
        assert!(existing.control_url.is_none());
    }

    #[test]
    fn config_roundtrips_through_json() {
        let cfg = Config {
            version: 1,
            nodes: vec![NodeEntry {
                id: "dev".into(),
                name: "Local".into(),
                country: "XX".into(),
                city: None,
                endpoint: "127.0.0.1:51820".into(),
                public_key: "00".repeat(32),
            }],
            settings: Settings { auto_connect: true, ..Default::default() },
            control_url: Some("https://aegis-vnd.vercel.app".into()),
        };
        let text = serde_json::to_string(&cfg).unwrap();
        assert_eq!(serde_json::from_str::<Config>(&text).unwrap(), cfg);
    }

    #[test]
    fn default_node_prefers_the_configured_one() {
        let mk = |id: &str| NodeEntry {
            id: id.into(),
            name: id.into(),
            country: "XX".into(),
            city: None,
            endpoint: "127.0.0.1:1".into(),
            public_key: String::new(),
        };
        let mut cfg = Config { nodes: vec![mk("a"), mk("b")], ..Default::default() };
        assert_eq!(cfg.default_node().unwrap().id, "a", "first entry when nothing is preferred");

        cfg.settings.preferred_node = Some("b".into());
        assert_eq!(cfg.default_node().unwrap().id, "b");

        // A preference naming a node that no longer exists must fall back, not fail.
        cfg.settings.preferred_node = Some("gone".into());
        assert_eq!(cfg.default_node().unwrap().id, "a");
    }
}
