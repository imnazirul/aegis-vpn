//! Where the account token is kept.
//!
//! Signing in returns a bearer token that is good for thirty days. It has to survive a reboot,
//! or the user signs in every morning — and it must not be a readable file, because anything
//! that can read it can be that user until it expires.
//!
//! DPAPI (`CryptProtectData`) encrypts it to the account the service runs as. Installed, that is
//! `LocalSystem`, so the ciphertext is useless to anyone who copies the file off the machine and
//! useless to any process not running as SYSTEM or an administrator. That is a meaningfully
//! stronger position than the directory ACL alone, which is all that protects the device key
//! today.
//!
//! # What this is not
//!
//! It is not a hardware-backed secret. Anything running as SYSTEM on this machine can ask DPAPI
//! to decrypt it, so a full compromise of the machine takes the token with it. The mitigation
//! for that is a short-lived token and revocation from the admin panel, not stronger local
//! storage — and the same is true of every VPN client that keeps you signed in.

use std::fs;
use std::io;
use std::path::PathBuf;

/// Where the encrypted token lives.
#[must_use]
pub fn token_path() -> PathBuf {
    crate::config::data_dir().join("account.token")
}

/// Store a token, replacing any previous one.
///
/// # Errors
/// I/O failures, or a DPAPI failure.
pub fn store(token: &str) -> io::Result<()> {
    fs::create_dir_all(crate::config::data_dir())?;
    let sealed = protect(token.as_bytes())?;
    let path = token_path();
    // Written to a temporary file and renamed, so a crash mid-write cannot leave a truncated
    // blob that fails to decrypt and silently signs the user out.
    let tmp = path.with_extension("tmp");
    write_sealed(&tmp, &sealed)?;
    fs::rename(&tmp, &path)
}

/// Write the blob so only the service account can read it.
///
/// Off Windows this file is a bearer token in the clear, so the mode is the only thing
/// protecting it — and it is set at `open` rather than afterwards, because creating the file
/// readable and then narrowing it leaves a window in which the token is exposed. The directory
/// is already `0700`; this is the second lock on the same door.
#[cfg(unix)]
fn write_sealed(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

/// On Windows the blob is DPAPI-sealed and the directory ACL applies, so a plain write is
/// enough.
#[cfg(not(unix))]
fn write_sealed(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)
}

/// The stored token, or `None` if there is none.
///
/// A blob that will not decrypt is treated as absent rather than as an error: it means the
/// machine or the service account changed, and the only useful answer is to sign in again.
#[must_use]
pub fn load() -> Option<String> {
    let sealed = fs::read(token_path()).ok()?;
    let plain = unprotect(&sealed).ok()?;
    String::from_utf8(plain).ok()
}

/// Forget the stored token.
///
/// # Errors
/// I/O failures other than the file already being gone.
pub fn clear() -> io::Result<()> {
    match fs::remove_file(token_path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
    win::crypt(plain, true)
}

#[cfg(windows)]
fn unprotect(sealed: &[u8]) -> io::Result<Vec<u8>> {
    win::crypt(sealed, false)
}

/// Off Windows the token is stored as-is, and the module docs above do not hold.
///
/// There is no portable equivalent of DPAPI. macOS has the Keychain and Linux has the Secret
/// Service, and each is a separate piece of work; until one is written, this is honest about
/// storing a bearer token in a file rather than pretending otherwise.
#[cfg(not(windows))]
fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
fn unprotect(sealed: &[u8]) -> io::Result<Vec<u8>> {
    Ok(sealed.to_vec())
}

#[cfg(windows)]
mod win {
    #![allow(unsafe_code)] // DPAPI boundary

    use std::io;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    };

    /// Encrypt or decrypt with DPAPI, bound to the account this process runs as.
    pub fn crypt(input: &[u8], seal: bool) -> io::Result<Vec<u8>> {
        let mut in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(input.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "value too large"))?,
            // DPAPI does not write through this pointer, despite the mutable type.
            pbData: input.as_ptr().cast_mut(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };

        // SAFETY: both blobs are valid; every optional parameter is null, which the API allows.
        let ok = unsafe {
            if seal {
                CryptProtectData(
                    &raw mut in_blob,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    0,
                    &raw mut out_blob,
                )
            } else {
                CryptUnprotectData(
                    &raw mut in_blob,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    0,
                    &raw mut out_blob,
                )
            }
        };

        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: on success the call allocated `cbData` bytes at `pbData`.
        let out = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        };
        // SAFETY: releasing exactly what DPAPI allocated, once.
        unsafe { LocalFree(out_blob.pbData.cast()) };
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_survives_a_round_trip() {
        let token = "a-token-that-looks-like-base64url_0123456789";
        let sealed = protect(token.as_bytes()).expect("seal");
        let opened = unprotect(&sealed).expect("open");
        assert_eq!(String::from_utf8(opened).unwrap(), token);
    }

    #[cfg(windows)]
    #[test]
    fn the_stored_form_is_not_the_token() {
        // The whole point: anything that reads the file must not learn the token. On Windows
        // this is DPAPI; the non-Windows fallback stores it in the clear and says so.
        let token = "sensitive-bearer-token";
        let sealed = protect(token.as_bytes()).expect("seal");
        assert_ne!(sealed, token.as_bytes());
        assert!(
            !sealed.windows(token.len()).any(|w| w == token.as_bytes()),
            "the plaintext must not appear anywhere in the stored blob"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_corrupt_blob_fails_rather_than_returning_rubbish() {
        // Treated as "not signed in" by `load`, which is the only useful answer.
        let sealed = protect(b"token").expect("seal");
        let mut damaged = sealed.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 0xff;
        assert!(unprotect(&damaged).is_err());
    }
}
