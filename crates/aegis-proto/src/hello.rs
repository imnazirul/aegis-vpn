//! `ClientHello` / `ServerHello` — the negotiation payloads carried *inside* the encrypted
//! Noise handshake messages.
//!
//! Because they are encrypted, version and feature negotiation is invisible to the network and
//! costs no extra round trip (`docs/05-tunnel-protocol.md` §3).
//!
//! The encoding is deliberately hand-rolled and boring rather than a serialisation framework:
//! it is small, it has no dependencies, its exact bytes are pinned by a test, and it is one of
//! the few places a peer's bytes are parsed. Two rules make it evolvable:
//!
//! * a leading **format byte** — an unknown value is rejected outright, never guessed at,
//! * **trailing bytes are ignored** — a newer peer may append fields and an older one will
//!   simply not see them.

use core::net::Ipv4Addr;

use crate::ProtoError;

/// Encoding version for both hello messages.
pub const HELLO_FORMAT: u8 = 1;

/// Largest number of list elements accepted for any field.
///
/// A cap is needed because a length prefix is attacker-influenced even inside the encrypted
/// envelope: a peer that has authenticated is still not trusted to be well-behaved.
const MAX_LIST: usize = 16;

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let end = self.pos.checked_add(n).ok_or(ProtoError::TooShort { need: n, got: 0 })?;
        if end > self.b.len() {
            return Err(ProtoError::TooShort { need: end, got: self.b.len() });
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtoError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, ProtoError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, ProtoError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn ipv4(&mut self) -> Result<Ipv4Addr, ProtoError> {
        let b = self.take(4)?;
        Ok(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    }

    fn count(&mut self) -> Result<usize, ProtoError> {
        let n = usize::from(self.u8()?);
        if n > MAX_LIST {
            return Err(ProtoError::TooLong { got: n });
        }
        Ok(n)
    }
}

/// What the client asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// Protocol versions the client implements, best last.
    pub proto_versions: Vec<u16>,
    /// AEAD identifiers in preference order.
    pub aead_prefs: Vec<u8>,
    /// Feature bits (`crate::version::FeatureBits`).
    pub features: u64,
    /// A previously held tunnel address, so a reconnecting device keeps its number.
    pub requested_v4: Option<Ipv4Addr>,
    /// Client clock, seconds since the Unix epoch. Used for handshake anti-replay.
    pub client_time: u64,
    /// Opaque `ConnectionToken` from the control plane. Verified in Phase 9; carried now so
    /// the wire format does not change when it starts being checked.
    pub token: Vec<u8>,
}

impl ClientHello {
    /// Serialise.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.token.len());
        out.push(HELLO_FORMAT);

        out.push(self.proto_versions.len().min(MAX_LIST) as u8);
        for v in self.proto_versions.iter().take(MAX_LIST) {
            out.extend_from_slice(&v.to_le_bytes());
        }

        out.push(self.aead_prefs.len().min(MAX_LIST) as u8);
        out.extend_from_slice(&self.aead_prefs[..self.aead_prefs.len().min(MAX_LIST)]);

        out.extend_from_slice(&self.features.to_le_bytes());

        match self.requested_v4 {
            Some(a) => {
                out.push(1);
                out.extend_from_slice(&a.octets());
            }
            None => out.push(0),
        }

        out.extend_from_slice(&self.client_time.to_le_bytes());
        out.extend_from_slice(&(self.token.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.token);
        out
    }

    /// Parse.
    ///
    /// # Errors
    /// [`ProtoError`] for a truncated buffer, an unknown format byte, or an over-long list.
    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(b);
        let format = r.u8()?;
        if format != HELLO_FORMAT {
            return Err(ProtoError::UnsupportedVersion(format));
        }

        let n = r.count()?;
        let mut proto_versions = Vec::with_capacity(n);
        for _ in 0..n {
            proto_versions.push(r.u16()?);
        }

        let n = r.count()?;
        let aead_prefs = r.take(n)?.to_vec();

        let features = r.u64()?;
        let requested_v4 = if r.u8()? == 1 { Some(r.ipv4()?) } else { None };
        let client_time = r.u64()?;
        let token_len = usize::from(r.u16()?);
        let token = r.take(token_len)?.to_vec();

        Ok(Self { proto_versions, aead_prefs, features, requested_v4, client_time, token })
    }
}

/// What the node grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// The selected protocol version.
    pub proto_version: u16,
    /// The selected AEAD identifier.
    pub aead: u8,
    /// Features both peers support.
    pub features: u64,
    /// The node-assigned session identifier used in every subsequent header.
    pub session_id: u32,
    /// The tunnel address leased to this device.
    pub assigned_v4: Ipv4Addr,
    /// Prefix length to configure on the client's interface.
    pub prefix_len: u8,
    /// The tunnel-side gateway.
    pub gateway_v4: Ipv4Addr,
    /// Resolvers to install for the tunnel.
    pub dns: Vec<Ipv4Addr>,
    /// Inner MTU the client must configure.
    pub mtu: u16,
    /// How often the client should send a keepalive.
    pub keepalive_secs: u8,
}

impl ServerHello {
    /// Serialise.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.push(HELLO_FORMAT);
        out.extend_from_slice(&self.proto_version.to_le_bytes());
        out.push(self.aead);
        out.extend_from_slice(&self.features.to_le_bytes());
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&self.assigned_v4.octets());
        out.push(self.prefix_len);
        out.extend_from_slice(&self.gateway_v4.octets());
        out.push(self.dns.len().min(MAX_LIST) as u8);
        for d in self.dns.iter().take(MAX_LIST) {
            out.extend_from_slice(&d.octets());
        }
        out.extend_from_slice(&self.mtu.to_le_bytes());
        out.push(self.keepalive_secs);
        out
    }

    /// Parse.
    ///
    /// # Errors
    /// [`ProtoError`] for a truncated buffer, an unknown format byte, or an over-long list.
    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(b);
        let format = r.u8()?;
        if format != HELLO_FORMAT {
            return Err(ProtoError::UnsupportedVersion(format));
        }
        let proto_version = r.u16()?;
        let aead = r.u8()?;
        let features = r.u64()?;
        let session_id = r.u32()?;
        let assigned_v4 = r.ipv4()?;
        let prefix_len = r.u8()?;
        let gateway_v4 = r.ipv4()?;
        let n = r.count()?;
        let mut dns = Vec::with_capacity(n);
        for _ in 0..n {
            dns.push(r.ipv4()?);
        }
        let mtu = r.u16()?;
        let keepalive_secs = r.u8()?;

        Ok(Self {
            proto_version,
            aead,
            features,
            session_id,
            assigned_v4,
            prefix_len,
            gateway_v4,
            dns,
            mtu,
            keepalive_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> ClientHello {
        ClientHello {
            proto_versions: vec![0x0100],
            aead_prefs: vec![2, 1],
            features: 0b1011,
            requested_v4: Some(Ipv4Addr::new(10, 99, 4, 23)),
            client_time: 1_767_225_600,
            token: b"opaque-connection-token".to_vec(),
        }
    }

    fn server() -> ServerHello {
        ServerHello {
            proto_version: 0x0100,
            aead: 2,
            features: 0b1011,
            session_id: 0xABCD_1234,
            assigned_v4: Ipv4Addr::new(10, 99, 4, 23),
            prefix_len: 32,
            gateway_v4: Ipv4Addr::new(10, 99, 0, 1),
            dns: vec![Ipv4Addr::new(10, 99, 0, 53)],
            mtu: 1380,
            keepalive_secs: 15,
        }
    }

    #[test]
    fn client_hello_roundtrips() {
        let h = client();
        assert_eq!(ClientHello::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn server_hello_roundtrips() {
        let h = server();
        assert_eq!(ServerHello::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn optional_address_roundtrips_when_absent() {
        let mut h = client();
        h.requested_v4 = None;
        assert_eq!(ClientHello::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn empty_lists_roundtrip() {
        let mut c = client();
        c.proto_versions.clear();
        c.aead_prefs.clear();
        c.token.clear();
        assert_eq!(ClientHello::decode(&c.encode()).unwrap(), c);

        let mut s = server();
        s.dns.clear();
        assert_eq!(ServerHello::decode(&s.encode()).unwrap(), s);
    }

    #[test]
    fn trailing_bytes_are_ignored_for_forward_compatibility() {
        // A newer peer appends a field; an older one must still parse what it understands.
        let mut bytes = server().encode();
        bytes.extend_from_slice(b"a field from a future version");
        assert_eq!(ServerHello::decode(&bytes).unwrap(), server());
    }

    #[test]
    fn an_unknown_format_byte_is_rejected_not_guessed() {
        let mut bytes = server().encode();
        bytes[0] = 9;
        assert_eq!(ServerHello::decode(&bytes), Err(ProtoError::UnsupportedVersion(9)));
    }

    #[test]
    fn truncation_at_every_length_is_an_error_not_a_panic() {
        for msg in [client().encode(), server().encode()] {
            for cut in 0..msg.len() {
                let _ = ClientHello::decode(&msg[..cut]);
                let _ = ServerHello::decode(&msg[..cut]);
            }
        }
    }

    #[test]
    fn an_over_long_list_is_refused() {
        // The length prefix is attacker-influenced even after authentication.
        let mut bytes = server().encode();
        let dns_count_at = 1 + 2 + 1 + 8 + 4 + 4 + 1 + 4;
        bytes[dns_count_at] = 200;
        assert!(matches!(ServerHello::decode(&bytes), Err(ProtoError::TooLong { got: 200 })));
    }

    #[test]
    fn a_lying_token_length_is_refused() {
        let mut bytes = client().encode();
        let len = bytes.len();
        bytes[len - 23 - 2..len - 23].copy_from_slice(&9999u16.to_le_bytes());
        assert!(matches!(ClientHello::decode(&bytes), Err(ProtoError::TooShort { .. })));
    }

    #[test]
    fn server_hello_byte_layout_is_pinned() {
        // A change here is a wire break and must be a deliberate format bump.
        let bytes = ServerHello {
            proto_version: 0x0100,
            aead: 1,
            features: 0,
            session_id: 0x0403_0201,
            assigned_v4: Ipv4Addr::new(10, 99, 4, 23),
            prefix_len: 32,
            gateway_v4: Ipv4Addr::new(10, 99, 0, 1),
            dns: vec![],
            mtu: 1380,
            keepalive_secs: 15,
        }
        .encode();

        assert_eq!(
            bytes,
            vec![
                1, // format
                0x00, 0x01, // proto_version LE
                1,  // aead
                0, 0, 0, 0, 0, 0, 0, 0, // features
                1, 2, 3, 4, // session_id LE
                10, 99, 4, 23, // assigned_v4
                32, // prefix_len
                10, 99, 0, 1, // gateway_v4
                0,  // dns count
                0x64, 0x05, // mtu 1380 LE
                15, // keepalive
            ]
        );
    }

    #[test]
    fn decoding_arbitrary_bytes_never_panics() {
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut buf = [0u8; 128];
        for len in 0..buf.len() {
            for _ in 0..64 {
                for byte in buf.iter_mut().take(len) {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    *byte = (seed >> 32) as u8;
                }
                let _ = ClientHello::decode(&buf[..len]);
                let _ = ServerHello::decode(&buf[..len]);
            }
        }
    }
}
