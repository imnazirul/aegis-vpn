//! Wire version and feature negotiation.
//!
//! The header's `version` byte changes **only** for incompatible framing changes. Everything
//! else — new AEADs, new features, post-quantum key exchange — is negotiated inside the
//! encrypted handshake payload, so it is invisible to the network and costs no round trips.

/// The wire framing version this build emits.
pub const WIRE_VERSION: u8 = 1;

/// Wire versions this build can parse. Support N-2 so a staged rollout never strands anyone
/// (`docs/10-build-deploy.md` §4).
pub const SUPPORTED_WIRE_VERSIONS: &[u8] = &[1];

/// Whether we can parse this wire version.
#[must_use]
pub fn is_supported_wire_version(v: u8) -> bool {
    let mut i = 0;
    while i < SUPPORTED_WIRE_VERSIONS.len() {
        if SUPPORTED_WIRE_VERSIONS[i] == v {
            return true;
        }
        i += 1;
    }
    false
}

/// A protocol version negotiated inside the handshake: `major << 8 | minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtoVersion(pub u16);

impl ProtoVersion {
    /// ATP/1.0 — the baseline: Noise IK, ChaCha20-Poly1305 / AES-256-GCM, IPv4 + IPv6.
    pub const V1_0: Self = Self(0x0100);
    /// ATP/1.1 — reserved for hybrid post-quantum key exchange (X25519 + ML-KEM-768).
    pub const V1_1: Self = Self(0x0101);

    /// Versions this build implements, newest last.
    pub const IMPLEMENTED: &'static [Self] = &[Self::V1_0];

    /// Major component.
    #[must_use]
    pub const fn major(self) -> u8 {
        (self.0 >> 8) as u8
    }

    /// Minor component.
    #[must_use]
    pub const fn minor(self) -> u8 {
        (self.0 & 0xFF) as u8
    }
}

/// Pick the highest version both peers implement.
///
/// Returns `None` when there is no overlap, which the responder turns into a
/// `CookieReply { reason: VERSION_UNSUPPORTED }` carrying its own supported range so the
/// initiator can report something actionable instead of timing out.
#[must_use]
pub fn negotiate(ours: &[ProtoVersion], theirs: &[ProtoVersion]) -> Option<ProtoVersion> {
    let mut best: Option<ProtoVersion> = None;
    for a in ours {
        for b in theirs {
            if a == b && best.is_none_or(|cur| *a > cur) {
                best = Some(*a);
            }
        }
    }
    best
}

/// Feature bits exchanged in the handshake. Both sides send what they support; the effective
/// set is the intersection, so an old peer simply never sees a feature it cannot handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FeatureBits(pub u64);

impl FeatureBits {
    /// Inbound port forwarding (`docs/07-port-forwarding.md`).
    pub const PORT_FORWARD_V1: u64 = 1 << 0;
    /// In-band path-MTU probing.
    pub const MTU_PROBE: u64 = 1 << 1;
    /// Session migration across address changes.
    pub const MIGRATION: u64 = 1 << 2;
    /// IPv6 inside the tunnel.
    pub const IPV6: u64 = 1 << 3;
    /// AES-256-GCM is available in hardware on this peer.
    pub const AES_HARDWARE: u64 = 1 << 4;
    /// Test Open probe interception (`docs/07-port-forwarding.md` §12).
    pub const PROBE_CAPTURE: u64 = 1 << 5;

    /// Everything this build supports.
    #[must_use]
    pub const fn all_implemented() -> Self {
        Self(
            Self::PORT_FORWARD_V1
                | Self::MTU_PROBE
                | Self::MIGRATION
                | Self::IPV6
                | Self::PROBE_CAPTURE,
        )
    }

    /// Whether a feature is present.
    #[must_use]
    pub const fn has(self, bit: u64) -> bool {
        self.0 & bit != 0
    }

    /// The features both peers support.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_version_support() {
        assert!(is_supported_wire_version(WIRE_VERSION));
        assert!(!is_supported_wire_version(0));
        assert!(!is_supported_wire_version(2));
    }

    #[test]
    fn negotiate_picks_the_highest_common_version() {
        let ours = [ProtoVersion::V1_0, ProtoVersion::V1_1];
        let theirs = [ProtoVersion::V1_0, ProtoVersion::V1_1];
        assert_eq!(negotiate(&ours, &theirs), Some(ProtoVersion::V1_1));
    }

    #[test]
    fn negotiate_falls_back_when_the_peer_is_older() {
        let ours = [ProtoVersion::V1_0, ProtoVersion::V1_1];
        let theirs = [ProtoVersion::V1_0];
        assert_eq!(negotiate(&ours, &theirs), Some(ProtoVersion::V1_0));
    }

    #[test]
    fn negotiate_reports_no_overlap() {
        assert_eq!(negotiate(&[ProtoVersion::V1_1], &[ProtoVersion::V1_0]), None);
        assert_eq!(negotiate(&[], &[ProtoVersion::V1_0]), None);
    }

    #[test]
    fn version_components() {
        assert_eq!(ProtoVersion::V1_1.major(), 1);
        assert_eq!(ProtoVersion::V1_1.minor(), 1);
    }

    #[test]
    fn features_intersect_to_the_common_set() {
        let client = FeatureBits(FeatureBits::PORT_FORWARD_V1 | FeatureBits::IPV6);
        let server = FeatureBits(FeatureBits::PORT_FORWARD_V1 | FeatureBits::MIGRATION);
        let effective = client.intersect(server);
        assert!(effective.has(FeatureBits::PORT_FORWARD_V1));
        assert!(!effective.has(FeatureBits::IPV6));
        assert!(!effective.has(FeatureBits::MIGRATION));
    }

    #[test]
    fn aes_hardware_is_not_claimed_unconditionally() {
        // It is set per-peer at runtime after a CPU feature check, never baked in.
        assert!(!FeatureBits::all_implemented().has(FeatureBits::AES_HARDWARE));
    }
}
