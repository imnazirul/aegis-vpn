//! Minimal inner-IP-packet inspection.
//!
//! Both ends need this and both ends must agree, so it lives in the shared crate:
//!
//! * the **node** enforces that an inner packet's source equals the address it assigned to
//!   that session — the anti-spoofing check in `docs/05-tunnel-protocol.md` §5,
//! * the **client** enforces that an inner packet's destination is one of its own assigned
//!   addresses, so a compromised node cannot inject packets that appear to originate from
//!   arbitrary local sources,
//! * both size packets against the tunnel MTU.
//!
//! This is *not* a TCP/IP stack. It reads the few header fields the datapath needs and
//! nothing else.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP protocol numbers we name explicitly.
pub mod proto {
    /// ICMP for IPv4.
    pub const ICMP: u8 = 1;
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
    /// ICMPv6.
    pub const ICMPV6: u8 = 58;
}

/// The fields of an inner packet the datapath actually uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InnerPacket {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Upper-layer protocol (or the first next-header for IPv6).
    pub protocol: u8,
    /// Offset of the payload after the fixed header.
    pub payload_offset: usize,
    /// Total length declared by the header.
    pub total_len: usize,
}

impl InnerPacket {
    /// Parse just enough of an IPv4 or IPv6 packet to route and validate it.
    ///
    /// Returns `None` for anything malformed, truncated, or not IP. Callers drop such packets;
    /// there is no recovery and no error to report to the peer.
    #[must_use]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        match buf.first()? >> 4 {
            4 => Self::parse_v4(buf),
            6 => Self::parse_v6(buf),
            _ => None,
        }
    }

    fn parse_v4(buf: &[u8]) -> Option<Self> {
        if buf.len() < 20 {
            return None;
        }
        let ihl = usize::from(buf[0] & 0x0F) * 4;
        if ihl < 20 || buf.len() < ihl {
            return None;
        }
        let total_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        // A declared length longer than the buffer means truncation; shorter is legal
        // (padding), but we never trust it beyond what we actually hold.
        if total_len < ihl || total_len > buf.len() {
            return None;
        }
        Some(Self {
            src: IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15])),
            dst: IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19])),
            protocol: buf[9],
            payload_offset: ihl,
            total_len,
        })
    }

    fn parse_v6(buf: &[u8]) -> Option<Self> {
        if buf.len() < 40 {
            return None;
        }
        let payload_len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
        let total_len = 40 + payload_len;
        if total_len > buf.len() {
            return None;
        }
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&buf[8..24]);
        dst.copy_from_slice(&buf[24..40]);
        Some(Self {
            src: IpAddr::V6(Ipv6Addr::from(src)),
            dst: IpAddr::V6(Ipv6Addr::from(dst)),
            protocol: buf[6], // next header; extension headers are not walked here
            payload_offset: 40,
            total_len,
        })
    }

    /// Whether this packet may be sent by a session assigned `assigned`.
    ///
    /// The node calls this on every inner packet. Failing it is a spoofing attempt, not a
    /// mistake, and is logged as such.
    #[must_use]
    pub fn source_is(&self, assigned: IpAddr) -> bool {
        self.src == assigned
    }
}

/// One's-complement checksum over `data`, as used by IPv4, ICMP, TCP and UDP.
#[must_use]
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Turn an IPv4 ICMP echo *request* into an echo *reply*, in place.
///
/// Used by the P1 prototype to prove the full loop — Windows emits a ping to the virtual
/// adapter, our user-mode code receives it, and Windows accepts what we inject back. It is
/// also genuinely useful later: the node answers pings to the tunnel gateway address itself.
///
/// Returns `false` if the packet is not an IPv4 ICMP echo request.
pub fn make_icmp_echo_reply(pkt: &mut [u8]) -> bool {
    let Some(parsed) = InnerPacket::parse(pkt) else { return false };
    if parsed.protocol != proto::ICMP || !parsed.src.is_ipv4() {
        return false;
    }
    let icmp = parsed.payload_offset;
    if pkt.len() < icmp + 8 || pkt[icmp] != 8 {
        return false; // not an echo request
    }

    // Swap addresses.
    let mut src = [0u8; 4];
    src.copy_from_slice(&pkt[12..16]);
    pkt.copy_within(16..20, 12);
    pkt[16..20].copy_from_slice(&src);

    // Echo request (8) → echo reply (0), then recompute both checksums.
    pkt[icmp] = 0;
    pkt[icmp + 2] = 0;
    pkt[icmp + 3] = 0;
    let end = parsed.total_len.min(pkt.len());
    let ck = checksum(&pkt[icmp..end]);
    pkt[icmp + 2..icmp + 4].copy_from_slice(&ck.to_be_bytes());

    pkt[10] = 0;
    pkt[11] = 0;
    let ihl = parsed.payload_offset;
    let ck = checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ck.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal IPv4 ICMP echo request: 10.99.4.23 → 10.99.0.1, id 1, seq 1.
    fn echo_request() -> Vec<u8> {
        let mut p = vec![
            0x45, 0x00, 0x00, 0x1C, // v4, ihl 5, total len 28
            0x00, 0x01, 0x00, 0x00, // id, flags/frag
            0x40, proto::ICMP, 0x00, 0x00, // ttl, proto, checksum (filled below)
            10, 99, 4, 23, // src
            10, 99, 0, 1, // dst
            0x08, 0x00, 0x00, 0x00, // ICMP echo request, checksum
            0x00, 0x01, 0x00, 0x01, // id, seq
        ];
        let ck = checksum(&p[..20]);
        p[10..12].copy_from_slice(&ck.to_be_bytes());
        let ck = checksum(&p[20..]);
        p[22..24].copy_from_slice(&ck.to_be_bytes());
        p
    }

    #[test]
    fn parses_ipv4() {
        let p = InnerPacket::parse(&echo_request()).expect("valid v4");
        assert_eq!(p.src, "10.99.4.23".parse::<IpAddr>().unwrap());
        assert_eq!(p.dst, "10.99.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.protocol, proto::ICMP);
        assert_eq!(p.payload_offset, 20);
        assert_eq!(p.total_len, 28);
    }

    #[test]
    fn parses_ipv6() {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = proto::UDP;
        p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        p[24..40].copy_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        let parsed = InnerPacket::parse(&p).expect("valid v6");
        assert_eq!(parsed.src, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(parsed.protocol, proto::UDP);
        assert_eq!(parsed.total_len, 48);
    }

    #[test]
    fn rejects_truncated_and_malformed() {
        assert!(InnerPacket::parse(&[]).is_none());
        assert!(InnerPacket::parse(&[0x45]).is_none());
        assert!(InnerPacket::parse(&[0x00; 40]).is_none(), "version 0 is not IP");
        // Header claims more bytes than we hold.
        let mut p = echo_request();
        p[3] = 0xFF;
        assert!(InnerPacket::parse(&p).is_none());
        // IHL smaller than the minimum header.
        let mut p = echo_request();
        p[0] = 0x44;
        assert!(InnerPacket::parse(&p).is_none());
    }

    #[test]
    fn anti_spoof_check() {
        let p = InnerPacket::parse(&echo_request()).unwrap();
        assert!(p.source_is("10.99.4.23".parse().unwrap()));
        assert!(!p.source_is("10.99.4.24".parse().unwrap()), "spoofed source must be refused");
    }

    #[test]
    fn checksum_of_a_valid_header_is_zero() {
        // Verifying a checksum means summing the whole header including the field itself.
        let p = echo_request();
        assert_eq!(checksum(&p[..20]), 0);
        assert_eq!(checksum(&p[20..]), 0);
    }

    #[test]
    fn echo_request_becomes_a_valid_echo_reply() {
        let mut p = echo_request();
        assert!(make_icmp_echo_reply(&mut p));

        let parsed = InnerPacket::parse(&p).unwrap();
        assert_eq!(parsed.src, "10.99.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.dst, "10.99.4.23".parse::<IpAddr>().unwrap());
        assert_eq!(p[20], 0, "type must be echo reply");
        assert_eq!(checksum(&p[..20]), 0, "IPv4 checksum must verify");
        assert_eq!(checksum(&p[20..]), 0, "ICMP checksum must verify");
        // Identifier and sequence are preserved, or ping will not match the reply.
        assert_eq!(&p[24..28], &[0x00, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn non_echo_packets_are_left_alone() {
        let mut p = echo_request();
        p[20] = 3; // destination unreachable, not an echo request
        assert!(!make_icmp_echo_reply(&mut p));
        let mut udp = echo_request();
        udp[9] = proto::UDP;
        assert!(!make_icmp_echo_reply(&mut udp));
    }
}
