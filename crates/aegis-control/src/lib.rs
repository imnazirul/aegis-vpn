//! Messages carried inside `PacketType::Control` on an established tunnel.
//!
//! This is how port forwarding is managed without a second networking system: the same
//! authenticated, encrypted session that carries the user's traffic also carries the control
//! traffic (`docs/07-port-forwarding.md` §21).
//!
//! # Deviation from the design, stated plainly
//!
//! `docs/07-port-forwarding.md` D2 requires authority to flow **control plane → node → client**,
//! never client → node, so that a compromised client cannot cause a port to be opened. That
//! design assumes a control plane with accounts, which does not exist yet (Phase 9).
//!
//! Until it does, a self-hosted node is its own authority and **the device key is the
//! account**: the node accepts forwarding requests from a device it has cryptographically
//! authenticated, and enforces ownership, quotas and the port policy itself. The security
//! properties that survive are the ones that matter most — a device can only ever act on its
//! own forwards, cannot take a port another device holds, and is bounded by the node's policy.
//! What is lost is the ability to revoke a device's forwarding rights centrally.
//!
//! When the control plane lands, [`Request::CreateForward`] and its siblings are removed and
//! the node accepts forwards only from the control plane. [`ForwardSync`] — the node→client
//! direction — is unchanged by that, which is why the client already treats it as the single
//! source of truth rather than assuming its own requests succeeded.
//!
//! # What the node deliberately does not learn
//!
//! Only `(public_port, protocol, ip_layer, enabled)` crosses the wire. The user's `local_host`,
//! `local_port` and notes stay on the client (`docs/07-port-forwarding.md` D1), so a
//! compromised node learns nothing about the user's internal network, and the user can
//! re-point a forward without telling the server anything.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;

use serde::{Deserialize, Serialize};

/// Largest control message accepted, so the control channel cannot be used to starve the
/// data path or force a large allocation.
pub const MAX_CONTROL_LEN: usize = 16 * 1024;

/// A forwarding rule's identifier. Assigned by the node, opaque to the client.
pub type ForwardId = u64;

/// Which transport protocols a forward covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Protocol {
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
    /// Both, on the same port number.
    TcpUdp,
}

/// One entry in the allocation table. A [`Protocol::TcpUdp`] forward holds two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    /// The allocation entries this rule needs.
    ///
    /// This is what lets TCP and UDP share a port number while still guaranteeing that two
    /// devices can never hold the same `(protocol, port)` pair.
    #[must_use]
    pub fn wire_protocols(self) -> &'static [WireProtocol] {
        match self {
            Self::Tcp => &[WireProtocol::Tcp],
            Self::Udp => &[WireProtocol::Udp],
            Self::TcpUdp => &[WireProtocol::Tcp, WireProtocol::Udp],
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "TCP only",
            Self::Udp => "UDP only",
            Self::TcpUdp => "TCP + UDP",
        })
    }
}

/// Which address families a forward covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum IpLayer {
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// Both.
    Both,
}

impl fmt::Display for IpLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V4 => "IPv4 only",
            Self::V6 => "IPv6 only",
            Self::Both => "IPv4 + IPv6",
        })
    }
}

/// A forward as the node sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveForward {
    /// Node-assigned identifier.
    pub id: ForwardId,
    /// The public port reserved for this device.
    pub public_port: u16,
    /// Protocols covered.
    pub protocol: Protocol,
    /// Address families covered.
    pub ip_layer: IpLayer,
    /// Whether the owner has it switched on.
    pub enabled: bool,
    /// The public address the port is published on, for display.
    pub public_ip: Option<String>,
    /// Whether the node is currently able to carry traffic for it.
    ///
    /// `false` while the datapath for forwarded traffic is not in place, so the client can say
    /// so rather than claiming a port is open when nothing would arrive.
    pub traffic_ready: bool,
}

/// Why a forwarding request was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "error", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ForwardError {
    /// Another device holds that port, or it is in post-release quarantine.
    PortUnavailable {
        /// The port asked for.
        port: u16,
    },
    /// The administrator has blocked that port.
    PortBlocked {
        /// The port asked for.
        port: u16,
    },
    /// The port is outside the configured range.
    OutOfRange {
        /// The port asked for.
        port: u16,
    },
    /// This device already holds as many forwards as policy allows.
    LimitReached {
        /// The limit.
        max: u32,
    },
    /// No port is free in the automatic-allocation range.
    PoolExhausted,
    /// Policy disallows that protocol.
    ProtocolNotAllowed {
        /// The protocol asked for.
        protocol: Protocol,
    },
    /// Policy disallows IPv6 forwarding, or the node has no routed IPv6.
    IpLayerNotAvailable {
        /// The layer asked for.
        ip_layer: IpLayer,
    },
    /// No forward with that id belongs to this device.
    ///
    /// Deliberately indistinguishable from "does not exist": a device must not be able to
    /// probe for other devices' forward ids.
    NotFound,
}

impl fmt::Display for ForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortUnavailable { port } => write!(f, "port {port} is already taken"),
            Self::PortBlocked { port } => write!(f, "port {port} is blocked by the server"),
            Self::OutOfRange { port } => write!(f, "port {port} is outside the allowed range"),
            Self::LimitReached { max } => write!(f, "you already have {max} forwarded ports"),
            Self::PoolExhausted => f.write_str("the server has no free ports left"),
            Self::ProtocolNotAllowed { protocol } => {
                write!(f, "{protocol} is not allowed on this server")
            }
            Self::IpLayerNotAvailable { ip_layer } => {
                write!(f, "{ip_layer} is not available on this server")
            }
            Self::NotFound => f.write_str("no such forwarded port"),
        }
    }
}

impl std::error::Error for ForwardError {}

/// Client → node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Request {
    /// Reserve a public port. `public_port` of `None` asks the node to choose.
    CreateForward {
        /// Correlates the reply.
        request_id: u32,
        /// A specific port, or `None` for automatic allocation.
        public_port: Option<u16>,
        /// Protocols to cover.
        protocol: Protocol,
        /// Address families to cover.
        ip_layer: IpLayer,
    },
    /// Release a port this device holds.
    DeleteForward {
        /// Correlates the reply.
        request_id: u32,
        /// The forward to release.
        id: ForwardId,
    },
    /// Switch a forward on or off without releasing its port.
    SetForwardEnabled {
        /// Correlates the reply.
        request_id: u32,
        /// The forward to change.
        id: ForwardId,
        /// The new state.
        enabled: bool,
    },
    /// Ask for a fresh [`Response::ForwardSync`].
    ListForwards {
        /// Correlates the reply.
        request_id: u32,
    },
}

/// Node → client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Response {
    /// The device's complete set of forwards.
    ///
    /// Always the full set, never a delta: the client replaces its view wholesale, so a lost
    /// or reordered control message cannot leave the two ends disagreeing.
    ForwardSync {
        /// Increases on every change; lets a client ignore a stale message.
        generation: u64,
        /// Every forward this device holds.
        forwards: Vec<ActiveForward>,
    },
    /// The answer to a request, carrying the resulting state with it.
    ///
    /// Bundling the outcome and the full forward set into one message removes the window in
    /// which a client has been told "done" but does not yet know what "done" produced — and
    /// removes the need for it to guess, which is how two ends drift apart.
    Ack {
        /// The `request_id` being answered.
        request_id: u32,
        /// `None` on success.
        error: Option<ForwardError>,
        /// The generation after the change.
        generation: u64,
        /// Every forward this device holds, after the change.
        forwards: Vec<ActiveForward>,
    },
    /// Something the user should be told.
    Notice {
        /// Free text.
        text: String,
    },
}

/// Either direction of the control channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", content = "m", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ControlMessage {
    /// Client → node.
    Request(Request),
    /// Node → client.
    Response(Response),
}

/// Encoding and decoding failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum CodecError {
    /// The message was larger than [`MAX_CONTROL_LEN`].
    TooLarge(usize),
    /// The bytes were not a valid control message.
    Decode(String),
    /// The message could not be encoded.
    Encode(String),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "control message of {n} bytes is too large"),
            Self::Decode(m) => write!(f, "malformed control message: {m}"),
            Self::Encode(m) => write!(f, "could not encode control message: {m}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Serialise a control message.
///
/// # Errors
/// [`CodecError::Encode`] or [`CodecError::TooLarge`].
pub fn encode(message: &ControlMessage) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(128);
    ciborium::into_writer(message, &mut out).map_err(|e| CodecError::Encode(e.to_string()))?;
    if out.len() > MAX_CONTROL_LEN {
        return Err(CodecError::TooLarge(out.len()));
    }
    Ok(out)
}

/// Parse a control message.
///
/// The bytes have already been authenticated by the tunnel, but an authenticated peer is still
/// not a trusted one: the size cap and the strict decode both stand.
///
/// # Errors
/// [`CodecError::TooLarge`] or [`CodecError::Decode`].
pub fn decode(bytes: &[u8]) -> Result<ControlMessage, CodecError> {
    if bytes.len() > MAX_CONTROL_LEN {
        return Err(CodecError::TooLarge(bytes.len()));
    }
    ciborium::from_reader(bytes).map_err(|e| CodecError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_variant() -> Vec<ControlMessage> {
        let forward = ActiveForward {
            id: 7,
            public_port: 20595,
            protocol: Protocol::TcpUdp,
            ip_layer: IpLayer::Both,
            enabled: true,
            public_ip: Some("198.51.100.7".into()),
            traffic_ready: false,
        };

        let mut out = vec![
            ControlMessage::Request(Request::CreateForward {
                request_id: 1,
                public_port: Some(20595),
                protocol: Protocol::Udp,
                ip_layer: IpLayer::V4,
            }),
            ControlMessage::Request(Request::CreateForward {
                request_id: 2,
                public_port: None,
                protocol: Protocol::TcpUdp,
                ip_layer: IpLayer::Both,
            }),
            ControlMessage::Request(Request::DeleteForward { request_id: 3, id: 7 }),
            ControlMessage::Request(Request::SetForwardEnabled {
                request_id: 4,
                id: 7,
                enabled: false,
            }),
            ControlMessage::Request(Request::ListForwards { request_id: 5 }),
            ControlMessage::Response(Response::Ack {
                request_id: 1,
                error: None,
                generation: 4,
                forwards: vec![],
            }),
            ControlMessage::Response(Response::ForwardSync {
                generation: 3,
                forwards: vec![forward],
            }),
            ControlMessage::Response(Response::ForwardSync { generation: 0, forwards: vec![] }),
            ControlMessage::Response(Response::Notice { text: "hello".into() }),
        ];

        for error in [
            ForwardError::PortUnavailable { port: 22 },
            ForwardError::PortBlocked { port: 25 },
            ForwardError::OutOfRange { port: 80 },
            ForwardError::LimitReached { max: 20 },
            ForwardError::PoolExhausted,
            ForwardError::ProtocolNotAllowed { protocol: Protocol::Udp },
            ForwardError::IpLayerNotAvailable { ip_layer: IpLayer::V6 },
            ForwardError::NotFound,
        ] {
            out.push(ControlMessage::Response(Response::Ack {
                request_id: 9,
                error: Some(error),
                generation: 1,
                forwards: vec![],
            }));
        }
        out
    }

    #[test]
    fn every_variant_round_trips() {
        // The same exhaustive check the IPC crate has, and for the same reason: serde tagging
        // that cannot encode a particular variant fails at runtime, on whichever screen the
        // user opens first, not at compile time.
        for message in every_variant() {
            let bytes = encode(&message).unwrap_or_else(|e| panic!("encode {message:?}: {e}"));
            let back = decode(&bytes).unwrap_or_else(|e| panic!("decode {message:?}: {e}"));
            assert_eq!(back, message);
        }
    }

    #[test]
    fn tcp_udp_needs_two_allocations() {
        assert_eq!(Protocol::Tcp.wire_protocols(), &[WireProtocol::Tcp]);
        assert_eq!(Protocol::Udp.wire_protocols(), &[WireProtocol::Udp]);
        assert_eq!(
            Protocol::TcpUdp.wire_protocols(),
            &[WireProtocol::Tcp, WireProtocol::Udp]
        );
    }

    #[test]
    fn oversized_messages_are_refused_in_both_directions() {
        let huge = ControlMessage::Response(Response::Notice { text: "x".repeat(MAX_CONTROL_LEN) });
        assert!(matches!(encode(&huge), Err(CodecError::TooLarge(_))));
        assert!(matches!(decode(&vec![0u8; MAX_CONTROL_LEN + 1]), Err(CodecError::TooLarge(_))));
    }

    #[test]
    fn garbage_is_rejected_and_never_panics() {
        let mut seed = 0x5DEE_CE66_D1CE_1234u64;
        for len in 0..128usize {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                buf.push((seed >> 32) as u8);
            }
            let _ = decode(&buf);
        }
    }

    #[test]
    fn errors_render_for_humans() {
        assert_eq!(
            ForwardError::PortUnavailable { port: 20595 }.to_string(),
            "port 20595 is already taken"
        );
        assert_eq!(
            ForwardError::ProtocolNotAllowed { protocol: Protocol::Udp }.to_string(),
            "UDP only is not allowed on this server"
        );
    }
}
