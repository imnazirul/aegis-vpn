//! The UI ↔ service contract.
//!
//! **The UI is untrusted.** It may only *ask*; the service decides. Every request that could
//! change the machine's network state is re-authorized inside the service against its own
//! policy, and nothing here grants authority by itself (`docs/03-windows-client.md` §7).
//!
//! Both sides depend on this crate, so the wire format cannot drift between them. Frames are
//! `[u32 length LE][CBOR body]`; length framing is explicit even on a message-mode pipe so the
//! same code works over any byte stream, including the loopback transport used in tests.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The pipe the service listens on.
pub const PIPE_NAME: &str = r"\\.\pipe\Aegis\control";

/// Largest frame accepted in either direction.
///
/// A cap is required on both sides: the length prefix arrives before anything has been
/// validated, so an unbounded value would be an allocation-based denial of service.
pub const MAX_FRAME: usize = 1 << 20;

/// Where the tunnel is in its lifecycle. Mirrors the supervisor state machine in
/// `docs/01-system-architecture.md` §6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnectionStatus {
    /// Idle.
    Disconnected,
    /// Talking to the control plane.
    Authenticating,
    /// Performing the ATP/1 handshake.
    Handshaking {
        /// The node being dialled.
        node: String,
    },
    /// Applying addresses, routes, DNS and MTU.
    ConfiguringNetwork,
    /// Carrying traffic.
    Connected(Box<ConnectedInfo>),
    /// The tunnel dropped and is being re-established. The kill switch stays armed throughout.
    Reconnecting {
        /// Attempt number, starting at 1.
        attempt: u32,
        /// Seconds until the next attempt.
        next_in_secs: u32,
        /// Why the previous attempt ended.
        reason: String,
    },
    /// Stopped with an error the user must see.
    Failed {
        /// Human-readable cause.
        reason: String,
    },
}

/// Details of a live tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedInfo {
    /// Node identifier.
    pub node_id: String,
    /// Human-readable node name.
    pub node_name: String,
    /// The node's public endpoint.
    pub endpoint: String,
    /// The address assigned inside the tunnel.
    pub tunnel_ip: String,
    /// Resolvers installed for the tunnel.
    pub dns: Vec<String>,
    /// Negotiated inner MTU.
    pub mtu: u16,
    /// The AEAD in use, for display.
    pub cipher: String,
    /// Unix seconds when the tunnel came up.
    pub connected_at: u64,
}

/// Throughput and health, emitted once per second while connected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsSnapshot {
    /// Bytes sent through the tunnel since it came up.
    pub tx_bytes: u64,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Packets sent.
    pub tx_packets: u64,
    /// Packets received.
    pub rx_packets: u64,
    /// Instantaneous send rate.
    pub tx_bps: u64,
    /// Instantaneous receive rate.
    pub rx_bps: u64,
    /// Round-trip time to the node in milliseconds, if measured.
    pub rtt_ms: Option<u32>,
    /// Seconds since the tunnel came up.
    pub uptime_secs: u64,
    /// Packets the session refused: forged, replayed or malformed. Non-zero on a healthy
    /// network means someone is injecting.
    pub rejected: u64,
}

/// A selectable node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Stable identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Two-letter country code.
    pub country: String,
    /// City, if known.
    pub city: Option<String>,
    /// `host:port` for the data plane.
    pub endpoint: String,
    /// Reported load, 0–100.
    pub load_pct: u8,
    /// Last measured latency.
    pub latency_ms: Option<u32>,
    /// Whether the node is accepting sessions.
    pub online: bool,
}

/// Severity for [`Event::Notice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Info,
    /// Something the user should know about but that is not fatal.
    Warning,
    /// A failure.
    Error,
}

/// One line of service log, surfaced in the diagnostics view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    /// Unix milliseconds.
    pub at_ms: u64,
    /// Severity.
    pub level: Severity,
    /// Emitting subsystem: `tunnel`, `netcfg`, `killswitch`, …
    pub target: String,
    /// The message. Never contains key material.
    pub message: String,
}

/// Settings the UI may change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Setting {
    /// Connect automatically when the service starts.
    AutoConnect(bool),
    /// Block all non-tunnel traffic while connected or reconnecting.
    KillSwitch(bool),
    /// Permit traffic to the local subnet while connected.
    AllowLan(bool),
    /// Preferred node, or `None` for automatic selection.
    PreferredNode(Option<String>),
}

/// Everything the UI can ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Current status.
    GetStatus,
    /// Current statistics.
    GetStats,
    /// The node list.
    ListNodes,
    /// Bring the tunnel up. `node_id` of `None` means automatic selection.
    Connect {
        /// Which node to use.
        node_id: Option<String>,
    },
    /// Take the tunnel down.
    Disconnect,
    /// Change a setting. The service may refuse if machine policy locks it.
    SetSetting {
        /// The setting and its new value.
        setting: Setting,
    },
    /// Current settings.
    GetSettings,
    /// Recent log lines.
    GetLogs {
        /// Maximum to return, newest last.
        max: u32,
    },
    /// This device's public key, so it can be enrolled with a node.
    GetDeviceKey,
}

/// Everything the service can answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// Accepted, nothing to return.
    Ok,
    /// Current status.
    Status(ConnectionStatus),
    /// Current statistics.
    Stats(StatsSnapshot),
    /// The node list.
    Nodes(Vec<NodeInfo>),
    /// Current settings.
    Settings(Vec<Setting>),
    /// Log lines.
    Logs(Vec<LogRecord>),
    /// A hex-encoded public key.
    DeviceKey(String),
    /// The request was refused or failed.
    ///
    /// `code` is stable and meant to be matched on; `message` is for humans and may change.
    Error {
        /// Stable machine-readable code.
        code: String,
        /// Human-readable detail.
        message: String,
    },
}

/// Unsolicited messages pushed to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// The tunnel changed state.
    StatusChanged(ConnectionStatus),
    /// A one-second statistics tick.
    Stats(StatsSnapshot),
    /// A log line.
    Log(LogRecord),
    /// Something the user should be told.
    Notice {
        /// Severity.
        severity: Severity,
        /// Text.
        text: String,
    },
}

/// A framed message in either direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Message {
    /// UI → service, with a correlation id.
    Request {
        /// Correlation id, echoed in the response.
        id: u64,
        /// The request.
        body: Request,
    },
    /// Service → UI, answering a request.
    Response {
        /// The id of the request being answered.
        id: u64,
        /// The answer.
        body: Response,
    },
    /// Service → UI, unsolicited.
    Event(Event),
}

/// Framing errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum FrameError {
    /// Underlying stream failure, including a clean end of stream.
    Io(io::Error),
    /// The frame was larger than [`MAX_FRAME`].
    TooLarge(usize),
    /// The body was not valid CBOR for a [`Message`].
    Decode(String),
    /// The message could not be encoded.
    Encode(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::TooLarge(n) => write!(f, "frame of {n} bytes exceeds the {MAX_FRAME} limit"),
            Self::Decode(m) => write!(f, "malformed frame: {m}"),
            Self::Encode(m) => write!(f, "could not encode message: {m}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Serialise one message into a length-prefixed frame.
///
/// # Errors
/// [`FrameError::Encode`] or [`FrameError::TooLarge`].
pub fn encode(msg: &Message) -> Result<Vec<u8>, FrameError> {
    let mut body = Vec::with_capacity(256);
    ciborium::into_writer(msg, &mut body).map_err(|e| FrameError::Encode(e.to_string()))?;
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Write one message to a stream.
///
/// # Errors
/// Propagates encoding and I/O failures.
pub fn write_message<W: Write>(w: &mut W, msg: &Message) -> Result<(), FrameError> {
    let frame = encode(msg)?;
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// Read one message from a stream.
///
/// The length prefix is validated *before* any buffer is allocated, so a hostile peer cannot
/// make the reader allocate a gigabyte by lying about the size.
///
/// # Errors
/// [`FrameError::Io`] at end of stream, or a size/decode failure.
pub fn read_message<R: Read>(r: &mut R) -> Result<Message, FrameError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    ciborium::from_reader(body.as_slice()).map_err(|e| FrameError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_messages() -> Vec<Message> {
        vec![
            Message::Request { id: 1, body: Request::GetStatus },
            Message::Request { id: 2, body: Request::Connect { node_id: Some("nl-ams-01".into()) } },
            Message::Request {
                id: 3,
                body: Request::SetSetting { setting: Setting::KillSwitch(true) },
            },
            Message::Response { id: 1, body: Response::Status(ConnectionStatus::Disconnected) },
            Message::Response {
                id: 4,
                body: Response::Status(ConnectionStatus::Connected(Box::new(ConnectedInfo {
                    node_id: "nl-ams-01".into(),
                    node_name: "Amsterdam".into(),
                    endpoint: "198.51.100.7:51820".into(),
                    tunnel_ip: "10.99.4.23".into(),
                    dns: vec!["10.99.0.53".into()],
                    mtu: 1380,
                    cipher: "AES-256-GCM".into(),
                    connected_at: 1_767_225_600,
                }))),
            },
            Message::Response {
                id: 5,
                body: Response::Error { code: "not_connected".into(), message: "no tunnel".into() },
            },
            Message::Event(Event::Stats(StatsSnapshot {
                tx_bytes: 1024,
                rx_bytes: 4096,
                rtt_ms: Some(23),
                ..Default::default()
            })),
            Message::Event(Event::Notice {
                severity: Severity::Warning,
                text: "reconnecting".into(),
            }),
        ]
    }

    #[test]
    fn every_message_roundtrips() {
        for msg in sample_messages() {
            let frame = encode(&msg).unwrap();
            let mut cursor = frame.as_slice();
            assert_eq!(read_message(&mut cursor).unwrap(), msg);
        }
    }

    #[test]
    fn messages_stream_back_to_back() {
        let msgs = sample_messages();
        let mut stream = Vec::new();
        for m in &msgs {
            write_message(&mut stream, m).unwrap();
        }
        let mut cursor = stream.as_slice();
        for expected in &msgs {
            assert_eq!(&read_message(&mut cursor).unwrap(), expected);
        }
        assert!(read_message(&mut cursor).is_err(), "stream is exhausted");
    }

    #[test]
    fn an_oversized_length_prefix_is_rejected_before_allocating() {
        // The prefix arrives before anything is validated, so a lie about it must not become
        // a one-gigabyte allocation.
        let mut framed = Vec::new();
        framed.extend_from_slice(&(MAX_FRAME as u32 + 1).to_le_bytes());
        let mut cursor = framed.as_slice();
        assert!(matches!(read_message(&mut cursor), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn a_truncated_frame_is_an_error_not_a_hang() {
        let frame = encode(&Message::Request { id: 1, body: Request::GetStatus }).unwrap();
        for cut in 0..frame.len() {
            let mut cursor = &frame[..cut];
            assert!(read_message(&mut cursor).is_err(), "truncation at {cut} must fail");
        }
    }

    #[test]
    fn garbage_bodies_are_rejected() {
        let mut framed = Vec::new();
        framed.extend_from_slice(&8u32.to_le_bytes());
        framed.extend_from_slice(&[0xFF; 8]);
        let mut cursor = framed.as_slice();
        assert!(matches!(read_message(&mut cursor), Err(FrameError::Decode(_))));
    }

    #[test]
    fn decoding_arbitrary_bytes_never_panics() {
        let mut seed = 0xDEAD_BEEF_CAFE_1234u64;
        for len in 0..96usize {
            for _ in 0..64 {
                let mut framed = Vec::with_capacity(4 + len);
                framed.extend_from_slice(&(len as u32).to_le_bytes());
                for _ in 0..len {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    framed.push((seed >> 40) as u8);
                }
                let mut cursor = framed.as_slice();
                let _ = read_message(&mut cursor);
            }
        }
    }
}
