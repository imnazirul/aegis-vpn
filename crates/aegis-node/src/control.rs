//! Talking to the control plane.
//!
//! The node authenticates a device key cryptographically. What it cannot know on its own is
//! *whose* key it is, whether that account is blocked, and whether it has any bandwidth left.
//! This module asks.
//!
//! # Why none of it is on the packet path
//!
//! An HTTP request takes tens of milliseconds. The datagram loop holds a lock on the whole node
//! while it works, so a request made from inside it would stall every other session for as long
//! as it took — and would hand anyone who can slow down the control plane a way to stall the
//! entire node. So nothing here is ever called from the datapath. [`Authority::verdict`] reads a
//! cache and returns immediately; a background thread is what actually talks.
//!
//! # What happens when the control plane is unreachable
//!
//! Deliberately asymmetric, because the two cases are not alike:
//!
//! * **A new handshake fails closed.** We do not know who this is, and guessing "probably fine"
//!   is how an unauthorized device gets a tunnel.
//! * **An established session fails open**, for a grace period. Someone already connected has
//!   already been authorized; dropping every session on the platform because a web host had a
//!   bad minute would be a far worse outage than briefly carrying traffic for an account that
//!   may since have been blocked.
//!
//! The grace period is what bounds that "may since have been blocked" — after it, even live
//! sessions stop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::pool::DeviceId;

/// How long a positive answer is trusted before it is refreshed.
///
/// Matches the control plane's own `RECHECK_SECONDS`. It is the worst case between an admin
/// blocking somebody and that person's tunnel going down.
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// How long an established session keeps working while the control plane is unreachable.
///
/// Five minutes is long enough to ride out a deploy or a transient network fault, and short
/// enough that a blocked account cannot keep a tunnel for an afternoon.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(300);

/// One device's usage since the last report.
#[derive(Debug, Clone, Serialize)]
pub struct UsageReport {
    /// Hex-encoded device public key.
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// Bytes from the client, since the previous report — not a running total.
    #[serde(rename = "bytesUp")]
    pub bytes_up: u64,
    /// Bytes to the client, since the previous report.
    #[serde(rename = "bytesDown")]
    pub bytes_down: u64,
}

/// What the control plane says about one device.
#[derive(Debug, Clone, Deserialize)]
pub struct Decision {
    /// Whether the device may carry traffic.
    pub allowed: bool,
    /// Machine-readable refusal reason, absent when allowed.
    #[serde(default)]
    pub reason: Option<String>,
    /// Something to show the person holding the device.
    #[serde(default)]
    pub message: Option<String>,
    /// The account, when known. Present on some refusals too.
    #[serde(default, rename = "userId")]
    pub user_id: Option<String>,
}

impl Decision {
    /// A refusal produced locally rather than by the control plane.
    fn refused(reason: &str, message: &str) -> Self {
        Self {
            allowed: false,
            reason: Some(reason.to_owned()),
            message: Some(message.to_owned()),
            user_id: None,
        }
    }
}

/// A verdict carried back with a usage report.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyedDecision {
    /// Which device it concerns.
    #[serde(rename = "publicKey")]
    pub public_key: String,
    /// The decision itself.
    #[serde(flatten)]
    pub decision: Decision,
}

/// Whether a session is starting or ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// A tunnel came up.
    Start,
    /// A tunnel went away.
    End,
}

impl SessionEvent {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::End => "end",
        }
    }
}

/// How the node reaches the control plane.
///
/// A trait so the caching, expiry and fail-open rules — which are the parts that decide whether
/// somebody's tunnel lives — can be tested without a web server, a database or a network.
pub trait ControlTransport: Send + Sync + fmt::Debug {
    /// Ask about one device.
    ///
    /// # Errors
    /// Transport failures only. A device that may *not* connect is an `Ok` with
    /// `allowed: false` — the request succeeded, the answer was no.
    fn authorize(&self, public_key: &str) -> io::Result<Decision>;

    /// Report usage and collect a fresh verdict for each device.
    ///
    /// # Errors
    /// Transport failures.
    fn report(&self, reports: &[UsageReport]) -> io::Result<Vec<KeyedDecision>>;

    /// Tell the control plane a session started or ended.
    ///
    /// # Errors
    /// Transport failures.
    fn session(
        &self,
        public_key: &str,
        event: SessionEvent,
        assigned: Option<Ipv4Addr>,
    ) -> io::Result<()>;
}

/// The real transport: JSON over HTTPS.
pub struct HttpTransport {
    base: String,
    token: String,
    agent: ureq::Agent,
}

impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport").field("base", &self.base).finish_non_exhaustive()
    }
}

impl HttpTransport {
    /// A transport for `base` (e.g. `https://admin.example.com`) using `token`.
    #[must_use]
    pub fn new(base: &str, token: &str) -> Self {
        let agent = ureq::Agent::config_builder()
            // Bounded so a control plane that accepts a connection and then stalls cannot hold
            // the reporting thread forever.
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        Self { base: base.trim_end_matches('/').to_owned(), token: token.to_owned(), agent }
    }

    fn post<B: Serialize, R: for<'de> Deserialize<'de>>(&self, path: &str, body: &B) -> io::Result<R> {
        let url = format!("{}{path}", self.base);
        self.agent
            .post(&url)
            .header("authorization", &format!("Bearer {}", self.token))
            .send_json(body)
            .map_err(|e| io::Error::other(format!("{path}: {e}")))?
            .body_mut()
            .read_json::<R>()
            .map_err(|e| io::Error::other(format!("{path}: malformed answer: {e}")))
    }
}

#[derive(Serialize)]
struct AuthorizeBody<'a> {
    #[serde(rename = "publicKey")]
    public_key: &'a str,
}

#[derive(Serialize)]
struct UsageBody<'a> {
    reports: &'a [UsageReport],
}

#[derive(Deserialize)]
struct UsageAnswer {
    #[serde(default)]
    verdicts: Vec<KeyedDecision>,
}

#[derive(Serialize)]
struct SessionBody<'a> {
    #[serde(rename = "publicKey")]
    public_key: &'a str,
    event: &'a str,
    #[serde(rename = "assignedIp", skip_serializing_if = "Option::is_none")]
    assigned_ip: Option<String>,
}

#[derive(Deserialize)]
struct Ignored {}

impl ControlTransport for HttpTransport {
    fn authorize(&self, public_key: &str) -> io::Result<Decision> {
        self.post("/api/node/authorize", &AuthorizeBody { public_key })
    }

    fn report(&self, reports: &[UsageReport]) -> io::Result<Vec<KeyedDecision>> {
        let answer: UsageAnswer = self.post("/api/node/usage", &UsageBody { reports })?;
        Ok(answer.verdicts)
    }

    fn session(
        &self,
        public_key: &str,
        event: SessionEvent,
        assigned: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let _: Ignored = self.post(
            "/api/node/session",
            &SessionBody {
                public_key,
                event: event.as_str(),
                assigned_ip: assigned.map(|ip| ip.to_string()),
            },
        )?;
        Ok(())
    }
}

/// What the datapath is allowed to do with a device, right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Carry its traffic.
    Allow,
    /// Refuse it, and say why.
    Deny {
        /// Machine-readable reason.
        reason: String,
        /// Text for the person holding the device.
        message: String,
    },
    /// Nothing is known yet. A lookup has been started.
    ///
    /// A handshake seeing this must be dropped — failing closed — and the client's retry will
    /// find a warm cache a moment later.
    Unknown,
}

#[derive(Debug, Clone)]
struct Cached {
    decision: Decision,
    at: Instant,
}

/// The node's cache of who may connect.
pub struct Authority {
    transport: Arc<dyn ControlTransport>,
    cache: Mutex<HashMap<DeviceId, Cached>>,
    /// Lookups already in flight, so a burst of handshakes from one device makes one request.
    inflight: Mutex<HashSet<DeviceId>>,
    /// Devices the datapath asked about and could not answer. Drained by the refresher thread.
    wanted: Mutex<VecDeque<DeviceId>>,
    ttl: Duration,
    grace: Duration,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority").field("ttl", &self.ttl).finish_non_exhaustive()
    }
}

/// Hex-encode a device key, which is how the control plane names it.
#[must_use]
pub fn device_hex(device: &DeviceId) -> String {
    device.iter().map(|b| format!("{b:02x}")).collect()
}

impl Authority {
    /// An authority over `transport`.
    #[must_use]
    pub fn new(transport: Arc<dyn ControlTransport>, ttl: Duration, grace: Duration) -> Self {
        Self {
            transport,
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashSet::new()),
            wanted: Mutex::new(VecDeque::new()),
            ttl,
            grace,
        }
    }

    /// What we know about `device` right now. Never blocks, never makes a request.
    ///
    /// `established` distinguishes the two failure modes: a session already running is given the
    /// benefit of a stale answer until the grace period runs out, a fresh handshake is not.
    #[must_use]
    pub fn verdict(&self, device: &DeviceId, established: bool) -> Verdict {
        let cache = self.cache.lock().expect("authority cache");
        let Some(entry) = cache.get(device) else { return Verdict::Unknown };

        let age = entry.at.elapsed();
        let usable = if established { self.grace } else { self.ttl };
        if age > usable {
            return if established {
                // Past the grace period, a stale answer is no answer.
                Verdict::Deny {
                    reason: "control_plane_unreachable".to_owned(),
                    message: "Could not confirm this account with the control plane.".to_owned(),
                }
            } else {
                Verdict::Unknown
            };
        }

        to_verdict(&entry.decision)
    }

    /// Note that the datapath wanted an answer it did not have.
    ///
    /// Called from the packet path, so it does no I/O — it leaves a note for the refresher
    /// thread. The queue is capped because it is fed by unauthenticated handshakes: without a
    /// bound, anyone could make the node allocate by sending handshakes from random keys.
    pub fn request(&self, device: DeviceId) {
        const MAX_QUEUED: usize = 512;
        let mut wanted = self.wanted.lock().expect("authority queue");
        if wanted.len() >= MAX_QUEUED || wanted.contains(&device) {
            return;
        }
        wanted.push_back(device);
    }

    /// Take everything the datapath has asked about since last time.
    #[must_use]
    pub fn take_wanted(&self) -> Vec<DeviceId> {
        self.wanted.lock().expect("authority queue").drain(..).collect()
    }

    /// Whether the cached answer is old enough to be worth refreshing.
    #[must_use]
    pub fn is_stale(&self, device: &DeviceId) -> bool {
        self.cache
            .lock()
            .expect("authority cache")
            .get(device)
            .is_none_or(|e| e.at.elapsed() > self.ttl)
    }

    /// Look `device` up, blocking. For a background thread only.
    ///
    /// Returns the verdict it settled on. A transport failure leaves any existing entry alone,
    /// so a brief outage does not throw away answers we already have.
    pub fn refresh(&self, device: &DeviceId) -> Verdict {
        // One request per device at a time. Without this, a client retrying its handshake every
        // second would have us open a connection every second.
        {
            let mut inflight = self.inflight.lock().expect("authority inflight");
            if !inflight.insert(*device) {
                return self.verdict(device, false);
            }
        }

        let result = self.transport.authorize(&device_hex(device));

        self.inflight.lock().expect("authority inflight").remove(device);

        match result {
            Ok(decision) => {
                self.store(*device, decision.clone());
                to_verdict(&decision)
            }
            Err(_) => self.verdict(device, false),
        }
    }

    /// Record an answer that arrived some other way — with a usage report, say.
    pub fn store(&self, device: DeviceId, decision: Decision) {
        self.cache
            .lock()
            .expect("authority cache")
            .insert(device, Cached { decision, at: Instant::now() });
    }

    /// Forget a device, so the next question asks afresh.
    pub fn forget(&self, device: &DeviceId) {
        self.cache.lock().expect("authority cache").remove(device);
    }

    /// The transport, for the reporting loop.
    #[must_use]
    pub fn transport(&self) -> &Arc<dyn ControlTransport> {
        &self.transport
    }

    /// How many devices are cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cache.lock().expect("authority cache").len()
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn to_verdict(decision: &Decision) -> Verdict {
    if decision.allowed {
        Verdict::Allow
    } else {
        Verdict::Deny {
            reason: decision.reason.clone().unwrap_or_else(|| "refused".to_owned()),
            message: decision
                .message
                .clone()
                .unwrap_or_else(|| "This device may not connect.".to_owned()),
        }
    }
}

/// A transport that answers from a script, for tests.
#[derive(Debug, Default)]
pub struct FakeTransport {
    /// What `authorize` returns, by hex key.
    pub answers: Mutex<HashMap<String, Decision>>,
    /// Set to make every call fail, standing in for an unreachable control plane.
    pub offline: Mutex<bool>,
    /// Every authorize call made, so a test can assert requests were not repeated.
    pub calls: Mutex<Vec<String>>,
    /// Usage reports received.
    pub reports: Mutex<Vec<UsageReport>>,
    /// Session events received.
    pub sessions: Mutex<Vec<(String, SessionEvent)>>,
}

impl FakeTransport {
    /// Answer `allowed` for this key from now on.
    pub fn set(&self, key: &str, allowed: bool, reason: &str) {
        self.answers.lock().expect("fake").insert(
            key.to_owned(),
            if allowed {
                Decision { allowed: true, reason: None, message: None, user_id: None }
            } else {
                Decision::refused(reason, "no")
            },
        );
    }

    /// Make every call fail, or stop.
    pub fn set_offline(&self, offline: bool) {
        *self.offline.lock().expect("fake") = offline;
    }
}

impl ControlTransport for FakeTransport {
    fn authorize(&self, public_key: &str) -> io::Result<Decision> {
        self.calls.lock().expect("fake").push(public_key.to_owned());
        if *self.offline.lock().expect("fake") {
            return Err(io::Error::other("offline"));
        }
        Ok(self
            .answers
            .lock()
            .expect("fake")
            .get(public_key)
            .cloned()
            .unwrap_or_else(|| Decision::refused("unknown_device", "no such device")))
    }

    fn report(&self, reports: &[UsageReport]) -> io::Result<Vec<KeyedDecision>> {
        if *self.offline.lock().expect("fake") {
            return Err(io::Error::other("offline"));
        }
        self.reports.lock().expect("fake").extend_from_slice(reports);
        let answers = self.answers.lock().expect("fake");
        Ok(reports
            .iter()
            .map(|r| KeyedDecision {
                public_key: r.public_key.clone(),
                decision: answers
                    .get(&r.public_key)
                    .cloned()
                    .unwrap_or_else(|| Decision::refused("unknown_device", "no such device")),
            })
            .collect())
    }

    fn session(
        &self,
        public_key: &str,
        event: SessionEvent,
        _assigned: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        if *self.offline.lock().expect("fake") {
            return Err(io::Error::other("offline"));
        }
        self.sessions.lock().expect("fake").push((public_key.to_owned(), event));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(n: u8) -> DeviceId {
        [n; 32]
    }

    fn authority(ttl: Duration, grace: Duration) -> (Arc<FakeTransport>, Authority) {
        let fake = Arc::new(FakeTransport::default());
        let authority = Authority::new(Arc::clone(&fake) as Arc<dyn ControlTransport>, ttl, grace);
        (fake, authority)
    }

    #[test]
    fn an_unknown_device_is_unknown_rather_than_allowed() {
        // The whole point of failing closed: nothing in the cache must never read as "fine".
        let (_fake, authority) = authority(DEFAULT_TTL, DEFAULT_GRACE);
        assert_eq!(authority.verdict(&device(1), false), Verdict::Unknown);
        assert_eq!(authority.verdict(&device(1), true), Verdict::Unknown);
    }

    #[test]
    fn a_refresh_caches_the_answer_and_the_next_question_needs_no_request() {
        let (fake, authority) = authority(DEFAULT_TTL, DEFAULT_GRACE);
        fake.set(&device_hex(&device(1)), true, "");

        assert_eq!(authority.refresh(&device(1)), Verdict::Allow);
        assert_eq!(authority.verdict(&device(1), false), Verdict::Allow);
        assert_eq!(authority.verdict(&device(1), false), Verdict::Allow);
        assert_eq!(fake.calls.lock().unwrap().len(), 1, "the cache is what keeps this off the packet path");
    }

    #[test]
    fn a_refusal_is_cached_too() {
        // Otherwise a blocked account would have us ask again on every retry, which is exactly
        // the traffic a blocked account is most likely to generate.
        let (fake, authority) = authority(DEFAULT_TTL, DEFAULT_GRACE);
        fake.set(&device_hex(&device(2)), false, "blocked");

        let verdict = authority.refresh(&device(2));
        assert!(matches!(&verdict, Verdict::Deny { reason, .. } if reason == "blocked"));
        assert_eq!(authority.verdict(&device(2), false), verdict);
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_new_handshake_fails_closed_once_the_answer_expires() {
        // A stale answer is worth nothing for a device that is not already connected: we do not
        // know who this is, and "probably fine" is how an unauthorized device gets a tunnel.
        let (fake, authority) = authority(Duration::from_millis(1), DEFAULT_GRACE);
        fake.set(&device_hex(&device(3)), true, "");
        authority.refresh(&device(3));

        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(authority.verdict(&device(3), false), Verdict::Unknown);
    }

    #[test]
    fn an_established_session_fails_open_until_the_grace_period_ends() {
        // Dropping every session on the platform because a web host had a bad minute is a far
        // worse outage than briefly carrying traffic for an account that may since have been
        // blocked. The grace period is what bounds "briefly".
        let (fake, authority) =
            authority(Duration::from_millis(1), Duration::from_millis(50));
        fake.set(&device_hex(&device(4)), true, "");
        authority.refresh(&device(4));

        std::thread::sleep(Duration::from_millis(10));
        assert_eq!(
            authority.verdict(&device(4), true),
            Verdict::Allow,
            "past the ttl but inside the grace period"
        );

        std::thread::sleep(Duration::from_millis(60));
        assert!(
            matches!(authority.verdict(&device(4), true), Verdict::Deny { .. }),
            "past the grace period, even a live session stops"
        );
    }

    #[test]
    fn an_outage_does_not_discard_answers_we_already_have() {
        let (fake, authority) = authority(DEFAULT_TTL, DEFAULT_GRACE);
        fake.set(&device_hex(&device(5)), true, "");
        authority.refresh(&device(5));

        fake.set_offline(true);
        assert_eq!(authority.refresh(&device(5)), Verdict::Allow);
        assert_eq!(authority.verdict(&device(5), true), Verdict::Allow);
    }

    #[test]
    fn a_verdict_arriving_with_a_usage_report_replaces_the_cached_one() {
        // This is what makes blocking take effect within one flush rather than one ttl.
        let (fake, authority) = authority(DEFAULT_TTL, DEFAULT_GRACE);
        fake.set(&device_hex(&device(6)), true, "");
        assert_eq!(authority.refresh(&device(6)), Verdict::Allow);

        authority.store(device(6), Decision::refused("blocked", "blocked by an admin"));
        assert!(matches!(authority.verdict(&device(6), true), Verdict::Deny { reason, .. } if reason == "blocked"));
    }

    #[test]
    fn a_wanted_device_is_queued_once_and_the_queue_is_bounded() {
        // Fed by unauthenticated handshakes, so an unbounded queue would let anyone make the
        // node allocate by sending handshakes from random keys.
        let (_fake, authority) = authority(DEFAULT_TTL, DEFAULT_GRACE);
        authority.request(device(7));
        authority.request(device(7));
        assert_eq!(authority.take_wanted(), vec![device(7)]);
        assert!(authority.take_wanted().is_empty(), "draining empties it");

        for n in 0..=255u8 {
            for m in 0..4 {
                let mut d = device(n);
                d[0] = m;
                authority.request(d);
            }
        }
        assert!(authority.take_wanted().len() <= 512);
    }

    #[test]
    fn hex_encoding_matches_what_the_control_plane_expects() {
        // Lowercase, 64 characters. The API validates against exactly that, so getting it wrong
        // would make every device unknown.
        let hex = device_hex(&[0x0f; 32]);
        assert_eq!(hex.len(), 64);
        assert_eq!(hex, "0f".repeat(32));
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }
}
