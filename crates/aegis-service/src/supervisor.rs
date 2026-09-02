//! The single owner of connection state.
//!
//! Every request from the UI lands here and is re-authorized against the service's own
//! configuration and policy. The UI holds no authority: it cannot name an arbitrary endpoint,
//! cannot supply a node key, and cannot bypass a setting that machine policy has locked
//! (`docs/03-windows-client.md` §7).
//!
//! The state machine is the one in `docs/01-system-architecture.md` §6:
//!
//! ```text
//!   Disconnected ──connect──▶ Handshaking ──▶ ConfiguringNetwork ──▶ Connected
//!        ▲                         │                                    │
//!        └──────disconnect─────────┴──────── Reconnecting ◀─────────────┘
//! ```

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_crypto::identity::{StaticKeypair, StaticPublicKey};
use aegis_control::{ControlMessage, ForwardError, ForwardId};
use aegis_ipc::{
    ConnectedInfo, ConnectionStatus, Event, LogRecord, NodeInfo, Request, Response, Setting,
    Severity, StatsSnapshot,
};
use aegis_proto::MAX_INNER_LEN;

use crate::accounts::Accounts;
use crate::config::{decode_hex, encode_hex, Config, NodeEntry, Settings};
use crate::forwards::{ForwardStore, ForwardView, LocalTarget};
use crate::relay::{RelayHealth, RelayManager};
use crate::dataplane::DataPlaneDevice;
use crate::netcfg::journal::Journal;
use crate::tunnel::{Inbound, Tunnel, TunnelConfig, TunnelError, TunnelTx};

/// Builds the virtual adapter once the node has told us what address to configure.
///
/// `None` runs the tunnel without a datapath: the session is established and maintained but no
/// traffic is captured. It proves connectivity, authentication and routing policy independently
/// of the driver question in `docs/00-overview.md` §1, which is what makes it useful on a
/// machine with no adapter driver.
///
/// It is **only** ever chosen deliberately, by `--no-adapter`. A factory that is present and
/// then *fails* is a failed connection, not a fallback to this mode: a session that carries no
/// traffic must never be reported as Connected, because from the UI that is indistinguishable
/// from a working VPN while every packet still leaves over the user's own network.
pub type DeviceFactory =
    Box<dyn Fn(&crate::tunnel::TunnelParams) -> io::Result<Box<dyn DataPlaneDevice>> + Send>;

/// Reconnect backoff, in seconds, with the last value repeating.
const BACKOFF_SECS: [u32; 7] = [1, 2, 4, 8, 15, 30, 30];

/// How many log lines the service keeps for the diagnostics view.
const LOG_CAPACITY: usize = 500;

/// How long a forwarding request waits for the node before giving up.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(6);

/// The live tunnel's control channel, as the IPC thread sees it.
///
/// Present only while a session exists. Every forwarding operation goes through here, which is
/// what keeps port forwarding on the same authenticated tunnel as the user's traffic rather
/// than needing a second connection to the server.
struct ControlHandle {
    tx: Arc<Mutex<TunnelTx>>,
    next_request: AtomicU32,
    pending: Mutex<HashMap<u32, Sender<Option<ForwardError>>>>,
}

impl ControlHandle {
    /// Send a request and wait for the node's answer.
    fn request(
        &self,
        make: impl FnOnce(u32) -> aegis_control::Request,
    ) -> Result<(), String> {
        let id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let message = ControlMessage::Request(make(id));
        let bytes = aegis_control::encode(&message).map_err(|e| e.to_string())?;

        let (tx, rx) = mpsc::channel();
        self.pending.lock().map_err(|_| "control state poisoned")?.insert(id, tx);

        let sent = self
            .tx
            .lock()
            .map_err(|_| "control state poisoned".to_owned())
            .and_then(|mut t| t.send_control(&bytes).map_err(|e| e.to_string()));
        if let Err(e) = sent {
            self.pending.lock().ok().and_then(|mut p| p.remove(&id));
            return Err(e);
        }

        match rx.recv_timeout(CONTROL_TIMEOUT) {
            Ok(None) => Ok(()),
            Ok(Some(error)) => Err(error.to_string()),
            Err(_) => {
                self.pending.lock().ok().and_then(|mut p| p.remove(&id));
                Err("the server did not answer".to_owned())
            }
        }
    }

    /// Wake whoever is waiting on `request_id`.
    fn settle(&self, request_id: u32, error: Option<ForwardError>) {
        let waiter = self.pending.lock().ok().and_then(|mut p| p.remove(&request_id));
        if let Some(tx) = waiter {
            let _ = tx.send(error);
        }
    }
}

enum Command {
    Connect(Option<String>),
    Disconnect,
    Shutdown,
}

#[derive(Default)]
struct Counters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    rejected: AtomicU64,
}

struct Shared {
    status: Mutex<ConnectionStatus>,
    stats: Mutex<StatsSnapshot>,
    config: Mutex<Config>,
    logs: Mutex<VecDeque<LogRecord>>,
    subscribers: Mutex<Vec<(u64, Sender<Event>)>>,
    next_subscription: AtomicU64,
    forwards: Mutex<ForwardStore>,
    /// Local listeners for forwarded ports. Started and stopped to match the reservations, so
    /// a port this machine no longer holds is never left open on it.
    relays: Mutex<RelayManager>,
    /// The address the tunnel currently holds, which is what relays bind to. `None` whenever
    /// there is no session, which is what makes every listener go away on disconnect.
    tunnel_v4: Mutex<Option<std::net::Ipv4Addr>>,
    control: Mutex<Option<Arc<ControlHandle>>>,
    counters: Counters,
    device_public: StaticPublicKey,
    /// The account this machine is signed in to, if the build has a control plane.
    accounts: Accounts,
}

impl Shared {
    /// The status right now.
    fn status(&self) -> ConnectionStatus {
        self.status.lock().expect("status mutex").clone()
    }

    /// Come to rest after a session ends.
    fn settle(&self) {
        if let Some(resting) = resting_status(&self.status()) {
            self.set_status(resting);
        }
    }

    fn set_status(&self, status: ConnectionStatus) {
        *self.status.lock().expect("status mutex") = status.clone();
        self.emit(Event::StatusChanged(status));
    }

    fn log(&self, level: Severity, target: &str, message: impl Into<String>) {
        let record = LogRecord {
            at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            level,
            target: target.to_owned(),
            message: message.into(),
        };
        {
            let mut logs = self.logs.lock().expect("log mutex");
            if logs.len() == LOG_CAPACITY {
                logs.pop_front();
            }
            logs.push_back(record.clone());
        }
        self.emit(Event::Log(record));
    }

    /// Why this machine may not connect, if it may not.
    ///
    /// `None` means go ahead. Everything here is a state the user can act on, and each returns
    /// the sentence that says how.
    ///
    /// Deliberately fails **open** when the control plane cannot be reached: a VPN that stops
    /// working because a web service is down is worse than one that briefly lets a
    /// since-blocked account connect — and the node re-checks every minute anyway, so it will
    /// end that session itself. What is refused here is only what we positively know.
    fn account_blocker(&self) -> Option<String> {
        let accounts = &self.accounts;
        let view = accounts.view();
        if !view.configured {
            return None;
        }

        if !accounts.has_token() {
            return Some(
                "Sign in on the Account tab before connecting. Your account decides how much \
                 bandwidth you have and which devices may use it."
                    .to_owned(),
            );
        }

        // Best effort. A network failure leaves the previous view in place rather than
        // replacing it with an error, which is what makes this fail open.
        let _ = accounts.refresh();
        let view = accounts.view();

        if view.signed_in && !view.email_verified {
            return Some(
                "Confirm your email address before connecting. Check your inbox for the link,                  or ask for a new one."
                    .to_owned(),
            );
        }
        if view.blocked {
            return Some(view.blocked_reason.map_or_else(
                || "This account is blocked.".to_owned(),
                |why| format!("This account is blocked: {why}"),
            ));
        }
        if view.signed_in && !view.enrolled {
            return Some(
                "This device is not enrolled on your account, so the server will refuse it. \
                 That usually means the account has reached its device limit — remove another \
                 device, or ask for the limit to be raised."
                    .to_owned(),
            );
        }
        if !view.signed_in {
            return Some("Your session has expired. Sign in again on the Account tab.".to_owned());
        }
        None
    }

    /// Whether a tunnel is carrying traffic right now.
    fn is_connected(&self) -> bool {
        matches!(*self.status.lock().expect("status mutex"), ConnectionStatus::Connected(_))
    }

    /// Note the address the tunnel holds, and bring local listeners into line with it.
    ///
    /// Called with `None` on every teardown. A relay left bound to an address the adapter no
    /// longer has would be a port open on this machine serving nothing, and would still be
    /// holding that port when the next session tried to use it.
    fn set_tunnel_address(&self, v4: Option<std::net::Ipv4Addr>) {
        *self.tunnel_v4.lock().expect("tunnel address mutex") = v4;
        self.sync_relays();
    }

    /// Start and stop local listeners so the running set matches the reservations.
    ///
    /// Idempotent and cheap when nothing has changed, so it is safe to call from anywhere the
    /// forward list is read. That is deliberate: there is then no path that reports a
    /// forward's state without first having made that state true.
    fn sync_relays(&self) {
        let specs = match *self.tunnel_v4.lock().expect("tunnel address mutex") {
            Some(v4) => self.forwards.lock().expect("forward mutex").relay_specs(v4),
            None => Vec::new(),
        };

        let mut relays = self.relays.lock().expect("relay mutex");
        let change = relays.reconcile(&specs);
        let failures: Vec<(u16, String)> = if change.failed > 0 {
            // Collected on the pass that actually tried, rather than every time the list is
            // read: otherwise one busy port would fill the log.
            let mut seen = std::collections::HashSet::new();
            specs
                .iter()
                .filter(|spec| seen.insert(spec.id))
                .filter_map(|spec| match relays.health(spec.id) {
                    Some(RelayHealth::Failed(why)) => Some((spec.bind.port(), why)),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        };
        drop(relays);

        for (port, why) in failures {
            self.log(Severity::Warning, "portfwd", format!("port {port}: {why}"));
        }
        if change.started > 0 || change.stopped > 0 {
            self.log(
                Severity::Info,
                "portfwd",
                format!(
                    "local delivery: {} started, {} stopped",
                    change.started, change.stopped
                ),
            );
        }
    }

    /// The merged view of forwarded ports, with the listeners made to match it first.
    fn forward_views(&self) -> Vec<ForwardView> {
        self.sync_relays();
        let failures = {
            let relays = self.relays.lock().expect("relay mutex");
            let store = self.forwards.lock().expect("forward mutex");
            store
                .ids()
                .into_iter()
                .filter(|id| matches!(relays.health(*id), Some(RelayHealth::Failed(_))))
                .collect()
        };
        self.forwards.lock().expect("forward mutex").view(self.is_connected(), &failures)
    }

    /// The same, in the shape the UI receives.
    fn forward_entries(&self) -> Vec<aegis_ipc::ForwardEntry> {
        self.forward_views().iter().map(to_entry).collect()
    }

    /// Fan an event out to every attached UI, dropping subscribers whose channel has closed.
    fn emit(&self, event: Event) {
        let mut subs = self.subscribers.lock().expect("subscriber mutex");
        subs.retain(|(_, s)| s.send(event.clone()).is_ok());
    }
}

/// A UI's event stream, plus the token needed to detach it.
#[derive(Debug)]
pub struct Subscription {
    /// Pass to [`Supervisor::unsubscribe`] when finished.
    pub id: u64,
    /// The events themselves.
    pub events: Receiver<Event>,
}

/// The service's runtime.
pub struct Supervisor {
    shared: Arc<Shared>,
    commands: Sender<Command>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor").finish_non_exhaustive()
    }
}

impl Supervisor {
    /// Load configuration, load or create the device identity, and start the worker.
    ///
    /// # Errors
    /// Configuration or key-store failures. Both are fatal: running with a config we could not
    /// read would silently discard the user's settings, including their kill switch.
    pub fn start(factory: Option<DeviceFactory>) -> io::Result<Arc<Self>> {
        // Before anything else: undo whatever a previous run left behind. A non-empty journal
        // means the last process did not shut down cleanly, and its routes and DNS policy are
        // still in force on this machine.
        let recovered = Journal::recover(&journal_path());

        let config = Config::load_or_create()?;
        let device = crate::config::load_or_create_device_key()?;
        let auto_connect = config.settings.auto_connect;
        let control_url = config.control_url.clone();

        let shared = Arc::new(Shared {
            status: Mutex::new(ConnectionStatus::Disconnected),
            stats: Mutex::new(StatsSnapshot::default()),
            config: Mutex::new(config),
            logs: Mutex::new(VecDeque::with_capacity(LOG_CAPACITY)),
            subscribers: Mutex::new(Vec::new()),
            next_subscription: AtomicU64::new(1),
            forwards: Mutex::new(ForwardStore::load(
                crate::config::data_dir().join("forwards.json"),
            )),
            relays: Mutex::new(RelayManager::new()),
            tunnel_v4: Mutex::new(None),
            control: Mutex::new(None),
            counters: Counters::default(),
            device_public: device.public,
            accounts: Accounts::new(control_url.as_deref(), encode_hex(device.public.as_bytes())),
        });

        let (tx, rx) = mpsc::channel();
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("aegis-supervisor".into())
            .spawn(move || worker_loop(&worker_shared, &rx, device, factory))?;

        match recovered {
            Ok(0) => {}
            Ok(n) => shared.log(
                Severity::Warning,
                "netcfg",
                format!("undid {n} network changes left by a previous run"),
            ),
            Err(e) => shared.log(
                Severity::Error,
                "netcfg",
                format!("could not read the recovery journal: {e}"),
            ),
        }
        shared.log(Severity::Info, "service", "supervisor started");
        let me = Arc::new(Self {
            shared,
            commands: tx,
            worker: Mutex::new(Some(worker)),
        });

        if auto_connect {
            me.shared.log(Severity::Info, "service", "auto-connect is enabled");
            let _ = me.commands.send(Command::Connect(None));
        }
        Ok(me)
    }

    /// Attach a UI.
    ///
    /// The caller **must** [`Supervisor::unsubscribe`] when it is finished. Dropping the
    /// receiver is not enough: a thread parked in `recv()` owns the receiver, so nothing can
    /// ever wake it, and the thread — along with whatever it holds — leaks for the life of the
    /// process. Removing the sender is what makes `recv()` return.
    #[must_use]
    pub fn subscribe(&self) -> Subscription {
        let id = self.shared.next_subscription.fetch_add(1, Ordering::Relaxed);
        let (tx, events) = mpsc::channel();
        self.shared.subscribers.lock().expect("subscriber mutex").push((id, tx));
        Subscription { id, events }
    }

    /// Detach a UI, waking any thread blocked on its events.
    pub fn unsubscribe(&self, id: u64) {
        self.shared
            .subscribers
            .lock()
            .expect("subscriber mutex")
            .retain(|(existing, _)| *existing != id);
    }

    /// Handle one request from the UI.
    ///
    /// **This is the authorization boundary.** Nothing above it is trusted.
    pub fn handle(&self, request: Request) -> Response {
        match request {
            Request::GetStatus => {
                Response::Status(self.shared.status.lock().expect("status mutex").clone())
            }
            Request::GetStats => {
                Response::Stats(*self.shared.stats.lock().expect("stats mutex"))
            }
            Request::ListNodes => {
                let cfg = self.shared.config.lock().expect("config mutex");
                Response::Nodes(cfg.nodes.iter().map(node_info).collect())
            }
            Request::Connect { node_id } => {
                // The UI may only name a node the service already knows. It cannot supply an
                // endpoint or a key, so it cannot redirect the tunnel anywhere.
                if let Some(id) = &node_id {
                    let cfg = self.shared.config.lock().expect("config mutex");
                    if cfg.node(id).is_none() {
                        return Response::Error {
                            code: "unknown_node".into(),
                            message: format!("no node with id {id}"),
                        };
                    }
                } else if self.shared.config.lock().expect("config mutex").default_node().is_none()
                {
                    return Response::Error {
                        code: "no_nodes_configured".into(),
                        message: "add a node to config.json before connecting".into(),
                    };
                }
                let _ = self.commands.send(Command::Connect(node_id));
                Response::Ok
            }
            Request::Disconnect => {
                let _ = self.commands.send(Command::Disconnect);
                Response::Ok
            }
            Request::GetSettings => {
                let s = self.shared.config.lock().expect("config mutex").settings.clone();
                Response::Settings(settings_to_list(&s))
            }
            Request::SetSetting { setting } => self.apply_setting(setting),
            Request::GetLogs { max } => {
                let logs = self.shared.logs.lock().expect("log mutex");
                let n = (max as usize).min(logs.len());
                Response::Logs(logs.iter().skip(logs.len() - n).cloned().collect())
            }
            Request::GetDeviceKey => {
                Response::DeviceKey(encode_hex(self.shared.device_public.as_bytes()))
            }
            Request::GetAccount => Response::Account(Box::new(self.account_state())),
            Request::SignUp { email, password } => self.sign_up(&email, &password),
            Request::SignIn { email, password } => self.sign_in(&email, &password),
            Request::VerifyEmail { code } => match self.shared.accounts.verify_email(&code) {
                Ok(view) => {
                    self.shared.log(Severity::Info, "account", "email address confirmed");
                    self.shared.emit(Event::AccountChanged(Box::new(view.clone())));
                    Response::Account(Box::new(view))
                }
                Err(e) => Response::Error { code: e.code().to_owned(), message: e.to_string() },
            },
            Request::ResendVerification => match self.shared.accounts.resend_verification() {
                Ok(()) => {
                    self.shared.log(Severity::Info, "account", "confirmation email requested");
                    Response::Ok
                }
                Err(e) => Response::Error { code: e.code().to_owned(), message: e.to_string() },
            },
            Request::SignOut => {
                let view = self.shared.accounts.sign_out();
                self.shared.log(Severity::Info, "account", "signed out");
                self.shared.emit(Event::AccountChanged(Box::new(view.clone())));
                Response::Account(Box::new(view))
            }
            Request::ListForwards => Response::Forwards(self.forward_entries()),
            Request::CreateForward {
                public_port,
                protocol,
                ip_layer,
                notes,
                local_host,
                local_port,
            } => self.create_forward(public_port, protocol, ip_layer, notes, local_host, local_port),
            Request::DeleteForward { id } => {
                self.forward_request(|req| aegis_control::Request::DeleteForward { request_id: req, id })
            }
            Request::SetForwardEnabled { id, enabled } => self.forward_request(|req| {
                aegis_control::Request::SetForwardEnabled { request_id: req, id, enabled }
            }),
            Request::SetForwardTarget { id, notes, local_host, local_port } => {
                self.set_forward_target(id, notes, local_host, local_port)
            }
        }
    }

    fn apply_setting(&self, setting: Setting) -> Response {
        let mut cfg = self.shared.config.lock().expect("config mutex");
        match &setting {
            Setting::AutoConnect(v) => cfg.settings.auto_connect = *v,
            Setting::KillSwitch(v) => cfg.settings.kill_switch = *v,
            Setting::AllowLan(v) => cfg.settings.allow_lan = *v,
            Setting::PreferredNode(id) => {
                if let Some(id) = id {
                    if cfg.node(id).is_none() {
                        return Response::Error {
                            code: "unknown_node".into(),
                            message: format!("no node with id {id}"),
                        };
                    }
                }
                cfg.settings.preferred_node = id.clone();
            }
        }
        if let Err(e) = cfg.save() {
            return Response::Error {
                code: "config_write_failed".into(),
                message: e.to_string(),
            };
        }
        drop(cfg);
        self.shared.log(Severity::Info, "settings", format!("changed {setting:?}"));
        Response::Ok
    }

    /// The account, refreshed from the control plane when there is a session to refresh.
    ///
    /// A failed refresh returns the last known view with the error attached rather than an
    /// error response: the account screen should still show what it knew a minute ago, with a
    /// note, instead of going blank because a request timed out.
    fn account_state(&self) -> aegis_ipc::AccountView {
        let accounts = &self.shared.accounts;
        if accounts.has_token() {
            let _ = accounts.refresh();
        }
        accounts.view()
    }

    fn sign_up(&self, email: &str, password: &str) -> Response {
        match self.shared.accounts.sign_up(email, password, Some(&local_timezone())) {
            Ok(view) => self.signed_in(view),
            Err(e) => Response::Error { code: e.code().to_owned(), message: e.to_string() },
        }
    }

    fn sign_in(&self, email: &str, password: &str) -> Response {
        match self.shared.accounts.sign_in(email, password) {
            Ok(view) => self.signed_in(view),
            Err(e) => Response::Error { code: e.code().to_owned(), message: e.to_string() },
        }
    }

    fn signed_in(&self, view: aegis_ipc::AccountView) -> Response {
        self.shared.log(
            Severity::Info,
            "account",
            match (&view.email, view.enrolled) {
                (Some(email), true) => format!("signed in as {email}; this device is enrolled"),
                (Some(email), false) => {
                    format!("signed in as {email}, but this device is not enrolled")
                }
                (None, _) => "signed in".to_owned(),
            },
        );
        self.shared.emit(Event::AccountChanged(Box::new(view.clone())));
        Response::Account(Box::new(view))
    }

    /// The merged view of forwarded ports, as the UI shows them.
    fn forward_entries(&self) -> Vec<aegis_ipc::ForwardEntry> {
        self.shared.forward_entries()
    }

    /// Send a forwarding request over the tunnel and report the outcome.
    ///
    /// Requires a live session: port forwarding is managed over the same authenticated tunnel
    /// as the traffic, so there is nothing to ask when the tunnel is down.
    fn forward_request(
        &self,
        make: impl FnOnce(u32) -> aegis_control::Request,
    ) -> Response {
        let handle = self.shared.control.lock().expect("control mutex").clone();
        let Some(handle) = handle else {
            return Response::Error {
                code: "not_connected".into(),
                message: "connect first: forwarded ports are managed over the tunnel".into(),
            };
        };

        match handle.request(make) {
            Ok(()) => {
                let entries = self.forward_entries();
                self.shared.emit(Event::ForwardsChanged(entries.clone()));
                Response::Forwards(entries)
            }
            Err(message) => Response::Error { code: "forward_refused".into(), message },
        }
    }

    fn create_forward(
        &self,
        public_port: Option<u16>,
        protocol: aegis_ipc::Protocol,
        ip_layer: aegis_ipc::IpLayer,
        notes: String,
        local_host: String,
        local_port: u16,
    ) -> Response {
        let target = LocalTarget { notes, local_host, local_port };
        if !target.is_acceptable() {
            return Response::Error {
                code: "bad_target".into(),
                message: format!(
                    "{} is not an address this client will deliver to; use this machine or your                      local network",
                    target.local_host
                ),
            };
        }

        // Remember what we held before, so the new reservation can be identified in the
        // node's reply. The node assigns the id, and its answer is the whole set rather than
        // just the new entry — which is what keeps the two ends from drifting.
        let before: HashSet<ForwardId> =
            self.shared.forwards.lock().expect("forward mutex").ids();

        let response = self.forward_request(|request_id| aegis_control::Request::CreateForward {
            request_id,
            public_port,
            protocol,
            ip_layer,
        });
        if matches!(response, Response::Error { .. }) {
            return response;
        }

        let created = {
            let store = self.shared.forwards.lock().expect("forward mutex");
            store.ids().into_iter().find(|id| !before.contains(id))
        };
        if let Some(id) = created {
            if let Err(e) = self
                .shared
                .forwards
                .lock()
                .expect("forward mutex")
                .set_target(id, target)
            {
                self.shared.log(Severity::Warning, "portfwd", format!("could not store target: {e}"));
            }
        }

        let entries = self.forward_entries();
        self.shared.emit(Event::ForwardsChanged(entries.clone()));
        Response::Forwards(entries)
    }

    fn set_forward_target(
        &self,
        id: ForwardId,
        notes: String,
        local_host: String,
        local_port: u16,
    ) -> Response {
        // Purely local: the node is never told where traffic is delivered, so this needs no
        // round trip and works even while disconnected.
        let target = LocalTarget { notes, local_host, local_port };
        if let Err(e) = self.shared.forwards.lock().expect("forward mutex").set_target(id, target) {
            return Response::Error { code: "bad_target".into(), message: e.to_string() };
        }
        let entries = self.forward_entries();
        self.shared.emit(Event::ForwardsChanged(entries.clone()));
        Response::Forwards(entries)
    }

    /// Record where the control channel is listening.
    ///
    /// The first thing to check when the UI cannot reach the service, so it is said once, at
    /// startup, rather than left to be inferred.
    pub fn log_listening(&self, endpoint: &str) {
        self.shared.log(Severity::Info, "ipc", format!("listening on {endpoint}"));
    }

    /// Record which process opened the control pipe.
    ///
    /// Identification, not authentication — see the note in [`crate::ipc`]. Logging it means an
    /// unexpected client shows up in diagnostics instead of being invisible.
    pub fn note_ipc_peer(&self, pid: Option<u32>, image: Option<String>) {
        let who = match (pid, image) {
            (Some(pid), Some(path)) => format!("pid {pid} ({path})"),
            (Some(pid), None) => format!("pid {pid}"),
            _ => "an unidentifiable process".to_owned(),
        };
        self.shared.log(Severity::Info, "ipc", format!("UI connected: {who}"));
    }

    /// Record a malformed or unexpected frame from the UI.
    pub fn note_ipc_protocol_error(&self, message: &str) {
        self.shared.log(Severity::Warning, "ipc", message.to_owned());
    }

    /// Stop the worker and wait for it.
    pub fn shutdown(&self) {
        let _ = self.commands.send(Command::Shutdown);
        if let Some(handle) = self.worker.lock().expect("worker mutex").take() {
            let _ = handle.join();
        }
    }
}

/// Where the rollback journal lives.
fn journal_path() -> std::path::PathBuf {
    crate::config::data_dir().join("netcfg-journal.json")
}

/// Point the operating system's routing and name resolution at the tunnel.
///
/// Order matters and is not arbitrary:
///
/// 1. the tunnel address, so the interface is usable at all;
/// 2. a host route to the node over the *physical* path, so the tunnel's own packets are not
///    routed into the tunnel — this must exist before the default routes, or the very next
///    keepalive would be sent into a loop;
/// 3. an on-link route to the tunnel gateway;
/// 4. the two `/1` halves that outrank the existing default route without touching it;
/// 5. DNS, last, because it is the change a user notices if anything fails midway.
#[cfg(windows)]
fn apply_network(
    journal: &mut Journal,
    luid: u64,
    params: &crate::tunnel::TunnelParams,
    entry: &NodeEntry,
    shared: &Arc<Shared>,
) -> io::Result<()> {
    use crate::netcfg::journal::SysMutation;
    use crate::netcfg::routes;
    use crate::netcfg::spec::RouteSpec;

    const METRIC: u32 = 5;

    journal.apply(SysMutation::Address {
        luid,
        addr: params.assigned_v4,
        prefix_len: params.prefix_len.min(32),
    })?;

    let node_ip = resolve_node_ipv4(entry)?;
    let best = routes::best_route_to(node_ip)?;
    if best.luid == luid {
        // The physical route to the node already points at our own tunnel. That can only mean
        // a previous run's routes are still in place, and installing more would black-hole the
        // session entirely.
        return Err(io::Error::other(
            "the route to the server already points at the tunnel; refusing to add more",
        ));
    }
    journal.apply(SysMutation::route(RouteSpec::host_via(
        best.luid,
        node_ip,
        best.next_hop,
        METRIC,
    )))?;
    shared.log(
        Severity::Info,
        "netcfg",
        format!("pinned {node_ip} to the physical interface"),
    );

    journal.apply(SysMutation::route(RouteSpec::on_link(
        luid,
        std::net::IpAddr::V4(params.gateway_v4),
        32,
        METRIC,
    )))?;

    for route in RouteSpec::default_split(luid, params.gateway_v4, METRIC) {
        journal.apply(SysMutation::route(route))?;
    }

    /*
     * Close the IPv6 path.
     *
     * We carry IPv4 only, and Windows prefers IPv6 for any host that has both — so without this
     * a dual-stack machine sends much of its traffic straight out of the physical NIC while the
     * UI says "connected". Pointing both halves of the IPv6 space at the tunnel, which has no
     * IPv6 address, drops it instead.
     *
     * Not fatal if it fails. A machine with IPv6 disabled entirely has nothing to route, and
     * turning that into a failed connection would break IPv4 for the sake of a leak that cannot
     * happen there.
     */
    for route in RouteSpec::blackhole_v6(luid, METRIC) {
        if let Err(e) = journal.apply(SysMutation::route(route)) {
            shared.log(
                Severity::Warning,
                "netcfg",
                format!("could not close the IPv6 path ({e}); IPv6 traffic may bypass the tunnel"),
            );
        }
    }

    let servers: Vec<std::net::IpAddr> =
        params.dns.iter().copied().map(std::net::IpAddr::V4).collect();
    if servers.is_empty() {
        shared.log(
            Severity::Warning,
            "netcfg",
            "the server advertised no resolver; DNS will keep using your existing one",
        );
    } else {
        for mutation in crate::netcfg::dns::tunnel_dns_mutations(luid, &servers) {
            journal.apply(mutation)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn apply_network(
    journal: &mut Journal,
    luid: u64,
    params: &crate::tunnel::TunnelParams,
    entry: &NodeEntry,
    shared: &Arc<Shared>,
) -> io::Result<()> {
    use crate::netcfg::macos;

    // The same order as Windows, and for the same reasons — see that function's comment. What
    // differs is only how each step is expressed.
    journal.apply(SysMutation::PointToPoint {
        luid,
        addr: params.assigned_v4,
        peer: params.gateway_v4,
    })?;

    let node_ip = resolve_node_ipv4(entry)?;
    let best = macos::best_route_to(node_ip)?;
    if best.luid == luid {
        // The physical route to the node already points at our own tunnel. That can only mean a
        // previous run's routes are still in place, and adding more would black-hole the
        // session entirely.
        return Err(io::Error::other(
            "the route to the server already points at the tunnel; refusing to add more",
        ));
    }
    journal.apply(SysMutation::route(RouteSpec::host_via(
        best.luid,
        node_ip,
        best.next_hop,
        METRIC,
    )))?;
    shared.log(
        Severity::Info,
        "netcfg",
        format!("pinned {node_ip} to {}", best.interface),
    );

    journal.apply(SysMutation::route(RouteSpec::on_link(
        luid,
        std::net::IpAddr::V4(params.gateway_v4),
        32,
        METRIC,
    )))?;

    for route in RouteSpec::default_split(luid, params.gateway_v4, METRIC) {
        journal.apply(SysMutation::route(route))?;
    }

    // Close the IPv6 path. macOS prefers IPv6 for any host that has both, so without this a
    // dual-stack machine sends much of its traffic straight out of the physical interface while
    // the UI says "connected". Not fatal: a machine with IPv6 off has nothing to route, and
    // failing the connection over it would break IPv4 for the sake of a leak that cannot occur.
    for route in RouteSpec::blackhole_v6(luid, METRIC) {
        if let Err(e) = journal.apply(SysMutation::route(route)) {
            shared.log(
                Severity::Warning,
                "netcfg",
                format!("could not close the IPv6 path ({e}); IPv6 traffic may bypass the tunnel"),
            );
        }
    }

    let servers: Vec<std::net::IpAddr> =
        params.dns.iter().copied().map(std::net::IpAddr::V4).collect();
    if servers.is_empty() {
        shared.log(
            Severity::Warning,
            "netcfg",
            "the server advertised no resolver; DNS will keep using your existing one",
        );
        return Ok(());
    }

    // Every active service, not just the one carrying traffic today: a laptop that moves from
    // Wi-Fi to Ethernet mid-session would otherwise start resolving names outside the tunnel
    // the moment the interface changed.
    let services = macos::active_services()?;
    if services.is_empty() {
        shared.log(
            Severity::Warning,
            "netcfg",
            "no active network service to set resolvers on; DNS will bypass the tunnel",
        );
    }
    for service in services {
        journal.apply(SysMutation::MacosDns {
            service,
            servers: servers.clone(),
            previous: Vec::new(),
        })?;
    }
    // A name looked up before the tunnel came up keeps its old answer until the TTL expires,
    // which looks exactly like the tunnel not working.
    macos::flush_dns_cache();
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn apply_network(
    _journal: &mut Journal,
    _luid: u64,
    _params: &crate::tunnel::TunnelParams,
    _entry: &NodeEntry,
    _shared: &Arc<Shared>,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "network configuration is implemented on Windows and macOS",
    ))
}

/// The node's IPv4 address, which the host route needs.
///
/// Gated because only `apply_network` calls it, and only Windows and macOS have one. The host
/// route that keeps the tunnel's own packets off the tunnel is needed on every platform, so
/// this is "not used yet" elsewhere, not "not needed".
#[cfg(any(windows, target_os = "macos"))]
fn resolve_node_ipv4(entry: &NodeEntry) -> io::Result<std::net::Ipv4Addr> {
    entry
        .endpoint
        .to_socket_addrs()?
        .find_map(|addr| match addr {
            std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
            std::net::SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} has no IPv4 address to pin a route to", entry.endpoint),
            )
        })
}

/// Turn an adapter failure into something the user can act on.
///
/// Access denied is by far the most common one and says nothing useful on its own: the service
/// configures network interfaces, so it has to be elevated, and a user who launched the app
/// normally has no way to guess that from "os error 5".
fn explain_adapter(e: &io::Error) -> String {
    if e.raw_os_error() == Some(5) || e.kind() == io::ErrorKind::PermissionDenied {
        return "Aegis needs to run as Administrator to create its network adapter.".into();
    }
    if e.kind() == io::ErrorKind::NotFound {
        return format!("the virtual adapter driver is not installed: {e}");
    }
    format!("could not create the network adapter: {e}")
}

/// Apply one control message from the node.
fn handle_control_message(shared: &Arc<Shared>, control: &Arc<ControlHandle>, bytes: &[u8]) {
    let Ok(message) = aegis_control::decode(bytes) else {
        shared.log(Severity::Warning, "portfwd", "the server sent a malformed control message");
        return;
    };
    let ControlMessage::Response(response) = message else {
        // A node asking *us* for something means one of us is confused. Ignore it rather than
        // guess at an answer.
        return;
    };

    let (generation, forwards, settle) = match response {
        aegis_control::Response::Ack { request_id, error, generation, forwards } => {
            (Some(generation), Some(forwards), Some((request_id, error)))
        }
        aegis_control::Response::ForwardSync { generation, forwards } => {
            (Some(generation), Some(forwards), None)
        }
        aegis_control::Response::Notice { text } => {
            shared.log(Severity::Info, "portfwd", text);
            (None, None, None)
        }
        _ => (None, None, None),
    };

    if let (Some(generation), Some(forwards)) = (generation, forwards) {
        shared.forwards.lock().expect("forward mutex").apply_reservations(generation, forwards);
        // The reservations just changed, so the listeners must too. `forward_entries` does
        // that before reporting, which is why the two cannot disagree.
        shared.emit(Event::ForwardsChanged(shared.forward_entries()));
    }

    // Settle last, so the waiter sees the updated store rather than racing it.
    if let Some((request_id, error)) = settle {
        control.settle(request_id, error);
    }
}

fn to_entry(view: &ForwardView) -> aegis_ipc::ForwardEntry {
    aegis_ipc::ForwardEntry {
        id: view.id,
        public_port: view.public_port,
        protocol: view.protocol,
        ip_layer: view.ip_layer,
        enabled: view.enabled,
        public_ip: view.public_ip.clone(),
        notes: view.notes.clone(),
        local_host: view.local_host.clone(),
        local_port: view.local_port,
        state: match view.status {
            crate::forwards::ForwardStatus::Active => aegis_ipc::ForwardState::Active,
            crate::forwards::ForwardStatus::Disabled => aegis_ipc::ForwardState::Disabled,
            crate::forwards::ForwardStatus::Offline => aegis_ipc::ForwardState::Offline,
            crate::forwards::ForwardStatus::Reserved => aegis_ipc::ForwardState::Reserved,
            crate::forwards::ForwardStatus::BadTarget => aegis_ipc::ForwardState::BadTarget,
            crate::forwards::ForwardStatus::NotListening => {
                aegis_ipc::ForwardState::NotListening
            }
        },
        explanation: view.status.explain().to_owned(),
    }
}

/// This machine's timezone as an IANA name, for the account's quota periods.
///
/// Windows reports a zone in its own naming ("Bangladesh Standard Time"), which the control
/// plane cannot use. Rather than ship a mapping table, the client sends nothing when it cannot
/// produce an IANA name and the server keeps its default — an admin can set the right one, and
/// a wrong-by-default zone would silently shift somebody's reset time.
fn local_timezone() -> String {
    std::env::var("TZ").unwrap_or_default()
}

fn node_info(n: &NodeEntry) -> NodeInfo {
    NodeInfo {
        id: n.id.clone(),
        name: n.name.clone(),
        country: n.country.clone(),
        city: n.city.clone(),
        endpoint: n.endpoint.clone(),
        load_pct: 0,
        latency_ms: None,
        online: true,
    }
}

fn settings_to_list(s: &Settings) -> Vec<Setting> {
    vec![
        Setting::AutoConnect(s.auto_connect),
        Setting::KillSwitch(s.kill_switch),
        Setting::AllowLan(s.allow_lan),
        Setting::PreferredNode(s.preferred_node.clone()),
    ]
}

fn worker_loop(
    shared: &Arc<Shared>,
    commands: &Receiver<Command>,
    device: StaticKeypair,
    factory: Option<DeviceFactory>,
) {
    let mut want: Option<Option<String>> = None; // Some(node selection) = should be connected
    let mut attempt = 0u32;
    let mut sticky_ip = None;

    loop {
        match commands.recv_timeout(Duration::from_millis(200)) {
            Ok(Command::Connect(id)) => {
                want = Some(id);
                attempt = 0;
            }
            Ok(Command::Disconnect) => {
                want = None;
                attempt = 0;
                sticky_ip = None;
                shared.set_status(ConnectionStatus::Disconnected);
                shared.log(Severity::Info, "tunnel", "disconnected by request");
            }
            Ok(Command::Shutdown) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        let Some(selection) = want.clone() else { continue };

        // Refuse before dialling, not after. A node with accounts enabled answers an
        // unauthorized handshake with silence — deliberately, since a reply would tell an
        // attacker which guess was closest — so the client cannot tell "you are not signed in"
        // from "the server is down". It reads as an endless reconnect, which is the least
        // useful thing this could possibly say.
        if let Some(reason) = shared.account_blocker() {
            shared.log(Severity::Warning, "account", &reason);
            shared.set_status(ConnectionStatus::Failed { reason });
            // Not retried: none of these fix themselves with time.
            want = None;
            attempt = 0;
            continue;
        }

        let Some(entry) = resolve_node(shared, selection.as_deref()) else {
            shared.set_status(ConnectionStatus::Failed {
                reason: "no usable node in the configuration".into(),
            });
            want = None;
            continue;
        };

        attempt += 1;
        match connect_once(shared, &device, &entry, sticky_ip) {
            Ok(tunnel) => {
                attempt = 0;
                sticky_ip = Some(tunnel.params().assigned_v4);
                let stop = Arc::new(AtomicBool::new(false));
                let ending =
                    run_session(shared, tunnel, &entry, factory.as_ref(), commands, &stop, &mut want);
                if ending == SessionEnd::Shutdown {
                    break;
                }
                if want.is_some() {
                    shared.log(Severity::Warning, "tunnel", "session ended; reconnecting");
                } else {
                    // The session is over and nothing is going to replace it. Without this the
                    // status stayed at whatever the session last set — `Connected` — until the
                    // *next* command happened to reach the arm above, which is why disconnecting
                    // used to take two presses to show.
                    shared.settle();
                }
            }
            Err(TunnelError::Impostor) => {
                // Never retry this one. Either the pinned key is wrong or something is
                // impersonating the node; both need a human.
                shared.log(
                    Severity::Error,
                    "tunnel",
                    "the peer does not hold this node's private key",
                );
                shared.set_status(ConnectionStatus::Failed {
                    reason: "node identity could not be verified".into(),
                });
                want = None;
            }
            Err(e) => {
                let idx = (attempt as usize).min(BACKOFF_SECS.len()) - 1;
                let wait = BACKOFF_SECS[idx];
                shared.log(Severity::Warning, "tunnel", format!("connect failed: {e}"));
                shared.set_status(ConnectionStatus::Reconnecting {
                    attempt,
                    next_in_secs: wait,
                    reason: e.to_string(),
                });
                // Sleep in slices so a Disconnect during backoff is acted on promptly.
                for _ in 0..wait * 5 {
                    match commands.try_recv() {
                        Ok(Command::Disconnect) => {
                            want = None;
                            shared.set_status(ConnectionStatus::Disconnected);
                            break;
                        }
                        // Swallowing this would leave `shutdown()` joining a thread that is
                        // never going to return.
                        Ok(Command::Shutdown) => {
                            shared.set_status(ConnectionStatus::Disconnected);
                            return;
                        }
                        Ok(Command::Connect(id)) => {
                            want = Some(id);
                            attempt = 0;
                            break;
                        }
                        Err(_) => {}
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }

    shared.set_status(ConnectionStatus::Disconnected);
    shared.log(Severity::Info, "service", "supervisor stopped");
}

fn resolve_node(shared: &Arc<Shared>, id: Option<&str>) -> Option<NodeEntry> {
    let cfg = shared.config.lock().expect("config mutex");
    match id {
        Some(id) => cfg.node(id).cloned(),
        None => cfg.default_node().cloned(),
    }
}

fn connect_once(
    shared: &Arc<Shared>,
    device: &StaticKeypair,
    entry: &NodeEntry,
    sticky_ip: Option<std::net::Ipv4Addr>,
) -> Result<Tunnel, TunnelError> {
    shared.set_status(ConnectionStatus::Handshaking { node: entry.name.clone() });
    shared.log(Severity::Info, "tunnel", format!("connecting to {}", entry.endpoint));

    let addr = entry
        .endpoint
        .to_socket_addrs()
        .map_err(TunnelError::Io)?
        .next()
        .ok_or_else(|| TunnelError::BadParameters(format!("{} did not resolve", entry.endpoint)))?;

    let key_bytes = decode_hex(&entry.public_key)
        .ok_or_else(|| TunnelError::BadParameters("node public key is not hex".into()))?;
    let node_public = StaticPublicKey::from_slice(&key_bytes)?;

    let mut cfg = TunnelConfig::new(addr, node_public, device.clone());
    cfg.requested_v4 = sticky_ip;
    Tunnel::connect(&cfg)
}

#[allow(clippy::too_many_arguments)]
/// What to show once a session has ended and nothing is going to replace it.
///
/// Idle is two different things and the difference is the whole point: `Failed` carries a reason
/// the user has to read, so it stands; anything else — `Connected` above all — is a lie the
/// moment the tunnel is gone.
///
/// `None` means the status already says the right thing and should not be touched.
fn resting_status(current: &ConnectionStatus) -> Option<ConnectionStatus> {
    match current {
        ConnectionStatus::Failed { .. } | ConnectionStatus::Disconnected => None,
        _ => Some(ConnectionStatus::Disconnected),
    }
}

/// Why a session ended, as far as the loop above has to care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    /// The tunnel closed. `want` says whether to dial again.
    Ended,
    /// The service is stopping.
    ///
    /// This has to travel back up. `Supervisor::shutdown` sends exactly one `Shutdown` and then
    /// joins the worker; if the session consumed that command and merely ended, the loop above
    /// would spin forever waiting for a second one that is never sent, and the join would never
    /// return — a hang on exit, but only ever while connected.
    Shutdown,
}

fn run_session(
    shared: &Arc<Shared>,
    tunnel: Tunnel,
    entry: &NodeEntry,
    factory: Option<&DeviceFactory>,
    commands: &Receiver<Command>,
    stop: &Arc<AtomicBool>,
    want: &mut Option<Option<String>>,
) -> SessionEnd {
    let params = tunnel.params().clone();
    shared.set_status(ConnectionStatus::ConfiguringNetwork);

    let device = match factory {
        Some(make) => match make(&params) {
            Ok(d) => Some(d),
            Err(e) => {
                // A session with no adapter carries nothing. Reporting it as Connected would
                // tell the user their traffic is protected while every packet still goes out
                // over their ISP — the worst lie a VPN client can tell, and one that looks
                // exactly like success from the UI.
                shared.log(Severity::Error, "dataplane", format!("no virtual adapter: {e}"));
                shared.set_status(ConnectionStatus::Failed { reason: explain_adapter(&e) });
                // Do not retry: a missing driver or missing privilege will still be missing in
                // two seconds, and a reconnect loop would bury the reason.
                *want = None;
                return SessionEnd::Ended;
            }
        },
        // `--no-adapter`, asked for explicitly. The session and its authentication are still
        // exercised, which is what that mode is for, but it is not a working VPN and the log
        // says so on every session rather than only at startup.
        None => {
            shared.log(
                Severity::Warning,
                "dataplane",
                "running without a virtual adapter: the tunnel is up but no traffic is being \
                 routed through it",
            );
            None
        }
    };

    // Steer the operating system into the tunnel. Without this the session exists but carries
    // nothing, which is exactly what a user means when they say "my IP has not changed".
    let mut journal = Journal::new(journal_path());
    if let Some(dev) = device.as_deref() {
        if let Err(e) = apply_network(&mut journal, dev.luid(), &params, entry, shared) {
            shared.log(Severity::Error, "netcfg", format!("could not configure the network: {e}"));
            for (mutation, err) in journal.rollback_all() {
                shared.log(
                    Severity::Warning,
                    "netcfg",
                    format!("could not undo {}: {err}", mutation.describe()),
                );
            }
            return SessionEnd::Ended;
        }
        shared.log(
            Severity::Info,
            "netcfg",
            format!("routes and DNS applied ({} changes recorded)", journal.len()),
        );
    }

    let Ok((tx, rx)) = tunnel.into_halves() else {
        shared.log(Severity::Error, "tunnel", "could not split the session");
        for (mutation, err) in journal.rollback_all() {
            shared.log(
                Severity::Warning,
                "netcfg",
                format!("could not undo {}: {err}", mutation.describe()),
            );
        }
        return SessionEnd::Ended;
    };
    let tx = Arc::new(Mutex::new(tx));
    let rx = Arc::new(Mutex::new(rx));

    // The control channel is only meaningful while a session exists, so it is installed here
    // and removed on the way out. The IPC thread reads it to send forwarding requests.
    let control = Arc::new(ControlHandle {
        tx: Arc::clone(&tx),
        next_request: AtomicU32::new(1),
        pending: Mutex::new(HashMap::new()),
    });
    *shared.control.lock().expect("control mutex") = Some(Arc::clone(&control));
    if rx.lock().expect("rx mutex").set_read_timeout(Some(Duration::from_millis(200))).is_err() {
        shared.log(Severity::Warning, "tunnel", "could not set a receive timeout");
    }

    let connected_at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    shared.counters.tx_bytes.store(0, Ordering::Relaxed);
    shared.counters.rx_bytes.store(0, Ordering::Relaxed);
    shared.counters.tx_packets.store(0, Ordering::Relaxed);
    shared.counters.rx_packets.store(0, Ordering::Relaxed);
    shared.counters.rejected.store(0, Ordering::Relaxed);

    shared.set_status(ConnectionStatus::Connected(Box::new(ConnectedInfo {
        node_id: entry.id.clone(),
        node_name: entry.name.clone(),
        endpoint: entry.endpoint.clone(),
        tunnel_ip: params.assigned_v4.to_string(),
        dns: params.dns.iter().map(ToString::to_string).collect(),
        mtu: params.mtu,
        cipher: format!("{:?}", params.aead),
        connected_at,
    })));
    shared.log(
        Severity::Info,
        "tunnel",
        format!("connected: {} via {}", params.assigned_v4, entry.name),
    );

    // Local listeners bind the tunnel address, so they can only exist once we hold one. Set
    // after the status, so anything the change wakes up sees a connected service.
    shared.set_tunnel_address(Some(params.assigned_v4));

    // The session must announce itself before the node will send anything to it.
    if let Err(e) = tx.lock().expect("tx mutex").send_keepalive() {
        shared.log(Severity::Warning, "tunnel", format!("initial keepalive failed: {e}"));
    }

    // Ask for our forwarded ports. The node is authoritative, so the client never assumes what
    // it holds — it asks, every time it connects.
    {
        let control = Arc::clone(&control);
        let shared = Arc::clone(shared);
        thread::spawn(move || {
            match control.request(|request_id| aegis_control::Request::ListForwards { request_id }) {
                Ok(()) => shared.log(Severity::Info, "portfwd", "forwarded ports synchronised"),
                Err(e) => {
                    shared.log(Severity::Warning, "portfwd", format!("could not list ports: {e}"));
                }
            }
        });
    }

    let mut ending = SessionEnd::Ended;

    thread::scope(|scope| {
        // ── tunnel → OS ───────────────────────────────────────────────────────────────────
        {
            let rx = Arc::clone(&rx);
            let stop = Arc::clone(stop);
            let shared = Arc::clone(shared);
            let control_for_rx = Arc::clone(&control);
            let device_ref = device.as_deref();
            scope.spawn(move || {
                let mut buf = vec![0u8; MAX_INNER_LEN];
                while !stop.load(Ordering::Acquire) {
                    let result = rx.lock().expect("rx mutex").recv(&mut buf);
                    match result {
                        Ok(Inbound::Data(n)) => {
                            if let Some(dev) = device_ref {
                                if let Err(e) = dev.write_packet(&buf[..n]) {
                                    shared.log(
                                        Severity::Warning,
                                        "dataplane",
                                        format!("injection failed: {e}"),
                                    );
                                }
                            }
                        }
                        Ok(Inbound::Control(bytes)) => {
                            handle_control_message(&shared, &control_for_rx, &bytes);
                        }
                        Ok(Inbound::Nothing) => {}
                        Err(TunnelError::Io(e))
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
            });
        }

        // ── OS → tunnel ───────────────────────────────────────────────────────────────────
        if let Some(dev) = device.as_deref() {
            let tx = Arc::clone(&tx);
            let stop = Arc::clone(stop);
            let shared = Arc::clone(shared);
            scope.spawn(move || {
                let mut buf = vec![0u8; MAX_INNER_LEN];
                while !stop.load(Ordering::Acquire) {
                    match dev.read_packet(&mut buf) {
                        Ok(n) => {
                            if let Err(e) = tx.lock().expect("tx mutex").send_inner(&buf[..n]) {
                                shared.log(Severity::Warning, "tunnel", format!("send failed: {e}"));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
                        Err(_) => continue,
                    }
                }
            });
        }

        // ── keepalive, statistics, and command handling ───────────────────────────────────
        let mut last_tick = Instant::now();
        let mut last_tx = 0u64;
        let mut last_rx = 0u64;

        loop {
            let command = commands.recv_timeout(Duration::from_millis(200));
            match command {
                Ok(command @ (Command::Disconnect | Command::Shutdown)) => {
                    *want = None;
                    // Teardown is not instant: the close frame goes out, every route, DNS entry
                    // and firewall rule is rolled back, and only then does the adapter go. Say
                    // what is happening, or the second or two after the press reads as nothing
                    // having happened.
                    shared.set_status(ConnectionStatus::Disconnecting);
                    if matches!(command, Command::Shutdown) {
                        ending = SessionEnd::Shutdown;
                    }
                    tx.lock().expect("tx mutex").disconnect();
                    break;
                }
                Ok(Command::Connect(id)) => {
                    // Reconnect to a different node: end this session and let the outer loop
                    // dial the new one.
                    *want = Some(id);
                    tx.lock().expect("tx mutex").disconnect();
                    break;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    *want = None;
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }

            let now = Instant::now();
            if let Err(e) = tx.lock().expect("tx mutex").keepalive_if_due(now) {
                shared.log(Severity::Warning, "tunnel", format!("keepalive failed: {e}"));
                break;
            }

            if now.duration_since(last_tick) >= Duration::from_secs(1) {
                let (tx_packets, tx_bytes) = tx.lock().expect("tx mutex").counters();
                let (rx_packets, rx_bytes, rejected) = rx.lock().expect("rx mutex").counters();

                let snapshot = StatsSnapshot {
                    tx_bytes,
                    rx_bytes,
                    tx_packets,
                    rx_packets,
                    tx_bps: (tx_bytes.saturating_sub(last_tx)) * 8,
                    rx_bps: (rx_bytes.saturating_sub(last_rx)) * 8,
                    rtt_ms: None,
                    uptime_secs: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs())
                        .saturating_sub(connected_at),
                    rejected,
                };
                last_tx = tx_bytes;
                last_rx = rx_bytes;
                last_tick = now;

                *shared.stats.lock().expect("stats mutex") = snapshot;
                shared.emit(Event::Stats(snapshot));
            }
        }

        stop.store(true, Ordering::Release);
    });

    // The control channel dies with the session; anything still waiting on it is released.
    *shared.control.lock().expect("control mutex") = None;
    shared.forwards.lock().expect("forward mutex").clear_reservations();
    // Drops every local listener: the address they are bound to is about to be removed.
    shared.set_tunnel_address(None);
    shared.emit(Event::ForwardsChanged(shared.forward_entries()));

    // Put the machine back exactly as we found it, before the adapter goes away.
    for (mutation, err) in journal.rollback_all() {
        shared.log(
            Severity::Warning,
            "netcfg",
            format!("could not undo {}: {err}", mutation.describe()),
        );
    }
    if let Some(dev) = device {
        drop(dev);
    }
    // The resolvers are back, but the answers they gave are still cached and still point
    // inside a tunnel that no longer exists.
    #[cfg(target_os = "macos")]
    crate::netcfg::macos::flush_dns_cache();
    shared.log(Severity::Info, "tunnel", "session closed");
    ending
}

#[cfg(test)]
mod tests {
    use super::{resting_status, ConnectedInfo, ConnectionStatus};

    fn connected() -> ConnectionStatus {
        ConnectionStatus::Connected(Box::new(ConnectedInfo {
            node_id: "n1".into(),
            node_name: "Amsterdam".into(),
            endpoint: "203.0.113.1:51820".into(),
            tunnel_ip: "10.7.0.2".into(),
            dns: vec!["10.7.0.1".into()],
            mtu: 1380,
            cipher: "ChaCha20-Poly1305".into(),
            connected_at: 0,
        }))
    }

    #[test]
    fn a_finished_session_does_not_leave_connected_on_screen() {
        // The bug this exists for: a disconnect ended the session and cleared the intent, but
        // left the status alone, so the UI went on saying Connected. The next press was then
        // read by the loop above — which is why disconnecting appeared to need two.
        assert_eq!(resting_status(&connected()), Some(ConnectionStatus::Disconnected));
        assert_eq!(
            resting_status(&ConnectionStatus::Disconnecting),
            Some(ConnectionStatus::Disconnected)
        );
        assert_eq!(
            resting_status(&ConnectionStatus::Handshaking { node: "Amsterdam".into() }),
            Some(ConnectionStatus::Disconnected)
        );
        assert_eq!(
            resting_status(&ConnectionStatus::Reconnecting {
                attempt: 3,
                next_in_secs: 5,
                reason: "timed out".into(),
            }),
            Some(ConnectionStatus::Disconnected)
        );
    }

    #[test]
    fn a_reason_the_user_has_to_read_survives() {
        // Failure is the one idle state that must not be flattened: "not connected" tells
        // someone whose account is blocked nothing at all about why.
        let failed = ConnectionStatus::Failed { reason: "this account is blocked".into() };
        assert_eq!(resting_status(&failed), None);
    }

    #[test]
    fn already_at_rest_is_left_alone() {
        // No event, so nothing downstream re-renders on a status that did not change.
        assert_eq!(resting_status(&ConnectionStatus::Disconnected), None);
    }
}
