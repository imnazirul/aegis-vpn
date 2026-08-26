# 03 — Windows Client Architecture

Covers deliverables 5 (client architecture), 6 (Windows networking architecture),
15 (Windows service architecture) and 16 (IPC design).

---

## 1. Process model

| Process | Token | Lifetime | Responsibilities |
|---|---|---|---|
| `aegis-service.exe` | LocalSystem, SCM-managed, auto-start | Machine boot → shutdown | Everything privileged: adapter, routes, DNS, WFP, tunnel, crypto, port-forward relaying, credential storage |
| `aegis-ui.exe` (Tauri) | Interactive user, Medium IL, **no elevation** | User session | Rendering, user intent, nothing else |
| `aegisctl.exe` | Admin when needed | On demand | Diagnostics, `reset-firewall`, headless connect, support bundle |

**Non-negotiable:** the UI never opens a socket to the VPN server, never touches the routing
table, never loads `wintun.dll`, never sees a private key. If the UI process is compromised the
attacker gets the ability to *ask* for a connection, not to reconfigure the machine's network.

Why a service rather than an elevated helper launched on demand:
- It must run before any user logs in (auto-connect, block-at-boot).
- It must survive user logoff/fast-user-switching without dropping the tunnel.
- It gives us one owner of all system state, which is what makes rollback tractable.

---

## 2. Windows networking technology choices, and why

| Need | API / technology | Why this and not the alternative |
|---|---|---|
| Virtual L3 interface | `DataPlaneDevice` trait → Wintun (`wintun.dll`) initially | See `00-overview.md` §1. L3 (TUN) not L2 (TAP): we do not want to implement ARP/NDP, and we save 14 bytes per packet. |
| Create/remove the adapter | `SetupAPI` / `devcon`-equivalent via the driver's own API (`WintunCreateAdapter`) | Driver-specific; hidden behind the trait. |
| Assign IP addresses | `CreateUnicastIpAddressEntry` (iphlpapi) | Direct, synchronous, no `netsh` process spawn, returns real error codes. `netsh` is a fork/exec, is localized, and its output is unparseable. |
| Routing | `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` (`MIB_IPFORWARD_ROW2`) | Same reasons. Also lets us set the metric precisely, which decides whether we actually win over Ethernet. |
| Read current routes / best route | `GetIpForwardTable2`, `GetBestRoute2` | Needed to compute the host route to the VPN server before we hijack the default route. |
| Interface metrics / MTU | `SetIpInterfaceEntry` (`MIB_IPINTERFACE_ROW`) — set `NlMtu`, `Metric`, disable `UseAutomaticMetric` | One call sets MTU and metric atomically per family. |
| Detect network changes | `NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange`, plus `NLM` (`INetworkListManager`) COM events | Event-driven roaming detection. Polling the routing table is the classic mistake — it is both slow and racy. |
| Firewall / kill switch | **Windows Filtering Platform** (`fwpuclnt.dll`: `FwpmEngineOpen0`, `FwpmTransactionBegin0`, `FwpmFilterAdd0`, …) | The only mechanism that is invisible to the user, not editable by the user, applies before Windows Firewall's own rules if we choose our sublayer weight, and is removed automatically if our process dies. `netsh advfirewall` rules persist after a crash, can be deleted by the user or by group policy, and take effect asynchronously. |
| DNS assignment | `SetInterfaceDnsSettings` (Win10 2004+), fallback: registry `Tcpip\Parameters\Interfaces\{GUID}\NameServer` + `DnsFlushResolverCache` | Public API exists on modern Windows; fallback path required for older builds. |
| DNS policy | **NRPT** — `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\<rule>` | Forces name resolution for a namespace to specific servers regardless of interface. This is the mechanism that actually stops leaks. |
| Smart multi-homed name resolution | Policy `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution = 1` | Without it Windows queries every adapter's DNS in parallel and takes the first answer. Classic leak. |
| Credential storage | CNG `NCryptCreatePersistedKey` with `MS_PLATFORM_CRYPTO_PROVIDER` (TPM 2.0), fallback `CryptProtectData` (DPAPI, machine scope) | Device key becomes non-exportable, bound to the machine. |
| Service plumbing | `windows-service` crate (`StartServiceCtrlDispatcher`, `SetServiceStatus`) | Standard. Handle `SERVICE_CONTROL_STOP`, `_SHUTDOWN`, `_POWEREVENT`, `_SESSIONCHANGE`. |
| Power/sleep | `SERVICE_CONTROL_POWEREVENT` (`PBT_APMRESUMEAUTOMATIC`, `PBT_APMSUSPEND`) | Resume from sleep is a guaranteed tunnel-death event; handle it explicitly instead of waiting for keepalive timeouts. |
| Logging | ETW via `tracing` + a rolling file sink; Windows Event Log for service lifecycle only | ETW for high-volume diagnostics, Event Log for what an admin looks at. |
| Sockets | Winsock2, `WSARecvFrom`/`WSASendTo`, optionally RIO on the fast path | See §6 on batching. |

### APIs we deliberately do not use

- **`netsh`** anywhere. Fork/exec per operation, localized output, no structured errors.
- **RRAS / `Windows.Networking.Vpn`** in v1 (kept as `VpnPlatformDevice` for a future MSIX build).
- **IP Helper's `SetIpNetEntry2`** — we are L3, we do not manage a neighbour table.
- **Raw sockets** for injection: Windows removed most raw-socket capability; the adapter is the
  supported path.

---

## 3. Service module map

```
aegis-service/src/
├─ main.rs               service entry, SCM dispatcher, panic hook → event log
├─ supervisor.rs         the state machine from 01 §6; owns ALL other modules
├─ config.rs             machine-wide settings (ProgramData), schema-versioned
├─ ipc/
│   ├─ server.rs         named pipe server, per-connection task
│   ├─ authz.rs          peer identification + capability check   ← §7
│   └─ events.rs         server→UI event stream (status, stats, logs)
├─ dataplane/
│   ├─ mod.rs            DataPlaneDevice trait
│   ├─ wintun.rs         Wintun implementation (dynamic load, version check)
│   ├─ ring.rs           packet buffer pool, no per-packet allocation
│   └─ pump.rs           rx/tx pump threads, batching
├─ tunnel/
│   ├─ session.rs        handshake driver, key schedule, rekey timer
│   ├─ transport.rs      seal/open, counters, replay window
│   ├─ path.rs           UDP/TCP path abstraction, migration, keepalive
│   ├─ probe.rs          MTU probing, RTT estimation
│   └─ reconnect.rs      backoff, node reselection, resume
├─ netcfg/
│   ├─ adapter.rs        create/destroy, IP assignment, MTU, metric
│   ├─ routes.rs         route add/remove + rollback journal
│   ├─ dns.rs            interface DNS, NRPT, smart-resolution policy
│   ├─ snapshot.rs       pre-connect capture of system state for restore
│   └─ journal.rs        transactional apply/rollback of all of the above
├─ killswitch/
│   ├─ wfp.rs            engine session, provider, sublayer, filters
│   ├─ rules.rs          rule set construction from policy
│   └─ recovery.rs       detect + clean orphaned filters at startup
├─ portfwd/
│   ├─ agent.rs          TCP accept+splice, UDP session table
│   ├─ policy.rs         local destination allowlist, caps
│   └─ audit.rs          structured per-connection audit records
├─ credstore/
│   ├─ tpm.rs            NCrypt persisted key, non-exportable
│   ├─ dpapi.rs          fallback
│   └─ tokens.rs         refresh-token storage, rotation
├─ api_client.rs         control-plane HTTPS client (rustls, pinned)
└─ diag/
    ├─ stats.rs          counters (atomics), 1 Hz rollup
    ├─ bundle.rs         support bundle generation (redacted)
    └─ selftest.rs       "why is it not working" checks
```

---

## 4. Network configuration as a transaction

Every mutation goes through `netcfg::journal`:

```rust
pub enum SysMutation {
    AddRoute(MIB_IPFORWARD_ROW2),
    SetInterfaceMtu { luid: NET_LUID_LH, family: Family, mtu: u32 },
    SetInterfaceMetric { luid: NET_LUID_LH, family: Family, metric: u32 },
    SetInterfaceDns { luid: NET_LUID_LH, servers: Vec<IpAddr> },
    AddNrptRule { name: String, namespaces: Vec<String>, servers: Vec<IpAddr> },
    SetPolicyDword { key: String, value_name: String, value: u32 },
    AddIpAddress { luid: NET_LUID_LH, addr: IpAddr, prefix: u8 },
}

impl Journal {
    /// Applies the mutation, recording the exact inverse operation needed to undo it,
    /// including the PREVIOUS value where the mutation is a "set" rather than an "add".
    fn apply(&mut self, m: SysMutation) -> Result<()>;
    /// Undo everything, newest first. Never fails; logs and continues on individual errors.
    fn rollback_all(&mut self);
}
```

The journal is also **persisted** to `%ProgramData%\Aegis\journal.cbor` after every apply, and
replayed-in-reverse at service startup. That is how we clean up after a crash or a hard power
loss: on boot, before doing anything else, the service reverses any journal it finds.

### Default-route hijack

We do **not** delete the existing default route. Instead:

```
add   0.0.0.0/1        via 10.99.0.1  dev Wintun  metric 5
add   128.0.0.0/1      via 10.99.0.1  dev Wintun  metric 5
add   ::/1             via fd00:aeg::1 dev Wintun metric 5
add   8000::/1         via fd00:aeg::1 dev Wintun metric 5
add   198.51.100.7/32  via <old gw>   dev Ethernet metric 5   ← the node, pinned to physical
```

Two /1 routes beat 0.0.0.0/0 on longest-prefix match without touching it. Restoring is then
just deleting our own routes — we never have to reconstruct someone else's default route, which
is the operation that goes wrong and leaves users offline.

The host route to the node must be recomputed on every network change (`GetBestRoute2`), because
the physical gateway changes when the user moves between Wi-Fi networks.

**Excluded destinations** (also pinned to the physical NIC): DHCP server, local subnet(s) if
LAN access is enabled, and any user-configured split-tunnel entries.

---

## 5. Kill switch: exact WFP design

```
Provider:  {GUID} "Aegis VPN"                     (non-persistent unless boot-block enabled)
Sublayer:  {GUID} "Aegis Kill Switch", weight 0xFFF0
           ↑ high weight → our sublayer is evaluated with high priority relative to
             the built-in firewall sublayer, so our BLOCK is not overridden by a
             permissive Windows Firewall rule.

Filters, all inside ONE FwpmTransaction (atomic — there is never a half-armed state):

 layer FWPM_LAYER_ALE_AUTH_CONNECT_V4 / _V6
   w=15  PERMIT  appId == aegis-service.exe  AND  remoteIp == <node ip>  AND remotePort == <port>
   w=14  PERMIT  interfaceIndex/LUID == wintun LUID
   w=13  PERMIT  remoteIp == 127.0.0.0/8 | ::1
   w=12  PERMIT  DHCP (udp 67/68), and IPv6 RA/NDP if v6 is in use
   w=11  PERMIT  localSubnet  (ONLY if "Allow LAN access" is enabled)
   w=10  PERMIT  appId == aegis-service.exe AND remoteIp in <port-forward target allowlist>
   w= 0  BLOCK   <no condition>            ← catch-all

 layer FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 / _V6      (inbound, same shape)
 layer FWPM_LAYER_OUTBOUND_IPPACKET_V4 / _V6         (catches non-ALE traffic e.g. raw/ICMP)
 layer FWPM_LAYER_ALE_BIND_REDIRECT_V4               (only if we later add per-app routing)

DNS-specific hardening (added on top when connected):
   w=16  BLOCK   udp/tcp remotePort == 53   AND interfaceLUID != wintun
   w=16  BLOCK   tcp remotePort == 853      AND interfaceLUID != wintun
   w=16  BLOCK   tcp remotePort == 443      AND remoteIp in <DoH bootstrap IP list>
                                            AND interfaceLUID != wintun
```

### Engine session lifetime — the critical detail

```rust
let session = FWPM_SESSION0 {
    flags: FWPM_SESSION_FLAG_DYNAMIC,   // ← filters are destroyed when this handle closes
    ..Default::default()
};
FwpmEngineOpen0(None, RPC_C_AUTHN_DEFAULT, None, Some(&session), &mut engine)?;
```

With `FWPM_SESSION_FLAG_DYNAMIC`, **every object added through this engine handle is
automatically deleted by the kernel when the handle closes — including when the process
crashes or is killed.** This is what makes the kill switch safe to ship: the worst case is the
user's Internet comes back, not that their machine is permanently offline.

For the opt-in "block at boot" mode we additionally add a small, separate, **persistent**
filter set (`FWPM_FILTER_FLAG_PERSISTENT` + `FWPM_PROVIDER_FLAG_PERSISTENT`) plus a boot-time
filter (`FWPM_FILTER_FLAG_BOOTTIME`) that blocks everything until the service starts and takes
over. This mode ships with:
- a loud UI warning,
- `aegisctl reset-firewall` (also runnable from Safe Mode),
- and an automatic disarm if the service starts and finds it cannot reach any node for 10
  minutes **and** the user has enabled "auto-disarm on prolonged failure".

### Orphan recovery

At startup, `killswitch::recovery` enumerates filters by our provider GUID and deletes any it
finds (they can only be leftovers from a persistent-mode crash), then reverses `journal.cbor`.

---

## 6. Datapath performance design

The naive loop — read one packet, encrypt it, `sendto` one packet — costs two syscalls per
packet and will cap out well below a gigabit. Design for batching from the start even if the
first prototype is naive:

- **Wintun** exposes a ring buffer; `WintunReceivePacket` in a tight loop drains many packets
  per wakeup with no syscall per packet. Do the same on send.
- **UDP send**: batch with `WSASendMsg` on a connected socket; on Windows there is no
  `sendmmsg`, so the realistic wins are (a) a connected socket to skip per-send address
  resolution, (b) large socket buffers (`SO_SNDBUF` 4 MB), (c) RIO (`Registered I/O`) if
  measurements justify the complexity.
- **Threading**: two pumps (OS→tunnel, tunnel→OS). Crypto is per-packet independent, so if one
  core is not enough, shard by inner flow hash across N worker threads with per-shard send
  counters. Counters must then be partitioned (high byte = shard id) so they never collide —
  design the counter space for this *now*, because retrofitting it is a protocol change.
- **Buffers**: a slab pool of MTU-sized buffers. Zero allocation on the packet path. Enforce
  with a `#[deny]` lint plus a bench that asserts no allocation.
- **Measure from Phase 2**: `iperf3` through the tunnel, packets/sec, CPU per Gbps, p99 latency
  added. Put the numbers in CI as a regression gate.

Realistic target for a user-mode Windows tunnel with ChaCha20-Poly1305 on a modern laptop:
**500 Mbps–1.5 Gbps** single-flow. Anything claiming much more is either using AES-NI with
GSO-style batching or measuring loopback.

---

## 7. IPC design (UI ↔ service)

### Transport

`\\.\pipe\Aegis\control` — a named pipe, message mode, created with an explicit security
descriptor:

```
D:(A;;GA;;;SY)                 SYSTEM: full
  (A;;GA;;;BA)                 Administrators: full
  (A;;0x12019b;;;<user SID>)   the CURRENT interactive user: read/write/query only
S:(ML;;NW;;;ME)                Mandatory label: Medium IL, no write-up prohibition needed
```

The user SID is resolved at service start and refreshed on `SERVICE_CONTROL_SESSIONCHANGE`, so
on a multi-user machine only the console user's UI can talk to the service.

### Peer verification

On each connection the service:
1. `GetNamedPipeClientProcessId` → PID.
2. Opens the process, gets the image path via `QueryFullProcessImageName`.
3. Verifies the image is Authenticode-signed by **our** publisher (`WinVerifyTrust` +
   certificate subject/thumbprint check). In debug builds this is replaced by a build-flagged
   allowlist, never by "skip the check".
4. `ImpersonateNamedPipeClient` → get the client token → check it is the same session and not
   an elevated-to-something-else token; record the SID for the audit log.

This is defence in depth, not a security boundary by itself (a malicious admin can do anything),
but it stops "random user-mode malware drives the VPN service" trivially.

### Wire format

Length-prefixed CBOR, request/response plus a server-push event stream on the same pipe.

```rust
// crates/aegis-ipc/src/lib.rs  — shared by service and Tauri shell
#[derive(Serialize, Deserialize)]
pub struct Envelope { pub id: u64, pub body: Message }

#[derive(Serialize, Deserialize)]
pub enum Message {
    // ── UI → service ──────────────────────────────────────────────
    Req(Request),
    // ── service → UI ──────────────────────────────────────────────
    Resp(u64, Result<Response, IpcError>),
    Event(Event),
}

#[derive(Serialize, Deserialize)]
pub enum Request {
    GetStatus,
    Login { username: String, password: Secret<String>, totp: Option<String> },
    Logout,
    ListNodes { refresh: bool },
    Connect { node_id: Option<NodeId>, options: ConnectOptions },
    Disconnect,
    SetSetting { key: SettingKey, value: SettingValue },
    ListPortForwards,
    CreatePortForward { public_port: Option<u16>, proto: Proto,
                        target: SocketAddr, label: String },
    DeletePortForward { id: ForwardId },
    SetPortForwardEnabled { id: ForwardId, enabled: bool },
    GetLogs { since: Option<u64>, level: LevelFilter, max: u32 },
    RunSelfTest,
    BuildSupportBundle,
    ResetFirewall,          // requires an elevated caller
}

#[derive(Serialize, Deserialize)]
pub enum Event {
    StatusChanged(ConnectionStatus),   // Disabled|Authenticating|Handshaking|Connected|…
    Stats(StatsSnapshot),              // 1 Hz: bytes up/down, pps, rtt_ms, since
    LogLine(LogRecord),
    PortForwardStateChanged(ForwardId, ForwardState),
    NodeListUpdated,
    Notice(NoticeKind, String),        // "kill switch engaged", "reconnecting", …
}
```

### Authorization rules inside the service

The UI can *request*; the service *decides*. Concretely:

| Request | Service-side check |
|---|---|
| `Connect` | User is authenticated; node exists in the signed catalogue; the requested options are within the account's plan |
| `CreatePortForward` | Target must pass `portfwd::policy` — never a wildcard, never a broadcast/multicast address, never an address outside the machine's own IPs and configured LAN prefixes unless "arbitrary destination" is explicitly enabled by an admin policy |
| `SetSetting` | Settings that weaken security (kill switch off, LAN access on, split tunnel) can be locked by machine policy (`HKLM\SOFTWARE\Policies\Aegis`) |
| `ResetFirewall` | Caller token must be elevated (`TokenElevation`) |
| Everything | Rate-limited per connection; malformed CBOR closes the pipe and logs |

The Tauri side is a thin client in `src-tauri/src/ipc_client.rs`; React never sees the pipe.
Tauri commands are 1:1 with `Request` variants, and the event stream is re-emitted as Tauri
events. **No `tauri::command` may take a raw pointer, path, or command line from the frontend.**

---

## 8. UI architecture (Next.js 16 + Tauri 2)

> Note for implementers: this repo pins Next.js 16.3.3, whose conventions differ from older
> Next. Read `node_modules/next/dist/docs/` before writing app code, per `AGENTS.md`.

Static export (`output: 'export'`) so Tauri serves files from disk with no Node runtime.

```
app/
├─ layout.tsx            shell, theme, event-bus provider
├─ page.tsx              Dashboard: big connect button, status, IP, stats, latency
├─ servers/page.tsx      node list: load, latency, country, favourite
├─ forwards/page.tsx     port-forward CRUD, per-rule live connection counts
├─ settings/page.tsx     autoconnect, kill switch, DNS, LAN access, protocol/transport
├─ logs/page.tsx         live log tail + filter + "export support bundle"
└─ components/…
lib/
├─ ipc.ts                typed wrapper over Tauri commands (generated from Rust types)
└─ store.ts              zustand; single source of truth is the service, never local guesses
```

Type generation: `ts-rs` or `specta` emits TypeScript from the `aegis-ipc` Rust types at build
time. The UI cannot drift from the service contract.

**UI rule to enforce in review:** the UI displays state the service reports. It never infers
"we are probably connected" from a timer, never caches credentials, never decides whether a
port forward is allowed.
