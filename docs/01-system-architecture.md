# 01 — System Architecture, Network Topology, Component Diagram

## 1. Planes

The system is split into three planes that fail independently. This separation is the single
most important structural decision after the driver question.

| Plane | Purpose | Transport | If it dies |
|---|---|---|---|
| **Control plane** | Accounts, login, device enrolment, server catalogue, port-forward CRUD, billing hooks, telemetry | HTTPS/JSON to `api.example.net` | Existing tunnels keep running. No new logins, no port-forward changes. |
| **Data plane** | The tunnel itself: handshake, encryption, packet forwarding, port-forward relaying | ATP/1 over UDP (TCP/TLS fallback) directly to an edge node | Traffic stops. Kill switch engages. |
| **Management plane** | Node provisioning, config distribution, metrics, log shipping | Internal only, never reachable from clients | Fleet becomes unmanaged but keeps serving. |

**Rule:** an edge node must be able to authenticate a client and serve a tunnel using only
locally cached state. It must never make a synchronous database call on the packet path or in
the handshake path.

---

## 2. Network topology

```
                            ┌──────────────────────────────┐
                            │        CONTROL PLANE         │
                            │  api.example.net (HTTPS/TLS) │
                            │  ┌────────┐   ┌───────────┐  │
                            │  │ API    │──▶│ Postgres  │  │
                            │  │ (Rust) │   └───────────┘  │
                            │  │        │──▶│ Redis     │  │
                            │  └────────┘   └───────────┘  │
                            └───────┬──────────────┬───────┘
                     HTTPS          │              │  push/pull config
                  (login, catalogue,│              │  (mTLS, internal)
                   port-fwd CRUD)   │              │
                                    │              ▼
   ┌───────────────────┐            │     ┌────────────────────────────┐
   │  WINDOWS CLIENT   │            │     │   EDGE NODE  (Linux VPS)   │
   │                   │◀───────────┘     │   nl-ams-01  198.51.100.7  │
   │ ┌───────────────┐ │                  │   2001:db8:aeg::7          │
   │ │ Tauri UI      │ │                  │ ┌────────────────────────┐ │
   │ │ (Next.js/TS)  │ │                  │ │ aegis-node (Rust)      │ │
   │ └───────┬───────┘ │                  │ │  ATP/1 :51820 udp      │ │
   │  named pipe (CBOR)│                  │ │  ATP/1 :443   tcp/tls  │ │
   │ ┌───────▼───────┐ │   ATP/1 over UDP │ │  tun0  10.99.0.1/16    │ │
   │ │ AegisService  │◀┼══════════════════┼▶│  fd00:aeg::1/48        │ │
   │ │ (LocalSystem) │ │   encrypted      │ └───────────┬────────────┘ │
   │ └───────┬───────┘ │   tunnel         │   nftables NAT + filter    │
   │ ┌───────▼───────┐ │                  │             │              │
   │ │ Wintun / TUN  │ │                  │        eth0 │              │
   │ │ 10.99.4.23/32 │ │                  └─────────────┼──────────────┘
   │ └───────────────┘ │                                │
   │   WFP kill switch │                                ▼
   └─────────┬─────────┘                          ┌───────────┐
             │                                    │ INTERNET  │
        ┌────▼─────┐                              └───────────┘
        │ LAN      │  192.168.1.0/24                     ▲
        │ 192.168. │                                     │ inbound TCP 50000
        │ 1.50:8080│◀── port-forward target              │
        └──────────┘                              (public port forward)
```

### Addressing

| Range | Purpose |
|---|---|
| `10.99.0.0/16` | Per-node IPv4 tunnel pool. Node gateway is always `10.99.0.1`. |
| `10.99.0.0/24` | Reserved: gateway, DNS resolver (`10.99.0.53`), node services |
| `10.99.1.0/16` … | Client assignments, `/32` per device |
| `fd00:aeg:<node>::/64` | ULA v6 tunnel pool; each device gets a `/128` (plus a routed `/112` if the user pays for it) |
| Public IPv6 | Optional per-node `/64` from the VPS provider, routed to clients if available. See `04-vpn-server.md` §6. |

Clients are **isolated from each other by default**: nftables drops `tun0 → tun0` unless both
endpoints belong to the same account and the account has "device-to-device" enabled.

---

## 3. Component diagram

```
WINDOWS SIDE                                          LINUX EDGE NODE
════════════                                          ═══════════════

┌──────────────────────────────────────┐   ┌────────────────────────────────────┐
│ aegis-ui  (Tauri 2, user session)    │   │ aegis-node  (systemd, CAP_NET_ADMIN)│
│  • React/Next screens                │   │                                     │
│  • zustand store, no net logic       │   │  ┌──────────────┐  ┌──────────────┐│
│  • tauri commands ──▶ ipc client     │   │  │ listener_udp │  │ listener_tcp ││
└───────────────┬──────────────────────┘   │  │  recvmmsg    │  │  TLS 1.3     ││
                │ \\.\pipe\AegisService     │  └──────┬───────┘  └──────┬───────┘│
                │ CBOR RPC + event stream   │         └────────┬────────┘        │
┌───────────────▼──────────────────────┐   │           ┌───────▼────────┐        │
│ AegisService  (LocalSystem)          │   │           │ session_table  │        │
│                                      │   │           │ id→SessionState│        │
│ ┌────────────┐  ┌─────────────────┐  │   │           └───────┬────────┘        │
│ │ ipc::server│  │ supervisor      │  │   │      ┌────────────┴───────────┐     │
│ │ authz gate │──│ state machine   │  │   │      │                        │     │
│ └────────────┘  └────────┬────────┘  │   │ ┌────▼─────┐          ┌───────▼───┐ │
│                          │           │   │ │handshake │          │ transport │ │
│ ┌──────────────┐ ┌───────▼────────┐  │   │ │ Noise IK │          │  AEAD     │ │
│ │ netcfg       │ │ tunnel         │  │   │ └────┬─────┘          └───────┬───┘ │
│ │  • adapter   │ │  • handshake   │  │   │      │                        │     │
│ │  • routes    │ │  • AEAD        │  │   │ ┌────▼─────┐          ┌───────▼───┐ │
│ │  • DNS/NRPT  │ │  • rekey       │  │   │ │ authz    │          │ router    │ │
│ │  • MTU       │ │  • keepalive   │  │   │ │ cache    │          │ tun0 r/w  │ │
│ └──────┬───────┘ │  • migration   │  │   │ └──────────┘          └───────┬───┘ │
│        │         └───────┬────────┘  │   │                               │     │
│ ┌──────▼───────┐ ┌───────▼────────┐  │   │ ┌──────────────┐    ┌─────────▼───┐ │
│ │ killswitch   │ │ dataplane      │  │   │ │ portfwd      │    │ nft_manager │ │
│ │  WFP engine  │ │  DataPlaneDevice│ │   │ │  listeners   │    │  NAT/filter │ │
│ │  sublayer    │ │  (Wintun impl)  │ │   │ │  DNAT rules  │    └─────────────┘ │
│ └──────────────┘ └────────────────┘  │   │ └──────────────┘                    │
│                                      │   │ ┌──────────────┐  ┌──────────────┐  │
│ ┌──────────────┐ ┌────────────────┐  │   │ │ ctrl_client  │  │ metrics      │  │
│ │ portfwd_agent│ │ credstore      │  │   │ │ (to API)     │  │ prometheus   │  │
│ │  accept+splice│ │ TPM/DPAPI     │  │   │ └──────────────┘  └──────────────┘  │
│ └──────────────┘ └────────────────┘  │   └────────────────────────────────────┘
│ ┌──────────────┐ ┌────────────────┐  │
│ │ api_client   │ │ diag/logging   │  │   ┌────────────────────────────────────┐
│ │ (control API)│ │ tracing→file   │  │   │ aegis-api  (control plane, Rust)   │
│ └──────────────┘ └────────────────┘  │   │  axum • sqlx • Postgres • Redis    │
└──────────────────────────────────────┘   └────────────────────────────────────┘
```

---

## 4. Cargo workspace layout

Everything shared between client and server lives in `crates/`, so the wire format cannot drift.

```
e:\vpn\
├─ app/                      Next.js UI (static export → Tauri)
├─ src-tauri/                Tauri shell — thin; talks only to the named pipe
│   └─ src/ipc_client.rs
├─ crates/
│   ├─ aegis-proto/          ★ shared: wire format, framing, versioning, constants
│   │   ├─ src/header.rs         packet headers, type tags
│   │   ├─ src/handshake.rs      Noise message encode/decode
│   │   ├─ src/transport.rs      AEAD data packets, counters
│   │   ├─ src/replay.rs         sliding-window anti-replay
│   │   ├─ src/control.rs        in-tunnel control messages (CBOR)
│   │   └─ src/version.rs        version negotiation
│   ├─ aegis-crypto/         ★ shared: thin wrappers over aws-lc-rs + snow
│   ├─ aegis-ipc/            ★ shared: CBOR RPC types for UI ↔ service
│   ├─ aegis-service/        Windows service (bin: aegis-service.exe)
│   │   ├─ src/dataplane/        DataPlaneDevice trait + wintun impl
│   │   ├─ src/netcfg/           adapter, routes, DNS, NRPT, MTU
│   │   ├─ src/killswitch/       WFP
│   │   ├─ src/tunnel/           session state machine
│   │   ├─ src/portfwd/          local accept+splice agent
│   │   ├─ src/ipc/              named pipe server + authz
│   │   └─ src/supervisor.rs     top-level state machine
│   ├─ aegis-node/           Linux edge node (bin: aegis-node)
│   ├─ aegis-api/            Control-plane HTTP API (bin: aegis-api)
│   └─ aegis-cli/            aegisctl — diagnostics, firewall reset, headless connect
└─ docs/                     this directory
```

`aegis-proto` and `aegis-crypto` must be `no_std`-friendly-ish (no OS calls) and must build for
both `x86_64-pc-windows-msvc` and `x86_64-unknown-linux-gnu`. They contain the property tests
and the protocol fuzz targets.

---

## 5. Trust boundaries

```
   ┌─ Boundary 1 ────────────────────────────────────────────┐
   │  UI process (Medium IL, user)  →  AegisService (System) │
   │  Crossed by: named pipe. UI input is ALWAYS untrusted.   │
   └──────────────────────────────────────────────────────────┘
   ┌─ Boundary 2 ────────────────────────────────────────────┐
   │  AegisService  →  Windows kernel (driver, WFP, routes)   │
   │  Crossed by: documented Win32 APIs only.                 │
   └──────────────────────────────────────────────────────────┘
   ┌─ Boundary 3 ────────────────────────────────────────────┐
   │  Client  →  Edge node.  Hostile network in between.      │
   │  Crossed by: ATP/1. Every byte authenticated.            │
   └──────────────────────────────────────────────────────────┘
   ┌─ Boundary 4 ────────────────────────────────────────────┐
   │  Edge node  →  Control plane. mTLS, node identity cert.  │
   └──────────────────────────────────────────────────────────┘
   ┌─ Boundary 5 ────────────────────────────────────────────┐
   │  Internet  →  forwarded public port  →  client's LAN.    │
   │  The most dangerous boundary in the system. See doc 07.  │
   └──────────────────────────────────────────────────────────┘
```

---

## 6. Runtime state machine (client supervisor)

Every system mutation (adapter up, route add, DNS set, WFP filter add) happens inside a state
transition and is recorded in a rollback journal. No other component touches the OS.

```
                  ┌──────────┐
                  │ Disabled │◀──────────────────────────────┐
                  └────┬─────┘                               │
                       │ user: Connect                       │ user: Disconnect
                  ┌────▼─────────┐                           │ (always tears down
                  │ Authenticating│──fail──▶ Failed ─────────┤  in reverse order)
                  └────┬─────────┘                           │
                       │ token + node selected               │
                  ┌────▼──────────┐                          │
      ┌──────────▶│ ArmingFirewall│  (WFP: block-all + allow node IP)
      │           └────┬──────────┘                          │
      │                │                                     │
      │           ┌────▼──────────┐                          │
      │           │  Handshaking  │──timeout/reject──┐       │
      │           └────┬──────────┘                  │       │
      │                │ keys established            │       │
      │           ┌────▼──────────┐                  │       │
      │           │ ConfiguringNet│  adapter/IP/routes/DNS/MTU
      │           └────┬──────────┘                  │       │
      │                │                             │       │
      │           ┌────▼──────────┐                  │       │
      │           │   Connected   │──────────────────┼───────┘
      │           └────┬──────────┘                  │
      │                │ keepalive lost / net change │
      │           ┌────▼──────────┐                  │
      └───backoff─│  Reconnecting │◀─────────────────┘
                  └───────────────┘
                  (firewall stays armed the whole time — this is the kill switch)
```

The critical ordering rule: **the firewall is armed before the handshake starts and disarmed
only after the adapter is torn down.** There is no window in which traffic can leave over the
physical NIC while the app believes it is protected.
