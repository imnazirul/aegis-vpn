# 07 — Port Forwarding (AirVPN/Eddie-style), Integrated Into ATP/1

This is a first-class subsystem, not a NAT rule. It reuses the existing tunnel end to end:

```
Internet
   ↓
Edge node network stack (nftables / conntrack)
   ↓
Forwarding engine  (owns the public port, owns the rule lifecycle)
   ↓
ATP/1 encrypted tunnel   ← the SAME session that carries the user's normal traffic
   ↓
Windows AegisService → portfwd_agent
   ↓
Local TCP/UDP socket → 192.168.1.50:20595
```

There is no second networking system, no HTTP relay, and no separate authenticated channel.
Forwarded bytes travel as ordinary inner IP packets in `PacketType::Data`; forwarding *control*
travels as `PacketType::Control` messages defined in `05-tunnel-protocol.md` §12.

---

## 1. The five design decisions that shape everything else

### D1 — The node never learns the user's LAN

The edge node's rule is only `(public_ip, protocol, public_port) → device_tunnel_ip:public_port`.
`local_host` and `local_port` are **client-side only**. The node does not receive them, does not
store them, and cannot log them.

Consequences: the user can change `local_host`/`local_port` with no server-side change at all;
a compromised edge node learns nothing about the user's internal network topology; and the DNAT
rule is stable for the life of the session.

### D2 — Authority flows control plane → node → client. Never client → node.

```
 UI ──▶ AegisService ──▶ Control-plane API (user-authenticated HTTPS)
                              │  creates/validates/allocates
                              ▼
                          Edge node (mTLS push)      ← the ONLY source of forwarding authority
                              │  ForwardSync over the tunnel
                              ▼
                          Client portfwd_agent       ← may only REPORT, never REQUEST
```

A compromised or malicious client **cannot** cause a port to be opened on the node. The tunnel
control channel carries `ForwardSync` (node→client) and `ForwardAck` / `ForwardStatus` /
`ForwardStats` / `ProbeObserved` (client→node). Nothing a client sends creates, moves or
retargets a public port.

### D3 — The rule outlives the session

Rules live in the database and are never deleted because a device went offline. A rule is
*configured* (durable) and separately *active* (a function of whether the owning device has a
live session). Offline is a status, not a deletion.

### D4 — Kernel DNAT, not a userspace relay, on the node

The node uses nftables DNAT and lets conntrack handle the return path. Rejected alternative: a
userspace TCP relay on the node, which would double CPU, hide the real client source IP, and
re-introduce a stream layer we do not need. Because the outer transport is UDP, the inner TCP
connection is a genuine end-to-end TCP connection between the Internet peer and the user's
Windows machine — **no TCP-over-TCP**.

### D5 — TCP+UDP on one port = two allocations, one rule

The uniqueness constraint is on `(pool, protocol, public_port)`. A `TCP+UDP` rule holds two
`port_allocations` rows. This is what makes "same number for both protocols" work without
weakening the guarantee that two accounts can never claim the same public port.

---

## 2. Object model

```rust
pub struct ForwardedPort {
    pub id:            ForwardId,        // uuid v7
    pub account_id:    AccountId,
    pub device_id:     Option<DeviceId>, // None = "any of my devices" is NOT allowed in v1; see §9
    pub public_port:   u16,
    pub protocol:      Protocol,         // Tcp | Udp | TcpUdp   (extensible, see below)
    pub ip_layer:      IpLayer,          // V4 | V6 | Both
    pub local_host:    LocalHost,        // Loopback | Ip(IpAddr) | Hostname(String)
    pub local_port:    u16,
    pub enabled:       bool,
    pub notes:         String,           // ≤ 128 chars, user-visible label
    pub ddns_hostname: Option<String>,
    pub created_at:    DateTime<Utc>,
    pub updated_at:    DateTime<Utc>,
    pub status:        ForwardStatus,    // DERIVED, never user-writable
}

#[non_exhaustive]                        // ← §5 "must allow additional protocols later"
pub enum Protocol { Tcp, Udp, TcpUdp }

impl Protocol {
    /// The allocation rows this rule requires. Adding SCTP/DCCP later only extends this.
    pub fn wire_protocols(&self) -> &'static [WireProto] {
        match self { Tcp => &[TCP], Udp => &[UDP], TcpUdp => &[TCP, UDP] }
    }
}

pub enum IpLayer { V4, V6, Both }

pub enum ForwardStatus {
    Active,          // rule installed on a node, device online, listener bound
    Disabled,        // enabled = false
    DeviceOffline,   // configured, waiting for the device to reconnect
    PortConflict,    // the node or the client could not bind/install
    ServerError,     // node reported a failure applying the rule
    Testing,         // a Test Open is in flight
    Blocked,         // an administrator disallowed this port/protocol after creation
    Unknown,         // no recent report; shown while status is stale
}
```

`ip_layer` is honoured from day one at the *model* and *API* level. If a node has no routed
IPv6 (`04-vpn-server.md` §6) it reports `ipv6_forwarding: false` in its capabilities and a
`V6`/`Both` rule degrades to `V4` with an explicit `Notice` shown in the UI — the rule is not
rejected and no schema change is needed when v6 arrives.

---

## 3. Port allocation

### 3.1 Scope — the decision and its cost

**Allocation is global within an *allocation pool*.** A pool is a named set of public IP
addresses spread across the fleet; every account belongs to exactly one pool.

Why global rather than per-node: the user's port number and DDNS hostname must stay the same
when they switch from `nl-ams-01` to `us-nyc-03`. That is the AirVPN behaviour people expect,
and it is what makes a forwarded port usable for a game server or a seedbox.

**The cost, stated plainly:** a pool over range `10000–60000` holds 50,000 port numbers. At a
20-port-per-account limit, one pool saturates at ~2,500 accounts, and realistically much earlier
because of quarantine (§3.3) and because most users take fewer ports. Capacity planning:

| Lever | Effect |
|---|---|
| Add a public IPv4 to each node and create a second pool | Doubles capacity; users are assigned to a pool at signup and can be migrated (their ports move with them, DDNS updates automatically) |
| Widen the allowed range | `1024–65535` minus blocklist ≈ 64,000; modest gain, more collisions with well-known services |
| Lower the per-account limit | Direct linear effect |
| Per-node scope for a "basic" plan | Larger capacity, port not portable between nodes — offer as a cheaper tier |

Set `pool.capacity_alarm_pct = 70` and alert. Do not discover this at 100%.

### 3.2 Algorithm

```
allocate(account, pool, requested_port: Option<u16>, protocols: &[WireProto]) -> Result<u16>

policy = effective_policy(account)          // global → plan → account override (§11)

if let Some(p) = requested_port:
    ensure p ∈ policy.allowed_ranges
    ensure p ∉ policy.blocked_ports
    BEGIN
      INSERT INTO port_allocations (pool_id, protocol, public_port, …)
        SELECT … FOR each proto in protocols
      ON CONFLICT DO NOTHING
      if rows_inserted != protocols.len():
          ROLLBACK  →  Err(PortUnavailable { port: p, protocol: <the conflicting one> })
      COMMIT
    return p

else:                                        // automatic
    for attempt in 0..16:
        p = uniform_random(policy.auto_alloc_range)     // random, NOT sequential — §12
        if p ∈ policy.blocked_ports: continue
        try the same transactional insert; on success return p
    // pool is dense: fall back to a deterministic scan from a random offset
    for p in ring_scan(policy.auto_alloc_range, start = random_offset):
        try insert; on success return p
    Err(PoolExhausted)
```

Race-freedom comes from the database's unique constraint, not from application locking, so the
API can run on many replicas. `ON CONFLICT DO NOTHING` + row-count check is the whole mechanism.

Random selection matters: sequential allocation would let anyone who obtains one port infer the
existence and approximate creation time of other users' ports, and would make squatting on the
"next" port trivial.

### 3.3 Release and quarantine

When a rule is deleted or its protocol narrows, the freed `port_allocations` rows are **not**
deleted. They are marked `released_at = now()` and `reserved_until = now() + policy.quarantine`
(**default 7 days**). A quarantined row still blocks reallocation.

This is a security control, not tidiness. Internet peers, trackers, DNS caches and NAT tables
keep sending to a public port long after the user gives it up. Without quarantine, the next
account to be allocated that number inherits a stream of someone else's inbound traffic — and
in the worst case someone else's inbound *connections* to a service that expects to be theirs.

A reaper job deletes rows past `reserved_until`.

---

## 4. Database schema (PostgreSQL)

Core account/device/session tables live in `09-data-and-api.md`; the forwarding-owned tables
are here.

```sql
-- ─────────────────────────── allocation pools ───────────────────────────
CREATE TABLE allocation_pools (
    id              uuid PRIMARY KEY,
    name            text NOT NULL UNIQUE,
    auto_range      int4range NOT NULL,           -- e.g. [10000,60000)
    allowed_ranges  int4range[] NOT NULL,
    blocked_ports   integer[] NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pool_public_ips (
    pool_id         uuid NOT NULL REFERENCES allocation_pools(id),
    node_id         uuid NOT NULL REFERENCES nodes(id),
    public_ip       inet NOT NULL,
    family          smallint NOT NULL,            -- 4 | 6
    PRIMARY KEY (node_id, public_ip),
    UNIQUE (pool_id, node_id, family)             -- one v4 + one v6 per pool per node
);

-- ─────────────────────────── forwarding rules ───────────────────────────
CREATE TYPE forward_protocol AS ENUM ('tcp','udp','tcp_udp');
CREATE TYPE wire_protocol    AS ENUM ('tcp','udp');       -- extensible: add 'sctp' later
CREATE TYPE ip_layer         AS ENUM ('v4','v6','both');
CREATE TYPE forward_status   AS ENUM ('active','disabled','device_offline',
                                      'port_conflict','server_error','testing',
                                      'blocked','unknown');

CREATE TABLE forwarded_ports (
    id              uuid PRIMARY KEY,
    account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id       uuid     REFERENCES devices(id) ON DELETE SET NULL,
    pool_id         uuid NOT NULL REFERENCES allocation_pools(id),
    public_port     integer NOT NULL CHECK (public_port BETWEEN 1 AND 65535),
    protocol        forward_protocol NOT NULL,
    ip_layer        ip_layer NOT NULL DEFAULT 'v4',
    local_host      text NOT NULL DEFAULT '127.0.0.1',
    local_port      integer NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
    enabled         boolean NOT NULL DEFAULT true,
    notes           text NOT NULL DEFAULT '' CHECK (length(notes) <= 128),
    status          forward_status NOT NULL DEFAULT 'unknown',
    status_detail   text,
    status_at       timestamptz NOT NULL DEFAULT now(),
    generation      bigint NOT NULL DEFAULT 1,     -- bumped on every change; drives ForwardSync
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON forwarded_ports (account_id);
CREATE INDEX ON forwarded_ports (device_id) WHERE enabled;
CREATE INDEX ON forwarded_ports (pool_id, public_port);

-- ─────────────────────────── the uniqueness guarantee ───────────────────
CREATE TABLE port_allocations (
    id              bigserial PRIMARY KEY,
    pool_id         uuid NOT NULL REFERENCES allocation_pools(id),
    protocol        wire_protocol NOT NULL,
    public_port     integer NOT NULL,
    forwarded_port_id uuid REFERENCES forwarded_ports(id) ON DELETE SET NULL,
    account_id      uuid     REFERENCES accounts(id) ON DELETE SET NULL,
    released_at     timestamptz,
    reserved_until  timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),

    -- ★ THE constraint. TCP and UDP may share a number; two accounts may not.
    CONSTRAINT uq_pool_proto_port UNIQUE (pool_id, protocol, public_port)
);
CREATE INDEX ON port_allocations (forwarded_port_id);
CREATE INDEX ON port_allocations (reserved_until) WHERE released_at IS NOT NULL;
```

> Note on the requirement's suggested `UNIQUE(server_id, public_ip, public_port, protocol)`:
> that constraint is correct for *per-node* scope. We generalise `server_id, public_ip` to
> `pool_id` because a pool is exactly "the set of (node, public_ip) pairs on which this port
> must be reserved". If you choose per-node scope instead, create one pool per node and the
> schema is unchanged.

```sql
-- ─────────────────────────── live connection tracking ───────────────────
CREATE TABLE forwarding_connections (
    id              bigserial PRIMARY KEY,
    forwarded_port_id uuid NOT NULL REFERENCES forwarded_ports(id) ON DELETE CASCADE,
    session_id      uuid NOT NULL REFERENCES vpn_sessions(id),
    protocol        wire_protocol NOT NULL,
    peer_ip         inet NOT NULL,
    peer_port       integer NOT NULL,
    started_at      timestamptz NOT NULL DEFAULT now(),
    ended_at        timestamptz,
    end_reason      text,                   -- closed|reset|idle_timeout|denied|device_down|limit
    bytes_in        bigint NOT NULL DEFAULT 0,
    bytes_out       bigint NOT NULL DEFAULT 0
) PARTITION BY RANGE (started_at);          -- monthly partitions; retention per policy
CREATE INDEX ON forwarding_connections (forwarded_port_id, started_at DESC);
```

Audit volume is real: a busy forwarded port produces thousands of rows per hour. Ship
**aggregates** by default (1-minute buckets per rule) and full per-connection rows only when the
account or the administrator enables detailed logging, with a documented retention period. The
client sends `ForwardConnEvent` only when detailed logging is on.

```sql
-- ─────────────────────────── DDNS ───────────────────────────────────────
CREATE TABLE ddns_records (
    id              uuid PRIMARY KEY,
    account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    hostname        text NOT NULL UNIQUE,        -- 'abc123' → abc123.p.yourvpn.com
    target_type     text NOT NULL CHECK (target_type IN ('forward','device')),
    forwarded_port_id uuid REFERENCES forwarded_ports(id) ON DELETE CASCADE,
    device_id       uuid REFERENCES devices(id) ON DELETE CASCADE,
    current_v4      inet,
    current_v6      inet,
    last_update     timestamptz,
    update_count    integer NOT NULL DEFAULT 0,
    CHECK ((target_type = 'forward' AND forwarded_port_id IS NOT NULL)
        OR (target_type = 'device'  AND device_id IS NOT NULL))
);

-- ─────────────────────────── admin policy ───────────────────────────────
CREATE TABLE forwarding_policies (
    id                    uuid PRIMARY KEY,
    scope                 text NOT NULL CHECK (scope IN ('global','plan','account')),
    plan_id               uuid REFERENCES plans(id),
    account_id            uuid REFERENCES accounts(id),
    max_ports             integer,
    allowed_ranges        int4range[],
    blocked_ports         integer[],
    auto_alloc_range      int4range,
    allow_tcp             boolean,
    allow_udp             boolean,
    allow_ipv6            boolean,
    allow_nonlocal_target boolean,     -- may local_host be something other than this machine?
    max_conns_per_rule    integer,
    max_new_conns_per_sec integer,
    max_udp_flows         integer,
    bandwidth_kbps_in     integer,
    bandwidth_kbps_out    integer,
    quarantine_days       integer,
    detailed_logging      boolean,
    updated_at            timestamptz NOT NULL DEFAULT now()
);
```

Resolution order: `account` override → `plan` → `global`, field by field (`COALESCE`). Nothing
is hardcoded in the binaries; the shipped `global` row is a seed migration.

---

## 5. Control-plane API

All endpoints require a user session (bearer token) and enforce ownership. All mutations are
audit-logged with actor, IP, and before/after.

```http
GET    /v1/devices
       → [{ id, name, platform, last_seen_at, online, current_node, tunnel_ip_v4?, … }]

GET    /v1/forwarded-ports?device_id=&status=&page=
       → { items: [ForwardedPortDto], total, limits: { used: 4, max: 20 } }

POST   /v1/forwarded-ports
       { public_port?: 20595,          // omit → automatic allocation
         protocol: "udp",
         ip_layer: "v4",
         device_id: "…",
         local_host: "192.168.1.50",
         local_port: 20595,
         notes: "Game Server",
         ddns: { enabled: true, hostname?: "abc123" } }
       → 201 { …ForwardedPortDto }
       → 409 { error: "port_unavailable", port: 20595, protocol: "udp" }
       → 409 { error: "limit_reached", max: 20 }
       → 422 { error: "port_blocked", port: 25 }
       → 422 { error: "protocol_not_allowed", protocol: "udp" }

GET    /v1/forwarded-ports/:id
PATCH  /v1/forwarded-ports/:id
       // mutable: enabled, notes, device_id, local_host, local_port, ip_layer, ddns
       // protocol MAY be widened (tcp → tcp_udp) if the sibling allocation is free;
       //          narrowing releases the freed allocation into quarantine
       // public_port is IMMUTABLE — changing it is delete + create, by design
DELETE /v1/forwarded-ports/:id       → 204, allocations → quarantine

POST   /v1/forwarded-ports/:id/test  → 202 { test_id }        (see §10)
GET    /v1/port-tests/:test_id       → { state, verdict, detail, timings }

GET    /v1/forwarded-ports/:id/connections?since=   (detailed logging only)
GET    /v1/forwarded-ports/:id/stats?window=1h      → time buckets

# admin
GET    /v1/admin/forwarding-policies
PUT    /v1/admin/forwarding-policies/:id
GET    /v1/admin/allocations?pool_id=&q=
DELETE /v1/admin/allocations/:id      // force-release, with reason, heavily audited
GET    /v1/admin/forwarding-logs
```

**Ownership is enforced with a single query shape**, never with an application-level `if`:

```sql
SELECT f.* FROM forwarded_ports f
WHERE f.id = $1 AND f.account_id = $2                    -- always both
  AND ($3::uuid IS NULL OR EXISTS (                      -- device must also be the caller's
        SELECT 1 FROM devices d WHERE d.id = $3 AND d.account_id = $2));
```

A `404` (not `403`) is returned for another account's rule id, so ids are not oracles.

---

## 6. Server forwarding engine

```
aegis-node/src/portfwd/
├─ manager.rs     reconciles desired state (from control plane) with live state
├─ nft.rs         netlink rule construction/teardown (rustables) — never shells out to `nft`
├─ table.rs       forwarding table: (pool_ip, proto, port) → (device, session, tunnel_ip)
├─ quota.rs       conn caps, new-conn rate, bandwidth classes
└─ probe.rs       Test Open arming/relay
```

### Desired-state reconciliation

The node holds, per live session, the set of forwards the control plane says that device owns:

```rust
pub struct ActiveForward {          // node → client over ForwardSync, and node-internal
    pub id: ForwardId,
    pub public_port: u16,
    pub protocol: Protocol,
    pub ip_layer: IpLayer,
    pub public_ip_v4: Option<Ipv4Addr>,   // which pool IP this is published on
    pub public_ip_v6: Option<Ipv6Addr>,
    pub max_conns: u32,
    pub max_new_conns_per_sec: u32,
    pub max_udp_flows: u32,
    pub idle_timeout_s: u32,
}
```

On any change (session start, session end, control-plane push, policy change) the manager
computes a diff and applies it in **one nftables transaction**, so there is never a half-applied
rule set:

```nft
# per active forward, in table inet aegis, chain prerouting (nat, dstnat)
ip  daddr 198.51.100.7 udp dport 20595 \
    ct count over 512 drop
ip  daddr 198.51.100.7 udp dport 20595 \
    limit rate over 200/second drop
ip  daddr 198.51.100.7 udp dport 20595 \
    dnat ip to 10.99.4.23:20595 comment "aegis:fwd:<uuid>"

# IPv6 equivalent when ip_layer includes v6 and the node has a routed prefix:
#   ip6 daddr 2001:db8:aeg::7 tcp dport 20595 dnat ip6 to [fd00:aeg::4:23]:20595
#   — or, with public per-device v6, no DNAT at all: just an accept rule.
```

The `comment "aegis:fwd:<uuid>"` is how the reconciler finds and removes exactly its own rules,
and how it detects drift (rules present that no live session justifies) on every reconcile tick
and at startup.

Deliberately **no SNAT**: the client sees the real Internet source IP. That is required for the
client's own allowlists, for the audit log, and for any service that does per-peer logic.

### Forwarding table lookup

The kernel does the per-packet lookup (conntrack + nftables), which is why this scales. The
userspace table exists for control, status and diffing:

| pool_ip | proto | port | device | session | tunnel_ip | state |
|---|---|---|---|---|---|---|
| 198.51.100.7 | udp | 20595 | PC-01 | s-9f2… | 10.99.4.23 | active |
| 198.51.100.7 | tcp | 30120 | PC-01 | s-9f2… | 10.99.4.23 | active |
| 198.51.100.7 | tcp | 45000 | PC-02 | s-1c7… | 10.99.4.51 | active |
| 198.51.100.7 | udp | 45000 | PC-02 | s-1c7… | 10.99.4.51 | active |

### Bandwidth limiting

Per-rule shaping uses nftables marks plus `tc` HTB classes on `tun0`, applied only when the
effective policy sets a non-null value. Default: unlimited, because per-rule shaping costs CPU
and most deployments do not need it.

---

## 7. Windows client forwarding engine

```
aegis-service/src/portfwd/
├─ agent.rs       listener lifecycle, accept loops, splice tasks
├─ tcp.rs         per-connection state machine
├─ udp.rs         flow table
├─ policy.rs      local destination allowlist + caps (authoritative for local_host/port)
├─ probe.rs       Test Open interception
└─ audit.rs       structured events → IPC + ForwardConnEvent
```

### Listener binding — and why it cannot leak

For each active forward the agent binds **to the tunnel IP specifically**:

```rust
// NOT 0.0.0.0 — binding to the assigned tunnel address means the socket is
// unreachable from the LAN and from the physical NIC. The public Internet can
// only reach it through the tunnel.
let listener = TcpListener::bind((session.assigned_v4, fwd.public_port))?;
```

Plus, independently, the WFP rule set (`03-windows-client.md` §5) has no inbound permit on the
physical interface. Two mechanisms, either sufficient.

If `bind` fails with `EADDRINUSE`, the agent reports `ForwardStatus::PortConflict` with detail
naming the conflicting process (resolved via `GetExtendedTcpTable`), which the UI shows
verbatim — this is one of the most common real support questions and a precise answer removes a
support ticket.

### Local destination policy

`local_host` may be:

| Value | Allowed when |
|---|---|
| `127.0.0.1` / `::1` | always (default) |
| One of this machine's own addresses | always |
| An address inside a configured LAN prefix | `policy.allow_nonlocal_target` **and** the machine-policy key `HKLM\SOFTWARE\Policies\Aegis\AllowLanForwardTargets` is not `0` |
| A hostname | resolved once at activation via the **system** resolver, re-resolved on a TTL, result must still pass the checks above |
| Anything else (public IP, broadcast, multicast, `0.0.0.0`) | **never** — this would turn the client into an open relay |

This check lives on the client because the client is the only party that knows the LAN, and it
is re-evaluated on every accepted connection, not only at rule activation.

---

## 8. TCP forwarding design

```
        Internet peer                node                       client agent            local svc
             │  SYN → 198.51.100.7:20595                             │                      │
             │──────────────▶ nft: ratelimit? conncount? → DNAT      │                      │
             │                └─▶ tun0 ─▶ ATP Data ═══════════════▶  │                      │
             │                                       inject → Windows TCP/IP stack          │
             │                                       accept() on 10.99.4.23:20595           │
             │                                              │ policy check (§7)             │
             │                                              │ connect() ───────────────────▶│
             │  SYN-ACK ◀═══════════════════════════════════╡ (only after local connect OK) │
             │  ACK ────────────────────────────────────────▶                               │
             │  ═══════════════ bidirectional splice, 64 KiB buffers ══════════════════════ │
```

### Per-connection state machine

```
                    ┌──────────┐
   accept() ───────▶│ Accepted │
                    └────┬─────┘
             policy deny │ policy ok
          ┌──────────────┴───────────┐
          ▼                          ▼
     ┌────────┐                ┌────────────┐
     │ Denied │                │ Connecting │──connect timeout──▶┌─────────┐
     └───┬────┘                └─────┬──────┘──ECONNREFUSED────▶ │ Refused │
         │ RST to peer               │ ok                        └────┬────┘
         ▼                     ┌─────▼───────┐                        │ RST to peer
      (closed)                 │ Established │                        ▼
                               └─────┬───────┘                     (closed)
              ┌──────────────────────┼──────────────────────┐
     peer FIN │            idle timeout            device disconnect / rule disabled
              ▼                      ▼                      ▼
        ┌───────────┐          ┌───────────┐          ┌──────────┐
        │ HalfClosed│          │ IdleClosed│          │ Evicted  │
        └─────┬─────┘          └─────┬─────┘          └────┬─────┘
              │ propagate shutdown() │ FIN both ways       │ RST both ways
              └──────────┬───────────┴─────────────────────┘
                         ▼
                    ┌────────┐
                    │ Closed │  → audit record: bytes, duration, end_reason
                    └────────┘
```

Details that matter in practice:

- **`SYN-ACK` is not sent until the local connect succeeds.** The client agent accepts the inner
  TCP connection (Windows' stack has already completed that handshake by the time `accept()`
  returns), so strictly we cannot delay the inner SYN-ACK. What we *can* do — and do — is
  immediately `RST` (via `SO_LINGER {on, 0}`) if the local connect fails, so the Internet peer
  sees a fast, honest "connection refused" instead of a black hole.
- **Half-close propagation**: `shutdown(SD_SEND)` on one side is mirrored on the other. Getting
  this wrong breaks HTTP/1.0-style "send then read until EOF" protocols and every FTP data
  channel.
- **RST propagation**: an `ECONNRESET` on either side closes the other with `SO_LINGER 0`.
- **Idle timeout**: default 300 s, per-rule configurable; a rule serving a game server sets it
  high, a rule serving HTTP sets it low.
- **Backpressure**: copy loops are bounded; if the local service stops reading, we stop reading
  from the peer, and TCP's own flow control pushes back through the tunnel. Never buffer
  unboundedly.
- **Caps**: `max_conns` enforced both on the node (nftables `ct count`) and on the client
  (semaphore). Both, because the node's counter is a coarse kernel counter and the client's is
  the one that knows about local resource exhaustion.

## 9. UDP forwarding design

UDP has no connections, so the agent maintains a flow table with NAT-like semantics:

```rust
struct UdpFlow {
    key:        (IpAddr, u16),   // Internet peer
    upstream:   UdpSocket,       // ephemeral, connect()ed to local_host:local_port
    last_seen:  Instant,
    pkts_in:  u64, pkts_out: u64, bytes_in: u64, bytes_out: u64,
    established: bool,           // local side has sent at least one packet back
}
```

```
 peer datagram → tunnel → agent socket bound 10.99.4.23:20595
    │
    ├─ flow = table.get_or_create((peer_ip, peer_port))
    │     └─ on create: check max_udp_flows; check new-flow rate; policy check
    ├─ flow.upstream.send(payload)
    └─ a per-flow reader task forwards replies back to the peer from 10.99.4.23:20595

 reaper every 1 s: drop flows idle > idle_timeout (default 30 s, per-rule configurable)
```

Required guards — UDP forwarding is the part of this system most likely to be abused:

| Guard | Default | Why |
|---|---|---|
| `max_udp_flows` per rule | 512 | Bounds memory and socket handles; the UDP equivalent of a connection cap |
| New-flow rate limit | 50/s | A spoofed-source flood would otherwise allocate a socket per packet |
| **Amplification ratio guard** | `bytes_out/bytes_in > 8` before the flow is `established` ⇒ drop the flow and log | Stops the forward being used as a DDoS reflector against a spoofed victim. This is not optional: an open UDP forward to a chatty service is a reflector, and your public IP will get null-routed by the provider. |
| Per-flow byte cap before establishment | 64 KiB | Same reason |
| Node-side `limit rate` on the DNAT rule | 200/s default | First line of defence, in the kernel |

Note the honest limitation: because the source address of a UDP datagram can be spoofed, an
attacker can cause the local service to receive traffic that appears to come from a victim.
That risk is inherent to running any public UDP service, is not created by this system, and is
mitigated — not eliminated — by the guards above.

---

## 10. Device and session association

```
account ──┬── device PC-01 ──┬── vpn_session s-9f2… (node nl-ams-01, tunnel 10.99.4.23)
          │                  └── forwarded_ports: 20595/udp, 30120/tcp
          ├── device PC-02 ──┬── vpn_session s-1c7… (node us-nyc-03, tunnel 10.99.7.8)
          │                  └── forwarded_ports: 45000/tcp+udp
          └── device Laptop  ── (offline)
```

**Routing is bound to the authenticated device/session, never to a LAN address** (requirement
§10). The chain is:

```
forwarded_ports.device_id
        ↓  (control plane, live)
vpn_sessions WHERE device_id = … AND state = 'active'
        ↓
node_id + tunnel_ip   ← changes on every reconnect; the rule does not change
        ↓
nftables DNAT on that node's pool IP
```

`local_host` is only the final delivery hop inside the user's own machine's world, and even
that is re-resolved on a TTL if it is a hostname. Nothing in the routing path assumes
`192.168.1.50` is stable.

### One active session per device

`vpn_sessions` has a partial unique index on `(device_id) WHERE state = 'active'`. If a device
handshakes on a second node, the control plane picks the newer session, marks the older
`superseded`, and sends `NodeDraining` to the old node, which removes that device's forwards.
The data plane never blocks on this: the old node keeps forwarding until told otherwise, and
the DNAT rules for the *same* public port on two nodes are harmless because the public IPs
differ and DDNS points at exactly one of them.

### Device reassignment

`PATCH { device_id }` moves a rule between the account's own devices. The control plane
(a) verifies the target device belongs to the caller, (b) bumps `generation`, (c) pushes a
removal to the old device's node and an addition to the new one, (d) updates DDNS. The public
port never changes, so external peers and DNS keep working.

---

## 11. Status model and real-time updates

### Derivation (status is computed, never set by the user)

```
if !enabled                              → Disabled
else if admin_blocked(port|proto)        → Blocked
else if test_in_flight                   → Testing
else if no active session for device     → DeviceOffline
else if node reported apply failure      → ServerError   (+ detail)
else if client reported bind failure     → PortConflict  (+ conflicting process)
else if last client report older than 90s→ Unknown
else                                     → Active
```

### The update path — reusing what already exists

```
 node applies rule ──ForwardSync──▶ client agent binds ──ForwardAck──▶ node
                                                                        │
                                                    ctrl_client (mTLS, batched)
                                                                        ▼
                                                                control plane
                                                        (writes status, bumps SSE)
        ┌───────────────────────────────────────────────────────────────┘
        │
        ├─▶ Web UI:     GET /v1/events  (SSE)  — for the browser dashboard
        └─▶ Desktop UI: the client already knows locally.
                        AegisService emits IPC Event::PortForwardStateChanged
                        immediately on ForwardSync/bind/unbind — no polling,
                        no round trip to the control plane, works offline.
```

Two independent notification paths, zero new networking systems: the desktop learns from the
tunnel it is already running; the web learns from the API it is already talking to.

Events surfaced to the desktop UI (`Event::PortForwardStateChanged` plus `Event::Notice`):
device connected, device disconnected, forward became active, forward became inactive, port
allocation changed, forward error, test started/finished.

---

## 12. Test Open architecture

A test must prove **real external reachability**, and must never report "open" merely because a
row exists.

```
      ┌─────────────┐   POST /v1/forwarded-ports/:id/test
      │  UI / Eddie │────────────────────────────────────────┐
      └─────────────┘                                        ▼
                                                    ┌──────────────────┐
                                                    │  control plane   │
                                                    │  create test_id, │
                                                    │  nonce, 20s TTL  │
                                                    └───┬──────────┬───┘
                                     arm (mTLS)         │          │  probe request (mTLS)
                                                        ▼          ▼
                                            ┌────────────────┐   ┌──────────────────────────┐
                                            │   edge node    │   │  PROBER FLEET            │
                                            │ ProbeArm ──────┼──▶│  separate IPs, separate  │
                                            │  over tunnel   │   │  AS from the edge nodes  │
                                            └────────┬───────┘   └───────────┬──────────────┘
                                                     ▼                       │
                                            ┌────────────────┐               │ TCP connect  /
                                            │ client agent   │               │ UDP datagram
                                            │ armed 20s      │◀──────────────┘ to pool_ip:port
                                            │ magic+nonce    │   (traverses the REAL path:
                                            └────────┬───────┘    Internet → nft → tunnel)
                                                     │ ProbeObserved
                                                     ▼
                                            control plane correlates → verdict
```

### Why a separate prober fleet

Testing from the edge node itself would traverse the node's loopback/hairpin path and can
succeed when the real Internet path fails. The prober must be **off-node, on different address
space**, and ideally in a different AS. Two or three small probe hosts are enough.

### Wire detail

- The client agent, while armed for rule R, intercepts traffic on R's listener **only** from the
  prober source-IP set (published to nodes and clients as part of the signed catalogue).
- TCP: prober sends `AEGPROBE\x01` + 16-byte nonce; agent replies `AEGPROBEOK` + nonce, closes,
  and sends `ProbeObserved`. Genuine traffic is untouched — the interception is gated on both
  "armed" and "source is a prober".
- UDP: same magic in a single datagram; agent echoes and reports. **This is the only way to test
  UDP honestly** — an external scanner cannot distinguish "UDP port open" from "no reply", so a
  test that does not involve the client is guesswork. Ours is authoritative because we control
  both ends.
- After the reachability phase, an optional **service phase**: the agent attempts a real
  connection to `local_host:local_port` and reports whether the local service accepted.

### Verdict matrix

| Prober result | Client observed | Local service | Verdict shown |
|---|---|---|---|
| connected / sent | yes | accepted | **Port 20595 is OPEN** |
| connected / sent | yes | refused/timeout | **Port 20595 is OPEN, but nothing is listening on 192.168.1.50:20595** |
| connected | no | — | **Server-side problem** — traffic reached the VPN server but not your device (`ServerError`, page ops) |
| refused / timeout | no | — | **Port 20595 is NOT reachable** |
| — | — | — | device offline / rule disabled → test refused with a clear reason, not a false negative |

Rate limits: 1 test per rule per 60 s, 20 tests per account per hour, enforced in Redis. Tests
are audited (they are a network-probing capability and must not become a scanning service —
the prober only ever targets our own pool IPs and ports the caller owns).

---

## 13. DDNS architecture

```
 abc123.p.yourvpn.com  ──A/AAAA──▶  the pool public IP of the node the device is on right now
```

- **Zone**: `p.yourvpn.com`, served by authoritative DNS we control. Implementation: PowerDNS
  with the **same PostgreSQL** as the control plane, so a record update is one `UPDATE` inside
  the transaction that changed the session — no external API, no rate limits, no eventual
  consistency. TTL **60 s**, with `default-soa-edit` off and query cache disabled for this zone.
- **Label**: 8 random bytes, base32, lowercase (`abc123qr`), or a user-chosen label validated
  against `^[a-z0-9][a-z0-9-]{2,30}[a-z0-9]$`, a reserved-word list, and global uniqueness.
  Labels must not encode the username — the zone is enumerable in practice.
- **Binding**: per requirement, a hostname attaches to a forwarding rule. We also allow a
  device-level hostname, which is what most users actually want (one name, all of that device's
  ports). `ddns_records.target_type` covers both.
- **Update triggers**: session start (device now on node N → set A/AAAA to N's pool IP), device
  moves nodes, node public IP changes (operator action), session end.
- **On offline**: keep the last address and let the port simply not answer. The alternative —
  pointing at a sinkhole — makes the failure *look* different but breaks reconnect timing for
  clients that cache DNS. Document the behaviour; expose `last_update` in the UI.
- **Rate limiting**: at most 1 update per hostname per 30 s, coalesced. A flapping device must
  not become a DNS write amplifier.
- **IPv6**: AAAA is published only when the device's node has real routed v6 and the rule's
  `ip_layer` includes v6.

---

## 14. Admin controls

Everything in `forwarding_policies` (§4), resolved global → plan → account. Administrator UI
and API cover:

| Control | Field | Notes |
|---|---|---|
| Max ports per user | `max_ports` | Default 20 |
| Allowed ranges | `allowed_ranges` | Default `[10000,60000)` |
| Blocked ports | `blocked_ports` | Seeded with `22,25,53,80,443,110,143,445,465,587,993,995,3389,5060` — 25 and 587 especially, or your IP will be delisted from every mail RBL within a week |
| Auto-allocation range | `auto_alloc_range` | May be narrower than `allowed_ranges` |
| TCP / UDP / IPv6 enabled | `allow_tcp`, `allow_udp`, `allow_ipv6` | Per plan; UDP off for free tiers is a reasonable abuse control |
| Max connections | `max_conns_per_rule`, `max_new_conns_per_sec`, `max_udp_flows` | Enforced in kernel and in the client |
| Bandwidth | `bandwidth_kbps_in/out` | Optional `tc` classes |
| Quarantine | `quarantine_days` | Default 7 |
| Logging | `detailed_logging` | Off by default; aggregates always |
| Non-local targets | `allow_nonlocal_target` | Whether `local_host` may be a LAN peer rather than the client machine |

Changing a policy re-evaluates existing rules: rules that violate a newly tightened policy move
to `Blocked` with a reason, are removed from the nodes, but are **not deleted** — so relaxing
the policy restores them.

---

## 15. Security model and threat model (forwarding-specific)

Ownership chain verified on **every** operation and on **every** rule activation:

```
authenticated_user
   └─▶ forwarded_ports.account_id  == user.account_id      (SQL predicate, not an `if`)
        └─▶ devices.account_id     == user.account_id
             └─▶ vpn_sessions.device_id == device.id AND state='active'
                  └─▶ session's cryptographic identity == devices.public_key
```

| # | Threat | Vector | Control |
|---|---|---|---|
| F1 | Port hijack | User B claims a port User A already owns | DB unique constraint on `(pool, protocol, port)`; A's allocation is never freed while the rule exists |
| F2 | Port inheritance | A releases 20595; B is allocated it and receives A's residual inbound traffic/connections | 7-day quarantine (§3.3) |
| F3 | Cross-tenant retarget | Attacker points their rule at another account's device | `device_id` ownership checked in the same SQL predicate as `account_id` |
| F4 | Client-initiated port opening | Compromised client asks the node for a port | **Structurally impossible**: the tunnel control channel has no request-to-open message; authority is control-plane→node only (D2) |
| F5 | Open relay / SSRF via `local_host` | User sets `local_host` to a public IP or another host's address | Client-side allowlist (§7), re-checked per connection; `allow_nonlocal_target` off by default; never wildcard/broadcast/multicast |
| F6 | UDP reflection/amplification | Forward used as a DDoS reflector | Amplification ratio guard, pre-establishment byte cap, flow caps, kernel rate limit (§9) |
| F7 | Resource exhaustion on the node | Millions of SYNs to a forwarded port | `ct count`, `limit rate`, SYN cookies (`net.ipv4.tcp_syncookies=1`), conntrack sizing |
| F8 | Resource exhaustion on the client | Connection/flow flood through the tunnel | Client-side semaphores and flow caps; excess is dropped at the node first |
| F9 | Stale rule after session death | DNAT survives, points at a reused tunnel IP | Rules removed on session end **and** tunnel-IP quarantine (`04-vpn-server.md` §5); reconciler detects drift every tick |
| F10 | Test Open abused as a port scanner | Attacker tests arbitrary hosts | Prober only ever targets our own pool IPs and only ports the authenticated caller owns; rate-limited; audited |
| F11 | DDNS enumeration / correlation | Zone walked to map users | Random labels, no user data in labels, NSEC3 or a provider that does not permit zone transfer; the hostname reveals only "an Aegis user is on this node", which the IP already reveals |
| F12 | Rule tampering via a compromised node | Node injects a forward the user does not own | `ForwardSync` is authenticated by the session keys, but a compromised node is inside the trust boundary for its own traffic; the client still applies its own local destination policy, so the blast radius is "traffic arrives at a port the user configured", not "arbitrary local access" |
| F13 | Audit-log injection | `notes` / hostname fields used to poison logs | Length caps, charset validation, structured (never string-concatenated) logging |
| F14 | Abuse of a forwarded port by third parties | User exposes a vulnerable service | Out of our control, but: per-rule logging, an abuse-report workflow that can `Blocked` a rule instantly, and a documented AUP |

---

## 16. Failure and reconnect behaviour

| Event | Node | Client | Rule status | User-visible |
|---|---|---|---|---|
| Device disconnects cleanly | Delete DNAT rules in one transaction; close conntrack entries | Close listeners; RST live conns | `DeviceOffline` | "Waiting for PC-01" |
| Device drops (timeout) | Rules stay for `session_grace` 180 s | Reconnect loop | `Active` during grace, then `DeviceOffline` | No flap for brief drops |
| Reconnect to the **same** node within grace | Session resumes, same tunnel IP → rules untouched | Re-bind listeners (idempotent) | `Active` | Nothing; ports never went down |
| Reconnect to a **different** node | New node installs rules for its pool IP; old node's rules already gone | Re-bind | `Active` | DDNS updated within ~60 s |
| Node crash / reboot | Runtime nftables rules vanish with the process; startup flushes any `aegis:fwd:*` leftovers | Clients reconnect elsewhere | brief `DeviceOffline` → `Active` | Brief outage |
| Control plane down | Keeps serving with cached forwards; no new rules, no allocation changes | Unaffected | frozen | Rule editing unavailable, forwarding keeps working |
| Client cannot bind (`EADDRINUSE`) | Rule installed, traffic arrives and is refused | Reports `PortConflict` + process name | `PortConflict` | "Port 20595 is in use by `qbittorrent.exe`" |
| Local service down | — | Connects fail fast with RST | `Active` | Test Open says "OPEN, nothing listening locally" |
| Policy tightened by admin | Removes rule | Unbinds | `Blocked` + reason | Explained in UI, rule preserved |

The invariant across all of these: **the configuration is durable, the activation is
ephemeral.** Nothing the network does deletes user configuration.

---

## 17. Desktop UI (AirVPN/Eddie-style)

`app/forwards/page.tsx`, backed by IPC only (the desktop never calls the control-plane API
directly — `AegisService` proxies it so credentials stay in the service).

```
 Your forwarded ports                                    4 of 20 used   [ + Add ]

 ┌──────────────────────────────────┐  ┌──────────────────────────────────┐
 │            20595                 │  │            30120                 │
 │  ● Active                        │  │  ○ Device Offline                │
 ├──────────────────────────────────┤  ├──────────────────────────────────┤
 │ Notes      Game Server           │  │ Notes      FiveM                 │
 │ Enabled    [ ●━━ ]               │  │ Enabled    [ ●━━ ]               │
 │ Device     [ PC-01        ▾ ]    │  │ Device     [ PC-01        ▾ ]    │
 │ Protocol   [ UDP only     ▾ ]    │  │ Protocol   [ TCP only     ▾ ]    │
 │ IP layer   [ IPv4 only    ▾ ]    │  │ IP layer   [ IPv4 only    ▾ ]    │
 │ Local host [ 192.168.1.50    ]   │  │ Local host [ 127.0.0.1       ]   │
 │ Local port [ 20595           ]   │  │ Local port [ 30120           ]   │
 │ DDNS       abc123.p.vpn.com  ⧉   │  │ DDNS       —            [ Add ]  │
 │ Traffic    ↑2.1 GB ↓840 MB · 3   │  │ Traffic    —                     │
 │                                  │  │                                  │
 │ [ Remove ]          [ Test open ]│  │ [ Remove ]          [ Test open ]│
 └──────────────────────────────────┘  └──────────────────────────────────┘

 Add a new port
 Port number (optional) [        ]  Protocol [TCP+UDP ▾]  Device [PC-01 ▾]   [ + ]
                                    ↑ leave port blank for automatic allocation
```

Behaviour notes:
- The status dot is driven by `Event::PortForwardStateChanged`, never by polling.
- `Test open` puts the card into a `Testing` state with a progress line and returns one of the
  four verdicts from §12 verbatim — including the "open but nothing listening" case, which is
  the answer users actually need.
- `Remove` warns that the port goes into a 7-day quarantine and cannot be immediately re-taken.
- Editing `local_host`/`local_port` applies instantly with no server round trip (D1).
- Every field is disabled with a tooltip when policy forbids it (e.g. UDP disabled on the plan).

---

## 18. Implementation plan

Slots into the main roadmap (`11-roadmap.md`) as Phase 7, but is now large enough to have its
own milestones. **PF1–PF3 depend on Phases 1–4 being complete** (tunnel carrying IPv4 traffic).

| Milestone | Scope | Done when |
|---|---|---|
| **PF0** | Schema + policy resolution + allocation algorithm, with unit and concurrency tests (N parallel allocators, zero duplicates) | `cargo test -p aegis-api portfwd::` green, including a 64-thread allocation race test |
| **PF1** | Control-plane API: CRUD, ownership predicates, limits, quarantine | Full API test suite incl. cross-account 404s |
| **PF2** | Node forwarding engine: reconciler + nftables via netlink, TCP only, IPv4 only | `curl` from an external host reaches a `nc` listener on the Windows client |
| **PF3** | Client agent: listener lifecycle, TCP splice, state machine, local policy | 1000-connection soak, no fd leaks, correct half-close |
| **PF4** | `ForwardSync`/`ForwardAck`/`ForwardStatus` over the tunnel; status derivation; IPC events; UI cards | Unplug the client's network; card flips to Device Offline and back with no manual action |
| **PF5** | UDP: flow table, caps, amplification guard | UDP echo works; abuse tests (spoofed flood, amplification) are contained |
| **PF6** | Test Open: prober fleet, arming, verdict matrix | All five verdicts reproducible on demand in the integration lab |
| **PF7** | DDNS: PowerDNS zone, update-on-session-change, rate limiting | Move a device between two nodes; hostname follows within 60 s |
| **PF8** | Admin policy UI/API, limits enforcement end to end, audit + aggregates, IPv6 forwarding | Policy change takes effect on live rules within one reconcile tick |

Each milestone ships with: unit tests, an integration test against a real node in the lab, and
an abuse test (what happens when someone points a flood at it).

### 18.1 As built — PF2, PF3 and PF5

Shipped, on the self-hosted single-node deployment (`13-deploy-node.md`). PF0/PF1 are folded
into the node itself rather than a separate control plane, for the reason set out in the
`aegis_control` module docs: until Phase 9 there are no accounts, and the device key **is** the
account.

**On the node** (`crates/aegis-node/src/nat.rs`)

The registry is the authority for who holds a port; `Node::desired_nat` renders it, joined
against the *live session table*, into a set of `(protocol, port) -> tunnel address` rules.
`NatSync` then makes the kernel agree with that set, using two nftables maps that
`deploy/aegis-node.nft` declares empty:

```
map fwd4_tcp { type inet_service : ipv4_addr }
map fwd4_udp { type inet_service : ipv4_addr }

chain prerouting {
    type nat hook prerouting priority dstnat;
    iifname "aegis0" return
    meta l4proto tcp dnat ip to tcp dport map @fwd4_tcp
    meta l4proto udp dnat ip to udp dport map @fwd4_udp
}
```

Three properties this shape buys, each with a test in `nat.rs` or `e2e_tunnel.rs`:

* **A port cannot outlive its owner's session.** The rule set is derived, not accumulated, so a
  device that disconnects takes its rules with it on the next pass. This is the property that
  stops one user's inbound traffic reaching another after an address is recycled.
* **No per-forward filter rule.** `ct status dnat` in the forward chain opens exactly what
  prerouting redirected, so there is no window in which a filter rule and a map entry disagree.
* **It repairs itself.** Any failure discards the cached state, and every 30th pass rewrites the
  maps wholesale — because reloading `nftables.conf` for unrelated reasons recreates our table
  empty and tells nobody.

The node needs `CAP_NET_ADMIN` for this and nothing else. `--nat none` drops it entirely:
reservations still work, inbound traffic to them does not, and `traffic_ready` reports `false`
so no client claims otherwise.

**On the client** (`crates/aegis-service/src/relay.rs`)

Two delivery modes, because neither is right for every case (§7):

| | Direct | Relay |
|---|---|---|
| What runs | nothing — Windows delivers the packet | a listener on the tunnel address |
| Application sees | the Internet peer's real address | the tunnel address |
| Reaches `127.0.0.1` | no | yes |
| Different local port | no | yes |
| Another machine on the LAN | no | yes |

Direct is not a degraded relay; it is the transparent path, and it is the only one that
preserves the peer address. Relay is not an implementation shortcut; it is the **only** way to
reach an application bound to loopback, because a packet addressed to `127.0.0.1` cannot be
injected into the adapter — Windows discards loopback-destined packets arriving on a real
interface, as every other operating system does.

An empty `local_host` selects direct. The relay re-checks the resolved target on every
connection, not once at configuration time: a name that resolved to `192.168.1.10` this morning
can resolve to a public address now, and a forward that quietly became an open Internet relay is
the failure this must not have.

---

## 19. Known limitations, stated up front

1. **Pool capacity** (§3.1). Global port uniqueness is what makes ports portable between nodes,
   and it caps a pool at roughly 2,500 accounts at 20 ports each. Plan pools and public IPs
   before launch, not after.
2. **A forwarded port is a real public service.** The user's machine becomes reachable from the
   Internet. That is the point of the feature, and it is also the largest attack-surface change
   this product makes to a customer's machine. It must be off by default, per-rule opt-in, and
   clearly explained in the UI.
3. **UDP source addresses are spoofable.** The guards in §9 bound the damage; they cannot make
   UDP authenticated.
4. **No inbound while disconnected.** If the device is offline, the port does not answer.
   Buffering inbound traffic for an offline device is not possible for TCP and would be a
   reflector for UDP, so we do not attempt it.
5. **Port 25 and friends stay blocked.** Allowing outbound/inbound SMTP forwarding will get the
   node's IP blacklisted and can get the VPS terminated. This is a business decision the
   blocklist encodes; do not "temporarily" relax it for one customer.
6. **Kernel DNAT means the node sees the connection metadata** (source IP, port, byte counts) —
   it must, to route them. It does not see contents (TLS end to end between the peer and the
   user's service) and it never sees the user's LAN addressing (D1). Say this accurately in the
   privacy policy.
7. **The relay hides the peer address from the local application.** An application behind a
   relayed forward sees every connection coming from the tunnel address, so it cannot log, rate
   limit or ban by source. Direct delivery preserves the address; it requires the application to
   listen on the tunnel address on exactly the public port. This is a real trade-off with no
   third option: preserving the address means not terminating the connection, and not
   terminating the connection means not being able to reach loopback.
8. **Reservations live in the node's memory.** Restarting `aegis-node` releases every port,
   including the quarantine that stops another device taking one. Clients re-reserve on their
   next connection, but they may not get the same number back. Persisting the registry is
   PF8 work.
9. **The forward range is 10000–32000, not 10000–60000.** The kernel draws masquerade source
   ports from the local ephemeral range (32768–60999) and Docker publishes containers into it.
   Handing those numbers out as forwarded ports would put the node in a collision with the rest
   of the host for no benefit.
10. **`CAP_NET_ADMIN` on a packet-parsing daemon.** The node needs it to update the nftables
   maps. It is bounded by `CapabilityBoundingSet` to that one capability and nothing more, and
   the alternative — a userspace proxy on the node — costs the peer address for every user and
   far more CPU. Stated so it is a decision on the record rather than an accident.
11. **IPv6 forwarding quality depends on the VPS provider.** With a routed prefix it is cleaner
   than IPv4 (no DNAT at all, just a filter rule). With a single `/128` it needs NAT66, which is
   worse than IPv4 NAT. With no v6, `ip_layer` v6 rules degrade with a visible notice.
