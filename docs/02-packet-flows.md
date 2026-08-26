# 02 — Packet-Flow Diagrams

All five datapaths, at byte level where it matters.

---

## 1. Outbound: browser → Internet (the normal case)

```
 ┌──────────────┐
 │ chrome.exe   │  connect() to 93.184.216.34:443
 └──────┬───────┘
        │ 1. Windows TCP/IP builds an IP packet.
        │    Route lookup picks the tunnel: 0.0.0.0/1 + 128.0.0.0/1 via 10.99.0.1
        │    Source address selection picks 10.99.4.23 (the adapter's IP).
        ▼
 ┌──────────────────────┐
 │ Wintun adapter       │  ring buffer
 │ 10.99.4.23/32 mtu1380│
 └──────┬───────────────┘
        │ 2. AegisService dataplane thread: read_packet()
        │    [IPv4 hdr 20][TCP hdr 20][payload ≤1340]  = ≤1380 bytes
        ▼
 ┌──────────────────────┐
 │ tunnel::transport    │  3. seq = counter.fetch_add(1)
 │  AEAD seal           │     nonce = 0x00000000 || seq_le64        (96-bit)
 │                      │     aad   = ATP header bytes (16)
 │                      │     ct    = ChaCha20Poly1305(k_send, nonce, aad, plaintext)
 └──────┬───────────────┘
        │ 4. On-wire frame:
        │    ┌────┬────┬────┬────┬────────────┬──────────────┬────────┐
        │    │ver │typ │flag│rsv │ session_id │  counter u64 │ ct.. + │
        │    │ u8 │ u8 │u16 │u32 │   u32      │              │ tag 16 │
        │    └────┴────┴────┴────┴────────────┴──────────────┴────────┘
        │     └──────── 16-byte header, authenticated as AAD ────────┘
        ▼
 ┌──────────────────────┐
 │ UDP socket           │  5. sendto(198.51.100.7:51820)
 │ bound 0.0.0.0:0      │     Source: 192.168.1.50:54321 (LAN), NATed by home router
 └──────┬───────────────┘
        │ 6. WFP permits this: filter matches (appId = aegis-service.exe)
        │    AND remote IP = 198.51.100.7. Everything else outbound is blocked.
        ▼
   ══════ Internet ══════
        │
        ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ EDGE NODE  aegis-node                                             │
 │  7. recvmmsg() batch of up to 64 datagrams                        │
 │  8. Read session_id (plaintext) → O(1) hash lookup → SessionState │
 │  9. Anti-replay window check on counter (before decryption:       │
 │     cheap reject of obvious replays; authoritative check after)   │
 │ 10. AEAD open with k_recv. Failure → drop, bump counter, no reply │
 │ 11. Commit counter into the replay window                         │
 │ 12. If src IP:port differs from stored path → migration candidate │
 │     (see 05-tunnel-protocol §9; do not switch until a packet with │
 │     a fresh counter authenticates on the new path)                │
 │ 13. Source-address validation: inner src MUST equal 10.99.4.23.   │
 │     Otherwise DROP + log (this is anti-spoofing; non-negotiable)  │
 │ 14. write() the inner packet to tun0                              │
 └────────────────────────────┬─────────────────────────────────────┘
                              │
                              ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ Linux kernel: ip_forward=1                                        │
 │ 15. nftables postrouting: SNAT/masquerade 10.99.4.23 → 198.51.100.7│
 │     (or 1:1 NAT to a dedicated exit IP for paying users)          │
 │ 16. conntrack entry created                                       │
 │ 17. out eth0                                                      │
 └────────────────────────────┬─────────────────────────────────────┘
                              ▼
                       93.184.216.34:443
```

**Return path** is the mirror: conntrack un-NATs, kernel routes to `tun0`, `aegis-node` reads
the packet, looks up which session owns `10.99.4.23`, seals, and sends to the session's current
UDP path. If the session has no live path, the packet is **dropped, not queued** (queueing adds
latency spikes and memory pressure; a small 32-packet burst buffer during a migration is the
only exception).

---

## 2. DNS while connected

```
 ┌──────────────┐  "example.com A?"
 │ Application  │
 └──────┬───────┘
        ▼
 ┌────────────────────────────────────────────────────────┐
 │ Windows DNS Client Service (dnscache)                  │
 │  • NRPT rule ".":  DirectAccess DNS servers=10.99.0.53 │
 │  • Interface DNS on Wintun: 10.99.0.53                 │
 │  • Smart multi-homed name resolution: DISABLED         │
 │  → query is emitted ONLY on the tunnel interface       │
 └──────┬─────────────────────────────────────────────────┘
        │ UDP 10.99.4.23:52345 → 10.99.0.53:53
        ▼
     [ same tunnel encapsulation as flow 1 ]
        ▼
 ┌────────────────────────────────────────────────────────┐
 │ EDGE NODE: dest 10.99.0.53 is local → delivered to the │
 │ node's resolver (Unbound, validating, no logging,      │
 │ bound to 10.99.0.53 only, listening on tun0 only)      │
 └────────────────────────────────────────────────────────┘

 Simultaneously, WFP blocks:
   • UDP/TCP dport 53  on any interface != Wintun LUID
   • TCP dport 853 (DoT) anywhere except the tunnel
   • TCP dport 443 to the known-DoH-resolver IP list (Chrome/Firefox bootstrap)
   • mDNS 5353 leaving the tunnel is allowed on the LAN only if LAN-access is on
```

Why all four mechanisms and not just interface DNS: see `12-limitations.md` §4. Setting the
adapter's DNS server alone does **not** stop Windows from querying the Ethernet adapter's DNS
in parallel and accepting whichever answers first.

---

## 3. Inbound port forwarding — TCP

User has `192.168.1.50:8080` on their LAN and requests public port `50000`.

```
 ┌────────────┐  SYN → 198.51.100.7:50000
 │ Internet   │
 │ peer       │
 └─────┬──────┘
       ▼
 ┌────────────────────────────────────────────────────────────────────┐
 │ EDGE NODE                                                          │
 │  A. nft prerouting: rate limit + per-client conn cap + optional    │
 │     source allowlist. Reject early if exceeded.                    │
 │  B. nft DNAT: 198.51.100.7:50000 → 10.99.4.23:50000                │
 │     Rule is created when the forward is activated, keyed to the    │
 │     session's CURRENT tunnel IP. Deleted the instant the session   │
 │     ends or the rule is revoked.                                   │
 │  C. Routing sends it to tun0. SNAT is NOT applied — the client     │
 │     sees the real Internet source IP (needed for logging/allowlists)│
 │  D. aegis-node reads tun0, finds session owning 10.99.4.23, seals  │
 └─────┬──────────────────────────────────────────────────────────────┘
       ▼  encrypted tunnel
 ┌────────────────────────────────────────────────────────────────────┐
 │ WINDOWS CLIENT                                                     │
 │  E. AegisService decrypts, verifies inner dst == our tunnel IP,    │
 │     injects into Wintun                                            │
 │  F. Windows TCP/IP stack terminates the TCP connection natively.   │
 │     ▲ This is why there is no TCP-over-TCP: the OUTER transport is │
 │       UDP, so the inner TCP is a normal end-to-end TCP connection. │
 │  G. portfwd_agent has a listening socket bound to 10.99.4.23:50000 │
 │     accept() returns; peer address = the real Internet source      │
 │  H. AUTHORIZATION CHECK (client side, authoritative for the target)│
 │       – is forward 50000 still active in local policy?             │
 │       – is target 192.168.1.50:8080 still in the allowlist?        │
 │       – per-forward concurrent connection cap not exceeded?        │
 │  I. connect() 192.168.1.50:8080 over the physical NIC              │
 │       – WFP has an explicit allow for portfwd_agent → LAN targets  │
 │  J. bidirectional splice, byte counters, idle timeout              │
 └─────┬──────────────────────────────────────────────────────────────┘
       ▼
 ┌────────────┐
 │ 192.168.1. │
 │ 50:8080    │
 └────────────┘
```

**Special case — target is the local machine.** If the target is `127.0.0.1:8080` or one of the
machine's own IPs, steps G–J still apply. We deliberately do **not** short-circuit to pure DNAT
even though we could: keeping one code path means one authorization path, one audit log, one
set of limits.

## 3b. Inbound port forwarding — UDP

Identical up to step F, but there is no accept(). `portfwd_agent` binds
`10.99.4.23:50000` and maintains a NAT-style session table:

```
 (peer_ip, peer_port) → { local_socket, last_seen, bytes_up, bytes_down }
```

- New peer tuple → allocate an ephemeral socket, `connect()` it to the target, register it.
- Idle timeout: 30 s default (configurable per forward; DNS-style traffic wants 10 s, game
  servers want 120 s).
- Hard cap on distinct peer tuples per forward (default 512) to bound memory — this is the
  UDP equivalent of a connection limit and it is **required**, not optional.
- Amplification guard: refuse to forward if `bytes_down / bytes_up > 8` for a given peer tuple
  before the target has received at least 3 packets. Stops the forward from becoming a
  reflector.

---

## 4. Kill switch engaging on tunnel loss

```
 t=0.0s   Connected. WFP sublayer contains:
            [permit]  aegis-service.exe → 198.51.100.7:51820   (weight 15)
            [permit]  any traffic on interface LUID = Wintun    (weight 14)
            [permit]  DHCP, loopback, LAN (if enabled)          (weight 13)
            [block ]  ALL outbound IPv4                         (weight 0)
            [block ]  ALL outbound IPv6                         (weight 0)

 t=12.0s  Keepalive #3 unanswered (3 × 5 s). Supervisor: Connected → Reconnecting.
          !! NOTHING IS REMOVED FROM WFP !!
          The block-all filters are already in place and stay in place.
          Applications' packets to the tunnel get no reply; they retransmit.
          Applications' packets to the physical NIC are BLOCKED by weight-0 filters.

 t=12.1s  Adapter routes remain. This matters: if we removed the tunnel routes,
          Windows would re-select the Ethernet default route and applications would
          start emitting on the physical NIC — blocked by WFP, but they would also
          learn a different local source IP and some would cache it. Keep the routes.

 t=13.0s  Reconnect attempt 1 (backoff 1s, 2s, 4s, 8s, 15s, 30s, 30s…, ±20% jitter)
          The permit filter for 198.51.100.7 is still present, so the handshake can go out.
          If a DIFFERENT node is selected, the permit filter is atomically swapped
          inside one WFP transaction before the socket is used.

 t=13.4s  New session established, same tunnel IP requested via session resumption.
          Supervisor → Connected. Nothing to change in WFP.

 Failure path: if the user hits Disconnect, teardown order is strictly reversed:
   DNS/NRPT → routes → adapter down → WFP filters removed → engine handle closed.
```

Because the WFP engine session is opened **non-persistently** (`FWPM_SESSION` without
`FWPM_SESSION_FLAG_DYNAMIC` cleared — see `03-windows-client.md` §5 for the exact flags), a
crash of `aegis-service.exe` causes the kernel to garbage-collect every filter it added, and
the machine's Internet comes back. That is a deliberate trade: **a crash fails open**. Users who
want fail-closed-on-crash enable "Block at boot", which installs persistent filters plus a
boot-time filter, and they get the `aegisctl reset-firewall` escape hatch documented in the UI.

---

## 5. Handshake (1-RTT)

```
CLIENT                                                          NODE
  │                                                               │
  │  ATP_HANDSHAKE_INIT                                           │
  │  ┌──────────────────────────────────────────────┐             │
  │  │ ver=1 type=1 flags                           │             │
  │  │ sender_index u32   (client-chosen)           │             │
  │  │ noise_ik_msg1:                               │             │
  │  │   e_pub (32)                                 │             │
  │  │   encrypted_static (32+16)  ← client id key  │             │
  │  │   encrypted_payload (n+16):                  │             │
  │  │      { proto_versions, aead_prefs,           │             │
  │  │        auth_token, requested_ip,             │             │
  │  │        resume_session_id?, timestamp }       │             │
  │  │ mac1 (16)  = MAC(H(node_static_pub), msg)    │  ← cookie / │
  │  │ mac2 (16)  = MAC(cookie, msg) or zeros       │    DoS defence
  │  └──────────────────────────────────────────────┘             │
  │ ─────────────────────────────────────────────────────────────▶│
  │                                                               │ verify mac1 (cheap)
  │                                                               │ if under load & mac2
  │                                                               │ invalid → COOKIE_REPLY
  │                                                               │ else: Noise decrypt,
  │                                                               │ look up device key,
  │                                                               │ validate auth token,
  │                                                               │ allocate/resume IP
  │  ATP_HANDSHAKE_RESP                                           │
  │  ┌──────────────────────────────────────────────┐             │
  │  │ ver=1 type=2                                 │             │
  │  │ sender_index u32, receiver_index u32         │             │
  │  │ noise_ik_msg2: e_pub(32), encrypted_payload: │             │
  │  │   { session_id, assigned_v4, assigned_v6,    │             │
  │  │     dns[], mtu, keepalive_s, aead_chosen,    │             │
  │  │     rekey_after_bytes, rekey_after_secs,     │             │
  │  │     active_port_forwards[] }                 │             │
  │  └──────────────────────────────────────────────┘             │
  │ ◀─────────────────────────────────────────────────────────────│
  │                                                               │
  │  Both sides split() → (k_send, k_recv). Counters start at 0.  │
  │  First DATA packet from the client confirms the handshake     │
  │  (the node keeps the old session alive until then).           │
  │                                                               │
  │  ATP_DATA … ─────────────────────────────────────────────────▶│
```

Handshake is **1-RTT**; the client may send data immediately after receiving the response. The
node does not send data before receiving the client's first authenticated data packet, which
prevents using the node as a reflector against a spoofed source.
