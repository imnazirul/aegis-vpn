# 05 — ATP/1: Aegis Tunnel Protocol

`ATP` = Aegis Tunnel Protocol. Version 1. Defined in `crates/aegis-proto`, shared verbatim by
client and node so the two can never disagree about the wire.

**Design rule: we invent no cryptography.** Every primitive below is a standard, published,
widely analysed construction, used through an audited implementation.

---

## 1. Cryptographic choices and justification

| Role | Choice | Why this one |
|---|---|---|
| Handshake pattern | **Noise_IK_25519_ChaChaPoly_BLAKE2s** | `IK` = initiator knows the responder's static key in advance. Gives 1-RTT, mutual authentication, forward secrecy, and **initiator identity hiding** (the client's public key is encrypted to the server's key, so a passive observer cannot enumerate users). Noise is a framework with machine-checked security proofs for the standard patterns; we use a standard pattern unmodified. |
| Handshake implementation | `snow` crate (`default-resolver`, `risky-raw-split`) | Mature, pure-Rust, widely used, implements the patterns exactly as specified; we do not hand-roll the state machine. `risky-raw-split` yields the two chaining keys so ATP/1 can apply its own AEAD, nonce scheme and associated data — snow's own transport mode supports none of the three. |
| KEM / DH | **X25519** | Fast, misuse-resistant (no invalid-curve or point-validation footguns), 32-byte keys. |
| Identity signatures | **Ed25519** | Same curve family, deterministic, no nonce-reuse failure mode, tiny. Used for device identity, node identity, connection tokens and the signed node catalogue. |
| Handshake hash | **BLAKE2s** | Required by the chosen Noise suite; fast on 32-bit and 64-bit. |
| Transport AEAD (default) | **ChaCha20-Poly1305** (RFC 8439), via `chacha20poly1305` | Constant-time in software on every CPU; no timing risk on machines without AES-NI; excellent performance on ARM (future macOS/mobile clients). |
| Transport AEAD (negotiated) | **AES-256-GCM**, via `aes-gcm` | Roughly 2× ChaCha's throughput when AES-NI/PCLMUL are present, which is every x86-64 CPU from the last decade. Selected only if **both** peers advertise hardware support. |
| Transport KDF | **HKDF-SHA-256**, via `hkdf` + `sha2` | Standard extract-and-expand. Every derivation carries an explicit domain-separated label, so two of them can never collide by accident. A RFC 5869 known-answer test guards against a bad dependency upgrade. |
| DoS cookie MAC | **BLAKE2s keyed MAC**, via `blake2` | Cheap to verify before doing any asymmetric work. Implemented in `aegis_crypto::cookie`; verification is constant-time so the reject path leaks no timing signal. |
| Password hashing (control plane) | **Argon2id** | Memory-hard, current best practice. Never on the data path. |
| TLS (control plane + TCP fallback) | **TLS 1.3 via `rustls`** | Modern-only, no downgrade surface, no legacy cipher suites. The crypto provider (`aws-lc-rs` vs `ring`) is decided when TLS actually lands in Phase 9 — both need a C toolchain, so it is a CI decision, not a protocol one. Nothing in the data plane depends on it. |
| Optional PQ (ATP/1.1) | **X25519 + ML-KEM-768 hybrid** | Hybrid so a break in either component is survivable. Reserved in version negotiation; not in v1. |
| Random | OS CSPRNG (`BCryptGenRandom` / `getrandom`) via `rand_core::OsRng` | No userspace PRNG state to get forked or reused. An RNG failure is a hard error, never silently degraded. |

**Why not just TLS for everything?** TLS 1.3 is excellent for a stream over TCP, but the data
plane is a datagram protocol over UDP where we need our own replay window, our own sequence
numbers exposed to the datapath, session migration keyed on an ID rather than a 5-tuple, and a
16-byte header rather than DTLS's record layer. Noise gives us exactly the handshake and
nothing else. TLS is still used where it fits: the control-plane API and the TCP fallback's
outer wrapper.

---

## 2. Packet framing

Every ATP packet begins with a fixed 16-byte header. On the data path the header is
**authenticated but not encrypted** (it is the AEAD's associated data) because the receiver must
read `session_id` and `counter` before it can decrypt.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  version u8   |   type u8     |          flags u16            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        session_id u32                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                        counter u64 (LE)                       +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    ciphertext (variable)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Poly1305/GCM tag (16)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

```rust
#[repr(u8)]
pub enum PacketType {
    HandshakeInit   = 1,
    HandshakeResp   = 2,
    CookieReply     = 3,
    Data            = 4,   // payload = inner IP packet
    Control         = 5,   // payload = CBOR ControlMessage  ← used heavily by port forwarding
    Keepalive       = 6,   // payload = empty (still AEAD-sealed, still counted)
    RekeyInit       = 7,
    RekeyResp       = 8,
    Disconnect      = 9,
    MtuProbe        = 10,  // padded to a target size, DF set on the outer packet
    MtuProbeAck     = 11,
}
```

**Flags** (u16 bitfield): `0x0001 KEY_EPOCH` (which of the two live key generations sealed this
packet — makes rekey seamless), `0x0002 PATH_CHALLENGE_ECHO`, `0x0004 COMPRESSED` (reserved,
off — see `12-limitations.md` §7 on why compression is a security hazard), rest reserved and
**must be zero**; a receiver rejects unknown flags rather than ignoring them.

**Nonce construction:** `nonce[0..4] = key_epoch_le32`, `nonce[4..12] = counter_le64`. Since
`counter` is strictly increasing per key epoch and never reused, and the epoch changes on every
rekey, nonce reuse is structurally impossible without a bug that also breaks the replay window.

**Counter sharding (decided now, because it is a wire change later):** the top 8 bits of
`counter` are a sender-shard id. A single-threaded sender always uses shard 0. A future
multi-threaded sender uses one shard per worker so each has an independent, gap-free 56-bit
space. The replay window is maintained per shard.

---

## 3. Version negotiation

`version` in the header is the **wire version** and only changes for incompatible framing
changes. Feature negotiation happens inside the encrypted handshake payload:

```rust
struct ClientHello {          // inside Noise msg 1, encrypted
    proto_versions: Vec<u16>, // e.g. [0x0100, 0x0101] — highest common wins
    aead_prefs: Vec<AeadId>,  // [Aes256Gcm, ChaCha20Poly1305] if AES-NI present
    features: FeatureBits,    // PORT_FORWARD_V1 | MTU_PROBE | MIGRATION | IPV6 | ...
    auth: AuthMaterial,
    requested_ip: Option<IpAddr>,       // sticky-IP request
    resume: Option<ResumeTicket>,
    client_time: u64,
}
struct ServerHello {          // inside Noise msg 2, encrypted
    proto_version: u16,       // the selected one
    aead: AeadId,
    features: FeatureBits,    // intersection
    session_id: u32,
    assigned_v4: Option<Ipv4Net>,
    assigned_v6: Option<Ipv6Net>,
    dns: Vec<IpAddr>,
    mtu: u16,
    keepalive_secs: u8,
    rekey_after_bytes: u64,
    rekey_after_secs: u32,
    port_forwards: Vec<ActiveForward>,  // see doc 07 §6
    node_public_ip: IpAddr,             // the IP the user's forwards are published on
}
```

Rules: a peer that receives an unknown `version` in the header replies with `CookieReply`
carrying a `VERSION_UNSUPPORTED` reason and its supported range; unknown `PacketType` values
are dropped silently (never echoed); unknown fields in the CBOR payloads are ignored on read
and preserved on write, so an old node and a new client interoperate.

---

## 4. Handshake

Noise `IK`, exactly as in `02-packet-flows.md` §5. Additional protocol-level requirements:

- **`mac1`** = `BLAKE2s-MAC(key = H("aegis-mac1" || node_static_pub), msg[..len-32])`. Any peer
  that does not know the node's public key cannot produce it, so the node rejects garbage
  before doing any X25519 operation. This is a cheap pre-filter, not authentication.
- **`mac2`** is zero normally. When the node's handshake queue exceeds a threshold, it replies
  with a `CookieReply` containing an encrypted, time-bounded cookie derived from the source
  address; the client retries with `mac2` computed over that cookie. This proves source-address
  ownership and kills spoofed-source handshake floods.
- **Replay of handshakes**: the node keeps a bounded LRU of `(device_pubkey, client_time,
  ephemeral_pub)`; a repeat within the window is dropped. `client_time` must be within ±90 s of
  the node's clock (loose enough for bad consumer clocks, tight enough to bound replay).
- **Rate limits**: per source IP, per /24, per /48, and per device key. All token buckets.

---

## 5. Data packets

`payload = one complete inner IP packet`, no fragmentation of our own, no packet aggregation in
v1 (aggregation is a measured optimisation for later, and it complicates the replay window).

Receiver checks, in order, cheapest first:
1. `version` known, `type` known, length sane.
2. `session_id` resolves to a live session. Miss → drop, counter++, no reply.
3. Replay pre-check: `counter` not obviously below the window floor.
4. AEAD open. Failure → drop, counter++, **no error is ever sent back** (an error oracle is an
   attack tool).
5. Commit `counter` into the replay window.
6. **Inner source address enforcement** (node side): the inner packet's source must equal the
   address assigned to this session. Anything else is a spoofing attempt: drop, count, log.
7. Client side: the inner *destination* must be one of our assigned addresses (or a multicast
   address we subscribed to). This stops a compromised node from injecting packets that appear
   to come from arbitrary local sources.

---

## 6. Anti-replay

Sliding window per `(session, key_epoch, counter_shard)`, 1024 bits (128 bytes), the standard
IPsec/RFC 6479 bitmap algorithm:

```rust
pub struct ReplayWindow { last: u64, bitmap: [u64; 16] }

impl ReplayWindow {
    /// Returns Err if the counter is a replay or too old. Only call AFTER the AEAD verifies.
    pub fn commit(&mut self, counter: u64) -> Result<(), ReplayError> { … }
}
```

Window size is generous because UDP reordering across a long path plus multi-queue NICs can
reorder by hundreds of packets; too small a window shows up as mysterious packet loss under
load. Property tests cover: in-order, reverse-order, duplicate, far-future (window slide),
far-past (reject), and wrap-around behaviour near `u64::MAX` (which triggers a forced rekey
long before it can happen).

---

## 7. Rekeying

Triggered by whichever comes first: `rekey_after_bytes` (default 64 GiB), `rekey_after_secs`
(default 3600), or `counter > 2^48` on any shard.

```
  epoch N active
      │
      │ trigger
      ▼
  RekeyInit  ──▶   (new ephemeral X25519 keypair; Noise rekey handshake carried
                    inside the existing encrypted session — no new port, no new
                    session_id, invisible to the network)
      ◀──  RekeyResp
      │
      ├─ both sides derive epoch N+1 keys
      ├─ sender switches to N+1 immediately, sets flags.KEY_EPOCH accordingly
      └─ receiver keeps epoch N keys alive for min(2 × RTT, 5 s) to decrypt in-flight
         packets, then zeroizes them
```

Two live epochs at once, never three. Keys are held in `Zeroizing<[u8;32]>` and wiped on
transition, session teardown, and process exit. Forward secrecy: compromising the device static
key does **not** reveal past sessions, because every session and every epoch uses fresh
ephemerals.

---

## 8. Keepalive and liveness

| Timer | Default | Behaviour |
|---|---|---|
| `keepalive_secs` | 15 s | If nothing has been *sent* for this long, send a `Keepalive`. Keeps the NAT binding alive; typical consumer NAT UDP timeout is 30–120 s. |
| `idle_probe` | 5 s | If nothing has been *received* for this long while we have outstanding sent data, send a `Keepalive` and start counting misses. |
| `dead_peer` | 3 consecutive misses (~15 s) | Declare the path dead → `Reconnecting`. |
| `session_grace` (node) | 180 s | Keep session state and the tunnel IP so a roaming client resumes without renumbering — **and so port-forward rules do not have to be rebuilt**. |
| `hard_lifetime` | 24 h | Force a full re-handshake regardless of activity. |

Keepalives are ordinary AEAD-sealed packets consuming a counter, so they are covered by replay
protection and cannot be forged or replayed to keep a dead session alive.

---

## 9. Path migration (roaming, NAT rebinding)

Sessions are demultiplexed by `session_id`, **never** by the outer 5-tuple. When an
authenticated packet for session S arrives from a new `(src_ip, src_port)`:

```
1. Verify AEAD and replay window FIRST. Unauthenticated packets never move a path.
2. Mark the new address as `pending_path`. Keep sending on the old path.
3. Send PATH_CHALLENGE (a Control message with 16 random bytes) to the NEW address.
4. On a correctly echoed PATH_RESPONSE from the new address, promote it to current.
5. Keep the old path warm for 10 s in case the new one was a transient middlebox artefact.
```

Step 3 exists to stop an off-path attacker who can replay one captured packet from redirecting
a victim's entire traffic stream to an address of their choosing (a bandwidth-amplification and
denial-of-service primitive). This is the same defence QUIC uses, and it is not optional.

Client-side triggers for a proactive reconnect rather than waiting for timeouts: `NotifyIp
InterfaceChange`, NLM connectivity change, and `PBT_APMRESUMEAUTOMATIC` (wake from sleep).

---

## 10. MTU

```
outer path MTU (e.g. 1500 on Ethernet, 1492 PPPoE, 1400 on some mobile)
  − IPv4 header  20   (or IPv6 40)
  − UDP header    8
  − ATP header   16
  − AEAD tag     16
  ─────────────────
  = inner MTU  1440 on a clean 1500 path (1420 for IPv6 outer)
```

**Default shipped inner MTU: 1380.** Conservative on purpose — it survives PPPoE, most mobile
carriers, and one layer of unexpected encapsulation. Then we probe upward:

- `MtuProbe` packets padded to a target size with the outer DF bit set, sizes tried by binary
  search between 1280 and 1500.
- `MtuProbeAck` confirms arrival. Three losses at a size ⇒ that size fails.
- Result is applied via `SetIpInterfaceEntry(NlMtu)` and cached per network (keyed by the
  gateway MAC / network profile GUID) so reconnecting to a known network is instant.

Additionally the **node clamps TCP MSS** on `tun0` (`nft ... tcp flags syn tcp option maxseg
size set rt mtu`). This is belt-and-braces: it fixes the very common case where an Internet
peer's Path MTU Discovery is broken because some network drops the ICMP "Fragmentation Needed"
messages. Without MSS clamping you get the classic symptom — small requests work, large
downloads hang forever.

We never fragment inner packets ourselves. If an inner packet exceeds the tunnel MTU and has DF
set, the node generates a proper ICMP Type 3 Code 4 / ICMPv6 Packet Too Big back to the sender.

---

## 11. Transports

### UDP (primary)

One connected UDP socket per session on the client. `IP_DONTFRAGMENT` / `IPV6_DONTFRAG` set so
our own outer packets never fragment (fragments are dropped by many networks and destroy
throughput).

### TCP/TLS-443 (fallback only)

For networks that block UDP. The tunnel is wrapped in TLS 1.3 so it looks like ordinary HTTPS
on the wire.

```
TLS record │ len u16 │ ATP packet │ len u16 │ ATP packet │ …
```

The ATP header's `counter` and replay window still apply — we do not trust TCP for ordering
guarantees at the crypto layer.

**This mode is degraded and must be labelled as such in the UI.** See `12-limitations.md` §2
for the full explanation of TCP-over-TCP meltdown. Mitigations: `TCP_NODELAY`, a bounded send
queue that **drops** rather than buffers when full (an unbounded buffer converts loss into
unbounded latency), and MSS clamping. Selection order: try UDP, fall back to TCP after 5 s or
immediately if the last connection on this network profile required TCP.

---

## 12. In-tunnel control channel

`PacketType::Control` carries CBOR messages inside the same encrypted session. This is how port
forwarding, statistics and server notices are exchanged **without a second networking system**,
per the requirement in doc 07.

```rust
pub enum ControlMessage {
    // liveness / path
    PathChallenge { nonce: [u8; 16] },
    PathResponse  { nonce: [u8; 16] },
    // operational
    NodeDraining  { reason: String, retry_after_s: u32 },
    Notice        { severity: Severity, code: String, text: String },
    StatsReport   { rx_bytes: u64, tx_bytes: u64, rx_pkts: u64, tx_pkts: u64 },
    ConfigUpdate  { dns: Option<Vec<IpAddr>>, mtu: Option<u16> },
    // ── port forwarding (doc 07) ──────────────────────────────────
    ForwardSync      { forwards: Vec<ActiveForward>, generation: u64 },
    ForwardAck       { generation: u64, results: Vec<ForwardApplyResult> },
    ForwardStatus    { id: ForwardId, status: ForwardStatus, detail: Option<String> },
    ForwardConnEvent { id: ForwardId, event: ConnEvent },
    ProbeArm         { id: ForwardId, token: ProbeToken },
    ProbeObserved    { id: ForwardId, token: ProbeToken, observed: ProbeObservation },
    ForwardStats     { entries: Vec<ForwardStatEntry> },
}
```

Control messages are rate-limited per session and size-capped (16 KiB) so the control channel
can never be used to starve the data path.
