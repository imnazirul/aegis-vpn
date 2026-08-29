# Aegis VPN — Architecture Overview & Decision Record

> Working codename: **Aegis**. Rename later; it appears in the protocol magic, the service
> name, and the adapter name, each defined in exactly one place per component.

This directory is the design deliverable that must be read **before** any networking code is
written. Read in this order:

| # | Document | Covers |
|---|---|---|
| 00 | `00-overview.md` (this file) | TL;DR decisions, the one constraint conflict, risk register |
| 01 | `01-system-architecture.md` | System architecture, network topology, component diagram |
| 02 | `02-packet-flows.md` | Packet-flow diagrams for every datapath |
| 03 | `03-windows-client.md` | Client architecture, Windows networking, service, IPC |
| 04 | `04-vpn-server.md` | Linux VPS server architecture |
| 05 | `05-tunnel-protocol.md` | ATP/1 wire protocol, crypto, MTU, rekey, migration |
| 06 | `06-authentication.md` | Identity, enrolment, mutual auth, credential storage |
| 07 | `07-port-forwarding.md` | **AirVPN/Eddie-style port forwarding** — architecture, allocation, schema, API, engines, TCP/UDP, DDNS, Test Open, security |
| 08 | `08-security-threat-model.md` | Security model + STRIDE threat model |
| 09 | `09-data-and-api.md` | PostgreSQL schema + control-plane API design |
| 10 | `10-build-deploy.md` | Build, signing, packaging, deployment |
| 11 | `11-roadmap.md` | Phased roadmap mapped to your Phase 1–12, with prototype specs |
| 12 | `12-limitations.md` | **Read this first if you read nothing else** |
| 13 | `13-deploy-node.md` | Copy-paste runbook for standing up an edge node on EC2 or any VPS |

---

## 1. The one constraint conflict you must resolve before Phase 1

You banned WireGuard, OpenVPN, Tailscale, ZeroTier and SoftEther **as the core networking
layer**. That is entirely achievable: we design our own protocol (ATP/1) and our own datapath,
and none of those projects' protocol code goes anywhere near this system.

But there is a hard Windows platform fact that no architecture can design away:

> **To move raw IP packets between the Windows TCP/IP stack and a user-mode program, you need a
> kernel-mode virtual network adapter driver. Windows ships no general-purpose one.**

Every x64 kernel driver must be signed with an EV certificate **and** attestation-signed (or
WHQL-signed) through Microsoft Partner Center. You cannot ship an unsigned driver to users. So
there are exactly five options, and they are not equal:

| Option | What it is | Driver source | Cost to us | Ban conflict? |
|---|---|---|---|---|
| **A. Wintun** | Generic L3 TUN miniport: `wintun.dll` + a signed `.sys`. A pure adapter — **no VPN protocol, no crypto, no WireGuard logic inside it**. | Prebuilt, signed by WireGuard LLC | ~zero | **Nominal only.** Authored by the WireGuard project, but it is not WireGuard. Your call. |
| **B. TAP-Windows6** | OpenVPN's L2 TAP adapter. | Prebuilt, signed by OpenVPN Inc. | ~zero, but L2 means we must answer ARP/NDP and carry 14 extra bytes/packet | Same nominal conflict, worse engineering |
| **C. Windows VPN Platform** | `Windows.Networking.Vpn` — Microsoft's *official* API for shipping a custom VPN protocol. Windows supplies the adapter, routing and firewall integration; we supply a background task that encrypts/decrypts buffers. | None needed | MSIX/UWP packaging, plugin runs in an AppContainer, C++/WinRT or C#, awkward debugging, per-app rules differ | **None** |
| **D. WFP callout / WinDivert** | Intercept packets in the filter engine; no adapter at all. | WinDivert ships a signed driver; a callout driver would be ours | Medium. Cannot cleanly represent "the VPN's own IP address"; source-address selection and inbound port forwarding get ugly | Same nominal conflict as A/B |
| **E. Our own NDIS 6 miniport** | We write the TUN driver ourselves. | Ours | EV cert (~$300–500/yr), Partner Center account, attestation signing per build, 2–4 months of driver work, HLK if you ever want WHQL | **None** |

### Recommendation

**Prototype on A (Wintun). Ship on A or E. Design so that the choice is one trait
implementation.**

The client service defines exactly one seam:

```rust
/// The only thing in the system that knows how packets enter and leave the Windows stack.
pub trait DataPlaneDevice: Send + Sync {
    /// Blocking read of one inbound-from-OS IP packet (v4 or v6, no L2 header).
    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// Inject one IP packet into the Windows stack as if it arrived on this interface.
    fn write_packet(&self, pkt: &[u8]) -> io::Result<()>;
    /// Interface LUID — needed for WFP filter conditions and route programming.
    fn luid(&self) -> NET_LUID_LH;
    fn set_mtu(&self, mtu: u32) -> io::Result<()>;
    fn close(self: Box<Self>);
}
```

`WintunDevice`, `AegisTunDevice` (our own driver) and `VpnPlatformDevice` (Option C) all
implement it. Nothing above this trait knows which is loaded. Swapping costs days, not months
— **if and only if** the boundary stays clean from day one.

If the nominal association with WireGuard LLC is unacceptable (branding, legal, or licensing —
Wintun is GPLv2 and redistribution diligence is on you), budget **Option E from the start**. It
adds roughly one engineer-quarter *and* a hard dependency on Microsoft Partner Center
onboarding, which has a multi-week lead time. **Start that onboarding in week 1 regardless** —
it is the longest-lead item in the entire project, and it also gates EV-signing the user-mode
binaries, which you need anyway.

---

## 2. TL;DR of every other major decision

| Area | Decision | Why |
|---|---|---|
| Outer transport | **UDP primary**, TCP/TLS-443 fallback only | TCP-over-TCP meltdown (`12-limitations.md` §2). TCP mode is explicitly a degraded mode for hostile networks. |
| Handshake | **Noise_IK_25519_ChaChaPoly_BLAKE2s** via the `snow` crate | 1-RTT, initiator identity hiding, formally analysed, small. Noise is a *framework*, not a VPN — using it is not using WireGuard. |
| Post-quantum | Hybrid X25519 + ML-KEM-768 reserved as ATP/1.1 | Harvest-now-decrypt-later. Deferred, but the version negotiation reserves it. |
| Data AEAD | **ChaCha20-Poly1305** default; **AES-256-GCM** when both ends report hardware AES | ChaCha is constant-time everywhere; AES-GCM is roughly 2× faster with AES-NI. Negotiated per session. |
| Identity | **Ed25519** device keys; the server's long-term Ed25519 key is **pinned** in the client | Small, fast, no parameter footguns. Pinning eliminates the whole PKI/CA attack class. |
| Key storage (Windows) | TPM 2.0 via `NCryptCreatePersistedKey` with the Microsoft Platform Crypto Provider; DPAPI-machine fallback | Device private key becomes non-exportable and machine-bound. |
| KDF | HKDF-SHA-256 for the transport schedule; BLAKE2s inside Noise | Standard and boring, which is the point. |
| Crypto library | **RustCrypto** (`chacha20poly1305`, `aes-gcm`, `hkdf`, `sha2`, `blake2`) + **`snow`** for the Noise handshake. Revised from `aws-lc-rs` during Phase 2 — see note below. | Pure Rust, so no C toolchain, no NASM/CMake in CI, and trivial cross-compilation for the Windows/Linux/ARM matrix. The AEADs are NCC-audited and constant-time. **No bespoke primitives anywhere in this system.** |
| Client privileged component | Rust Windows service running as LocalSystem (`windows-service` + `windows` crates) | WFP, routing table, adapter and DNS policy are all admin-only. |
| UI ↔ service IPC | Named pipe, CBOR length-framed RPC, pipe DACL restricted to the logged-on interactive user, peer image signature verified | **The UI is untrusted.** All authorization lives in the service. |
| UI | Tauri 2 + Next.js 16 static export + TypeScript + Tailwind | Already scaffolded here. The UI does **zero** packet processing. |
| Kill switch | **WFP** filters in a dedicated sublayer at `ALE_AUTH_CONNECT_V4/V6` and `OUTBOUND_IPPACKET_V4/V6`; non-persistent by default, persistent boot-time filters behind an explicit opt-in | The only leak-proof mechanism. `netsh advfirewall` is user-visible, user-editable and racy. |
| DNS | Interface DNS + **NRPT** policy + block :53/:853/:5353 outside the tunnel + disable smart multi-homed name resolution | Windows otherwise queries every interface in parallel and races the answers. |
| Port forwarding | Server DNATs the public port to the client's tunnel IP; the client service accepts and splices to the authorized target | Reuses the datapath, avoids TCP-over-TCP, keeps destination authorization on the client, works for LAN targets. See `07-port-forwarding.md`. |
| Server datapath | Rust + tokio + Linux `/dev/net/tun` + nftables NAT | Native Linux primitives. No VPN implementation involved. |
| Control plane | Separate HTTPS REST API (accounts, server list, port-forward CRUD), PostgreSQL + Redis | The data plane must keep forwarding packets when the database is down. |

### Note: the crypto library decision changed in Phase 2

The design above originally specified `aws-lc-rs`. The implementation uses the RustCrypto
crates instead. The reason is build-chain, not cryptographic: `aws-lc-rs` needs CMake and a C
compiler (plus NASM on Windows), which would put a native toolchain on every developer machine
and every CI runner for all four targets. The RustCrypto AEADs are audited, constant-time, and
pure Rust.

What we give up: `aws-lc-rs` offers a FIPS-validated build and hand-written assembly that is
meaningfully faster on some paths. **If either becomes a requirement, the swap is contained**:
every algorithm sits behind `aegis_crypto::aead::SessionKey`, and `SessionKey` is the only type
in the codebase that names a cipher. Benchmark before deciding — measure it in P2, not by
argument.

---

## 3. Risk register — ordered by "will this kill the project"

| # | Risk | Impact | Mitigation | Prototype |
|---|---|---|---|---|
| R1 | Virtual adapter availability and driver signing | **Fatal** | `DataPlaneDevice` trait; Partner Center onboarding started week 1 | P1 |
| R2 | Kill switch bricks the user's Internet after a service crash | **Severe** — support nightmare | Non-persistent WFP engine session (filters die with the process) + watchdog + an `aegisctl reset-firewall` recovery tool + persistent filters only behind explicit opt-in | P4 |
| R3 | Throughput far below expectation (per-packet syscalls, copies, single-threaded crypto) | High | Batched I/O, UDP GSO/GRO on Linux, per-CPU queues, measure from Phase 2 not Phase 12 | P2 |
| R4 | TCP-over-TCP in fallback mode | Medium (mode-limited) | UDP primary; TCP mode documented as degraded; server-side MSS clamping | P3 |
| R5 | Windows routing/DNS races on connect, disconnect and roam | High | A single state machine owns every system mutation; each mutation is a journaled, reversible transaction | P5 |
| R6 | Port-forward abuse (open relay, cross-tenant hijack) | High — reputational and legal | Ownership checked on every packet server-side, destination allowlist enforced client-side, per-client connection and rate limits, full audit log | P6 |
| R7 | Roaming / NAT rebinding drops the tunnel | Medium | Session-ID keyed demultiplexing (never 5-tuple), anti-replay plus path validation on migration | P3 |
| R8 | MTU black holes where PMTUD is filtered | Medium | Conservative default inner MTU 1380, in-band MTU probing, server-side MSS clamp | P3 |
| R9 | Antivirus/EDR flags a driver-installing service | Medium | EV-sign everything, submit binaries to AV vendors, avoid injection-like behaviour | — |

---

## 4. What "production-grade" costs, honestly

This is not a normal desktop application. It installs a kernel driver, runs a LocalSystem
service, rewrites the routing table, and programs the Windows filter engine. Rough estimate for
a competent small team:

- Phases 1–4 (adapter, handshake, tunnel, Internet egress): **6–10 weeks**
- Phases 5–8 (DNS, reliability, port forwarding, kill switch): **8–12 weeks**
- Phases 9–12 (accounts, UI, reconnect, hardening, installer): **8–12 weeks**
- Option E (our own driver) adds **8–16 weeks** plus certificate/Partner Center lead time.

Ongoing after v1: driver re-signing per Windows release, AV false-positive handling, abuse
handling for port forwarding, and an incident process for the server fleet.
