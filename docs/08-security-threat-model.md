# 08 — Security Model and Threat Model

Port-forwarding-specific threats are in `07-port-forwarding.md` §15 and are not repeated here.

## 1. Security properties we claim

| Property | Mechanism | Holds against |
|---|---|---|
| Confidentiality of tunnelled traffic | AEAD (ChaCha20-Poly1305 / AES-256-GCM) under keys from an authenticated X25519 exchange | Passive and active network attackers |
| Integrity / no injection | Same AEAD; header authenticated as AAD; inner source-address enforcement | Packet injection, header tampering |
| Mutual authentication | Noise IK with a pinned node static key + a signed ConnectionToken bound to the device key | Impostor servers, unauthorised clients |
| Forward secrecy | Fresh ephemeral X25519 per session **and** per rekey epoch; old keys zeroized | Later compromise of the device or node static key |
| Replay protection | 1024-bit sliding window per (session, epoch, shard); handshake anti-replay LRU + timestamp | Replay of data or handshakes |
| Anti-spoofing | Node drops any inner packet whose source ≠ the session's assigned address | One client impersonating another |
| Leak prevention | WFP block-all with narrow permits, armed before the handshake and disarmed after teardown | Traffic escaping while "connected" or reconnecting |
| DNS leak prevention | Interface DNS + NRPT + smart-resolution disabled + WFP port blocks | Windows' parallel multi-interface resolution |
| Privilege separation | UI is unprivileged; all authority in the LocalSystem service behind an authenticated pipe | Compromised UI process |

## 2. What we explicitly do NOT claim

- **Anonymity.** This is a VPN, not Tor. The node sees the user's real IP and the destination of
  every flow. One compromised node plus one compromised control plane deanonymises a user.
- **Traffic-analysis resistance.** Packet sizes and timings are not padded or shaped. A global
  passive adversary correlates entry and exit. Padding is deliberately out of scope: it costs
  bandwidth and does not defeat a determined observer.
- **Protection from a compromised endpoint.** Malware on the user's PC is inside the tunnel.
- **Protection from a malicious operator.** We are the operator; users trust us or they should
  not use it. Say so in the privacy policy rather than implying otherwise.

## 3. STRIDE

| Category | Threat | Control |
|---|---|---|
| **Spoofing** | Fake node MITM | Node static key pinned in an Ed25519-signed catalogue; Noise IK cannot complete without the node's private key |
| | Fake client | Noise IK static-key auth + ConnectionToken bound to that key |
| | Spoofed inner source | Node-side inner-source enforcement; nftables anti-spoof set |
| | Spoofed outer source (handshake flood) | `mac1` pre-filter + cookie (`mac2`) proving source-address ownership |
| **Tampering** | Packet modification | AEAD; any modification fails authentication and is dropped silently |
| | Config tampering on disk | `%ProgramData%\Aegis` ACL'd to SYSTEM + Administrators; catalogue signature-verified; installer files EV-signed |
| | Routing/DNS tampering by other software | Change notifications trigger reassert; the journal detects and repairs drift |
| **Repudiation** | "I did not open that port" / "that connection was not mine" | Append-only audit log with actor, IP, timestamp; per-rule connection records; log shipping off-node |
| **Information disclosure** | Traffic content | AEAD |
| | Who is connecting | Noise IK hides the initiator's static key from passive observers |
| | User's LAN topology | The node never receives `local_host`/`local_port` (doc 07, D1) |
| | Crash dumps containing keys | `WerRegisterExcludedMemoryBlock` over key material; dumps disabled for the service by default |
| | Logs containing secrets | `Secret<T>` wrappers with a `Debug` impl that prints `[redacted]`; a CI lint forbids `{:?}` on key types |
| **Denial of service** | Handshake flood | Cookies, per-IP/per-prefix/per-key token buckets, a bounded handshake queue processed on a separate thread from the data path |
| | Amplification via the node | The node never sends more than it receives before the session is confirmed; `HandshakeResp` ≤ `HandshakeInit` in size |
| | Kill switch as a self-DoS | Dynamic WFP session (dies with the process), watchdog, `aegisctl reset-firewall`, opt-in for persistent mode |
| | Conntrack exhaustion | Sized tables, per-client `ct count`, monitoring |
| **Elevation of privilege** | Malware drives the service | Pipe DACL restricted to the console user; peer image signature verified; every request re-authorized server-side |
| | Local privilege escalation via the service | No shelling out, no `LoadLibrary` from a writable path, `wintun.dll` loaded from the ACL'd install directory with an explicit signature check, no COM activation of user-supplied CLSIDs |
| | Driver as an attack surface | Minimal driver (or a vetted third-party one), no IOCTL surface beyond what the adapter needs |

## 4. Attack surface inventory

| Surface | Exposure | Hardening |
|---|---|---|
| UDP :51820 on nodes | Internet | 16-byte parse before any allocation; `mac1` before any crypto; fuzzed continuously |
| TCP :443 on nodes | Internet | rustls, modern-only, no client-cert surface, connection caps |
| Forwarded public ports | Internet | doc 07 §15 |
| Control-plane API | Internet | Standard web hardening, rate limits, Argon2id, WebAuthn/TOTP, strict CORS, no HTML rendering of user data |
| Named pipe on Windows | Local user | DACL + peer verification + per-request authorization |
| `%ProgramData%\Aegis` | Local | SYSTEM/Admin only; the service refuses to start if ACLs are wrong |
| The driver | Kernel | See `00-overview.md` §1 |

## 5. Engineering practices that are part of the security model

- `#![forbid(unsafe_code)]` in every crate except `aegis-service` FFI modules and the driver
  shim; each `unsafe` block carries a `// SAFETY:` comment and is reviewed.
- `cargo deny` (licences, advisories, duplicate versions) and `cargo audit` in CI, failing the
  build.
- **Fuzzing** (`cargo-fuzz`) on: ATP header parsing, handshake message parsing, control-message
  CBOR, inner-packet header parsing. These are the only places attacker-controlled bytes are
  parsed before authentication, so they get continuous fuzzing, not a one-off run.
- Property tests for the replay window, counter/nonce derivation, MTU arithmetic, and the port
  allocation race.
- Known-answer tests against RFC vectors for ChaCha20-Poly1305, AES-GCM, HKDF, X25519, Ed25519 —
  even though we use a library, so a bad upgrade is caught.
- No secret-dependent branching or indexing in our own code; all comparisons of secrets use
  constant-time equality.
- An external security review before public launch, scoped to: the handshake implementation, the
  WFP rule set, the port-forwarding authorization chain, and the IPC boundary.
