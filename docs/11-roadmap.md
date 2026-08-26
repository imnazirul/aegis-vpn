# 11 — Roadmap and Prototype Specifications

## 1. Riskiest components, and the prototype that retires each risk

Per the design rule: prototype the dangerous parts *before* building the system around them.
Each prototype is small, throwaway-if-necessary, and answers one question.

| ID | Risk | Question the prototype answers | Success criterion | Est. |
|---|---|---|---|---|
| **P1** | R1 adapter/driver | Can we create an L3 adapter, read packets Windows sends to it, and inject packets that Windows accepts — from a Rust service? | `ping 10.99.0.1` is answered by our user-mode code; 100k packets each way with no leak or crash | 3–5 d |
| **P2** | R3 throughput | What does the Windows user-mode datapath actually cost? | ≥ 500 Mbps single flow through a loopback echo with AEAD, and a CPU-per-Gbps number | 3 d |
| **P3** | R4/R7/R8 protocol | Does ATP/1 survive loss, reorder, NAT rebinding and a 1400-byte path? | 60-min soak at 2% loss + 50 ms jitter with zero unrecovered sessions; forced rebinding recovers < 2 s | 5 d |
| **P4** | R2 kill switch | Can we block all traffic except the tunnel, and always recover? | tcpdump on the physical NIC shows zero non-permitted packets while armed; `taskkill /f` on the service restores connectivity within 1 s | 4 d |
| **P5** | R5 net config races | Can we apply and roll back routes/DNS reliably across Wi-Fi changes, sleep and VPN flaps? | 200 automated connect/disconnect/roam cycles leave the routing table and DNS byte-identical to the starting state | 4 d |
| **P6** | R6 port forwarding | Does the DNAT→tunnel→client-splice path work end to end and stay isolated? | External host reaches a local listener via the public port; a second account cannot reach it; abuse tests contained | 5 d |

**P1 is the gate.** If P1 fails or the driver decision changes, everything downstream shifts.
Do it first, this week, before writing another line of the real system.

---

## 2. Phase plan (mapped to the requested Phase 1–12)

| Phase | Content | Exit criteria |
|---|---|---|
| **1. Windows networking prototype** | P1. `DataPlaneDevice` trait, Wintun impl, packet pump, hexdump tool. Cargo workspace skeleton. Partner Center onboarding started. | Ping the adapter, see the ICMP echo request in our code, inject a reply Windows accepts |
| **2. Secure tunnel** | `aegis-proto` + `aegis-crypto`. Noise IK handshake, AEAD transport, replay window, keepalive. Linux `aegis-node` skeleton with a TUN device. P3. | Client and node complete a handshake and exchange authenticated packets over the Internet |
| **3. IPv4 routing** | Route journal, adapter IP assignment, /1+/1 default hijack, host route to the node, teardown. P5. | `ping 10.99.0.1` over the real tunnel; routes fully restored on disconnect |
| **4. Internet forwarding** | Node `ip_forward` + nftables NAT + IP pool + anti-spoof. MTU probing, MSS clamp. P2. | A browser on Windows loads pages via the node; `whatismyip` shows the node; MTU-sensitive sites work |
| **5. DNS** | In-tunnel resolver, interface DNS, NRPT, smart-resolution policy, DoH/DoT blocks. | dnsleaktest.com shows only the node's resolver, on a machine with a second active NIC |
| **6. Reliability and performance** | Reconnect state machine, path migration, TCP/TLS fallback, batching, stats. | Survives Wi-Fi→Ethernet switch, sleep/resume and 2% loss; throughput target met |
| **7. Port forwarding** | **PF0–PF8** in `07-port-forwarding.md` §18 — the largest phase | All PF milestones green, incl. Test Open verdicts and DDNS failover |
| **8. Kill switch** | P4 productionised: WFP rule set, LAN/split-tunnel exceptions, boot-block opt-in, recovery tool. | Leak test suite passes in all states: connecting, connected, reconnecting, crashed, sleeping |
| **9. Accounts** | Control plane, enrolment, TPM device keys, ConnectionToken, revocation, node authz cache. | Full login→connect flow with no hardcoded credentials anywhere |
| **10. Desktop UI** | All screens in `03-windows-client.md` §8 + the forwarding page in `07` §17. | A person who has never seen it can connect and create a port forward without help |
| **11. Reconnect, diagnostics, logging** | Auto-connect, structured logs, self-test, support bundle, in-app diagnostics. | The self-test correctly diagnoses 8 seeded failure modes |
| **12. Hardening and release** | Fuzzing at scale, external security review, stress tests, MSI, updater, staged rollout. | Review findings closed; 72-hour soak with 100 simulated clients per node |

**Parallelisable:** the control plane (Phase 9) and the UI (Phase 10) can be built alongside
Phases 2–8 by different people — they depend on the IPC and API contracts, not on the datapath
being finished. Freeze `aegis-ipc` and the API shape early so that parallelism is real.

---

## 3. Prototype specifications

### P1 — Virtual adapter and packet I/O (do this first)

```
crates/aegis-service/src/dataplane/{mod.rs,wintun.rs,ring.rs}
crates/aegis-cli/src/bin/p1_tundump.rs
```

Behaviour: create an adapter named "Aegis", assign `10.99.4.23/32`, add a route for
`10.99.0.0/16`, then loop: read a packet, print `src → dst proto len`, and answer ICMP echo
requests to `10.99.0.1` by swapping addresses and fixing checksums.

Must also prove: adapter is removed on exit **and** on `taskkill /f`; `wintun.dll` is loaded
from the application directory with a signature check; MTU can be set; the LUID can be
retrieved for later WFP/route use.

Run: elevated PowerShell, `cargo run -p aegis-cli --bin p1_tundump`, then `ping 10.99.0.1`.

### P2 — Datapath throughput

Same adapter, plus: seal each packet with ChaCha20-Poly1305 and AES-256-GCM, send over a
loopback UDP socket to a second thread that opens and re-injects. Report Mbps, pps, CPU%, and
allocations per packet (must be zero). Compare naive per-packet I/O against batched.

### P3 — Protocol soak

Two hosts (a Windows client and a Linux node) with `tc netem` on the node applying loss, delay
and reordering. Script forces NAT rebinding by changing the client's source port, and a rekey
every 60 s. Assert: no session loss, no replay-window false rejects, migration < 2 s,
correct MTU discovery on a 1400-byte path.

### P4 — Kill switch

Arm WFP, then run a leak generator (curl loop, raw ICMP, DNS to 8.8.8.8, an IPv6 request, a
DoH request) while capturing on the physical NIC. Assert zero non-permitted packets in every
state, including a 5-second window immediately after `taskkill /f` on the service (connectivity
must return, which is the intended fail-open behaviour) and after a forced reboot in boot-block
mode (must fail closed).

### P5 — Network configuration journal

Automated: 200 cycles of connect → verify → disconnect → verify, interleaved with Wi-Fi
disconnect, Ethernet unplug, sleep/resume and a second VPN product being installed. Compare
`GetIpForwardTable2` and DNS settings before and after; any diff is a failure.

### P6 — Port forwarding end to end

Node with a DNAT rule, Windows client with the splice agent, an external host running `curl`
and `nc -u`. Assert: reachability, real source IP visible to the client, connection caps
enforced, a second account's session cannot receive the traffic, and rules disappear within 1 s
of the session ending.

---

## 4. What to build first, concretely

1. `cargo new` the workspace and land `DataPlaneDevice` + the Wintun implementation (**P1**).
2. `aegis-proto`: header encode/decode with property tests and a fuzz target — pure logic, no
   OS dependency, testable on any machine.
3. `aegis-node` skeleton on a cheap VPS with a TUN device that echoes.
4. Wire 1–3 together into the Phase 2 handshake.

Everything else waits.
