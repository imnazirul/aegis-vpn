# 12 — Known Limitations and Hard Truths

Read before committing to the plan. None of these are solved by better architecture; they are
properties of the problem.

## 1. You cannot ship a Windows VPN without a kernel driver

Covered in `00-overview.md` §1. The only driver-free path is Microsoft's `Windows.Networking.Vpn`
platform, which forces MSIX/UWP packaging and an AppContainer plugin. Everything else means
shipping a signed kernel driver — ours or someone else's. **Decide this before Phase 2.**

Second-order consequences people forget:
- Every new Windows major version can require driver re-validation.
- Antivirus and EDR products treat driver-installing services as suspicious. Budget time for
  false-positive submissions to Microsoft Defender, CrowdStrike, SentinelOne and the rest.
- Windows in S mode cannot run it at all.
- Some corporate machines block unsigned-by-the-enterprise drivers via WDAC.

## 2. TCP-over-TCP is genuinely bad, not just inelegant

When the tunnel is TCP and the tunnelled traffic is TCP, both layers retransmit. The outer layer
hides loss from the inner layer, so the inner layer's congestion control is fed lies. Under
loss, the inner TCP's retransmit timer fires while the outer TCP is still retransmitting the
same bytes, and throughput collapses non-linearly — the classic "meltdown". Symptoms: a
connection that is fine at 0.5% loss and unusable at 2%.

**Mitigation is UDP.** TCP mode exists only for networks that block UDP, must be labelled
"Compatibility (slower)" in the UI, and must use a bounded send queue that **drops** when full
(an unbounded buffer converts packet loss into unbounded latency — bufferbloat inside your own
tunnel).

## 3. Throughput will disappoint at first

Every packet crosses user/kernel twice on the client, gets encrypted, and does the same on the
node. A naive implementation lands around 100–200 Mbps. Getting to 1 Gbps+ requires the batching
work in `03-windows-client.md` §6 and `04-vpn-server.md` §3. Measure from Phase 2 with a CI
regression gate, because retrofitting batching means changing the counter-sharding scheme, which
is a wire-format change.

## 4. Windows DNS leaks by default and there is no single switch

Setting the tunnel adapter's DNS server is **not sufficient**. Windows' "smart multi-homed name
resolution" sends the same query out of every interface in parallel and uses whichever answers
first, so your ISP's resolver sees every lookup even while "connected". You need all four of:
interface DNS, an NRPT rule, the `DisableSmartNameResolution` policy, and WFP blocks on
53/853/DoH. Browsers with their own DoH make this worse — Chrome and Firefox bypass the OS
resolver entirely unless blocked or configured.

## 5. IPv6 is the most common real-world leak

If the machine has working IPv6 and the tunnel is IPv4-only, every dual-stack destination is
reached over IPv6 outside the tunnel. There are exactly two acceptable options: tunnel IPv6
properly, or **block it entirely at the WFP layer while connected**. "Leave it alone" is not an
option, and it is what most small VPN products actually do.

## 6. The kill switch can lock users out of their own network

Any leak-proof kill switch can strand a user. The dynamic-WFP-session design fails open on
crash, which is the right default but means a crash briefly exposes traffic. Boot-block mode
fails closed, which is safer but can leave a machine offline after an update goes wrong.
Ship both, default to fail-open, and always provide a recovery path that works without the
service running.

## 7. Compression inside an encrypted tunnel is a vulnerability

CRIME/BREACH-style attacks apply. The `COMPRESSED` flag exists in the header for completeness
and must stay off. Do not enable it because a benchmark looks good.

## 8. Port forwarding is the largest attack-surface change you make to a customer's machine

It makes their PC reachable from the Internet. Off by default, per-rule opt-in, honest UI
copy. Also plan for abuse operationally: forwarded ports will be used to host things that
generate complaints, and you need a workflow to block a rule within minutes without deleting
the user's configuration. `07-port-forwarding.md` §19 lists the rest.

## 8a. A relayed forwarded port hides the caller from your application

The client can deliver a forwarded port two ways, and they are not interchangeable.

**Direct** writes the packet to the adapter and lets Windows deliver it. Your application sees
the real Internet address of whoever connected — which is what you want for anything that logs,
rate limits or bans by source. It only works if your application will listen on the tunnel
address (or `0.0.0.0`) on exactly the forwarded port number.

**Relay** has the service accept the connection and pass it on. That reaches an application
bound to `127.0.0.1`, a different local port, or another machine on your LAN — none of which
direct can do — but your application then sees every connection coming from the tunnel address.

There is no third option that does both. Preserving the caller's address means not terminating
the connection; not terminating the connection means being unable to reach loopback, because
Windows discards loopback-destined packets that arrive on a real interface. Pick per forward,
and know which one you picked.

## 9. Pool capacity limits port portability

Global port uniqueness across the fleet is what makes a port keep working when the user changes
node — and it caps a pool at roughly 2,500 accounts at 20 ports each. This is an architectural
trade, not a bug; plan pools and public IPs before launch.

## 10. Custom protocols get blocked

DPI systems in some countries block anything that is not recognisable. Our UDP protocol looks
like random bytes, which is itself a signature. The TCP/TLS-443 fallback helps; making the
tunnel genuinely indistinguishable from HTTPS is a separate research-grade problem (traffic
shaping, realistic TLS fingerprints, a working decoy site) and is out of scope for v1.

## 11. Operating this is a business, not a feature

Abuse handling, DMCA/law-enforcement requests, IP reputation management (forwarded ports will
get your IPs listed), provider relations, per-node capacity planning, and 24/7 monitoring. The
software is maybe 60% of the total effort.

## 12. What we are choosing not to do in v1

Per-application split tunnelling (needs `ALE_BIND_REDIRECT` and a much more complex WFP model),
multi-hop, traffic obfuscation, mobile clients, IPv6 prefix delegation to clients, and
zero-downtime node upgrades. All are compatible with this architecture; none are in v1.
