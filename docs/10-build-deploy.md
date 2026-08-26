# 10 — Build, Signing, Packaging, Deployment

## 1. Build matrix

| Artefact | Toolchain | Target |
|---|---|---|
| `aegis-service.exe`, `aegisctl.exe` | Rust stable MSVC | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` |
| `aegis-ui.exe` | Tauri 2 + Next.js static export | same |
| `aegis-node`, `aegis-api` | Rust stable | `x86_64-unknown-linux-gnu` (glibc; musl if you want a static binary) |
| Driver (Option E only) | WDK + EWDK | `x64`, `ARM64` |

Reproducibility: pinned `rust-toolchain.toml`, committed `Cargo.lock`, `--locked` in CI,
`SOURCE_DATE_EPOCH`, vendored dependencies for release builds.

## 2. Code signing — start this in week 1

| What | Signature required |
|---|---|
| Kernel driver (Option E) | EV cert **+** Microsoft attestation signing via Partner Center. Multi-week onboarding. |
| `.exe`, `.dll`, installer | EV Authenticode (also required for immediate SmartScreen reputation) |
| Node catalogue | Offline Ed25519 key, ideally in an HSM |
| Update manifests | Separate Ed25519 key from the catalogue key |

EV certificates now require the private key on a FIPS-140 HSM or a cloud signing service
(Azure Trusted Signing, DigiCert KeyLocker). Plan CI around a remote signing service, not a USB
token plugged into someone's laptop.

## 3. Windows installer

**WiX Toolset v4 → MSI**, not NSIS, because we need: service installation with a proper
`ServiceInstall`/`ServiceControl`, driver installation (`Difx`/`pnputil`), correct ACLs on
`%ProgramData%\Aegis`, per-machine install, clean rollback, and Group Policy deployability.

Install sequence, all rollback-safe:

```
1. Check Windows build ≥ 10.0.19041; abort with a clear message otherwise
2. Create %ProgramFiles%\Aegis  (SYSTEM+Admins full, Users read-execute)
3. Create %ProgramData%\Aegis   (SYSTEM+Admins full, Users NONE)
4. Install the adapter driver (pnputil /add-driver /install)
5. Install aegis-service.exe as an auto-start service, delayed start, recovery = restart
6. Install aegis-ui.exe + Start Menu shortcut; optional per-user autostart
7. Firewall: no Windows Firewall rules needed — WFP is programmed at runtime
8. Start the service
```

Uninstall reverses it and **must** run the firewall reset before removing the service, or a user
who uninstalls while connected is left offline. Test this specific path; it is the one everyone
gets wrong.

## 4. Updates

- Service and UI: signed manifest + delta download, staged rollout (1% → 10% → 100%), automatic
  rollback on a crash-rate regression.
- **Never update the driver silently.** Driver updates require a reboot prompt and are gated
  behind an explicit user action.
- The protocol's version negotiation means old clients keep working; support N-2 protocol
  versions and announce deprecations in the UI 60 days ahead.

## 5. Node deployment

- Terraform for VPS provisioning; Ansible for configuration.
- Node identity keys generated **on the node**, never centrally; enrolled by an operator via
  `aegisctl-node enroll` which prints the public keys for the catalogue.
- systemd unit as in `04-vpn-server.md` §1; `ExecStartPre=aegis-node --check-config`.
- Rolling deploys: mark `draining` in the control plane → nodes send `NodeDraining` → wait for
  sessions to migrate → restart → mark `active`.
- Observability: Prometheus (sessions, pps, drops by reason, handshake rate, rekeys, forwarding
  rule counts, conntrack utilisation), Loki for logs, alerting on drop-rate spikes, conntrack
  >80%, and allocation-pool >70%.

## 6. CI pipeline

```
lint      → cargo fmt --check, clippy -D warnings, eslint, tsc --noEmit
test      → cargo test --workspace, vitest
security  → cargo deny, cargo audit, cargo-fuzz smoke (60s per target)
integration → docker-compose: aegis-node + aegis-api + postgres + a Linux test client
              (a Linux DataPlaneDevice impl over /dev/net/tun lets the FULL protocol and
               port-forwarding stack be tested in CI without Windows)
windows   → self-hosted Windows runner: adapter create/destroy, WFP arm/disarm,
            route journal rollback, IPC authz, end-to-end connect against a lab node
perf      → iperf3 through the tunnel; fail the build on >10% throughput regression
package   → MSI + .deb, signed, uploaded
```

The Linux `DataPlaneDevice` implementation is worth building early: it turns most of the system
into something testable in ordinary CI, leaving only the genuinely Windows-specific parts
(WFP, routing, DNS, adapter) needing a Windows runner.
