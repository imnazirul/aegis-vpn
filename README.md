# Aegis VPN

A custom Windows VPN client and Linux server, built on its own tunnel protocol. No WireGuard,
OpenVPN, Tailscale, ZeroTier or SoftEther anywhere in the datapath.

**The design comes first.** Read [`docs/00-overview.md`](docs/00-overview.md) before changing
anything, and [`docs/12-limitations.md`](docs/12-limitations.md) before making promises.

---

## What works today

| Component | State |
|---|---|
| **ATP/1 protocol** (`crates/aegis-proto`) | Header codec, version and feature negotiation, anti-replay window, inner-packet parsing. Zero dependencies. |
| **Cryptography** (`crates/aegis-crypto`) | Noise IK handshake, ChaCha20-Poly1305 / AES-256-GCM transport, key schedule, `mac1` DoS pre-filter. |
| **Edge node** (`crates/aegis-node`) | UDP listener, session table, sticky address pool with quarantine, anti-spoofing, Linux TUN. |
| **Windows service** (`crates/aegis-service`) | Tunnel client, supervisor state machine with reconnect backoff, named-pipe IPC, Wintun datapath. |
| **Desktop UI** (`app/`, `src-tauri/`) | Status, servers, settings and logs, live over the service's event stream. |
| Routing, DNS, kill switch | **Not yet.** Phases 3–8. The tunnel carries packets; the OS is not yet steered into it. |

The one open decision is the virtual adapter driver — see
[`docs/00-overview.md` §1](docs/00-overview.md). Everything else runs without it.

---

## Running it

### 1. Start a node

Any machine. On Linux with `CAP_NET_ADMIN` it uses a real TUN device; elsewhere `--no-tun`
runs everything except the final hop to the Internet.

```bash
cargo run -p aegis-node --bin aegis-node -- --generate-key node.key   # prints the public key
cargo run -p aegis-node --bin aegis-node -- --key node.key --listen 0.0.0.0:51820 --no-tun
```

### 2. Point the client at it

Create `C:\ProgramData\Aegis\config.json`, using the public key the node printed. It is
**pinned**: a server that cannot prove it holds the matching private key is refused.

```json
{
  "version": 1,
  "nodes": [{
    "id": "dev-local",
    "name": "Local dev node",
    "country": "XX",
    "endpoint": "127.0.0.1:51820",
    "public_key": "<the node's public key>"
  }],
  "settings": { "auto_connect": false, "kill_switch": true, "allow_lan": false }
}
```

### 3. Start the service

```powershell
cargo run -p aegis-service --bin aegis-service -- --console --no-adapter
```

Drop `--no-adapter` once you have settled the driver question and placed `wintun.dll` beside
the executable. Without it the tunnel still establishes and authenticates — it just does not
capture traffic.

### 4. Start the app

```bash
npm install
npm run tauri dev
```

---

## Testing

```bash
cargo test --workspace          # protocol, crypto, node, and client/node end-to-end
cargo clippy --workspace --all-targets
npm run lint && npx tsc --noEmit
```

Two things worth running by hand:

```bash
cargo run -p aegis-crypto --example p2_loopback   # a full session, and its three rejection paths
cargo run -p aegis-service --bin p1-tundump       # the virtual adapter prototype (elevated)
```

---

## Layout

```
crates/
  aegis-proto     wire format — shared verbatim by client and node, zero dependencies
  aegis-crypto    Noise handshake, AEAD transport, key schedule
  aegis-ipc       the UI ↔ service contract
  aegis-node      Linux edge node
  aegis-service   Windows networking service
app/              Next.js UI (static export)
src-tauri/        desktop shell — thin; talks only to the named pipe
docs/             architecture, threat model, roadmap
```

The UI holds no authority. It cannot name an endpoint, supply a key, or reconfigure the
machine — every request is re-authorized inside the service
([`docs/03-windows-client.md` §7](docs/03-windows-client.md)).
