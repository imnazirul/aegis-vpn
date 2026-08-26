# 04 — VPN Server (Edge Node) Architecture

Target: a Linux VPS with a public IPv4 address, ideally a routed IPv6 prefix. Debian 12 /
Ubuntu 24.04, kernel ≥ 6.1. Single binary `aegis-node`, systemd-managed.

---

## 1. Process and privilege model

```
systemd unit aegis-node.service
  User=aegis                       (not root)
  AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
  CapabilityBoundingSet=<same>
  NoNewPrivileges=yes
  ProtectSystem=strict  ProtectHome=yes  PrivateTmp=yes
  RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
  MemoryDenyWriteExecute=yes
  SystemCallFilter=@system-service ~@privileged @resources
  LimitNOFILE=1048576
```

The TUN device is created at startup while capabilities are still available, then the process
drops to steady state. `CAP_NET_ADMIN` is retained because nftables rules for port forwarding
are added and removed at runtime.

---

## 2. Module map

```
aegis-node/src/
├─ main.rs              config load, capability check, tun setup, runtime start
├─ config.rs            /etc/aegis/node.toml + hot reload on SIGHUP
├─ listener/
│   ├─ udp.rs           recvmmsg batch loop, SO_REUSEPORT across N threads
│   ├─ tcp.rs           TLS 1.3 (rustls) fallback listener on :443
│   └─ cookie.rs        DoS cookie issuance/verification (mac1/mac2)
├─ session/
│   ├─ table.rs         session_id → SessionState (sharded DashMap)
│   ├─ state.rs         keys, counters, replay window, path, timers
│   ├─ handshake.rs     Noise IK responder
│   ├─ rekey.rs         key rotation
│   └─ reaper.rs        idle expiry, hard session lifetime
├─ authz/
│   ├─ cache.rs         device pubkey → account/policy, refreshed from control plane
│   ├─ token.rs         connection-token verification (Ed25519, offline verifiable)
│   └─ limits.rs        per-account device/bandwidth/connection limits
├─ router/
│   ├─ tun.rs           /dev/net/tun, multi-queue (IFF_MULTI_QUEUE)
│   ├─ ipmap.rs         tunnel IP → session_id (the reverse map)
│   ├─ pool.rs          IP allocation, sticky assignment, lease persistence
│   └─ antispoof.rs     inner source address enforcement
├─ portfwd/
│   ├─ manager.rs       activate/deactivate rules for live sessions
│   ├─ nft.rs           nftables rule generation via netlink (no shelling out)
│   └─ quota.rs         per-rule conn caps, rate limits
├─ nft/
│   └─ base.rs          base ruleset: NAT, filter, client isolation, anti-spoof
├─ ctrl/
│   ├─ client.rs        mTLS to control plane: auth cache sync, session reporting
│   └─ local.rs         unix socket admin API for aegisctl-node
└─ metrics.rs           Prometheus exporter on 127.0.0.1:9101
```

---

## 3. Datapath

### Ingress (client → Internet)

```
recvmmsg(64 msgs)
  └─ for each datagram:
       parse 16-byte header  (unencrypted: version, type, session_id, counter)
       type == DATA?
         session = table.get(session_id)          O(1), no lock on the read path
         replay.precheck(counter)                 cheap reject
         aead.open_in_place(...)                  ChaCha20-Poly1305 / AES-256-GCM
         replay.commit(counter)
         antispoof: inner_src == session.assigned_ip  else DROP+count
         path_update_if_changed(src_addr)          (migration, see 05 §9)
         tun_batch.push(inner_packet)
       type == HANDSHAKE_INIT? → handshake queue (rate-limited, separate thread)
  └─ writev(tun_fd, tun_batch)                     one syscall per batch
```

### Egress (Internet → client)

```
readv(tun_fd, batch)                               up to 64 packets
  └─ for each packet:
       dst = inner destination address
       session_id = ipmap.get(dst)                 O(1)
         miss → DROP (and, if it is a TCP SYN to a known-offline client,
                optionally send ICMP admin-prohibited; off by default)
       aead.seal_in_place(...)
       path = session.current_path
       sendmmsg batch grouped by destination path
```

### Performance techniques, in the order to apply them

1. `SO_REUSEPORT` UDP sockets, one per worker thread, kernel hashes flows across them.
2. Multi-queue TUN (`IFF_MULTI_QUEUE`), one queue per worker.
3. `recvmmsg`/`sendmmsg` with 64-message batches.
4. UDP **GSO** (`UDP_SEGMENT`) and **GRO** (`UDP_GRO`) — the single biggest win on Linux; lets
   the kernel handle many MTU-sized datagrams as one large buffer.
5. `SO_RCVBUF`/`SO_SNDBUF` raised to 8–16 MB, `net.core.rmem_max` tuned to match.
6. Only if all the above is exhausted: AF_XDP with a dedicated NIC queue. Do not start here.

Expected: a 4-vCPU VPS should sustain **2–5 Gbps** aggregate with AES-256-GCM and GSO/GRO.

---

## 4. Base nftables ruleset

Generated at startup from a template; rules for port forwarding are added dynamically via
netlink (crate `rustables` / `nftnl`) rather than by shelling out to `nft`.

```nft
table inet aegis {
    set client_ips        { type ipv4_addr; flags interval; }
    set portfwd_pub_ports { type inet_proto . inet_service; }

    chain prerouting {
        type nat hook prerouting priority dstnat;
        # dynamic DNAT rules land here, one per active forward:
        #   iif eth0 tcp dport 50000 dnat ip to 10.99.4.23:50000
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        # anti-spoof: only packets whose source is in the client pool leave tun0
        iifname "tun0" ip saddr != @client_ips drop

        # client isolation: no client-to-client unless explicitly allowed
        iifname "tun0" oifname "tun0" jump peer_policy

        # client → Internet
        iifname "tun0" oifname "eth0" ct state new,established,related accept
        iifname "eth0" oifname "tun0" ct state established,related accept

        # inbound port-forward traffic (post-DNAT); the set is keyed to the
        # exact destination so a client cannot receive traffic aimed elsewhere
        iifname "eth0" oifname "tun0" ct status dnat accept

        # never let tunnel traffic reach the node's own management surfaces
        iifname "tun0" ip daddr { 169.254.0.0/16, 10.0.0.0/8 } drop
    }

    chain input {
        type filter hook input priority filter; policy drop;
        iif lo accept
        ct state established,related accept
        udp dport 51820 accept                       # ATP/1 UDP
        tcp dport 443 accept                         # ATP/1 TCP fallback
        iifname "tun0" ip daddr 10.99.0.53 udp dport 53 accept   # resolver
        iifname "tun0" ip daddr 10.99.0.53 tcp dport 53 accept
        tcp dport 22 ip saddr @admin_nets accept     # SSH, restricted
    }

    chain postrouting {
        type nat hook postrouting priority srcnat;
        # shared-IP users
        ip saddr @client_ips oifname "eth0" snat to 198.51.100.7
        # dedicated-IP users get their own rule inserted above this one
    }

    chain peer_policy { drop }   # replaced dynamically per account policy
}
```

`net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`, and conntrack sizing
(`nf_conntrack_max`, `nf_conntrack_buckets`) matter: with hundreds of clients doing NAT,
default conntrack tables overflow and manifest as random connection failures. Size for
**~4000 conntrack entries per active client** and monitor `nf_conntrack_count`.

---

## 5. Session lifecycle on the node

| Event | Action |
|---|---|
| `HANDSHAKE_INIT` accepted | Allocate/resume tunnel IP, create `SessionState`, insert into `table` and `ipmap`, activate the account's enabled port-forward rules in nftables, report `session_started` to the control plane (async, fire-and-forget with retry) |
| First authenticated `DATA` | Mark session confirmed; retire any previous session for the same device |
| Keepalive timeout (default 25 s without any authenticated packet) | Mark `Idle`; keep state for `grace = 180 s` so a roaming client can resume without a new IP |
| Grace expiry | Remove from `table` and `ipmap`, **delete nftables DNAT rules**, release the IP lease after a 5-minute quarantine (prevents the next client inheriting inbound traffic aimed at the previous one) |
| Explicit `DISCONNECT` control message | Same as grace expiry, immediately |
| Rekey timer / byte counter | Initiate rekey (see `05-tunnel-protocol.md` §7) |
| Node shutdown | Send `NODE_DRAINING` to all sessions so clients reconnect elsewhere before the process exits |

**The IP quarantine is a real security control, not hygiene.** Without it, client B can be
assigned client A's old tunnel IP and receive connections destined for A's forwarded ports.

---

## 6. IPv6

Three levels, chosen per node based on what the VPS provider gives you:

| Provider gives | What clients get |
|---|---|
| A routed `/64` or shorter (best) | A real public `/128` per device out of the prefix; no NAT66; inbound works natively; port forwarding for v6 becomes a firewall rule, not DNAT |
| A single `/128` on the interface | ULA `fd00:aeg::/48` inside the tunnel + NAT66 to the node's address. Works, but NAT66 is ugly and breaks some protocols. |
| No v6 at all | Advertise no v6 to clients **and** have the client actively **block** all IPv6 at the WFP layer while connected. Never leave the OS with a working v6 path and a v4-only tunnel — that is the single most common real-world VPN leak. |

The handshake response carries the v6 configuration, so the client always knows which of the
three modes it is in and configures WFP accordingly.

---

## 7. In-tunnel resolver

Unbound on `10.99.0.53` / `fd00:aeg::53`, bound to `tun0` only:
- validating (DNSSEC), `qname-minimisation: yes`
- `hide-identity`, `hide-version`
- no query logging (privacy claim must be true, so make it structurally true)
- rate limit per client IP (`ratelimit-for-domain`, `ip-ratelimit`)
- optional filtering profiles (ads/malware) selected per account — the node fetches the
  profile list from the control plane and runs one Unbound view per profile

---

## 8. Node ↔ control plane

mTLS with a per-node client certificate. Two channels:

| Channel | Direction | Contents |
|---|---|---|
| Auth cache sync | pull, every 30 s + push via long-poll | device pubkey → {account, plan limits, enabled forwards, revocation} deltas |
| Session/usage reporting | push, batched every 10 s | session start/stop, bytes, port-forward audit records |

**Failure mode:** if the control plane is unreachable, the node keeps serving with the last
known cache for `cache_max_age` (default 6 hours), then refuses *new* handshakes while leaving
existing sessions running. Revocations are also pushed as a signed CRL-style delta so an
urgent revoke does not wait for the poll interval.

---

## 9. Deployment

- One binary + one config file. `aegis-node --check-config` in CI and in the systemd
  `ExecStartPre`.
- Zero-downtime upgrade: not attempted for v1. Instead, `NODE_DRAINING` + client reconnect to
  another node, then restart. Session state is deliberately not persisted across restarts:
  re-handshaking takes one RTT.
- Fleet config via Ansible/Terraform; node identity keys generated on the node and enrolled
  once by an operator.
