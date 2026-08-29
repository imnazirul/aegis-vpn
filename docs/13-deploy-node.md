# 13 — Deploying an edge node (EC2 or any Linux VPS)

Copy-paste runbook. Everything is one block at a time; paste the output back if anything
differs from what is described.

Tested target: **Ubuntu 24.04**, `t3.micro` or larger. Works unchanged on Debian 12 and on any
other provider — only §1 is AWS-specific.

---

## 1. The instance (AWS-specific)

Before touching the shell:

| Setting | Value | Why |
|---|---|---|
| AMI | Ubuntu 24.04 LTS | |
| Type | `t3.micro` / `t4g.small` | Free tier; 1 GB RAM needs swap to build (§3) |
| **Elastic IP** | Attach one | Without it the public IP changes on stop/start, breaking the pinned endpoint in the client |
| **Source/destination check** | **Disable** | The classic EC2 VPN trap. NAT makes it mostly moot, but leaving it on is a variable you do not want |

**Security Group — inbound rules:**

| Type | Protocol | Port range | Source | Purpose |
|---|---|---|---|---|
| Custom UDP | UDP | `51820` | `0.0.0.0/0` | The tunnel |
| Custom TCP | TCP | `10000-60000` | `0.0.0.0/0` | Forwarded ports |
| Custom UDP | UDP | `10000-60000` | `0.0.0.0/0` | Forwarded ports |
| SSH | TCP | `22` | **your IP only** | Administration |

Leave outbound as the default (allow all).

To disable source/destination check: EC2 console → Instances → select → *Actions* →
*Networking* → *Change source/destination check* → **Stop**.

---

## 2. Connect and prepare

```bash
ssh -i your-key.pem ubuntu@YOUR_ELASTIC_IP
```

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config nftables rsync
```

---

## 3. Swap (skip if the instance has ≥ 2 GB RAM)

Rust's linker will be killed by the OOM reaper on a 1 GB box without this.

```bash
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
free -h
```

---

## 4. Copy the source up

**From your Windows machine**, in a normal (non-elevated) terminal:

```powershell
cd E:\vpn
ssh -i your-key.pem ubuntu@YOUR_ELASTIC_IP "mkdir -p ~/aegis"
scp -i your-key.pem -r Cargo.toml Cargo.lock crates deploy ubuntu@YOUR_ELASTIC_IP:~/aegis/
```

Only the node and its dependencies are needed; the Windows crates are skipped automatically
because their dependencies are target-gated.

---

## 5. Build

Back on the instance:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
cd ~/aegis
cargo build --release -p aegis-node
```

Takes about 3–5 minutes on a `t3.micro`. Then:

```bash
sudo install -m 0755 target/release/aegis-node /usr/local/bin/aegis-node
aegis-node --help
```

---

## 6. Create the service account and identity

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin aegis
sudo mkdir -p /etc/aegis
sudo chmod 0750 /etc/aegis
```

Generate the node's identity. **The public key it prints is what your client pins** — copy it
somewhere; the secret never leaves the box.

```bash
sudo -u aegis aegis-node --generate-key /etc/aegis/node.key
sudo chmod 0400 /etc/aegis/node.key
sudo chown aegis:aegis /etc/aegis/node.key
```

Note the 64-character hex string it printed.

---

## 7. Forwarding and NAT

```bash
sudo tee /etc/sysctl.d/99-aegis.conf >/dev/null <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sudo sysctl --system | grep -E 'ip_forward|forwarding'
```

```bash
sudo install -m 0644 ~/aegis/deploy/aegis-node.nft /etc/aegis/aegis-node.nft
sudo nft -f /etc/aegis/aegis-node.nft
sudo nft list table inet aegis
```

Make it load at boot:

```bash
echo 'include "/etc/aegis/aegis-node.nft"' | sudo tee -a /etc/nftables.conf
sudo systemctl enable --now nftables
```

> The ruleset deliberately has **no `input` chain** — your Security Group already controls what
> reaches the box, and a local input policy is the fastest way to lock yourself out of SSH.

---

## 8. The TUN device and the service

```bash
sudo install -m 0644 ~/aegis/deploy/aegis-tun.service /etc/systemd/system/
sudo install -m 0644 ~/aegis/deploy/aegis-node.service /etc/systemd/system/

# Tell the node the address to advertise for forwarded ports. It cannot discover this itself:
# a cloud instance sits behind 1:1 NAT and only ever sees its private address.
sudo sed -i "s/PUBLIC_IP_HERE/$(curl -s https://checkip.amazonaws.com)/" \
    /etc/systemd/system/aegis-node.service
grep public-ip /etc/systemd/system/aegis-node.service

sudo systemctl daemon-reload
sudo systemctl enable --now aegis-tun.service
sudo systemctl enable --now aegis-node.service
```

Check it:

```bash
systemctl status aegis-node --no-pager
ip addr show aegis0
sudo journalctl -u aegis-node -n 30 --no-pager
```

You want to see `aegis-node listening on 0.0.0.0:51820`, the public IP, and the public key.

---

## 9. Point the client at it

**On Windows**, edit `C:\ProgramData\Aegis\config.json`:

```json
{
  "version": 1,
  "nodes": [
    {
      "id": "aws-1",
      "name": "AWS",
      "country": "US",
      "city": null,
      "endpoint": "YOUR_ELASTIC_IP:51820",
      "public_key": "THE_64_HEX_CHARACTERS_FROM_STEP_6"
    }
  ],
  "settings": {
    "auto_connect": false,
    "kill_switch": true,
    "allow_lan": false,
    "preferred_node": null
  }
}
```

Then, **from an elevated terminal** (the adapter and routing need Administrator):

```powershell
cd E:\vpn
.\target\debug\aegis-service.exe --console
```

Note: no `--no-adapter` this time. That is the flag that was keeping your traffic out of the
tunnel.

---

## 10. Verify

```powershell
.\target\debug\aegisctl.exe status
```

Then check your address at `https://ifconfig.me` — it should be the Elastic IP.

If it is not, in order:

```powershell
route print -4 | findstr "0.0.0.0"     # the two /1 routes should be present
ipconfig /all                          # the Aegis adapter should have 10.99.x.x
.\target\debug\aegisctl.exe logs 40    # what the service thinks happened
```

And on the node:

```bash
sudo journalctl -u aegis-node -f
sudo nft list table inet aegis
sudo tcpdump -ni aegis0 -c 20
```

---

## Known limitations at this stage

- **No kill switch.** If the tunnel drops, traffic falls back to your normal connection
  rather than being blocked. Phase 8.
- **Forwarded ports reserve but do not carry traffic.** The reservation is real and exclusive;
  the datapath that would deliver inbound connections is the next piece of work.
- **Port reservations are lost if `aegis-node` restarts.** They live in memory.
- **MTU is a guess.** The client starts at 1380 and probing is not implemented. If large
  downloads stall while small requests work, that is the symptom; lower it with
  `--mtu 1280` on the node and reconnect.
- **AWS egress is billed** beyond 100 GB/month. Fine for testing, expensive for daily use.
