# 06 — Authentication and Identity

Three distinct identities. Confusing them is how VPN products get broken.

| Identity | Key | Lives | Proves |
|---|---|---|---|
| **Account** | password (Argon2id) + optional TOTP/WebAuthn | Control plane | "This human owns this subscription" |
| **Device** | Ed25519 keypair, private half in the TPM | The Windows machine | "This machine is an enrolled device of that account" |
| **Node** | Ed25519 static key + X25519 static key | The edge node | "This is a genuine Aegis node" |

The data plane authenticates **devices and nodes only**. It never sees a password, never sees a
session cookie, and never calls the database during a handshake.

---

## 1. Enrolment (once per machine)

```
 UI: username + password (+ TOTP)
   │  over IPC, in a Secret<String> that zeroizes
   ▼
 AegisService
   ├─ credstore::tpm — generate a NON-EXPORTABLE Ed25519 device key in the TPM
   │    NCryptCreatePersistedKey(MS_PLATFORM_CRYPTO_PROVIDER, BCRYPT_ECDSA_P256/ED25519,
   │                             "Aegis Device Key", NCRYPT_MACHINE_KEY_FLAG)
   │    flags: NCRYPT_ALLOW_EXPORT_FLAG NOT set  ← the private key can never leave the chip
   │    (fallback if no TPM: generate in memory, seal with CryptProtectData machine scope)
   │
   ├─ POST /v1/devices/enroll { username, password, totp, device_pub, name, platform }
   │    server: Argon2id verify → rate limit → device limit check → store pubkey
   │  ← { device_id, refresh_token, node_catalogue (signed), server_static_pub (pinned) }
   │
   └─ store refresh_token in the Windows Credential Manager (CRED_PERSIST_LOCAL_MACHINE),
      itself wrapped with DPAPI machine scope
```

The password is used exactly once, at enrolment, and is never stored. From then on the machine
authenticates with the device key.

---

## 2. Connecting

```
 AegisService                                 Control plane
   │ POST /v1/sessions/token
   │   body: { device_id, node_id, nonce }
   │   signed with the device key (detached Ed25519 over a canonical CBOR body)
   │──────────────────────────────────────────▶ verify signature against stored pubkey
   │                                            check subscription active, device not revoked,
   │                                            concurrent-device limit, plan features
   │◀────────────────────────────────────────── ConnectionToken (Ed25519-signed by the
   │                                            control plane, 5-minute TTL)
   ▼
 Handshake to the node: Noise_IK carries the ConnectionToken in the encrypted payload.
```

```rust
struct ConnectionToken {          // signed by the control plane, verified OFFLINE by the node
    v: u16,
    device_id: Uuid,
    device_pub: [u8; 32],         // must equal the Noise static key the node just authenticated
    account_id: Uuid,
    node_id: Uuid,                // token is bound to one node
    plan: PlanBits,               // features the node must enforce
    forwards_generation: u64,     // lets the node know whether its cache is stale
    issued_at: u64,
    expires_at: u64,              // ≤ 5 minutes
    jti: [u8; 16],                // replay id
}
```

**Why a token instead of the node querying the database:** the node verifies one Ed25519
signature and is done. No synchronous database call on the handshake path, no cross-region
latency, and the node keeps working if the control plane is down (until the cached authorization
data ages out).

The node additionally checks:
- `device_pub` equals the static key Noise just authenticated — this binds the token to the
  cryptographic session and makes a stolen token useless without the TPM-held private key,
- `node_id` is this node,
- `expires_at` is in the future, clock skew ±90 s,
- `jti` is not in the recent-use LRU (replay),
- the device is not in the pushed revocation delta.

---

## 3. Mutual authentication summary

| Direction | Mechanism |
|---|---|
| Client authenticates the node | The node's X25519 static key is **pinned** in the signed node catalogue, which is itself Ed25519-signed by the control plane with a key shipped in the installer. Noise IK cannot complete against an impostor. No CA, no certificate chain, no revocation-checking failure mode. |
| Node authenticates the client | Noise IK proves possession of the device private key (TPM-held); the ConnectionToken proves the control plane authorised this device for this node right now. Both required. |
| Client authenticates the control plane | TLS 1.3 with certificate pinning to our issuing CA's SPKI, plus the catalogue signature. |
| Node authenticates the control plane | mTLS with a per-node client certificate. |

Compromising the control plane lets an attacker issue tokens (they can create sessions). It does
**not** let them decrypt existing traffic — session keys come from ephemeral X25519 between
device and node, and forward secrecy holds.

---

## 4. Credential storage on Windows

| Secret | Storage | Notes |
|---|---|---|
| Device private key | TPM 2.0 persisted key, non-exportable, machine scope | Survives reinstall of the app, dies with the machine. Fallback: DPAPI machine scope. |
| Refresh token | Credential Manager `CRED_PERSIST_LOCAL_MACHINE`, value DPAPI-wrapped | Rotated on every use; reuse of an old token invalidates the family (theft detection). |
| Session keys | Memory only, `Zeroizing`, never written to disk, excluded from crash dumps (`WerRegisterExcludedMemoryBlock`) | |
| Password | Never stored. Held in `Secret<String>` in the service for the duration of enrolment only. | |
| Node catalogue | `%ProgramData%\Aegis\catalogue.cbor`, signature verified on every load | Integrity, not secrecy. |

The UI never holds any of these. It sends the password once across the pipe and forgets it.

---

## 5. Revocation and session expiry

- Device revoked in the control plane → pushed as a signed delta to all nodes within seconds →
  nodes drop the session immediately and refuse new handshakes.
- Subscription lapses → new tokens refused; existing session runs until `hard_lifetime` (24 h)
  or until the pushed delta arrives.
- Refresh-token rotation with reuse detection: presenting an already-used refresh token
  invalidates the whole token family and forces re-enrolment. Standard OAuth-style defence
  against exfiltrated tokens.
- `hard_lifetime` 24 h forces a fresh handshake and a fresh authorization decision daily even
  for a device that never disconnects.
