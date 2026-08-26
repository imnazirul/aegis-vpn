# 09 — Database Schema and Control-Plane API

Forwarding-owned tables and endpoints are in `07-port-forwarding.md` §4–§5. This document
covers everything else.

## 1. Core schema (PostgreSQL 16)

```sql
CREATE TABLE accounts (
    id              uuid PRIMARY KEY,
    email           citext NOT NULL UNIQUE,
    password_hash   text NOT NULL,              -- Argon2id, params in the hash string
    totp_secret_enc bytea,                      -- envelope-encrypted with a KMS/DEK
    plan_id         uuid NOT NULL REFERENCES plans(id),
    status          text NOT NULL DEFAULT 'active',  -- active|suspended|closed
    allocation_pool uuid REFERENCES allocation_pools(id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    deleted_at      timestamptz
);

CREATE TABLE plans (
    id              uuid PRIMARY KEY,
    name            text NOT NULL UNIQUE,
    max_devices     integer NOT NULL DEFAULT 5,
    max_concurrent  integer NOT NULL DEFAULT 5,
    features        jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE devices (
    id              uuid PRIMARY KEY,
    account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name            text NOT NULL,                    -- "PC-01"
    platform        text NOT NULL,                    -- windows|linux|macos
    public_key      bytea NOT NULL UNIQUE,            -- Ed25519, 32 bytes
    enrolled_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz,
    revoked_at      timestamptz,
    UNIQUE (account_id, name)
);
CREATE INDEX ON devices (account_id) WHERE revoked_at IS NULL;

CREATE TABLE nodes (
    id              uuid PRIMARY KEY,
    hostname        text NOT NULL UNIQUE,             -- nl-ams-01
    country         char(2) NOT NULL,
    city            text,
    static_pub_x25519 bytea NOT NULL,                 -- pinned by clients
    static_pub_ed25519 bytea NOT NULL,
    udp_port        integer NOT NULL DEFAULT 51820,
    tcp_port        integer NOT NULL DEFAULT 443,
    capabilities    jsonb NOT NULL DEFAULT '{}',      -- { ipv6_routed, max_sessions, … }
    load_pct        smallint NOT NULL DEFAULT 0,
    state           text NOT NULL DEFAULT 'active',   -- active|draining|maintenance|down
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE vpn_sessions (
    id              uuid PRIMARY KEY,
    device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    node_id         uuid NOT NULL REFERENCES nodes(id),
    tunnel_ip_v4    inet,
    tunnel_ip_v6    inet,
    public_ip_seen  inet,                             -- retention-limited, see §4
    state           text NOT NULL,                    -- active|superseded|closed
    started_at      timestamptz NOT NULL DEFAULT now(),
    ended_at        timestamptz,
    rx_bytes        bigint NOT NULL DEFAULT 0,
    tx_bytes        bigint NOT NULL DEFAULT 0
);
-- exactly one live session per device (doc 07 §10)
CREATE UNIQUE INDEX ON vpn_sessions (device_id) WHERE state = 'active';
CREATE INDEX ON vpn_sessions (node_id) WHERE state = 'active';

CREATE TABLE audit_log (
    id              bigserial PRIMARY KEY,
    at              timestamptz NOT NULL DEFAULT now(),
    actor_type      text NOT NULL,        -- user|admin|node|system
    actor_id        uuid,
    action          text NOT NULL,        -- forward.create, device.revoke, policy.update…
    target_type     text,
    target_id       uuid,
    source_ip       inet,
    before          jsonb,
    after           jsonb
) PARTITION BY RANGE (at);
```

Redis holds only ephemeral state: rate-limit buckets, `jti` replay sets, test-open tokens, and
the SSE fan-out. Losing Redis degrades rate limiting, it does not lose data.

## 2. API shape

`https://api.example.net/v1`, JSON, bearer tokens, `Idempotency-Key` honoured on all POSTs.

| Group | Endpoints |
|---|---|
| Auth | `POST /auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/totp/*`, `/auth/webauthn/*` |
| Devices | `GET /devices`, `POST /devices/enroll`, `PATCH /devices/:id`, `DELETE /devices/:id` |
| Sessions | `POST /sessions/token`, `GET /sessions`, `DELETE /sessions/:id` |
| Nodes | `GET /nodes` (returns the Ed25519-**signed** catalogue blob, not plain JSON) |
| Forwarding | see `07-port-forwarding.md` §5 |
| Account | `GET /account`, `PATCH /account`, `GET /account/usage` |
| Events | `GET /events` (SSE) |
| Admin | `/admin/*`, separate role, separate audit stream |
| Node-facing (mTLS, separate listener/port) | `POST /internal/nodes/:id/heartbeat`, `GET /internal/nodes/:id/authz?since=`, `POST /internal/nodes/:id/sessions`, `POST /internal/nodes/:id/forward-status` |

Conventions: errors are `{ error: "snake_case_code", message, details }` with stable codes the
UI switches on; a resource belonging to another account returns `404`, never `403`; every list
endpoint is cursor-paginated; every mutation writes `audit_log`.

## 3. The signed node catalogue

`GET /nodes` returns:

```
{ "catalogue": "<base64 CBOR>", "signature": "<base64 Ed25519>", "key_id": "cat-2026-01" }
```

The client verifies against a public key **compiled into the installer**. This is what makes
node static-key pinning work: an attacker who takes over the API cannot silently substitute node
keys, because they would also need the catalogue signing key, which lives offline/in an HSM and
signs on a schedule. Two signing keys are always valid (current and next) so rotation never
bricks old clients.

## 4. Data retention and privacy

| Data | Retention | Rationale |
|---|---|---|
| `vpn_sessions.public_ip_seen` | **Off by default.** If enabled for abuse handling: 24 h | Minimise what exists to be subpoenaed or leaked |
| Session byte counters | 90 d aggregate, no per-flow detail | Billing/quotas |
| `forwarding_connections` detail | Off by default; 7 d when enabled | Volume and privacy |
| Forwarding 1-minute aggregates | 90 d | UI graphs |
| `audit_log` | 1 year | Security and dispute resolution |
| DNS queries | **Never logged** | The resolver is configured to make this structurally true |

Every retention value is a policy row, not a constant, and the privacy policy must match the
rows. Do not claim "no logs" while storing `public_ip_seen`.
