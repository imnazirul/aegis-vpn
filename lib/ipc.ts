/**
 * The typed edge of the UI ↔ service contract.
 *
 * These types mirror `crates/aegis-ipc/src/lib.rs` exactly, including serde's tagging:
 * `Request` is internally tagged on `op`, while `Response`, `Event` and `Setting` are
 * *adjacently* tagged (`{kind, data}`) because several of their variants wrap arrays and
 * strings, which an internally tagged representation cannot encode.
 *
 * Nothing here talks to a VPN node. Every call crosses into the privileged service, which
 * re-authorizes it — see `docs/03-windows-client.md` §7.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Severity = "info" | "warning" | "error";

export interface ConnectedInfo {
  node_id: string;
  node_name: string;
  endpoint: string;
  tunnel_ip: string;
  dns: string[];
  mtu: number;
  cipher: string;
  connected_at: number;
}

export type ConnectionStatus =
  | { state: "disconnected" }
  | { state: "authenticating" }
  | { state: "handshaking"; node: string }
  | { state: "configuring_network" }
  | ({ state: "connected" } & ConnectedInfo)
  | { state: "reconnecting"; attempt: number; next_in_secs: number; reason: string }
  | { state: "disconnecting" }
  | { state: "failed"; reason: string };

export interface StatsSnapshot {
  tx_bytes: number;
  rx_bytes: number;
  tx_packets: number;
  rx_packets: number;
  tx_bps: number;
  rx_bps: number;
  rtt_ms: number | null;
  uptime_secs: number;
  rejected: number;
}

export interface NodeInfo {
  id: string;
  name: string;
  country: string;
  city: string | null;
  endpoint: string;
  load_pct: number;
  latency_ms: number | null;
  online: boolean;
}

export interface LogRecord {
  at_ms: number;
  level: Severity;
  target: string;
  message: string;
}

/** Transport protocols a forward covers. Mirrors `aegis_control::Protocol`. */
export type Protocol = "tcp" | "udp" | "tcp_udp";

/** Address families a forward covers. */
export type IpLayer = "v4" | "v6" | "both";

/**
 * What to tell the user about a forwarded port.
 *
 * `reserved` is deliberately distinct from `active`: the port is genuinely theirs and nobody
 * else can take it, but the server cannot carry forwarded traffic yet, and saying "open"
 * would be a lie.
 */
export type ForwardState =
  | "active"
  | "disabled"
  | "offline"
  | "reserved"
  | "bad_target"
  | "not_listening";

export interface ForwardEntry {
  id: number;
  public_port: number;
  protocol: Protocol;
  ip_layer: IpLayer;
  enabled: boolean;
  public_ip: string | null;
  notes: string;
  local_host: string;
  local_port: number;
  state: ForwardState;
  explanation: string;
}

/** One quota period. */
export interface PeriodView {
  bytes: number;
  /** `null` means unlimited, which is not the same as zero. */
  limit_bytes: number | null;
  exceeded: boolean;
  /** RFC 3339, in the user's own timezone. */
  resets_at: string;
}

/**
 * The account, or the absence of one.
 *
 * One shape for every state the screen can be in. `configured: false` means this build has no
 * account service at all — the device key is the identity — and the account screen should not
 * be offered.
 */
export interface AccountView {
  configured: boolean;
  signed_in: boolean;
  email: string | null;
  /** An unconfirmed account can sign in, but the server will refuse it a tunnel. */
  email_verified: boolean;
  blocked: boolean;
  blocked_reason: string | null;
  /** Whether *this machine's* key is enrolled. Separate from `signed_in`: signing in on a
   *  machine whose account is already full succeeds and leaves this false. */
  enrolled: boolean;
  device_limit: number;
  daily: PeriodView | null;
  weekly: PeriodView | null;
  monthly: PeriodView | null;
  last_error: string | null;
}

export type Setting =
  | { name: "auto_connect"; value: boolean }
  | { name: "kill_switch"; value: boolean }
  | { name: "allow_lan"; value: boolean }
  | { name: "preferred_node"; value: string | null };

export type Request =
  | { op: "get_status" }
  | { op: "get_stats" }
  | { op: "list_nodes" }
  | { op: "connect"; node_id: string | null }
  | { op: "disconnect" }
  | { op: "set_setting"; setting: Setting }
  | { op: "get_settings" }
  | { op: "get_logs"; max: number }
  | { op: "get_device_key" }
  | { op: "get_account" }
  | { op: "sign_up"; email: string; password: string }
  | { op: "sign_in"; email: string; password: string }
  | { op: "sign_out" }
  | { op: "resend_verification" }
  | { op: "verify_email"; code: string }
  | { op: "list_forwards" }
  | {
      op: "create_forward";
      public_port: number | null;
      protocol: Protocol;
      ip_layer: IpLayer;
      notes: string;
      local_host: string;
      local_port: number;
    }
  | { op: "delete_forward"; id: number }
  | { op: "set_forward_enabled"; id: number; enabled: boolean }
  | {
      op: "set_forward_target";
      id: number;
      notes: string;
      local_host: string;
      local_port: number;
    };

export type Response =
  | { kind: "ok" }
  | { kind: "status"; data: ConnectionStatus }
  | { kind: "stats"; data: StatsSnapshot }
  | { kind: "nodes"; data: NodeInfo[] }
  | { kind: "settings"; data: Setting[] }
  | { kind: "logs"; data: LogRecord[] }
  | { kind: "device_key"; data: string }
  | { kind: "account"; data: AccountView }
  | { kind: "forwards"; data: ForwardEntry[] }
  | { kind: "error"; data: { code: string; message: string } };

export type ServiceEvent =
  | { event: "status_changed"; data: ConnectionStatus }
  | { event: "stats"; data: StatsSnapshot }
  | { event: "log"; data: LogRecord }
  | { event: "forwards_changed"; data: ForwardEntry[] }
  | { event: "account_changed"; data: AccountView }
  | { event: "notice"; data: { severity: Severity; text: string } };

/** Thrown when the service refuses a request or cannot be reached. */
export class ServiceError extends Error {
  constructor(
    message: string,
    readonly code: string = "unavailable",
  ) {
    super(message);
    this.name = "ServiceError";
  }
}

/** True when running inside the Tauri shell rather than a plain browser. */
export function inDesktopApp(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function send(request: Request): Promise<Response> {
  if (!inDesktopApp()) {
    throw new ServiceError(
      "This page has to run inside the Aegis desktop app.",
      "not_in_app",
    );
  }
  try {
    return await invoke<Response>("service_request", { request });
  } catch (e) {
    throw new ServiceError(String(e));
  }
}

/** Send a request and unwrap it, turning a service-side refusal into a thrown error. */
async function call<K extends Response["kind"]>(
  request: Request,
  expected: K,
): Promise<Extract<Response, { kind: K }>> {
  const response = await send(request);
  if (response.kind === "error") {
    throw new ServiceError(response.data.message, response.data.code);
  }
  if (response.kind !== expected && response.kind !== "ok") {
    throw new ServiceError(`the service answered with ${response.kind}`, "unexpected_response");
  }
  return response as Extract<Response, { kind: K }>;
}

export const service = {
  async status(): Promise<ConnectionStatus> {
    return (await call({ op: "get_status" }, "status")).data;
  },

  async stats(): Promise<StatsSnapshot> {
    return (await call({ op: "get_stats" }, "stats")).data;
  },

  async nodes(): Promise<NodeInfo[]> {
    return (await call({ op: "list_nodes" }, "nodes")).data;
  },

  async connect(nodeId: string | null = null): Promise<void> {
    await call({ op: "connect", node_id: nodeId }, "ok");
  },

  async disconnect(): Promise<void> {
    await call({ op: "disconnect" }, "ok");
  },

  async settings(): Promise<Setting[]> {
    return (await call({ op: "get_settings" }, "settings")).data;
  },

  async setSetting(setting: Setting): Promise<void> {
    await call({ op: "set_setting", setting }, "ok");
  },

  async account(): Promise<AccountView> {
    return (await call({ op: "get_account" }, "account")).data;
  },

  async signUp(email: string, password: string): Promise<AccountView> {
    return (await call({ op: "sign_up", email, password }, "account")).data;
  },

  async signIn(email: string, password: string): Promise<AccountView> {
    return (await call({ op: "sign_in", email, password }, "account")).data;
  },

  async signOut(): Promise<AccountView> {
    return (await call({ op: "sign_out" }, "account")).data;
  },

  async resendVerification(): Promise<void> {
    await call({ op: "resend_verification" }, "ok");
  },

  async verifyEmail(code: string): Promise<AccountView> {
    return (await call({ op: "verify_email", code }, "account")).data;
  },

  async logs(max = 200): Promise<LogRecord[]> {
    return (await call({ op: "get_logs", max }, "logs")).data;
  },

  async deviceKey(): Promise<string> {
    return (await call({ op: "get_device_key" }, "device_key")).data;
  },

  async forwards(): Promise<ForwardEntry[]> {
    return (await call({ op: "list_forwards" }, "forwards")).data;
  },

  async createForward(input: {
    publicPort: number | null;
    protocol: Protocol;
    ipLayer: IpLayer;
    notes: string;
    localHost: string;
    localPort: number;
  }): Promise<ForwardEntry[]> {
    return (
      await call(
        {
          op: "create_forward",
          public_port: input.publicPort,
          protocol: input.protocol,
          ip_layer: input.ipLayer,
          notes: input.notes,
          local_host: input.localHost,
          local_port: input.localPort,
        },
        "forwards",
      )
    ).data;
  },

  async deleteForward(id: number): Promise<ForwardEntry[]> {
    return (await call({ op: "delete_forward", id }, "forwards")).data;
  },

  async setForwardEnabled(id: number, enabled: boolean): Promise<ForwardEntry[]> {
    return (await call({ op: "set_forward_enabled", id, enabled }, "forwards")).data;
  },

  async setForwardTarget(
    id: number,
    target: { notes: string; localHost: string; localPort: number },
  ): Promise<ForwardEntry[]> {
    return (
      await call(
        {
          op: "set_forward_target",
          id,
          notes: target.notes,
          local_host: target.localHost,
          local_port: target.localPort,
        },
        "forwards",
      )
    ).data;
  },

  /** Ask the shell to start a service process. Development only; see the Rust side. */
  async start(): Promise<void> {
    if (!inDesktopApp()) throw new ServiceError("not running in the desktop app", "not_in_app");
    try {
      await invoke("start_service");
    } catch (e) {
      throw new ServiceError(String(e), "start_failed");
    }
  },

  async linkUp(): Promise<boolean> {
    if (!inDesktopApp()) return false;
    try {
      return await invoke<boolean>("service_connected");
    } catch {
      return false;
    }
  },
};

/** Subscribe to events pushed by the service. Returns an unsubscribe function. */
export async function onServiceEvent(
  handler: (event: ServiceEvent) => void,
): Promise<UnlistenFn> {
  if (!inDesktopApp()) return () => {};
  return listen<ServiceEvent>("aegis://event", (e) => handler(e.payload));
}

/** Subscribe to pipe up/down transitions. Returns an unsubscribe function. */
export async function onLinkChange(
  handler: (up: boolean) => void,
): Promise<UnlistenFn> {
  if (!inDesktopApp()) return () => {};
  return listen<boolean>("aegis://link", (e) => handler(e.payload));
}

/** Human-readable protocol label, matching what the server calls it. */
export function protocolLabel(p: Protocol): string {
  return p === "tcp" ? "TCP only" : p === "udp" ? "UDP only" : "TCP + UDP";
}

/** Human-readable IP layer label. */
export function ipLayerLabel(l: IpLayer): string {
  return l === "v4" ? "IPv4 only" : l === "v6" ? "IPv6 only" : "IPv4 + IPv6";
}

/** Format a byte count for display. */
export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = n / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

/** Format a bits-per-second rate for display. */
export function formatRate(bps: number): string {
  if (bps < 1000) return `${bps} bps`;
  const units = ["kbps", "Mbps", "Gbps"];
  let value = bps / 1000;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

/** Format an elapsed duration for display. */
export function formatDuration(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}
