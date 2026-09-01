"use client";

import Link from "next/link";
import { useState } from "react";
import { useService } from "./components/ServiceProvider";
import {
  formatBytes,
  formatDuration,
  formatRate,
  service,
  type ConnectionStatus,
} from "@/lib/ipc";

export default function StatusPage() {
  const { status, stats, linked, linkError, actionError, account, connect, disconnect } =
    useService();

  if (!linked) {
    return <ServiceDown reason={linkError} />;
  }

  const connected = status.state === "connected";
  /*
   * Why the button is disabled rather than the error explained afterwards.
   *
   * A node with accounts enabled answers an unauthorized handshake with silence, so pressing
   * Connect while signed out produces "no response from the node" and an endless reconnect —
   * which says nothing about the actual problem. Stopping it here means the one thing the user
   * has to do is the thing the screen is telling them to do.
   */
  const accountBlocker: { text: string; action: string } | null = !account.configured
    ? null
    : !account.signed_in
      ? { text: "Sign in before connecting.", action: "Sign in" }
      : account.blocked
        ? {
            text: account.blocked_reason
              ? `This account is blocked: ${account.blocked_reason}`
              : "This account is blocked.",
            action: "Account",
          }
        : !account.enrolled
          ? {
              text: "This device is not enrolled on your account, so the server will refuse it.",
              action: "Account",
            }
          : null;

  /* On the way up: the button offers a way out, so it stays live. */
  const connecting =
    status.state === "handshaking" ||
    status.state === "configuring_network" ||
    status.state === "authenticating" ||
    status.state === "reconnecting";

  /*
   * On the way down: nothing to offer. Teardown rolls back every route, DNS entry and firewall
   * rule before the adapter goes, which takes a moment on a busy machine, and a second press
   * during that moment does nothing but look broken. So the button reports rather than invites.
   */
  const disconnecting = status.state === "disconnecting";
  const busy = connecting || disconnecting;

  return (
    <div className="mx-auto flex max-w-2xl flex-col gap-5">
      <section className="rounded-xl border border-border bg-surface p-6">
        <div className="flex items-start justify-between gap-6">
          <div>
            <p className="text-xs uppercase tracking-wider text-muted">Connection</p>
            <h1 className="mt-1 text-2xl font-semibold tracking-tight">{headline(status)}</h1>
            <p className="mt-1 text-sm text-muted">{detail(status)}</p>
          </div>

          {accountBlocker && !connected && !busy ? (
            <Link
              href="/account"
              className="shrink-0 rounded-lg bg-accent px-5 py-2.5 text-sm font-medium text-white transition-opacity hover:opacity-90"
            >
              {accountBlocker.action}
            </Link>
          ) : (
            <button
              type="button"
              disabled={disconnecting}
              onClick={() => (connected || connecting ? void disconnect() : void connect())}
              className={`flex shrink-0 items-center gap-2 rounded-lg px-5 py-2.5 text-sm font-medium transition-colors disabled:cursor-default disabled:opacity-70 ${
                connected || busy
                  ? "border border-border bg-surface-2 enabled:hover:bg-border"
                  : "bg-accent text-white hover:opacity-90"
              }`}
            >
              {disconnecting && <Spinner />}
              {disconnecting ? "Disconnecting…" : connected || connecting ? "Disconnect" : "Connect"}
            </button>
          )}
        </div>

        {accountBlocker && !connected && (
          <p className="mt-4 rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm text-warn">
            {accountBlocker.text}
          </p>
        )}

        {actionError && (
          <p className="mt-4 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {actionError}
          </p>
        )}
      </section>

      {connected && (
        <>
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Metric label="Download" value={formatRate(stats.rx_bps)} sub={formatBytes(stats.rx_bytes)} />
            <Metric label="Upload" value={formatRate(stats.tx_bps)} sub={formatBytes(stats.tx_bytes)} />
            <Metric
              label="Latency"
              value={stats.rtt_ms === null ? "—" : `${stats.rtt_ms} ms`}
              sub={stats.rtt_ms === null ? "not measured yet" : "round trip"}
            />
            <Metric
              label="Uptime"
              value={formatDuration(stats.uptime_secs)}
              sub={`${stats.tx_packets + stats.rx_packets} packets`}
            />
          </section>

          <section className="rounded-xl border border-border bg-surface">
            <h2 className="border-b border-border px-5 py-3 text-sm font-medium">Session</h2>
            <dl className="divide-y divide-border">
              <Row label="VPN IP" value={status.tunnel_ip} mono />
              <Row label="Server" value={`${status.node_name} — ${status.endpoint}`} />
              <Row label="DNS" value={status.dns.join(", ") || "not configured"} mono />
              <Row label="Cipher" value={status.cipher} />
              <Row label="MTU" value={String(status.mtu)} />
            </dl>
          </section>

          {stats.rejected > 0 && (
            <p className="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm text-warn">
              {stats.rejected} packet{stats.rejected === 1 ? "" : "s"} rejected as forged,
              replayed or malformed. On a healthy network this stays at zero.
            </p>
          )}
        </>
      )}

      {status.state === "reconnecting" && (
        <section className="rounded-xl border border-warn/40 bg-warn/10 p-4 text-sm text-warn">
          <p className="font-medium">The tunnel dropped and is being re-established.</p>
          <p className="mt-1">
            Attempt {status.attempt}, retrying in {status.next_in_secs}s. {status.reason}
          </p>
          <p className="mt-2 opacity-80">
            The kill switch stays armed throughout, so traffic is not leaking while this
            happens.
          </p>
        </section>
      )}
    </div>
  );
}

function headline(status: ConnectionStatus): string {
  switch (status.state) {
    case "connected":
      return status.node_name;
    case "disconnected":
      return "Not connected";
    case "authenticating":
      return "Authenticating…";
    case "handshaking":
      return `Connecting to ${status.node}…`;
    case "configuring_network":
      return "Configuring network…";
    case "reconnecting":
      return "Reconnecting…";
    case "disconnecting":
      return "Disconnecting…";
    case "failed":
      return "Connection failed";
  }
}

function detail(status: ConnectionStatus): string {
  switch (status.state) {
    case "connected":
      return `Your traffic is going through ${status.endpoint}.`;
    case "disconnected":
      return "Your traffic is going out over your normal connection.";
    case "failed":
      return status.reason;
    case "reconnecting":
      return status.reason;
    case "disconnecting":
      return "Closing the tunnel and putting your network settings back.";
    default:
      return "Establishing an encrypted tunnel.";
  }
}

/** The turning ring shown while something is in flight. */
function Spinner() {
  return (
    <span
      aria-hidden="true"
      className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent opacity-70"
    />
  );
}

function Metric({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface p-4">
      <p className="text-xs uppercase tracking-wider text-muted">{label}</p>
      <p className="mt-1 text-lg font-semibold tabular-nums">{value}</p>
      <p className="mt-0.5 text-xs text-muted tabular-nums">{sub}</p>
    </div>
  );
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-4 px-5 py-2.5">
      <dt className="text-sm text-muted">{label}</dt>
      <dd className={`selectable text-sm ${mono ? "font-mono" : ""}`}>{value}</dd>
    </div>
  );
}

function ServiceDown({ reason }: { reason: string | null }) {
  const { refresh } = useService();
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const start = async () => {
    setStarting(true);
    setStartError(null);
    try {
      await service.start();
      // Give it a moment to create its pipe, then re-read everything.
      await new Promise((r) => setTimeout(r, 800));
      await refresh();
    } catch (e) {
      setStartError(e instanceof Error ? e.message : String(e));
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="mx-auto max-w-lg rounded-xl border border-border bg-surface p-6">
      <h1 className="text-lg font-semibold">Aegis is not set up yet</h1>
      <p className="mt-2 text-sm text-muted">
        Aegis keeps everything that touches your network in a background service, so the app
        itself never needs administrator rights. Setting it up takes one click and one
        permission prompt, and it starts with Windows from then on.
      </p>

      <button
        type="button"
        onClick={() => void start()}
        disabled={starting}
        className="mt-4 rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
      >
        {starting ? "Setting up…" : "Set up Aegis"}
      </button>

      {startError && (
        <p className="mt-3 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {startError}
        </p>
      )}

      {reason && <p className="mt-4 text-xs text-muted">Details: {reason}</p>}
    </div>
  );
}
