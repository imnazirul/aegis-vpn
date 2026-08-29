"use client";

import { useState } from "react";
import { useService } from "../components/ServiceProvider";
import {
  ipLayerLabel,
  protocolLabel,
  service,
  type ForwardEntry,
  type ForwardState,
  type IpLayer,
  type Protocol,
} from "@/lib/ipc";

/// What the "Add a port" form starts with.
///
/// A default, not a rule: any port in the server's range is still available by typing it, and
/// clearing the field lets the server pick a free one.
const DEFAULT_PORT = "20595";
const DEFAULT_PROTOCOL: Protocol = "udp";

export default function ForwardsPage() {
  // The provider owns every piece of service state, including this one, so the list here is
  // the same list every other screen sees and arrives by event rather than by polling.
  const { linked, status, forwards, refresh } = useService();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const connected = status.state === "connected";

  const run = async (fn: () => Promise<ForwardEntry[]>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (!linked) {
    return <p className="text-sm text-muted">The Aegis service is not running.</p>;
  }

  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight">Your forwarded ports</h1>
        <p className="mt-1 text-sm text-muted">
          A forwarded port lets the Internet reach a service on this machine through the VPN
          server, so your own router never has to expose anything. The port is reserved to this
          device — nobody else can take it, even while you are disconnected. Traffic arrives
          through the tunnel itself, not over a separate connection.
        </p>
      </div>

      {!connected && (
        <p className="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm text-warn">
          Connect to manage forwarded ports. They are managed over the tunnel itself, not a
          separate connection to the server.
        </p>
      )}

      {error && (
        <p className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {error}
        </p>
      )}

      {forwards.length === 0 ? (
        <p className="rounded-xl border border-border bg-surface p-6 text-sm text-muted">
          No forwarded ports yet.
        </p>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2">
          {forwards.map((f) => (
            // Keyed on the server's values, not just the id: when the service reports
            // something different — another window edited it, or an edit was refused — the
            // card remounts and the fields follow, rather than showing stale local text.
            <ForwardCard
              key={`${f.id}:${f.notes}:${f.local_host}:${f.local_port}`}
              forward={f}
              busy={busy}
              disabled={!connected}
              onToggle={(enabled) => run(() => service.setForwardEnabled(f.id, enabled))}
              onRemove={() => run(() => service.deleteForward(f.id))}
              onTarget={(t) => run(() => service.setForwardTarget(f.id, t))}
            />
          ))}
        </div>
      )}

      <AddForward busy={busy} disabled={!connected} onAdd={(input) => run(() => service.createForward(input))} />
    </div>
  );
}

function ForwardCard({
  forward,
  busy,
  disabled,
  onToggle,
  onRemove,
  onTarget,
}: {
  forward: ForwardEntry;
  busy: boolean;
  disabled: boolean;
  onToggle: (enabled: boolean) => void;
  onRemove: () => void;
  onTarget: (t: { notes: string; localHost: string; localPort: number }) => void;
}) {
  // An empty local host means direct delivery, which is a different enough thing to deserve
  // its own control rather than being expressed by clearing a text field.
  const [direct, setDirect] = useState(forward.local_host.trim() === "");
  const [notes, setNotes] = useState(forward.notes);
  const [host, setHost] = useState(forward.local_host.trim() || "127.0.0.1");
  const [port, setPort] = useState(String(forward.local_port));

  const effectiveHost = direct ? "" : host;
  const dirty =
    notes !== forward.notes ||
    effectiveHost !== forward.local_host ||
    (!direct && port !== String(forward.local_port));

  return (
    <section className="flex flex-col rounded-xl border border-border bg-surface">
      <header className="flex items-baseline justify-between border-b border-border px-5 py-3">
        <span className="font-mono text-2xl font-semibold tabular-nums">
          {forward.public_port}
        </span>
        <StateBadge state={forward.state} />
      </header>

      <dl className="flex flex-col gap-2 px-5 py-4 text-sm">
        <Field label="Notes">
          <input
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="What is this for?"
            maxLength={128}
            className="w-full rounded border border-border bg-surface-2 px-2 py-1 text-sm"
          />
        </Field>

        <Row label="Enabled">
          <button
            type="button"
            role="switch"
            aria-checked={forward.enabled}
            aria-label="Enabled"
            disabled={busy || disabled}
            onClick={() => onToggle(!forward.enabled)}
            className={`h-5 w-9 shrink-0 rounded-full transition-colors disabled:opacity-40 ${
              forward.enabled ? "bg-ok" : "bg-border"
            }`}
          >
            <span
              className={`block size-4 rounded-full bg-white shadow transition-transform ${
                forward.enabled ? "translate-x-4.5" : "translate-x-0.5"
              }`}
            />
          </button>
        </Row>

        <Row label="Protocol">{protocolLabel(forward.protocol)}</Row>
        <Row label="IP layer">{ipLayerLabel(forward.ip_layer)}</Row>
        <Row label="Public address">
          <span className="selectable font-mono text-xs">
            {forward.public_ip ?? "—"}:{forward.public_port}
          </span>
        </Row>

        <Field label="Delivery">
          <div className="flex gap-1 rounded-md border border-border bg-surface-2 p-0.5">
            <ModeButton active={!direct} onClick={() => setDirect(false)}>
              Relay
            </ModeButton>
            <ModeButton active={direct} onClick={() => setDirect(true)}>
              Direct
            </ModeButton>
          </div>
          <p className="mt-1 text-xs text-muted">
            {direct
              ? "Delivered straight to this device on the tunnel address. Your application sees the real address of whoever connected, but it has to be listening on the tunnel address (or 0.0.0.0) on this exact port."
              : "Aegis accepts the connection and passes it on, so it can reach an application on 127.0.0.1, a different port, or another machine on your network. Your application sees the connection coming from the tunnel address rather than from the Internet peer."}
          </p>
        </Field>

        {direct ? (
          <Row label="Delivered to">
            <span className="selectable font-mono text-xs">
              this device : {forward.public_port}
            </span>
          </Row>
        ) : (
          <>
            <Field label="Local host">
              <input
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="127.0.0.1"
                className="w-full rounded border border-border bg-surface-2 px-2 py-1 font-mono text-xs"
              />
            </Field>
            <Field label="Local port">
              <input
                value={port}
                onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
                inputMode="numeric"
                className="w-full rounded border border-border bg-surface-2 px-2 py-1 font-mono text-xs"
              />
            </Field>
          </>
        )}
      </dl>

      <p className="px-5 pb-3 text-xs text-muted">{forward.explanation}</p>

      <footer className="flex gap-2 border-t border-border px-5 py-3">
        <button
          type="button"
          disabled={busy || disabled}
          onClick={onRemove}
          className="rounded-md border border-border px-3 py-1.5 text-xs transition-colors hover:bg-surface-2 disabled:opacity-40"
        >
          Remove
        </button>
        <button
          type="button"
          disabled={busy || !dirty}
          onClick={() =>
            onTarget({
              notes,
              localHost: effectiveHost,
              localPort: direct ? 0 : Number(port) || 0,
            })
          }
          className="ml-auto rounded-md bg-accent px-3 py-1.5 text-xs font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-40"
        >
          {dirty ? "Save target" : "Saved"}
        </button>
      </footer>
    </section>
  );
}

function AddForward({
  busy,
  disabled,
  onAdd,
}: {
  busy: boolean;
  disabled: boolean;
  onAdd: (input: {
    publicPort: number | null;
    protocol: Protocol;
    ipLayer: IpLayer;
    notes: string;
    localHost: string;
    localPort: number;
  }) => void;
}) {
  const [port, setPort] = useState(DEFAULT_PORT);
  const [protocol, setProtocol] = useState<Protocol>(DEFAULT_PROTOCOL);
  const [ipLayer, setIpLayer] = useState<IpLayer>("v4");
  const [host, setHost] = useState("127.0.0.1");
  const [localPort, setLocalPort] = useState("");

  return (
    <section className="rounded-xl border border-border bg-surface p-5">
      <h2 className="text-sm font-medium">Add a port</h2>
      <p className="mt-1 text-sm text-muted">
        Clear the port number and the server picks a free one for you. A port stays reserved
        to this device even while you are disconnected, and for seven days after you remove it.
      </p>

      <div className="mt-4 flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-xs text-muted">
          Port number (optional)
          <input
            value={port}
            onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
            inputMode="numeric"
            placeholder="auto"
            className="w-28 rounded border border-border bg-surface-2 px-2 py-1 font-mono text-sm text-foreground"
          />
        </label>

        <label className="flex flex-col gap-1 text-xs text-muted">
          Protocol
          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as Protocol)}
            className="rounded border border-border bg-surface-2 px-2 py-1 text-sm text-foreground"
          >
            <option value="tcp">TCP only</option>
            <option value="udp">UDP only</option>
            <option value="tcp_udp">TCP + UDP</option>
          </select>
        </label>

        <label className="flex flex-col gap-1 text-xs text-muted">
          IP layer
          <select
            value={ipLayer}
            onChange={(e) => setIpLayer(e.target.value as IpLayer)}
            className="rounded border border-border bg-surface-2 px-2 py-1 text-sm text-foreground"
          >
            <option value="v4">IPv4 only</option>
            <option value="v6">IPv6 only</option>
            <option value="both">IPv4 + IPv6</option>
          </select>
        </label>

        <label className="flex flex-col gap-1 text-xs text-muted">
          Local host
          <input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            className="w-36 rounded border border-border bg-surface-2 px-2 py-1 font-mono text-sm text-foreground"
          />
        </label>

        <label className="flex flex-col gap-1 text-xs text-muted">
          Local port
          <input
            value={localPort}
            onChange={(e) => setLocalPort(e.target.value.replace(/\D/g, ""))}
            inputMode="numeric"
            placeholder="same"
            className="w-24 rounded border border-border bg-surface-2 px-2 py-1 font-mono text-sm text-foreground"
          />
        </label>

        <button
          type="button"
          disabled={busy || disabled}
          onClick={() =>
            onAdd({
              publicPort: port ? Number(port) : null,
              protocol,
              ipLayer,
              notes: "",
              localHost: host,
              localPort: Number(localPort) || 0,
            })
          }
          className="rounded-lg bg-accent px-4 py-1.5 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-40"
        >
          Add
        </button>
      </div>
    </section>
  );
}

function ModeButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={`flex-1 rounded px-2 py-1 text-xs transition-colors ${
        active ? "bg-accent text-white" : "text-muted hover:bg-surface"
      }`}
    >
      {children}
    </button>
  );
}

function StateBadge({ state }: { state: ForwardState }) {
  const style: Record<ForwardState, string> = {
    active: "border-ok/40 bg-ok/10 text-ok",
    disabled: "border-border bg-surface-2 text-muted",
    offline: "border-border bg-surface-2 text-muted",
    reserved: "border-warn/40 bg-warn/10 text-warn",
    bad_target: "border-danger/40 bg-danger/10 text-danger",
    not_listening: "border-danger/40 bg-danger/10 text-danger",
  };
  const label: Record<ForwardState, string> = {
    active: "Active",
    disabled: "Disabled",
    offline: "Offline",
    reserved: "Reserved",
    bad_target: "Bad target",
    not_listening: "Not listening",
  };
  return (
    <span className={`rounded-full border px-2 py-0.5 text-xs ${style[state]}`}>
      {label[state]}
    </span>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <dt className="text-muted">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <dt className="shrink-0 text-muted">{label}</dt>
      <dd className="min-w-0 flex-1">{children}</dd>
    </div>
  );
}
