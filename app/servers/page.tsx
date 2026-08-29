"use client";

import { useService } from "../components/ServiceProvider";

export default function ServersPage() {
  const { nodes, status, linked, connect, actionError } = useService();
  const currentId = status.state === "connected" ? status.node_id : null;

  if (!linked) {
    return <p className="text-sm text-muted">The Aegis service is not running.</p>;
  }

  return (
    <div className="mx-auto flex max-w-2xl flex-col gap-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight">Servers</h1>
        <p className="mt-1 text-sm text-muted">
          Only servers the service already knows are listed. The app cannot name an arbitrary
          endpoint — that would let a compromised UI redirect your tunnel.
        </p>
      </div>

      {actionError && (
        <p className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {actionError}
        </p>
      )}

      {nodes.length === 0 ? (
        <div className="rounded-xl border border-border bg-surface p-6">
          <h2 className="text-sm font-medium">No servers configured</h2>
          <p className="mt-2 text-sm text-muted">
            Add one to the service configuration, then restart the service. Its public key is
            pinned, so a server that cannot prove it holds the matching private key is refused.
          </p>
          <pre className="selectable mt-3 overflow-x-auto rounded-md bg-surface-2 p-3 font-mono text-xs">
{`C:\\ProgramData\\Aegis\\config.json

{
  "version": 1,
  "nodes": [{
    "id": "dev-local",
    "name": "Local dev node",
    "country": "XX",
    "endpoint": "127.0.0.1:51820",
    "public_key": "<printed by aegis-node on startup>"
  }]
}`}
          </pre>
        </div>
      ) : (
        <ul className="flex flex-col gap-2">
          {nodes.map((node) => {
            const active = node.id === currentId;
            return (
              <li
                key={node.id}
                className={`flex items-center gap-4 rounded-xl border bg-surface p-4 ${
                  active ? "border-accent" : "border-border"
                }`}
              >
                <span className="w-8 shrink-0 text-center font-mono text-xs uppercase text-muted">
                  {node.country || "??"}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium">
                    {node.name}
                    {active && <span className="ml-2 text-xs text-accent">connected</span>}
                  </p>
                  <p className="selectable truncate font-mono text-xs text-muted">
                    {node.endpoint}
                  </p>
                </div>
                <span className="shrink-0 text-xs text-muted tabular-nums">
                  {node.latency_ms === null ? "—" : `${node.latency_ms} ms`}
                </span>
                <button
                  type="button"
                  disabled={active}
                  onClick={() => void connect(node.id)}
                  className="shrink-0 rounded-md border border-border px-3 py-1.5 text-xs font-medium transition-colors hover:bg-surface-2 disabled:opacity-40 disabled:hover:bg-transparent"
                >
                  {active ? "Current" : "Connect"}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
