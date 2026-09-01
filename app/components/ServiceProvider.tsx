"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import {
  formatBytes,
  inDesktopApp,
  onLinkChange,
  onServiceEvent,
  service,
  type AccountView,
  type ConnectionStatus,
  type ForwardEntry,
  type LogRecord,
  type NodeInfo,
  type Setting,
  type StatsSnapshot,
} from "@/lib/ipc";

/**
 * What the account looks like before the service has been asked.
 *
 * `configured: false` so a build with no control plane never flashes a sign-in box that could
 * not work, and so the nav does not offer an Account tab that leads nowhere.
 */
const SIGNED_OUT: AccountView = {
  configured: false,
  signed_in: false,
  email: null,
  email_verified: false,
  blocked: false,
  blocked_reason: null,
  enrolled: false,
  device_limit: 0,
  daily: null,
  weekly: null,
  monthly: null,
  last_error: null,
};


/**
 * The single source of truth for the UI.
 *
 * Everything here comes from the service. The UI never infers "we are probably connected" from
 * a timer, never caches credentials, and never decides on its own whether an action is
 * allowed — it renders what the service reports and asks for what the user clicked.
 */

const EMPTY_STATS: StatsSnapshot = {
  tx_bytes: 0,
  rx_bytes: 0,
  tx_packets: 0,
  rx_packets: 0,
  tx_bps: 0,
  rx_bps: 0,
  rtt_ms: null,
  uptime_secs: 0,
  rejected: 0,
};

interface ServiceContextValue {
  /** Whether the pipe to the service is open. */
  linked: boolean;
  /** Why the service is unreachable, when it is. */
  linkError: string | null;
  status: ConnectionStatus;
  stats: StatsSnapshot;
  nodes: NodeInfo[];
  settings: Setting[];
  logs: LogRecord[];
  forwards: ForwardEntry[];
  account: AccountView;
  /**
   * Whether the account above is *known*, as opposed to merely defaulted.
   *
   * The difference decides what may be rendered. "Not signed in" and "not asked yet" look
   * identical in an `AccountView`, and treating the second as the first is how a signed-out
   * person ends up looking at the connect screen.
   */
  accountKnown: boolean;
  /** Whether the first read of the service has finished, however it went. */
  ready: boolean;
  /** The most recent action failure, for inline display. */
  actionError: string | null;
  connect: (nodeId?: string | null) => Promise<void>;
  disconnect: () => Promise<void>;
  setSetting: (setting: Setting) => Promise<void>;
  refresh: () => Promise<void>;
}

const ServiceContext = createContext<ServiceContextValue | null>(null);

/** Access the shared service state. Throws if used outside the provider. */
export function useService(): ServiceContextValue {
  const ctx = useContext(ServiceContext);
  if (!ctx) throw new Error("useService must be used inside <ServiceProvider>");
  return ctx;
}

export function ServiceProvider({ children }: { children: React.ReactNode }) {
  const [linked, setLinked] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [status, setStatus] = useState<ConnectionStatus>({ state: "disconnected" });
  const [stats, setStats] = useState<StatsSnapshot>(EMPTY_STATS);
  const [nodes, setNodes] = useState<NodeInfo[]>([]);
  const [settings, setSettings] = useState<Setting[]>([]);
  const [logs, setLogs] = useState<LogRecord[]>([]);
  const [forwards, setForwards] = useState<ForwardEntry[]>([]);
  // `null` means "not asked yet", which is not the same as signed out — see `accountKnown`.
  const [accountState, setAccountState] = useState<AccountView | null>(null);
  const [ready, setReady] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [mounted, setMounted] = useState(false);
  const alive = useRef(true);

  const refresh = useCallback(async () => {
    try {
      const [s, st, n, cfg, l, f, a] = await Promise.all([
        service.status(),
        service.stats(),
        service.nodes(),
        service.settings(),
        service.logs(200),
        service.forwards(),
        // Reads the account through the service, which refreshes it from the control plane.
        // Failing that call must not take the whole refresh down with it — a network blip
        // should not blank the status screen — so it falls back to the last known state.
        service.account().catch(() => null),
      ]);
      if (!alive.current) return;
      setStatus(s);
      setStats(st);
      setNodes(n);
      setSettings(cfg);
      setLogs(l);
      setForwards(f);
      if (a) setAccountState(a);
      setLinked(true);
      setLinkError(null);
    } catch (e) {
      if (!alive.current) return;
      setLinked(false);
      setLinkError(e instanceof Error ? e.message : String(e));
    } finally {
      // Set however the read went. A service that cannot be reached is an answer too, and the
      // screen waiting on this needs to stop waiting either way.
      if (alive.current) setReady(true);
    }
  }, []);

  useEffect(() => {
    alive.current = true;
    // Marks that the client has taken over from the prerendered markup, so the tree can now
    // safely depend on browser-only facts.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setMounted(true);
    // `refresh` only calls setState after awaiting the service, so this does not cascade
    // renders the way the rule guards against.
    void refresh();

    const unsubscribers: Array<() => void> = [];
    void onServiceEvent((event) => {
      if (!alive.current) return;
      switch (event.event) {
        case "status_changed":
          setStatus(event.data);
          // A status change usually means the connection details changed too.
          if (event.data.state === "disconnected") setStats(EMPTY_STATS);
          break;
        case "stats":
          setStats(event.data);
          break;
        case "log":
          setLogs((prev) => [...prev.slice(-499), event.data]);
          break;
        case "forwards_changed":
          setForwards(event.data);
          break;
        case "account_changed":
          setAccountState(event.data);
          break;
        case "notice":
          setActionError(event.data.text);
          break;
      }
    }).then((un) => unsubscribers.push(un));

    void onLinkChange((up) => {
      if (!alive.current) return;
      setLinked(up);
      if (up) void refresh();
    }).then((un) => unsubscribers.push(un));

    // A slow poll is a safety net, not the primary path: events carry the live state, but if
    // the service restarts while the app is idle nothing would otherwise notice.
    const timer = window.setInterval(() => void refresh(), 10_000);

    return () => {
      alive.current = false;
      window.clearInterval(timer);
      unsubscribers.forEach((un) => un());
    };
  }, [refresh]);

  const guard = useCallback(async (fn: () => Promise<void>) => {
    setActionError(null);
    try {
      await fn();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const value = useMemo<ServiceContextValue>(
    () => ({
      linked,
      linkError,
      status,
      stats,
      nodes,
      settings,
      logs,
      forwards,
      account: accountState ?? SIGNED_OUT,
      accountKnown: accountState !== null,
      ready,
      actionError,
      connect: (nodeId = null) => guard(() => service.connect(nodeId)),
      disconnect: () => guard(() => service.disconnect()),
      setSetting: (setting) =>
        guard(async () => {
          await service.setSetting(setting);
          setSettings(await service.settings());
        }),
      refresh,
    }),
    [linked, linkError, status, stats, nodes, settings, logs, forwards, accountState, ready, actionError, guard, refresh],
  );

  // `inDesktopApp()` is false while the page is prerendered at build time and true once it
  // runs inside the shell. Branching on it during the first render would hand React two
  // different trees and produce a hydration mismatch, so the decision waits for mount.
  if (mounted && !inDesktopApp()) {
    return (
      <div className="flex h-screen items-center justify-center p-8">
        <div className="max-w-md rounded-lg border border-border bg-surface p-6 text-center">
          <h1 className="text-lg font-semibold">Open this in the Aegis app</h1>
          <p className="mt-2 text-sm text-muted">
            This interface talks to the Aegis networking service over a local pipe, which is
            only available inside the desktop shell. Run{" "}
            <code className="rounded bg-surface-2 px-1 py-0.5 font-mono text-xs">
              npm run tauri dev
            </code>
            .
          </p>
        </div>
      </div>
    );
  }

  return <ServiceContext.Provider value={value}>{children}</ServiceContext.Provider>;
}

/** Shared formatter re-export so screens do not each import from lib. */
export { formatBytes };
