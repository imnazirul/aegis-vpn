"use client";

/**
 * What to show when the app cannot reach the background service.
 *
 * Shared rather than local to a page, because the gate above every screen hits this case first:
 * nothing can be signed in to, so nothing else can render. Whoever shows it, the screen has to
 * carry the *action* — one elevation prompt — or it is a dead end that tells the user their VPN
 * is broken and offers them nothing to do about it.
 *
 * `--install` is idempotent: on a machine where the service is already registered it simply
 * starts it, which is the common case after an upgrade replaced the binary.
 */

import { useState } from "react";

import { service } from "@/lib/ipc";
import { useService } from "./ServiceProvider";

export function ServiceDown({ reason }: { reason: string | null }) {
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
    <div className="flex min-h-full items-center justify-center px-6">
      <div className="w-full max-w-lg rounded-xl border border-border bg-surface p-6">
        <h1 className="text-lg font-semibold">Aegis is not running</h1>
        <p className="mt-2 text-sm text-muted">
          Aegis keeps everything that touches your network in a background service, so the app
          itself never needs administrator rights. Starting it takes one click and one permission
          prompt, and it starts with Windows from then on.
        </p>

        <button
          type="button"
          onClick={() => void start()}
          disabled={starting}
          className="mt-4 flex items-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
        >
          {starting && (
            <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent opacity-70" />
          )}
          {starting ? "Starting…" : "Start Aegis"}
        </button>

        {startError && (
          <p className="mt-3 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {startError}
          </p>
        )}

        {reason && <p className="mt-4 text-xs text-muted">Details: {reason}</p>}
      </div>
    </div>
  );
}
