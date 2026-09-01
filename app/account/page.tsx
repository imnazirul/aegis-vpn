"use client";

import { useState } from "react";

import { useService } from "../components/ServiceProvider";
import { formatBytes, service, type AccountView, type PeriodView } from "@/lib/ipc";

export default function AccountPage() {
  const { linked, account, refresh } = useService();

  if (!linked) {
    return <p className="text-sm text-muted">The Aegis service is not running.</p>;
  }

  if (!account.configured) {
    return (
      <div className="mx-auto max-w-lg rounded-xl border border-border bg-surface p-6">
        <h1 className="text-lg font-semibold">No account needed</h1>
        <p className="mt-2 text-sm text-muted">
          This client is set up to talk to its server directly, using this device&rsquo;s own key
          as its identity. There is nothing to sign in to, and no bandwidth limits to show.
        </p>
      </div>
    );
  }

  // Signing in and confirming an email are handled by `AuthGate`, which sits above every
  // screen — so by the time this renders, both have happened.
  return <SignedIn account={account} onChange={refresh} />;
}

// ─────────────────────────────────────────────────────────────────────────────────────────────

function SignedIn({ account, onChange }: { account: AccountView; onChange: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);

  return (
    <div className="mx-auto flex max-w-2xl flex-col gap-5">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">{account.email}</h1>
          <p className="mt-1 text-sm text-muted">
            {account.enrolled
              ? `This device is enrolled. Your account allows ${account.device_limit} device${
                  account.device_limit === 1 ? "" : "s"
                }.`
              : "This device is not enrolled."}
          </p>
        </div>
        <button
          type="button"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await service.signOut();
              await onChange();
            } finally {
              setBusy(false);
            }
          }}
          className="rounded-md border border-border px-3 py-1.5 text-sm text-muted transition-colors hover:bg-surface hover:text-foreground disabled:opacity-50"
        >
          Sign out
        </button>
      </div>

      {/*
        Blocked and not-enrolled are separate states with separate fixes, so they get separate
        messages. Collapsing them into one "cannot connect" would leave the user with no idea
        which of two very different problems they have.
      */}
      {account.blocked && (
        <p className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          This account is blocked{account.blocked_reason ? `: ${account.blocked_reason}` : "."} You
          will not be able to connect until it is unblocked.
        </p>
      )}

      {!account.enrolled && !account.blocked && (
        <p className="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm text-warn">
          This device is not enrolled, so it cannot connect. That usually means the account has
          reached its device limit — remove another device, or ask for the limit to be raised.
        </p>
      )}

      {account.last_error && !account.blocked && account.enrolled && (
        <p className="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm text-warn">
          {account.last_error}
        </p>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <Usage label="Today" period={account.daily} />
        <Usage label="This week" period={account.weekly} />
        <Usage label="This month" period={account.monthly} />
      </div>
    </div>
  );
}

function Usage({ label, period }: { label: string; period: PeriodView | null }) {
  if (!period) {
    return (
      <div className="rounded-lg border border-border bg-surface px-4 py-3">
        <div className="text-xs text-muted">{label}</div>
        <div className="mt-1 text-sm text-muted">—</div>
      </div>
    );
  }

  const fraction =
    period.limit_bytes && period.limit_bytes > 0 ? period.bytes / period.limit_bytes : null;
  const tone = period.exceeded
    ? "text-danger"
    : fraction !== null && fraction >= 0.8
      ? "text-warn"
      : "text-foreground";

  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <div className="text-xs text-muted">{label}</div>
      <div className={`mt-1 text-xl font-semibold tabular-nums ${tone}`}>
        {formatBytes(period.bytes)}
      </div>

      {fraction !== null && (
        <div className="mt-2 h-1 overflow-hidden rounded-full bg-surface-2">
          <div
            className={period.exceeded ? "h-full bg-danger" : "h-full bg-accent"}
            style={{ width: `${Math.min(fraction * 100, 100)}%` }}
          />
        </div>
      )}

      <div className="mt-1 text-xs text-muted">
        {/* Always stated in words as well as colour. */}
        {period.limit_bytes === null
          ? "Unlimited"
          : period.exceeded
            ? `Over your ${formatBytes(period.limit_bytes)} limit`
            : `of ${formatBytes(period.limit_bytes)}`}
        {period.resets_at && ` · resets ${new Date(period.resets_at).toLocaleString()}`}
      </div>
    </div>
  );
}
