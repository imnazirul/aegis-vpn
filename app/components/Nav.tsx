"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useService } from "./ServiceProvider";

const TABS = [
  { href: "/", label: "Status" },
  { href: "/servers", label: "Servers" },
  { href: "/forwards", label: "Ports" },
  { href: "/settings", label: "Settings" },
  { href: "/logs", label: "Logs" },
] as const;

/**
 * Shown only when this build has a control plane.
 *
 * A standalone client has nothing to sign in to, and a tab leading to "there is no account
 * system" is worse than no tab.
 */
const ACCOUNT_TAB = { href: "/account", label: "Account" } as const;

export function Nav() {
  const pathname = usePathname();
  const { status, linked, account } = useService();

  return (
    <header className="flex shrink-0 items-center gap-1 border-b border-border bg-surface px-4">
      <div className="mr-4 flex items-center gap-2 py-3">
        <Shield />
        <span className="text-sm font-semibold tracking-tight">Aegis</span>
      </div>

      <nav className="flex items-center gap-1">
        {[...TABS, ...(account.configured ? [ACCOUNT_TAB] : [])].map((tab) => {
          const active = pathname === tab.href;
          return (
            <Link
              key={tab.href}
              href={tab.href}
              className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
                active
                  ? "bg-surface-2 font-medium text-foreground"
                  : "text-muted hover:bg-surface-2 hover:text-foreground"
              }`}
            >
              {tab.label}
            </Link>
          );
        })}
      </nav>

      <div className="ml-auto flex items-center gap-2 py-3 text-xs text-muted">
        <StatusDot linked={linked} state={status.state} />
        <span>{linked ? shortLabel(status.state) : "service not running"}</span>
        {/* Said in words: a signed-out client cannot connect, and that should be visible from
            every screen rather than only on the account page. */}
        {account.configured && !account.signed_in && (
          <Link href="/account" className="rounded border border-warn/40 px-1.5 py-0.5 text-warn">
            signed out
          </Link>
        )}
      </div>
    </header>
  );
}

function shortLabel(state: string): string {
  switch (state) {
    case "connected":
      return "connected";
    case "disconnected":
      return "not connected";
    case "reconnecting":
      return "reconnecting";
    case "disconnecting":
      return "disconnecting";
    case "failed":
      return "failed";
    default:
      return "connecting";
  }
}

function StatusDot({ linked, state }: { linked: boolean; state: string }) {
  if (!linked) return <span className="size-2 rounded-full bg-muted" />;
  if (state === "connected") return <span className="size-2 rounded-full bg-ok" />;
  if (state === "failed") return <span className="size-2 rounded-full bg-danger" />;
  if (state === "disconnected") return <span className="size-2 rounded-full bg-muted" />;
  return <span className="pulse size-2 rounded-full bg-warn" />;
}

function Shield() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5 4.5 5.8v6.1c0 4.6 3.2 8.4 7.5 9.6 4.3-1.2 7.5-5 7.5-9.6V5.8L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
        className="text-accent"
      />
    </svg>
  );
}
