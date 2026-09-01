"use client";

import { useState } from "react";

import { service } from "@/lib/ipc";
import { useService } from "./ServiceProvider";

/**
 * Nothing is reachable until the account is ready.
 *
 * The client used to open on the status screen and let anyone press Connect. With accounts
 * enabled that produces the least useful failure available: a node with accounts on answers an
 * unauthorized handshake with **silence**, so the app shows "no response from the node" and
 * retries forever, saying nothing about the actual problem.
 *
 * So this sits above every screen and shows the one thing the person has to do — sign in,
 * confirm their email, or ask an administrator — instead of a VPN they cannot use.
 *
 * A build with no control plane (`configured: false`) passes straight through. The device key is
 * the identity there, and there is nothing to sign in to.
 */
export function AuthGate({ children }: { children: React.ReactNode }) {
  const { linked, account } = useService();

  // Nothing is known yet: the service has not answered. Showing a sign-in form here would make
  // it flash on every launch before the real state arrives.
  if (!linked || !account.configured) return <>{children}</>;

  if (!account.signed_in) return <AuthScreen />;
  if (!account.email_verified) return <VerifyScreen email={account.email} />;

  return <>{children}</>;
}

// ─────────────────────────────────────────────────────────────────────────────────────────────

function AuthScreen() {
  const { refresh } = useService();
  const [mode, setMode] = useState<"in" | "up">("in");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // The password goes to the service over the local pipe and no further. The UI never
      // stores it, and the session token it is exchanged for never comes back here.
      const result =
        mode === "in"
          ? await service.signIn(email, password)
          : await service.signUp(email, password);
      setPassword("");
      if (result.last_error) setError(result.last_error);
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Centred>
      <h1 className="text-xl font-semibold tracking-tight">
        {mode === "in" ? "Sign in to Aegis" : "Create your account"}
      </h1>
      <p className="mt-1 text-sm text-muted">
        {mode === "in"
          ? "Your account decides how much bandwidth you have and which devices may connect."
          : "You will need to confirm your email address before you can connect."}
      </p>

      <form onSubmit={submit} className="mt-6 flex flex-col gap-3">
        <label className="flex flex-col gap-1 text-xs text-muted">
          Email
          <input
            type="email"
            required
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="rounded-md border border-border bg-surface px-3 py-2 text-sm text-foreground"
          />
        </label>

        <label className="flex flex-col gap-1 text-xs text-muted">
          Password
          <input
            type="password"
            required
            minLength={10}
            autoComplete={mode === "in" ? "current-password" : "new-password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded-md border border-border bg-surface px-3 py-2 text-sm text-foreground"
          />
          {mode === "up" && <span className="text-xs text-muted">At least 10 characters.</span>}
        </label>

        {error && (
          <p className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
            {error}
          </p>
        )}

        <button
          type="submit"
          disabled={busy}
          className="mt-1 rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
        >
          {busy ? "Working…" : mode === "in" ? "Sign in" : "Create account"}
        </button>
      </form>

      <button
        type="button"
        onClick={() => {
          setMode(mode === "in" ? "up" : "in");
          setError(null);
        }}
        className="mt-4 text-sm text-muted underline-offset-2 hover:text-foreground hover:underline"
      >
        {mode === "in" ? "Create an account instead" : "I already have an account"}
      </button>
    </Centred>
  );
}

// ─────────────────────────────────────────────────────────────────────────────────────────────

function VerifyScreen({ email }: { email: string | null }) {
  const { refresh } = useService();
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  return (
    <Centred>
      <h1 className="text-xl font-semibold tracking-tight">Confirm your email</h1>
      <p className="mt-2 text-sm text-muted">
        We sent a link to <span className="text-foreground">{email ?? "your address"}</span>. Open
        it, then come back here. You will not be able to connect until you do.
      </p>
      <p className="mt-2 text-xs text-muted">
        {/* Said plainly, because "check your spam folder" is the single most useful sentence
            on a page like this and everyone omits it. */}
        If it has not arrived within a minute or two, check your spam folder.
      </p>

      {note && (
        <p className="mt-4 rounded-md border border-ok/40 bg-ok/10 px-3 py-2 text-sm text-ok">
          {note}
        </p>
      )}
      {error && (
        <p className="mt-4 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {error}
        </p>
      )}

      <div className="mt-6 flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setNote(null);
            setError(null);
            try {
              await refresh();
            } finally {
              setBusy(false);
            }
          }}
          className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
        >
          {busy ? "Checking…" : "I have confirmed it"}
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setNote(null);
            setError(null);
            try {
              await service.resendVerification();
              setNote("Sent. It should arrive within a minute.");
            } catch (e) {
              setError(e instanceof Error ? e.message : String(e));
            } finally {
              setBusy(false);
            }
          }}
          className="rounded-lg border border-border px-4 py-2 text-sm transition-colors hover:bg-surface-2 disabled:opacity-50"
        >
          Send it again
        </button>

        <button
          type="button"
          disabled={busy}
          onClick={async () => {
            await service.signOut();
            await refresh();
          }}
          className="ml-auto rounded-lg px-3 py-2 text-sm text-muted transition-colors hover:text-foreground disabled:opacity-50"
        >
          Sign out
        </button>
      </div>
    </Centred>
  );
}

function Centred({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-full items-center justify-center px-6">
      <div className="w-full max-w-sm">{children}</div>
    </div>
  );
}
