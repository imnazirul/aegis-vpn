"use client";

import { useCallback, useRef, useState } from "react";

import { service } from "@/lib/ipc";
import { ServiceDown } from "./ServiceDown";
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
 * # Unknown is not the same as allowed
 *
 * At launch nothing has been read from the service yet, and an `AccountView` cannot tell
 * "signed out" apart from "not asked yet". Falling through to the app on that default is what
 * put the connect screen on screen first. So the rule here is the strict one: the app renders
 * only once the account is *known* and in order, and every other case gets a screen of its own
 * — a brief neutral one while the service is being read, the sign-in form once it says nobody
 * is signed in.
 *
 * A build with no control plane (`configured: false`) passes through, but only after the
 * service has actually said so. The device key is the identity there and there is nothing to
 * sign in to.
 */
export function AuthGate({ children }: { children: React.ReactNode }) {
  const { ready, linked, accountKnown, account, linkError } = useService();

  // Still reading. A neutral screen, so the sign-in form does not flash on every launch for
  // someone who is already signed in.
  if (!ready) return <Booting />;

  // The service answered, and it has no control plane configured. Nothing to gate.
  if (accountKnown && !account.configured) return <>{children}</>;

  // The service is not there. This screen carries the one action that fixes it, which is why
  // it is shared with the status page rather than reinvented here — a gate that says "not
  // responding" and offers only a retry is a dead end.
  if (!linked) return <ServiceDown reason={linkError} />;

  // Reached, but it will not say who is signed in — an old service binary, or the control plane
  // is unreachable from it. Starting the service is not the fix, so this is its own screen.
  if (!accountKnown) return <AccountUnknown />;

  if (!account.signed_in) return <AuthScreen />;
  if (!account.email_verified) return <VerifyScreen email={account.email} />;

  return <>{children}</>;
}

/** The moment between launch and the service answering. */
function Booting() {
  return (
    <div className="flex h-screen items-center justify-center">
      <div className="flex items-center gap-3 text-sm text-muted">
        <span className="size-4 animate-spin rounded-full border-2 border-current border-t-transparent opacity-60" />
        Starting Aegis…
      </div>
    </div>
  );
}

/** Running, but it will not say who is signed in. */
function AccountUnknown() {
  const { refresh } = useService();
  const [busy, setBusy] = useState(false);
  return (
    <Centred>
      <h1 className="text-xl font-semibold tracking-tight">Cannot check your account</h1>
      <p className="mt-2 text-sm text-muted">
        Aegis is running, but it could not reach the account service. That is usually the
        network. Nothing is signed in to until it answers, so the VPN stays where it is.
      </p>
      <button
        type="button"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await refresh();
          } finally {
            setBusy(false);
          }
        }}
        className="mt-6 flex items-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
      >
        {busy && (
          <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent opacity-70" />
        )}
        {busy ? "Checking…" : "Try again"}
      </button>
    </Centred>
  );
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
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // What was last sent, so the auto-submit below fires once per code rather than on every
  // keystroke that leaves six digits in the box.
  const tried = useRef<string | null>(null);

  const submit = useCallback(
    async (value: string) => {
      if (value.length !== 6 || tried.current === value) return;
      tried.current = value;
      setBusy(true);
      setNote(null);
      setError(null);
      try {
        // The service returns the account as the control plane now sees it, so a success here
        // unmounts this screen without a second round trip.
        await service.verifyEmail(value);
        await refresh();
      } catch (e) {
        // Shown verbatim: the server counts down the remaining attempts, and that number is
        // the most useful thing on this screen.
        setError(e instanceof Error ? e.message : String(e));
        setCode("");
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  return (
    <Centred>
      <h1 className="text-xl font-semibold tracking-tight">Confirm your email</h1>
      <p className="mt-2 text-sm text-muted">
        We sent a six digit code to{" "}
        <span className="text-foreground">{email ?? "your address"}</span>. Enter it below. You
        will not be able to connect until you do.
      </p>

      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit(code);
        }}
        className="mt-6"
      >
        <input
          // `text` with a numeric keypad rather than `number`: a number input drops leading
          // zeros and grows a spinner, both wrong for a code.
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          autoFocus
          aria-label="Confirmation code"
          placeholder="000000"
          value={code}
          onChange={(e) => {
            // Digits only, so a pasted "123 456" or "123-456" works as typed.
            const next = e.target.value.replace(/\D/g, "").slice(0, 6);
            setCode(next);
            setError(null);
            if (next.length === 6) void submit(next);
          }}
          className="w-full rounded-md border border-border bg-surface px-3 py-3 text-center font-mono text-2xl tracking-[0.5em] text-foreground placeholder:text-muted/40"
        />

        <button
          type="submit"
          disabled={busy || code.length !== 6}
          className="mt-3 flex w-full items-center justify-center gap-2 rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
        >
          {busy && (
            <span className="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent opacity-70" />
          )}
          {busy ? "Checking…" : "Confirm"}
        </button>
      </form>

      <p className="mt-3 text-xs text-muted">
        {/* Said plainly, because "check your spam folder" is the single most useful sentence
            on a page like this and everyone omits it. */}
        The code is good for 15 minutes. If it has not arrived within a minute or two, check your
        spam folder.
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

      <div className="mt-6 flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setNote(null);
            setError(null);
            try {
              await service.resendVerification();
              // A fresh code invalidates the old one, so clear the box: leaving the previous
              // digits there invites a confident wrong attempt.
              setCode("");
              tried.current = null;
              setNote("Sent. A new code should arrive within a minute.");
            } catch (e) {
              setError(e instanceof Error ? e.message : String(e));
            } finally {
              setBusy(false);
            }
          }}
          className="rounded-lg border border-border px-4 py-2 text-sm transition-colors hover:bg-surface-2 disabled:opacity-50"
        >
          Send a new code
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
