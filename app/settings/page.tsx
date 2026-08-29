"use client";

import { useEffect, useState } from "react";
import { useService } from "../components/ServiceProvider";
import { service, type Setting } from "@/lib/ipc";

export default function SettingsPage() {
  const { settings, linked, setSetting, actionError } = useService();
  const [deviceKey, setDeviceKey] = useState<string | null>(null);

  useEffect(() => {
    if (!linked) return;
    void service.deviceKey().then(setDeviceKey).catch(() => setDeviceKey(null));
  }, [linked]);

  if (!linked) {
    return <p className="text-sm text-muted">The Aegis service is not running.</p>;
  }

  const flag = (name: Setting["name"]): boolean => {
    const found = settings.find((s) => s.name === name);
    return typeof found?.value === "boolean" ? found.value : false;
  };

  return (
    <div className="mx-auto flex max-w-2xl flex-col gap-4">
      <h1 className="text-lg font-semibold tracking-tight">Settings</h1>

      {actionError && (
        <p className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
          {actionError}
        </p>
      )}

      <section className="divide-y divide-border rounded-xl border border-border bg-surface">
        <Toggle
          label="Kill switch"
          description="Block all traffic that is not going through the tunnel, including while reconnecting. Turning this off means your real IP is exposed the moment the tunnel drops."
          checked={flag("kill_switch")}
          onChange={(v) => void setSetting({ name: "kill_switch", value: v })}
        />
        <Toggle
          label="Connect on start"
          description="Bring the tunnel up as soon as the service starts, before anyone logs in."
          checked={flag("auto_connect")}
          onChange={(v) => void setSetting({ name: "auto_connect", value: v })}
        />
        <Toggle
          label="Allow local network"
          description="Permit traffic to your own subnet while connected, so printers and file shares keep working. This is a deliberate hole in the kill switch."
          checked={flag("allow_lan")}
          onChange={(v) => void setSetting({ name: "allow_lan", value: v })}
        />
      </section>

      <section className="rounded-xl border border-border bg-surface p-5">
        <h2 className="text-sm font-medium">This device</h2>
        <p className="mt-1 text-sm text-muted">
          The device&apos;s public key. A server must be told this key before it will accept a
          connection from this machine. The private half never leaves this computer.
        </p>
        <pre className="selectable mt-3 overflow-x-auto rounded-md bg-surface-2 p-3 font-mono text-xs">
          {deviceKey ?? "…"}
        </pre>
      </section>

      <p className="text-xs text-muted">
        Settings are stored by the service, not by this app. A setting an administrator has
        locked by policy will be refused here rather than silently ignored.
      </p>
    </div>
  );
}

function Toggle({
  label,
  description,
  checked,
  onChange,
}: {
  label: string;
  description: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-4 p-5">
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{label}</p>
        <p className="mt-1 text-sm text-muted">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={`mt-0.5 h-6 w-11 shrink-0 rounded-full transition-colors ${
          checked ? "bg-accent" : "bg-border"
        }`}
      >
        <span
          className={`block size-5 rounded-full bg-white shadow transition-transform ${
            checked ? "translate-x-5.5" : "translate-x-0.5"
          }`}
        />
      </button>
    </label>
  );
}
