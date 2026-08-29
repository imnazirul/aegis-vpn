"use client";

import { useEffect, useRef, useState } from "react";
import { useService } from "../components/ServiceProvider";
import type { Severity } from "@/lib/ipc";

const LEVELS: Array<{ value: Severity | "all"; label: string }> = [
  { value: "all", label: "All" },
  { value: "info", label: "Info" },
  { value: "warning", label: "Warnings" },
  { value: "error", label: "Errors" },
];

export default function LogsPage() {
  const { logs, linked } = useService();
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [follow, setFollow] = useState(true);
  const bottom = useRef<HTMLDivElement>(null);

  const visible = filter === "all" ? logs : logs.filter((l) => l.level === filter);

  useEffect(() => {
    if (follow) bottom.current?.scrollIntoView({ block: "end" });
  }, [visible.length, follow]);

  if (!linked) {
    return <p className="text-sm text-muted">The Aegis service is not running.</p>;
  }

  return (
    <div className="mx-auto flex h-full max-w-4xl flex-col gap-3">
      <div className="flex items-center gap-3">
        <h1 className="text-lg font-semibold tracking-tight">Logs</h1>
        <div className="ml-auto flex items-center gap-1">
          {LEVELS.map((level) => (
            <button
              key={level.value}
              type="button"
              onClick={() => setFilter(level.value)}
              className={`rounded-md px-2.5 py-1 text-xs transition-colors ${
                filter === level.value
                  ? "bg-surface-2 font-medium text-foreground"
                  : "text-muted hover:bg-surface-2"
              }`}
            >
              {level.label}
            </button>
          ))}
          <label className="ml-2 flex items-center gap-1.5 text-xs text-muted">
            <input
              type="checkbox"
              checked={follow}
              onChange={(e) => setFollow(e.target.checked)}
              className="accent-[var(--accent)]"
            />
            Follow
          </label>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto rounded-xl border border-border bg-surface">
        {visible.length === 0 ? (
          <p className="p-5 text-sm text-muted">Nothing logged yet.</p>
        ) : (
          <ol className="selectable divide-y divide-border font-mono text-xs">
            {visible.map((record, i) => (
              <li key={`${record.at_ms}-${i}`} className="flex gap-3 px-4 py-1.5">
                <span className="shrink-0 text-muted tabular-nums">{time(record.at_ms)}</span>
                <span className={`w-14 shrink-0 uppercase ${colour(record.level)}`}>
                  {record.level}
                </span>
                <span className="w-20 shrink-0 truncate text-muted">{record.target}</span>
                <span className="min-w-0 break-words">{record.message}</span>
              </li>
            ))}
          </ol>
        )}
        <div ref={bottom} />
      </div>

      <p className="text-xs text-muted">
        These lines come from the service. Key material never appears in them — secrets carry a
        redacting formatter so they cannot be logged even by accident.
      </p>
    </div>
  );
}

function time(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function colour(level: Severity): string {
  switch (level) {
    case "error":
      return "text-danger";
    case "warning":
      return "text-warn";
    default:
      return "text-muted";
  }
}
