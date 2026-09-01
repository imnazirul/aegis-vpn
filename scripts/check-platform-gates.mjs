// Find code that compiles on Windows and fails everywhere else.
//
// The macOS CI is the only real check we have for the non-Windows build, and each round costs
// a push and a wait. This catches, without a compiler, the one class of problem that caused
// most of those rounds: an item that is not itself platform-gated, but whose every use sits
// inside a `#[cfg(windows)]` block. Fine on Windows; dead code on macOS, where `-D warnings`
// makes it an error.
//
//   node scripts/check-platform-gates.mjs
//
// # What it will not catch
//
// It reads *top-level* items and the gate attached to each, so it does not see a method inside
// an ungated `impl`, or a use buried in a gated block within an ungated function. It is a net
// with known holes, not a type checker. Everything it does report is real.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

function rustFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) found.push(...rustFiles(path));
    else if (entry.endsWith(".rs")) found.push(path);
  }
  return found;
}

const ITEM =
  /^(pub(\([^)]*\))? )?(async )?(unsafe )?(extern "[^"]*" )?(fn|struct|enum|const|static|impl|trait|type|mod)\s/;
const NAME = /(?:fn|struct|enum|const|static|trait|type|mod)\s+(\w+)/;

/**
 * Split a file into top-level items, each with the cfg gate that applies to it.
 *
 * An item is only closed once its body has actually opened. Without that, a multi-line
 * signature — `fn apply_network(` with its parameters on following lines — closes on its first
 * line, and every use inside the body is attributed to nothing at all. That bug made the first
 * version of this script silently find nothing.
 */
function items(lines) {
  const out = [];
  let depth = 0;
  let pendingGate = null;
  let current = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const opens = (line.match(/\{/g) ?? []).length;
    const closes = (line.match(/\}/g) ?? []).length;

    if (depth === 0 && !current) {
      const gate = /^#\[cfg\((.*)\)\]\s*$/.exec(line.trim());
      const trimmed = line.trim();
      if (gate) {
        pendingGate = gate[1];
      } else if (ITEM.test(line)) {
        current = { name: NAME.exec(line)?.[1], gate: pendingGate, start: i, end: i, opened: false };
        out.push(current);
        pendingGate = null;
      } else if (trimmed !== "" && !trimmed.startsWith("//") && !trimmed.startsWith("#[")) {
        pendingGate = null;
      }
    }

    depth += opens - closes;

    if (current) {
      if (opens > 0) current.opened = true;
      if (depth === 0 && (current.opened || /;\s*$/.test(line))) {
        current.end = i;
        current = null;
      }
    }
  }
  return out;
}

const windowsOnly = (gate) => gate === "windows" || gate === 'target_os = "windows"';
const portable = (gate) => gate === null || gate === "test";

let findings = 0;

for (const file of rustFiles("crates")) {
  const text = readFileSync(file, "utf8");
  if (!text.includes("cfg(windows)")) continue;
  const lines = text.split("\n");
  const all = items(lines);

  for (const item of all) {
    if (!item.name || !portable(item.gate)) continue;
    // Public items are reachable from outside the crate, so the compiler never calls them dead.
    if (/^\s*pub/.test(lines[item.start])) continue;

    const re = new RegExp(`\\b${item.name}\\b`);
    let portableUses = 0;
    let windowsUses = 0;

    for (const other of all) {
      if (other === item) continue;
      for (let i = other.start; i <= other.end; i += 1) {
        if (!re.test(lines[i])) continue;
        if (windowsOnly(other.gate)) windowsUses += 1;
        else if (portable(other.gate)) portableUses += 1;
      }
    }

    if (windowsUses > 0 && portableUses === 0) {
      findings += 1;
      console.log(
        `${file}:${item.start + 1}  \`${item.name}\` is reached only from cfg(windows) code.\n` +
          `    Everywhere else it is dead code, and -D warnings makes that an error.\n` +
          `    Gate it with #[cfg(windows)], or make it pub if another platform will use it.\n`,
      );
    }
  }
}

if (findings === 0) {
  console.log("no platform-gate problems found");
} else {
  console.log(`${findings} item(s) to look at`);
  process.exit(1);
}
