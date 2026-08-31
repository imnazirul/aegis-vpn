// Build the privileged service and put it, and anything it needs at runtime, where Tauri
// expects to find them.
//
// Tauri bundles `src-tauri/binaries/<name>-<target triple>` into the app and drops the triple
// on the way in, so the packaged app ends up with `aegis-service.exe` sitting beside it. That
// is exactly where `locate_service` looks, and it is what makes `tauri build` produce
// something self-contained rather than an app with nothing to talk to.
//
// On Windows it also stages `wintun.dll`, because a service that cannot create an adapter is
// not a VPN. `WintunDevice` loads that DLL from the executable's own directory and system32
// and nowhere else, so it has to be beside the binary, not merely somewhere on the machine.
//
//   node scripts/stage-service.mjs            # debug, for `tauri dev`
//   node scripts/stage-service.mjs --release  # release, for `tauri build`

import { execSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const release = process.argv.includes("--release");
const profile = release ? "release" : "debug";

// The triple has to be the one Tauri will look for, and Tauri asks rustc the same way.
const host = /^host: (.+)$/m.exec(execSync("rustc -vV", { encoding: "utf8" }))?.[1];
if (!host) {
  console.error("could not determine the host target triple from `rustc -vV`");
  process.exit(1);
}
const windows = host.includes("windows");
const ext = windows ? ".exe" : "";

execSync(
  `cargo build ${release ? "--release" : ""} -p aegis-service --bin aegis-service`,
  { stdio: "inherit" },
);

const dir = join("src-tauri", "binaries");
mkdirSync(dir, { recursive: true });

const from = join("target", profile, `aegis-service${ext}`);
const to = join(dir, `aegis-service-${host}${ext}`);
copyFileSync(from, to);
console.log(`staged ${from} -> ${to}`);

if (windows) {
  // Wintun ships a separate DLL per architecture and they are not interchangeable; loading
  // the wrong one fails with "%1 is not a valid Win32 application", which says nothing useful.
  const arch = host.startsWith("aarch64") ? "arm64" : "amd64";
  const dll = join("vendor", "wintun", arch, "wintun.dll");
  if (!existsSync(dll)) {
    console.error(
      `${dll} is missing. The app will build and then fail to create a network adapter.\n` +
        `See vendor/wintun/README.md for where it comes from.`,
    );
    process.exit(1);
  }
  const dllTo = join("src-tauri", "wintun.dll");
  copyFileSync(dll, dllTo);
  console.log(`staged ${dll} -> ${dllTo}`);
}
