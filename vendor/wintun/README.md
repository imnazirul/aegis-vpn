# Wintun

The virtual adapter driver the Windows client uses (`docs/00-overview.md` §1). Vendored here
because it is a **build input**, not a build product: without it a fresh clone produces an app
that installs, opens, and cannot create a network interface.

## Layout

```
vendor/wintun/
  amd64/wintun.dll     x86_64-pc-windows-msvc
  arm64/wintun.dll     aarch64-pc-windows-msvc   (not present yet)
```

`scripts/stage-service.mjs` picks the directory that matches the target triple and copies the
DLL to `src-tauri/binaries/wintun.dll`, which Tauri then bundles next to the executable. That
is the only place `WintunDevice` will load it from: the DLL is opened with
`LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` and nothing else, so a
copy dropped anywhere else on the machine, including the current directory or `PATH`, is
ignored. That restriction is deliberate — a VPN service that loads a DLL from a writable
directory is a privilege escalation with extra steps.

## Provenance and licence

Downloaded from <https://www.wintun.net/>, which is the only place it should ever come from.
Wintun is published by WireGuard LLC under a licence that permits redistribution in a product;
read `LICENSE.txt` in the upstream archive and satisfy yourself that it covers what you are
shipping before you ship it.

Upstream signs the DLL, and the signature is the thing worth checking. Before replacing the
file:

```powershell
Get-AuthenticodeSignature .\wintun.dll | Format-List Status, SignerCertificate
```

`Status` must be `Valid`.

## Adding arm64

Take `bin/arm64/wintun.dll` from the same archive, put it in `vendor/wintun/arm64/`, and the
staging script picks it up with no change. Nothing else in the build needs to know.

## Not a permanent decision

Depending on a third-party driver is a decision with a real cost, and it is written up with
its alternatives in `docs/00-overview.md` §1: our own NDIS 6 miniport, the Windows VPN
Platform, a WFP callout. Every one of them sits behind the same `DataPlaneDevice` trait, which
is what keeps this reversible.
