; Installer hooks: register the privileged service at install, remove it at uninstall.
;
; This is the whole reason a user never has to open a terminal. The installer already runs
; elevated — it is writing to Program Files — so it is the one moment in the product's life
; when registering a LocalSystem service costs nobody a prompt they would not otherwise see.
;
; Without this the first launch is a dead end: the app opens, finds no service, and the only
; way forward is an elevated command line. Asking that of someone installing a VPN is not a
; product, and it pushes them towards running the whole app as Administrator, which is exactly
; what the privilege split exists to avoid.
;
; `--install` is idempotent (see crates/aegis-service/src/scm.rs), so a repair or an upgrade
; over an existing installation re-points the service at the new binary and starts it, rather
; than failing because it is already there.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Registering the Aegis VPN service..."
  ; ExecToLog so a failure is visible in the installer's details pane rather than silent. The
  ; app can still recover from a failure here by asking for elevation itself, so this is not
  ; made fatal: an installation that succeeded except for one step is more useful than one
  ; that rolled back.
  nsExec::ExecToLog '"$INSTDIR\aegis-service.exe" --install'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Could not register the service (code $0). Aegis will ask for permission on first launch."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Before the files go, so the binary still exists to run. Removing the service also stops it,
  ; which lets it put the machine's routes and DNS back through its rollback journal — leaving
  ; those behind is how an uninstall breaks someone's networking.
  DetailPrint "Removing the Aegis VPN service..."
  nsExec::ExecToLog '"$INSTDIR\aegis-service.exe" --uninstall'
  Pop $0
!macroend
