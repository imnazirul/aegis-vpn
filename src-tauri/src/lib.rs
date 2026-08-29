//! The Aegis desktop shell.
//!
//! Deliberately thin. It renders, and it forwards typed requests to the privileged service
//! over a named pipe. It performs no packet processing, holds no keys, and has no authority of
//! its own — if this process were fully compromised the attacker could ask for a connection,
//! not reconfigure the machine's network (`docs/03-windows-client.md` §1).
//!
//! # Threading
//!
//! Every command here is `async` and does its work inside `spawn_blocking`. That is not
//! ceremony: a *synchronous* Tauri command runs on the main thread, so any of these — which
//! block on a pipe, and may wait several seconds for a service that is still starting — would
//! freeze the window while it ran.

mod ipc_client;

use std::sync::Arc;

use aegis_ipc::{Request, Response};
use ipc_client::ServiceClient;
use tauri::{Manager, State};

/// Send one request to the service and return its response.
///
/// A single generic command rather than one per operation: the request and response types are
/// defined once in `aegis-ipc` and shared by both sides, so adding an operation is a change to
/// that crate and the TypeScript wrapper, not to three layers of plumbing.
#[tauri::command]
async fn service_request(
    client: State<'_, Arc<ServiceClient>>,
    request: Request,
) -> Result<Response, String> {
    let client = Arc::clone(&client);
    tauri::async_runtime::spawn_blocking(move || client.request(request))
        .await
        .map_err(|e| format!("request task failed: {e}"))?
}

/// Whether the pipe to the service is currently open.
#[tauri::command]
async fn service_connected(client: State<'_, Arc<ServiceClient>>) -> Result<bool, String> {
    Ok(client.is_connected())
}

/// Start a service process, for the case where none is running.
///
/// A shipped build never needs this: the MSI installs the service to start automatically as
/// LocalSystem, so it is up before the app opens. It exists for development, where no service
/// is registered, and it starts an ordinary unelevated process — the UI is never able to
/// launch something with more privilege than itself.
#[tauri::command]
async fn start_service() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(|| ipc_client::start_service().map_err(|e| e.to_string()))
        .await
        .map_err(|e| format!("start task failed: {e}"))?
}

/// Entry point.
///
/// # Panics
/// If Tauri cannot start, which is unrecoverable.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }

            let client = Arc::new(ServiceClient::new(app.handle().clone()));

            // Reach for the service immediately, off the main thread, so the window paints at
            // once and the first screen already knows whether the service is there.
            let warmup = Arc::clone(&client);
            tauri::async_runtime::spawn_blocking(move || {
                let _ = warmup.request(Request::GetStatus);
            });

            app.manage(client);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            service_request,
            service_connected,
            start_service
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
