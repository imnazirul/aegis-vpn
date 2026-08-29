//! `aegisctl` — talk to the service from a terminal.
//!
//! The same named pipe and the same message types the UI uses, with no rendering in between.
//! When the app shows something surprising, this says whether the service or the UI is wrong.
//!
//! ```text
//! aegisctl status
//! aegisctl nodes
//! aegisctl connect [node-id]
//! aegisctl disconnect
//! aegisctl settings
//! aegisctl set auto-connect on     # connect as soon as the service starts
//! aegisctl logs [n]
//! aegisctl key
//! aegisctl raw          # dump every response verbatim
//! ```

use std::io;

use aegis_ipc::{Message, Request, Response, PIPE_NAME};
use aegis_pipe::PipeHandle;

fn main() {
    if let Err(e) = run() {
        eprintln!("aegisctl: {e}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("status");

    let requests: Vec<Request> = match command {
        "status" => vec![Request::GetStatus],
        "nodes" => vec![Request::ListNodes],
        "stats" => vec![Request::GetStats],
        "settings" => vec![Request::GetSettings],
        "key" => vec![Request::GetDeviceKey],
        "disconnect" => vec![Request::Disconnect, Request::GetStatus],
        "connect" => vec![
            Request::Connect { node_id: args.get(1).cloned() },
            Request::GetStatus,
        ],
        "forwards" | "ports" => vec![Request::ListForwards],
        "forward-add" => {
            // aegisctl forward-add [port] [tcp|udp|both] [local-host] [local-port]
            let port = args.get(1).and_then(|s| s.parse::<u16>().ok());
            let protocol = match args.get(2).map(String::as_str) {
                Some("udp") => aegis_ipc::Protocol::Udp,
                Some("both") | Some("tcpudp") => aegis_ipc::Protocol::TcpUdp,
                _ => aegis_ipc::Protocol::Tcp,
            };
            // `direct` rather than an empty argument, which a shell makes awkward to type: an
            // empty local host is what selects delivery by the operating system instead of by
            // the service's relay.
            let host = match args.get(3).map(String::as_str) {
                Some("direct") => String::new(),
                Some(h) => h.to_owned(),
                None => "127.0.0.1".to_owned(),
            };
            vec![Request::CreateForward {
                public_port: port,
                protocol,
                ip_layer: aegis_ipc::IpLayer::V4,
                notes: String::new(),
                local_host: host,
                local_port: args.get(4).and_then(|s| s.parse().ok()).unwrap_or(0),
            }]
        }
        "forward-del" => {
            let Some(id) = args.get(1).and_then(|s| s.parse().ok()) else {
                eprintln!("usage: aegisctl forward-del <id>");
                std::process::exit(2);
            };
            vec![Request::DeleteForward { id }]
        }
        "forward-enable" | "forward-disable" => {
            let Some(id) = args.get(1).and_then(|s| s.parse().ok()) else {
                eprintln!("usage: aegisctl forward-enable|forward-disable <id>");
                std::process::exit(2);
            };
            vec![Request::SetForwardEnabled { id, enabled: command == "forward-enable" }]
        }
        "set" => {
            // aegisctl set auto-connect|kill-switch|allow-lan on|off
            // aegisctl set node <id|auto>
            let name = args.get(1).map(String::as_str).unwrap_or("");
            let value = args.get(2).map(String::as_str).unwrap_or("");
            let on = matches!(value, "on" | "true" | "yes" | "1");
            let known_bool = matches!(value, "on" | "off" | "true" | "false" | "yes" | "no" | "1" | "0");

            let setting = match (name, known_bool) {
                ("auto-connect" | "autoconnect", true) => aegis_ipc::Setting::AutoConnect(on),
                ("kill-switch" | "killswitch", true) => aegis_ipc::Setting::KillSwitch(on),
                ("allow-lan" | "allowlan", true) => aegis_ipc::Setting::AllowLan(on),
                ("node", _) if !value.is_empty() => aegis_ipc::Setting::PreferredNode(
                    if value == "auto" { None } else { Some(value.to_owned()) },
                ),
                _ => {
                    eprintln!(
                        "usage: aegisctl set auto-connect|kill-switch|allow-lan on|off\n       aegisctl set node <id|auto>"
                    );
                    std::process::exit(2);
                }
            };
            vec![Request::SetSetting { setting }, Request::GetSettings]
        }
        "logs" => vec![Request::GetLogs {
            max: args.get(1).and_then(|s| s.parse().ok()).unwrap_or(40),
        }],
        "raw" => vec![
            Request::GetStatus,
            Request::ListNodes,
            Request::GetSettings,
            Request::GetStats,
            Request::GetDeviceKey,
        ],
        other => {
            eprintln!("unknown command {other}");
            eprintln!(
                "try: status | nodes | stats | settings | set <name> <value> | logs [n] | key | connect [id] |                  disconnect | raw | forwards | forward-add [port] [tcp|udp|both] [host|direct] [port] |                  forward-del <id> | forward-enable <id> | forward-disable <id>"
            );
            std::process::exit(2);
        }
    };

    let pipe = PipeHandle::connect_client(PIPE_NAME).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            io::Error::new(io::ErrorKind::NotFound, "the Aegis service is not running")
        } else {
            e
        }
    })?;
    // Separate endpoints, for the same reason the server uses them.
    let mut writer = pipe.end()?;
    let mut reader = pipe.end()?;

    for (i, request) in requests.into_iter().enumerate() {
        let id = i as u64 + 1;
        aegis_ipc::write_message(&mut writer, &Message::Request { id, body: request.clone() })
            .map_err(io::Error::other)?;

        // Events can arrive between a request and its answer; skip past them.
        loop {
            match aegis_ipc::read_message(&mut reader).map_err(io::Error::other)? {
                Message::Response { id: got, body } if got == id => {
                    println!("{request:?}\n  → {}", render(&body));
                    break;
                }
                Message::Response { .. } | Message::Request { .. } => {}
                Message::Event(_) => {}
            }
        }
    }
    Ok(())
}

fn render(response: &Response) -> String {
    match response {
        Response::Nodes(nodes) if nodes.is_empty() => "Nodes([]) — the service knows no servers".into(),
        Response::Forwards(list) if list.is_empty() => {
            "Forwards([]) — none reserved".into()
        }
        Response::Forwards(list) => {
            let mut out = format!("Forwards({})", list.len());
            for f in list {
                // An empty local host means the operating system delivers it, not the relay.
                // Printing that as ":10005" would read like a bug.
                let target = if f.local_host.trim().is_empty() {
                    "direct to this device".to_owned()
                } else {
                    format!("{}:{}", f.local_host, f.local_port)
                };
                out.push_str(&format!(
                    "
     #{} {:>5}/{} {:?} [{:?}] → {}  {}",
                    f.id,
                    f.public_port,
                    f.protocol,
                    f.ip_layer,
                    f.state,
                    target,
                    f.explanation
                ));
            }
            out
        }
        Response::Logs(lines) => {
            let mut out = format!("Logs({} lines)", lines.len());
            for l in lines {
                out.push_str(&format!("\n     [{:?}] {}: {}", l.level, l.target, l.message));
            }
            out
        }
        other => format!("{other:?}"),
    }
}

