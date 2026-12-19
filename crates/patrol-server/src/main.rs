#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use patrol_server::{start, BindAddr, ServerConfig};

const USAGE: &str = "\
Usage: patrol-server --state-dir <DIR> --port <PORT> [--bind 127.0.0.1|::1]

Starts the loopback HTTP/1.1 daemon. Refuses to run as root. Opens the store
under patrol.lock, binds 127.0.0.1 (or [::1]) on the explicit port (0 selects
an ephemeral port), rotates admin.key, then serves until SIGINT/SIGTERM.
--version | -V
--help | -h
";

fn parse_args(args: &[String]) -> Result<(PathBuf, u16, BindAddr), String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut port: Option<u16> = None;
    let mut bind: Option<BindAddr> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        let mut take_value = || -> Result<String, String> {
            if let Some(value) = &inline {
                return Ok(value.clone());
            }
            iter.next()
                .cloned()
                .ok_or_else(|| format!("option requires a value: {name}"))
        };
        match name {
            "--state-dir" => {
                if state_dir.is_some() {
                    return Err("duplicate option: --state-dir".to_string());
                }
                let value = take_value()?;
                if value.is_empty() {
                    return Err("option requires a non-empty value: --state-dir".to_string());
                }
                state_dir = Some(PathBuf::from(value));
            }
            "--port" => {
                if port.is_some() {
                    return Err("duplicate option: --port".to_string());
                }
                let value = take_value()?;
                let parsed: u16 = value
                    .parse()
                    .map_err(|_| "invalid --port value".to_string())?;
                port = Some(parsed);
            }
            "--bind" => {
                if bind.is_some() {
                    return Err("duplicate option: --bind".to_string());
                }
                let value = take_value()?;
                bind = Some(
                    BindAddr::parse(&value)
                        .ok_or_else(|| "invalid --bind value (loopback only)".to_string())?,
                );
            }
            "--help" | "-h" => return Err(String::new()),
            _ => return Err("unknown option or argument".to_string()),
        }
    }
    let state_dir = state_dir.ok_or_else(|| "missing required option: --state-dir".to_string())?;
    let port = port.ok_or_else(|| "missing required option: --port".to_string())?;
    Ok((state_dir, port, bind.unwrap_or(BindAddr::LoopbackV4)))
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| "arguments must be valid UTF-8".to_string())
        })
        .collect()
    {
        Ok(args) => args,
        Err(message) => {
            let _ = writeln!(io::stderr(), "error: {message}");
            return ExitCode::from(2);
        }
    };
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let _ = io::stdout().write_all(USAGE.as_bytes());
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        let _ = writeln!(io::stdout(), "patrol-server {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let (state_dir, port, bind) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            if !message.is_empty() {
                let _ = writeln!(io::stderr(), "error: {message}\n\n{USAGE}");
            }
            return ExitCode::from(2);
        }
    };
    let mut config = ServerConfig::new(state_dir, port);
    config.bind = bind;
    let server = match start(config).await {
        Ok(server) => server,
        Err(error) => {
            let _ = writeln!(io::stderr(), "error: {error}");
            return ExitCode::from(1);
        }
    };
    let url = server.url();
    if writeln!(io::stdout(), "patrol-server listening on {url}").is_err()
        || io::stdout().flush().is_err()
    {
        let _ = server.shutdown().await;
        return ExitCode::from(1);
    }
    wait_for_signal().await;
    let outcome = server.shutdown().await;
    if outcome.is_graceful() {
        ExitCode::SUCCESS
    } else {
        // Honest failure: admitted work (a blocking job, SSE stream or engine step) is still
        // alive, so `patrol.lock` may still be held. Never report a graceful shutdown here.
        let _ = writeln!(
            io::stderr(),
            "warning: shutdown {outcome:?}: admitted work did not finish; the store lock may still be held"
        );
        ExitCode::from(3)
    }
}

async fn wait_for_signal() {
    let mut terminate =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}
