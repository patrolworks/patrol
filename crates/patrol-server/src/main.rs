#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use patrol_server::{start, BindAddr, RunningServer, ServerConfig};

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
    let (code, warning) = shutdown_and_report(server).await;
    if let Some(warning) = warning {
        let _ = writeln!(io::stderr(), "{warning}");
    }
    ExitCode::from(code)
}

/// Map the explicit shutdown outcome to the process exit code and optional stderr warning.
/// Never claims success while admitted work may still hold the store lock.
async fn shutdown_and_report(server: RunningServer) -> (u8, Option<String>) {
    let outcome = server.shutdown().await;
    if outcome.is_graceful() {
        (0, None)
    } else {
        (
            3,
            Some(format!(
                "warning: shutdown {outcome:?}: admitted work did not finish; the store lock may still be held"
            )),
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::mpsc;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    struct ReleaseHook(Arc<(Mutex<bool>, Condvar)>);

    impl Drop for ReleaseHook {
        fn drop(&mut self) {
            let (lock, condvar) = &*self.0;
            *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
            condvar.notify_all();
        }
    }

    async fn bounded_shutdown(server: RunningServer) -> (u8, Option<String>) {
        tokio::time::timeout(Duration::from_secs(5), shutdown_and_report(server))
            .await
            .expect("shutdown_and_report must resolve within the bounded test timeout")
    }

    #[test]
    fn graceful_shutdown_maps_to_exit_0_and_pending_to_exit_3_with_warning() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let stamp = format!(
            "patrol-main-shutdown-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let state = std::env::temp_dir().join(stamp);
        let mut builder = std::fs::DirBuilder::new();
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&state).unwrap();
        // Graceful path: no admitted work -> exit 0, no warning.
        {
            let server = runtime.block_on(async {
                patrol_server::start(ServerConfig::new(&state, 0))
                    .await
                    .unwrap()
            });
            let (code, warning) = runtime.block_on(bounded_shutdown(server));
            assert_eq!(code, 0);
            assert!(warning.is_none());
        }
        // Pending path: park one admitted blocking job beyond a tiny grace; exit code 3/warning.
        {
            let entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release = Arc::new((Mutex::new(false), Condvar::new()));
            let entered_hook = Arc::clone(&entered);
            let release_hook = Arc::clone(&release);
            let mut config = ServerConfig::new(&state, 0);
            config.shutdown_grace = Duration::from_millis(120);
            config.store_job_hook = Some(Arc::new(move || {
                let (lock, condvar) = &*entered_hook;
                *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
                condvar.notify_all();
                let (lock, condvar) = &*release_hook;
                let mut open = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*open {
                    open = condvar
                        .wait(open)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }));
            let server = runtime.block_on(async { patrol_server::start(config).await.unwrap() });
            let addr = server.local_addr();
            let (client_tx, client_rx) = mpsc::channel();
            let client = std::thread::spawn(move || {
                let result = (|| -> std::io::Result<()> {
                    let mut stream =
                        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
                    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                    stream.write_all(
                        format!(
                            "GET /api/health HTTP/1.1
Host: 127.0.0.1:{}
Connection: close

",
                            addr.port()
                        )
                        .as_bytes(),
                    )?;
                    // Keep the socket open until the server answers or aborts the parked
                    // connection. Closing immediately after writing can make hyper observe EOF
                    // before it dispatches the request, so the hook would never be entered.
                    let mut sink = [0u8; 64];
                    let _ = stream.read(&mut sink);
                    Ok(())
                })();
                let _ = client_tx.send(result.map_err(|error| error.to_string()));
            });
            let (lock, condvar) = &*entered;
            let mut reached = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let hook_deadline = Instant::now() + Duration::from_secs(5);
            while !*reached {
                let remaining = hook_deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "blocking job hook was not entered within 5 s"
                );
                let (guard, _) = condvar
                    .wait_timeout(reached, remaining)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                reached = guard;
            }
            drop(reached);
            let release_guard = ReleaseHook(Arc::clone(&release));
            let (code, warning) = runtime.block_on(bounded_shutdown(server));
            // Release the parked job before assertions so a failed assertion can never leave
            // the runtime waiting forever on a forgotten blocking task.
            drop(release_guard);
            match client_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {
                    let _ = client.join();
                }
                Ok(Err(error)) => panic!("parked health client failed: {error}"),
                Err(error) => panic!("parked health client did not finish: {error}"),
            }
            assert_eq!(code, 3, "Pending must not exit 0");
            let warning = warning.expect("Pending must warn");
            assert!(warning.contains("Pending"), "{warning}");
            assert!(
                warning.contains("store lock may still be held"),
                "{warning}"
            );
        }
        runtime.shutdown_timeout(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&state);
    }
}
