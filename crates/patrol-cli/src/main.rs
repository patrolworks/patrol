#![forbid(unsafe_code)]

use std::env;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use patrol_cli::{run, CliContext, CliError, USAGE};

fn real_now_ms() -> Result<i64, CliError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CliError::Failed("system clock is before the Unix epoch".to_string()))?;
    i64::try_from(elapsed.as_millis())
        .map_err(|_| CliError::Failed("system clock is out of range".to_string()))
}

fn print_error(error: &CliError) {
    let mut stderr = io::stderr().lock();
    match error {
        CliError::Usage(message) => {
            let _ = writeln!(stderr, "error: {message}\n\n{USAGE}");
        }
        CliError::Failed(message) => {
            let _ = writeln!(stderr, "error: {message}");
        }
    }
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, CliError> = env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| CliError::Usage("arguments must be valid UTF-8".to_string()))
        })
        .collect();
    let args = match args {
        Ok(args) => args,
        Err(error) => {
            print_error(&error);
            return ExitCode::from(error.exit_code());
        }
    };
    let now = match real_now_ms() {
        Ok(now) => now,
        Err(error) => {
            print_error(&error);
            return ExitCode::from(error.exit_code());
        }
    };
    let euid = rustix::process::geteuid().as_raw();
    let tty = io::stdin().is_terminal() && io::stderr().is_terminal();
    let mut prompt = |label: &str| {
        rpassword::prompt_password(label)
            .map_err(|error| CliError::Failed(format!("cannot read password from TTY: {error}")))
    };
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut ctx = CliContext {
        euid,
        tty,
        now,
        out: &mut out,
        prompt: &mut prompt,
    };
    match run(args, &mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            print_error(&error);
            ExitCode::from(error.exit_code())
        }
    }
}
