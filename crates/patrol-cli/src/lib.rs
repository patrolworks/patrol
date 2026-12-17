//! Offline `patrol` CLI operations, local-trusted doctor, and argument dispatch.
#![forbid(unsafe_code)]

pub mod doctor;
pub mod offline;

use std::fmt;
use std::io::Write;
use std::path::Path;

pub const EXIT_USAGE: u8 = 2;
pub const EXIT_FAILURE: u8 = 1;

pub const USAGE: &str = "\
Usage: patrol <command> [options]

Commands:
  bootstrap --state-dir <DIR> --username <NAME> [--id <ID>]
      Create the first offline admin in an empty database under patrol.lock.
      The password is read twice from a TTY (never argv or environment).
  recover --state-dir <DIR> --username <NAME>
      Reset an active admin password offline; sessions and tokens are revoked.
      Anyone with this OS account/UID can recover an admin (local-trusted).
  token create --state-dir <DIR> --user-id <ID> --label <LABEL> --token-file <PATH>
      Issue a 90-day PAT offline, write it to an explicit 0600 file, and print it once.
  token list --state-dir <DIR> --user-id <ID>
      List PAT metadata (never raw tokens or hashes).
  token revoke --state-dir <DIR> --token-id <ID>
      Revoke one PAT offline.
  token revoke-all --state-dir <DIR> --user-id <ID>
      Revoke all active PATs for a user offline.
  doctor --state-dir <DIR> [--token-file <PATH>]
      Print local-trusted runtime limits and validate state/file permissions.
  --version | -V
  --help | -h

Offline commands (bootstrap, recover, token, doctor) refuse to run as root.
Passwords are read only from a TTY with echo disabled; PAT files require an
explicit --token-file path and are never read from home-directory defaults.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Usage(String),
    Failed(String),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            CliError::Usage(_) => EXIT_USAGE,
            CliError::Failed(_) => EXIT_FAILURE,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(message) => write!(f, "{message}"),
            CliError::Failed(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for CliError {}

/// Runtime context injected into CLI dispatch so tests can supply a fake TTY/prompt, root UID
/// and clock without touching process globals.
pub struct CliContext<'a> {
    pub euid: u32,
    pub tty: bool,
    pub now: i64,
    pub out: &'a mut dyn Write,
    pub prompt: &'a mut dyn FnMut(&str) -> Result<String, CliError>,
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), CliError> {
    writeln!(out, "{line}").map_err(|_| CliError::Failed("cannot write output".to_string()))
}

fn parse_flags(args: Vec<String>, allowed: &[&str]) -> Result<Vec<(String, String)>, CliError> {
    let mut parsed: Vec<(String, String)> = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with("--") {
            return Err(CliError::Usage(
                "unexpected positional argument".to_string(),
            ));
        }
        let (name, value) = if let Some((name, value)) = arg.split_once('=') {
            (name.to_string(), value.to_string())
        } else {
            let Some(value) = iter.next() else {
                return Err(CliError::Usage(format!("option requires a value: {arg}")));
            };
            (arg, value)
        };
        if !allowed.contains(&name.as_str()) {
            return Err(CliError::Usage("unknown option".to_string()));
        }
        if value.is_empty() {
            return Err(CliError::Usage(format!(
                "option requires a non-empty value: {name}"
            )));
        }
        if parsed.iter().any(|(existing, _)| existing == &name) {
            return Err(CliError::Usage(format!("duplicate option: {name}")));
        }
        parsed.push((name, value));
    }
    Ok(parsed)
}

fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn required_flag<'a>(flags: &'a [(String, String)], name: &str) -> Result<&'a str, CliError> {
    flag(flags, name).ok_or_else(|| CliError::Usage(format!("missing required option: {name}")))
}

fn ensure_offline_not_root(ctx: &CliContext<'_>) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)
}

pub fn run(args: Vec<String>, ctx: &mut CliContext<'_>) -> Result<(), CliError> {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        None | Some("--help") | Some("-h") => ctx
            .out
            .write_all(USAGE.as_bytes())
            .map_err(|_| CliError::Failed("cannot write output".to_string())),
        Some("--version") | Some("-V") => {
            if args.next().is_some() {
                return Err(CliError::Usage(
                    "--version does not accept extra arguments".to_string(),
                ));
            }
            write_line(ctx.out, &format!("patrol {}", env!("CARGO_PKG_VERSION")))
        }
        Some("doctor") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--state-dir", "--token-file"])?;
            let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
            let token_file = flag(&flags, "--token-file").map(Path::new);
            doctor::run_doctor(state_dir, token_file, ctx.euid, ctx.out)
        }
        Some("bootstrap") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--state-dir", "--username", "--id"])?;
            let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
            let username = required_flag(&flags, "--username")?;
            let id = flag(&flags, "--id");
            offline::bootstrap(ctx, state_dir, username, id)
        }
        Some("recover") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--state-dir", "--username"])?;
            let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
            let username = required_flag(&flags, "--username")?;
            offline::recover(ctx, state_dir, username)
        }
        Some("token") => {
            ensure_offline_not_root(ctx)?;
            let Some(subcommand) = args.next() else {
                return Err(CliError::Usage(
                    "token requires create, list, revoke or revoke-all".to_string(),
                ));
            };
            match subcommand.as_str() {
                "create" => {
                    let flags = parse_flags(
                        args.collect(),
                        &["--state-dir", "--user-id", "--label", "--token-file"],
                    )?;
                    offline::token_create(
                        ctx,
                        Path::new(required_flag(&flags, "--state-dir")?),
                        required_flag(&flags, "--user-id")?,
                        required_flag(&flags, "--label")?,
                        Path::new(required_flag(&flags, "--token-file")?),
                    )
                }
                "list" => {
                    let flags = parse_flags(args.collect(), &["--state-dir", "--user-id"])?;
                    offline::token_list(
                        ctx,
                        Path::new(required_flag(&flags, "--state-dir")?),
                        required_flag(&flags, "--user-id")?,
                    )
                }
                "revoke" => {
                    let flags = parse_flags(args.collect(), &["--state-dir", "--token-id"])?;
                    offline::token_revoke(
                        ctx,
                        Path::new(required_flag(&flags, "--state-dir")?),
                        required_flag(&flags, "--token-id")?,
                    )
                }
                "revoke-all" => {
                    let flags = parse_flags(args.collect(), &["--state-dir", "--user-id"])?;
                    offline::token_revoke_all(
                        ctx,
                        Path::new(required_flag(&flags, "--state-dir")?),
                        required_flag(&flags, "--user-id")?,
                    )
                }
                _ => Err(CliError::Usage(
                    "unknown token subcommand (expected create, list, revoke or revoke-all)"
                        .to_string(),
                )),
            }
        }
        Some(_) => Err(CliError::Usage("unknown command".to_string())),
    }
}
