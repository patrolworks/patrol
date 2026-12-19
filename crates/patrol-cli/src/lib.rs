//! Offline `patrol` CLI operations, local-trusted doctor, and argument dispatch.
#![forbid(unsafe_code)]

pub mod doctor;
pub mod offline;
pub mod online;

use std::fmt;
use std::io::Write;
use std::path::Path;

pub const EXIT_USAGE: u8 = 2;
pub const EXIT_FAILURE: u8 = 1;

pub const USAGE: &str = "\
Usage: patrol <command> [options]

Offline commands (local-trusted; require daemon stopped and refuse root):
  init --state-dir <DIR> --username <NAME> [--id <ID>]
      Thin alias for bootstrap: create the first offline admin under patrol.lock.
  bootstrap --state-dir <DIR> --username <NAME> [--id <ID>]
      Create the first offline admin in an empty database under patrol.lock.
      The password is read twice from a TTY (never argv or environment).
  recover --state-dir <DIR> --username <NAME>
      Reset an active admin password offline; sessions and tokens are revoked.
      Anyone with this OS account/UID can recover an admin (local-trusted).
  backup --state-dir <DIR> --destination <PATH>
      Offline local-trusted bundle backup (daemon stopped): DB + blind.key +
      archive witness/ledger evidence + closed manifest, create-only atomic.
  restore --bundle <PATH> --state-dir <DIR>
      Offline local-trusted bundle restore (daemon stopped): validates bundle,
      revokes sessions/PATs and quarantines restored effect state recovery-only.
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
  trace-key rotate --state-dir <DIR>
      Explicitly create/replace trace_export.key (new opaque trace ids; never automatic).

Online commands (HTTP loopback only; never accept --state-dir):
  login --url <URL> --username <NAME> --token-file <PATH>
      Prompt password on a TTY (no echo), issue a 90-day PAT and write it 0600 at <PATH>.
  add --url <URL> --token-file <PATH> --repo <REPO> --key <KEY> --title <TITLE>
      [--kind card|wave] [--parent <CARD_ID>] [--payload <JSON>] [--workflow <NAME>]
      [--request-id <ID>]
      Add a card through the daemon API. Reuse --request-id to replay an identical request.
  start --url <URL> --token-file <PATH> --card-id <CARD_ID> --expected-version <N>
      [--request-id <ID>]
      Start a card (choose --request-id for idempotent retries).
  stop --url <URL> --token-file <PATH> --card-id <CARD_ID> --expected-version <N>
      [--execution-id <ID>] [--request-id <ID>]
      Stop a card (and optionally cite an execution).
  retry --url <URL> --token-file <PATH> --card-id <CARD_ID> --expected-version <N>
      [--request-id <ID>]
      Retry a blocked/stopped card with a new attempt/dispatch_key.
  approve --url <URL> --token-file <PATH> --card-id <CARD_ID> --expected-version <N>
      --selection-id <ID> --digest <SHA256> [--request-id <ID>]
      Approve the current selection (finish the fake stage).
  show --url <URL> --token-file <PATH> --card-id <CARD_ID>
      Show one card through the daemon API.
  board --url <URL> --token-file <PATH> --repo <REPO> [--limit <N>]
      List cards for a repo through the daemon API.
  Admin online commands (also require --admin-key-file <KEY> + admin PAT; never --state-dir):
    admin user create --url <URL> --token-file <ADMIN_PAT> --admin-key-file <KEY>
        --username <NAME> --role <admin|operator|viewer> [--request-id <ID>]
        Prompt the password twice on a TTY (no echo), create a user.
    admin user list --url <URL> --token-file <ADMIN_PAT> --admin-key-file <KEY>
    admin user role ... --user-id <ID> --role <admin|operator|viewer> [--request-id <ID>]
    admin user disable ... --user-id <ID> [--request-id <ID>]
    admin user revoke-sessions ... --user-id <ID> [--request-id <ID>]
    admin user revoke-tokens ... --user-id <ID> [--request-id <ID>]
    admin session list ... [--user-id <ID>]
    admin session revoke ... --session-id <ID> [--request-id <ID>]
    admin token create ... --user-id <ID> --label <LABEL> [--expires-at <MS>] [--request-id <ID>]
    admin token list ... [--user-id <ID>]
    admin token revoke ... --token-id <ID> [--request-id <ID>]
    admin outbox show --url <URL> --token-file <ADMIN_PAT> --admin-key-file <KEY>
        --card-id <CARD_ID>
    admin outbox resolve --url <URL> --token-file <ADMIN_PAT> --admin-key-file <KEY>
        --card-id <CARD_ID> (--expected-version-token <TOKEN> | --expected-version <N>)
        --resolution done|retry --reason <TEXT> [--effect-ref <e-16hex>] [--request-id <ID>]
    Admin commands read the admin key from a 0600 file and never log keys/PATs/passwords;
    token create prints the new raw PAT once (never persisted server-side in request replay).
  --url must be literal loopback http://127.0.0.1:<port> or http://[::1]:<port>.

  --version | -V
  --help | -h

Offline commands (bootstrap, init, recover, token, doctor) refuse to run as root.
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
        Some("backup") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--state-dir", "--destination"])?;
            let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
            let destination = Path::new(required_flag(&flags, "--destination")?);
            offline::backup(ctx, state_dir, destination)
        }
        Some("restore") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--bundle", "--state-dir"])?;
            let bundle = Path::new(required_flag(&flags, "--bundle")?);
            let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
            offline::restore(ctx, bundle, state_dir)
        }
        Some("bootstrap") | Some("init") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--state-dir", "--username", "--id"])?;
            let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
            let username = required_flag(&flags, "--username")?;
            let id = flag(&flags, "--id");
            offline::bootstrap(ctx, state_dir, username, id)
        }
        Some("trace-key") => {
            ensure_offline_not_root(ctx)?;
            match args.next().as_deref() {
                Some("rotate") => {
                    let flags = parse_flags(args.collect(), &["--state-dir"])?;
                    let state_dir = Path::new(required_flag(&flags, "--state-dir")?);
                    offline::trace_key_rotate(ctx, state_dir)
                }
                _ => Err(CliError::Usage("trace-key requires rotate".to_string())),
            }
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
        Some("login") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--url", "--username", "--token-file"])?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let username = required_flag(&flags, "--username")?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            online::login(ctx, &target, username, token_file)
        }
        Some("add") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &[
                    "--url",
                    "--token-file",
                    "--repo",
                    "--key",
                    "--title",
                    "--kind",
                    "--parent",
                    "--parent-id",
                    "--payload",
                    "--workflow",
                    "--request-id",
                ],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let kind = flag(&flags, "--kind").unwrap_or("card");
            let parent = match (flag(&flags, "--parent"), flag(&flags, "--parent-id")) {
                (Some(parent), None) | (None, Some(parent)) => Some(parent),
                (None, None) => None,
                _ => {
                    return Err(CliError::Usage(
                        "add accepts only one of --parent or --parent-id".to_string(),
                    ))
                }
            };
            online::add(
                ctx,
                &target,
                token_file,
                required_flag(&flags, "--repo")?,
                required_flag(&flags, "--key")?,
                required_flag(&flags, "--title")?,
                kind,
                parent,
                flag(&flags, "--payload"),
                flag(&flags, "--workflow"),
                flag(&flags, "--request-id"),
            )
        }
        Some(command) if command == "start" || command == "retry" => {
            ensure_offline_not_root(ctx)?;
            let command = command.to_string();
            let flags = parse_flags(
                args.collect(),
                &[
                    "--url",
                    "--token-file",
                    "--card-id",
                    "--id",
                    "--expected-version",
                    "--expected-version-token",
                    "--version",
                    "--request-id",
                ],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let card_id = match (flag(&flags, "--card-id"), flag(&flags, "--id")) {
                (Some(card_id), None) | (None, Some(card_id)) => card_id,
                _ => {
                    return Err(CliError::Usage(
                        "card command requires exactly one of --card-id or --id".to_string(),
                    ))
                }
            };
            let request_id = flag(&flags, "--request-id");
            if let Some(token) = flag(&flags, "--expected-version-token") {
                if flag(&flags, "--expected-version").is_some()
                    || flag(&flags, "--version").is_some()
                {
                    return Err(CliError::Usage(
                        "--expected-version-token cannot be combined with --expected-version"
                            .to_string(),
                    ));
                }
                if command == "start" {
                    online::start_with_token(ctx, &target, token_file, card_id, token, request_id)
                } else {
                    online::retry_with_token(ctx, &target, token_file, card_id, token, request_id)
                }
            } else {
                let expected_raw = match (
                flag(&flags, "--expected-version"),
                flag(&flags, "--version"),
            ) {
                (Some(value), None) | (None, Some(value)) => value,
                _ => {
                    return Err(CliError::Usage(
                        "requires exactly one of --expected-version, --version or --expected-version-token".to_string(),
                    ))
                }
            };
                let expected_version: i64 = expected_raw
                    .parse()
                    .map_err(|_| CliError::Usage("invalid --expected-version value".to_string()))?;
                if command == "start" {
                    online::start(
                        ctx,
                        &target,
                        token_file,
                        card_id,
                        expected_version,
                        request_id,
                    )
                } else {
                    online::retry(
                        ctx,
                        &target,
                        token_file,
                        card_id,
                        expected_version,
                        request_id,
                    )
                }
            }
        }
        Some("stop") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &[
                    "--url",
                    "--token-file",
                    "--card-id",
                    "--id",
                    "--expected-version",
                    "--expected-version-token",
                    "--version",
                    "--execution-id",
                    "--request-id",
                ],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let card_id = match (flag(&flags, "--card-id"), flag(&flags, "--id")) {
                (Some(card_id), None) | (None, Some(card_id)) => card_id,
                _ => {
                    return Err(CliError::Usage(
                        "stop requires exactly one of --card-id or --id".to_string(),
                    ))
                }
            };
            if let Some(token) = flag(&flags, "--expected-version-token") {
                if flag(&flags, "--expected-version").is_some()
                    || flag(&flags, "--version").is_some()
                {
                    return Err(CliError::Usage(
                        "--expected-version-token cannot be combined with --expected-version"
                            .to_string(),
                    ));
                }
                online::stop_with_token(
                    ctx,
                    &target,
                    token_file,
                    card_id,
                    token,
                    flag(&flags, "--execution-id"),
                    flag(&flags, "--request-id"),
                )
            } else {
                let expected_raw = match (
                flag(&flags, "--expected-version"),
                flag(&flags, "--version"),
            ) {
                (Some(value), None) | (None, Some(value)) => value,
                _ => {
                    return Err(CliError::Usage(
                        "stop requires exactly one of --expected-version, --version or --expected-version-token".to_string(),
                    ))
                }
            };
                let expected_version: i64 = expected_raw
                    .parse()
                    .map_err(|_| CliError::Usage("invalid --expected-version value".to_string()))?;
                online::stop(
                    ctx,
                    &target,
                    token_file,
                    card_id,
                    expected_version,
                    flag(&flags, "--execution-id"),
                    flag(&flags, "--request-id"),
                )
            }
        }
        Some("approve") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &[
                    "--url",
                    "--token-file",
                    "--card-id",
                    "--id",
                    "--expected-version",
                    "--expected-version-token",
                    "--version",
                    "--selection-id",
                    "--digest",
                    "--request-id",
                ],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let card_id = match (flag(&flags, "--card-id"), flag(&flags, "--id")) {
                (Some(card_id), None) | (None, Some(card_id)) => card_id,
                _ => {
                    return Err(CliError::Usage(
                        "approve requires exactly one of --card-id or --id".to_string(),
                    ))
                }
            };
            if let Some(token) = flag(&flags, "--expected-version-token") {
                if flag(&flags, "--expected-version").is_some()
                    || flag(&flags, "--version").is_some()
                {
                    return Err(CliError::Usage(
                        "--expected-version-token cannot be combined with --expected-version"
                            .to_string(),
                    ));
                }
                online::approve_with_token(
                    ctx,
                    &target,
                    token_file,
                    card_id,
                    token,
                    required_flag(&flags, "--selection-id")?,
                    required_flag(&flags, "--digest")?,
                    flag(&flags, "--request-id"),
                )
            } else {
                let expected_raw = match (
                flag(&flags, "--expected-version"),
                flag(&flags, "--version"),
            ) {
                (Some(value), None) | (None, Some(value)) => value,
                _ => {
                    return Err(CliError::Usage(
                        "approve requires exactly one of --expected-version, --version or --expected-version-token"
                            .to_string(),
                    ))
                }
            };
                let expected_version: i64 = expected_raw
                    .parse()
                    .map_err(|_| CliError::Usage("invalid --expected-version value".to_string()))?;
                online::approve(
                    ctx,
                    &target,
                    token_file,
                    card_id,
                    expected_version,
                    required_flag(&flags, "--selection-id")?,
                    required_flag(&flags, "--digest")?,
                    flag(&flags, "--request-id"),
                )
            }
        }
        Some("review") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &[
                    "--url",
                    "--token-file",
                    "--card-id",
                    "--id",
                    "--candidate",
                    "--review",
                ],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let card_id = match (flag(&flags, "--card-id"), flag(&flags, "--id")) {
                (Some(card_id), None) | (None, Some(card_id)) => card_id,
                _ => {
                    return Err(CliError::Usage(
                        "review requires exactly one of --card-id or --id".to_string(),
                    ))
                }
            };
            online::review(
                ctx,
                &target,
                token_file,
                card_id,
                flag(&flags, "--candidate"),
                flag(&flags, "--review"),
            )
        }
        Some("score") => {
            ensure_offline_not_root(ctx)?;
            if args.next().as_deref() != Some("submit") {
                return Err(CliError::Usage("score requires submit".to_string()));
            }
            let flags = parse_flags(
                args.collect(),
                &[
                    "--url",
                    "--token-file",
                    "--card-id",
                    "--expected-version-token",
                    "--candidate",
                    "--review",
                    "--rubric-digest",
                    "--file",
                    "--request-id",
                ],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            online::score(
                ctx,
                &target,
                token_file,
                required_flag(&flags, "--card-id")?,
                Some(required_flag(&flags, "--expected-version-token")?),
                required_flag(&flags, "--candidate")?,
                required_flag(&flags, "--review")?,
                required_flag(&flags, "--rubric-digest")?,
                Path::new(required_flag(&flags, "--file")?),
                flag(&flags, "--request-id"),
            )
        }
        Some("problems") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &["--url", "--token-file", "--card-id", "--limit", "--offset"],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            online::problems(
                ctx,
                &target,
                token_file,
                required_flag(&flags, "--card-id")?,
                flag(&flags, "--limit"),
                flag(&flags, "--offset"),
            )
        }
        Some("stats") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(args.collect(), &["--url", "--token-file", "--card-id"])?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            online::stats(
                ctx,
                &target,
                token_file,
                required_flag(&flags, "--card-id")?,
            )
        }
        Some("audit") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &["--url", "--token-file", "--card-id", "--limit", "--offset"],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            online::audit(
                ctx,
                &target,
                token_file,
                required_flag(&flags, "--card-id")?,
                flag(&flags, "--limit"),
                flag(&flags, "--offset"),
            )
        }
        Some("admin") => {
            ensure_offline_not_root(ctx)?;
            let Some(group) = args.next() else {
                return Err(CliError::Usage(
                    "admin requires user, session or token subcommand".to_string(),
                ));
            };
            let Some(action) = args.next() else {
                return Err(CliError::Usage(
                    "admin requires an action subcommand".to_string(),
                ));
            };
            match (group.as_str(), action.as_str()) {
                ("quota", action @ ("hold" | "release" | "close" | "fallback")) => {
                    let flags = parse_flags(
                        args.collect(),
                        &[
                            "--url",
                            "--token-file",
                            "--admin-key-file",
                            "--card-id",
                            "--expected-version-token",
                            "--expected-version",
                            "--candidate",
                            "--review",
                            "--until-ms",
                            "--reason",
                            "--request-id",
                        ],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_quota(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--card-id")?,
                        action,
                        flag(&flags, "--expected-version-token"),
                        flag(&flags, "--expected-version"),
                        flag(&flags, "--candidate"),
                        flag(&flags, "--review"),
                        flag(&flags, "--until-ms"),
                        required_flag(&flags, "--reason")?,
                        flag(&flags, "--request-id"),
                    )
                }
                ("outbox", "show") => {
                    let flags = parse_flags(
                        args.collect(),
                        &["--url", "--token-file", "--admin-key-file", "--card-id"],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_outbox_show(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--card-id")?,
                    )
                }
                ("outbox", "resolve") => {
                    let flags = parse_flags(
                        args.collect(),
                        &[
                            "--url",
                            "--token-file",
                            "--admin-key-file",
                            "--card-id",
                            "--expected-version-token",
                            "--expected-version",
                            "--effect-ref",
                            "--resolution",
                            "--reason",
                            "--request-id",
                        ],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_outbox_resolve(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--card-id")?,
                        flag(&flags, "--expected-version-token"),
                        flag(&flags, "--expected-version"),
                        flag(&flags, "--effect-ref"),
                        required_flag(&flags, "--resolution")?,
                        required_flag(&flags, "--reason")?,
                        flag(&flags, "--request-id"),
                    )
                }
                ("user", "create") => {
                    let flags = parse_flags(
                        args.collect(),
                        &[
                            "--url",
                            "--token-file",
                            "--admin-key-file",
                            "--username",
                            "--role",
                            "--request-id",
                        ],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_user_create(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--username")?,
                        required_flag(&flags, "--role")?,
                        flag(&flags, "--request-id"),
                    )
                }
                ("user", "list") => {
                    let flags = parse_flags(
                        args.collect(),
                        &["--url", "--token-file", "--admin-key-file"],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_user_list(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                    )
                }
                ("user", action @ ("role" | "disable" | "revoke-sessions" | "revoke-tokens")) => {
                    let mut allowed = vec![
                        "--url",
                        "--token-file",
                        "--admin-key-file",
                        "--user-id",
                        "--request-id",
                    ];
                    if action == "role" {
                        allowed.push("--role");
                    }
                    let flags = parse_flags(args.collect(), &allowed)?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    let token_file = Path::new(required_flag(&flags, "--token-file")?);
                    let admin_key = Path::new(required_flag(&flags, "--admin-key-file")?);
                    let user_id = required_flag(&flags, "--user-id")?;
                    match action {
                        "role" => online::admin_user_role(
                            ctx,
                            &target,
                            token_file,
                            admin_key,
                            user_id,
                            required_flag(&flags, "--role")?,
                            flag(&flags, "--request-id"),
                        ),
                        "disable" => online::admin_user_disable(
                            ctx,
                            &target,
                            token_file,
                            admin_key,
                            user_id,
                            flag(&flags, "--request-id"),
                        ),
                        "revoke-sessions" => online::admin_user_revoke_sessions(
                            ctx,
                            &target,
                            token_file,
                            admin_key,
                            user_id,
                            flag(&flags, "--request-id"),
                        ),
                        _ => online::admin_user_revoke_tokens(
                            ctx,
                            &target,
                            token_file,
                            admin_key,
                            user_id,
                            flag(&flags, "--request-id"),
                        ),
                    }
                }
                ("session", "list") => {
                    let flags = parse_flags(
                        args.collect(),
                        &["--url", "--token-file", "--admin-key-file", "--user-id"],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_session_list(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        flag(&flags, "--user-id"),
                    )
                }
                ("session", "revoke") => {
                    let flags = parse_flags(
                        args.collect(),
                        &[
                            "--url",
                            "--token-file",
                            "--admin-key-file",
                            "--session-id",
                            "--request-id",
                        ],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_session_revoke(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--session-id")?,
                        flag(&flags, "--request-id"),
                    )
                }
                ("token", "create") => {
                    let flags = parse_flags(
                        args.collect(),
                        &[
                            "--url",
                            "--token-file",
                            "--admin-key-file",
                            "--user-id",
                            "--label",
                            "--expires-at",
                            "--request-id",
                        ],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    let expires_at = match flag(&flags, "--expires-at") {
                        Some(raw) => Some(raw.parse::<i64>().map_err(|_| {
                            CliError::Usage("invalid --expires-at value".to_string())
                        })?),
                        None => None,
                    };
                    online::admin_token_create(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--user-id")?,
                        required_flag(&flags, "--label")?,
                        expires_at,
                        flag(&flags, "--request-id"),
                    )
                }
                ("token", "list") => {
                    let flags = parse_flags(
                        args.collect(),
                        &["--url", "--token-file", "--admin-key-file", "--user-id"],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_token_list(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        flag(&flags, "--user-id"),
                    )
                }
                ("token", "revoke") => {
                    let flags = parse_flags(
                        args.collect(),
                        &[
                            "--url",
                            "--token-file",
                            "--admin-key-file",
                            "--token-id",
                            "--request-id",
                        ],
                    )?;
                    let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
                    online::admin_token_revoke(
                        ctx,
                        &target,
                        Path::new(required_flag(&flags, "--token-file")?),
                        Path::new(required_flag(&flags, "--admin-key-file")?),
                        required_flag(&flags, "--token-id")?,
                        flag(&flags, "--request-id"),
                    )
                }
                _ => Err(CliError::Usage(
                    "unknown admin subcommand (expected user/session/token actions)".to_string(),
                )),
            }
        }
        Some("show") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &["--url", "--token-file", "--card-id", "--id"],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let card_id = match (flag(&flags, "--card-id"), flag(&flags, "--id")) {
                (Some(card_id), None) | (None, Some(card_id)) => card_id,
                _ => {
                    return Err(CliError::Usage(
                        "show requires exactly one of --card-id or --id".to_string(),
                    ))
                }
            };
            online::show(ctx, &target, token_file, card_id)
        }
        Some("board") => {
            ensure_offline_not_root(ctx)?;
            let flags = parse_flags(
                args.collect(),
                &["--url", "--token-file", "--repo", "--limit"],
            )?;
            let target = online::parse_loopback_url(required_flag(&flags, "--url")?)?;
            let token_file = Path::new(required_flag(&flags, "--token-file")?);
            let limit = match flag(&flags, "--limit") {
                Some(raw) => Some(
                    raw.parse::<usize>()
                        .map_err(|_| CliError::Usage("invalid --limit value".to_string()))?,
                ),
                None => None,
            };
            online::board(
                ctx,
                &target,
                token_file,
                required_flag(&flags, "--repo")?,
                limit,
            )
        }
        Some(_) => Err(CliError::Usage("unknown command".to_string())),
    }
}
