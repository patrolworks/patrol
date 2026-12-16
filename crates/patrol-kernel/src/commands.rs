//! Pure operator commands, card states/stages and intent transitions.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::stage::Stage;
use crate::value::{is_js_whitespace, js_trim};

/// Maximum feedback text in UTF-8 bytes (16 KiB).
pub const MAX_FEEDBACK: usize = 16 * 1024;
/// Maximum discard reason in UTF-8 bytes.
pub const MAX_DISCARD_REASON: usize = 500;

/// Known operator command kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandKind {
    Add,
    Start,
    Approve,
    Retry,
    Revise,
    Restart,
    Stop,
    Discard,
    Review,
    Fix,
    Improve,
    Deploy,
    DeployConfirm,
}

impl CommandKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CommandKind::Add => "add",
            CommandKind::Start => "start",
            CommandKind::Approve => "approve",
            CommandKind::Retry => "retry",
            CommandKind::Revise => "revise",
            CommandKind::Restart => "restart",
            CommandKind::Stop => "stop",
            CommandKind::Discard => "discard",
            CommandKind::Review => "review",
            CommandKind::Fix => "fix",
            CommandKind::Improve => "improve",
            CommandKind::Deploy => "deploy",
            CommandKind::DeployConfirm => "deploy-confirm",
        }
    }

    pub fn parse(text: &str) -> Option<CommandKind> {
        match text {
            "add" => Some(CommandKind::Add),
            "start" => Some(CommandKind::Start),
            "approve" => Some(CommandKind::Approve),
            "retry" => Some(CommandKind::Retry),
            "revise" => Some(CommandKind::Revise),
            "restart" => Some(CommandKind::Restart),
            "stop" => Some(CommandKind::Stop),
            "discard" => Some(CommandKind::Discard),
            "review" => Some(CommandKind::Review),
            "fix" => Some(CommandKind::Fix),
            "improve" => Some(CommandKind::Improve),
            "deploy" => Some(CommandKind::Deploy),
            "deploy-confirm" => Some(CommandKind::DeployConfirm),
            _ => None,
        }
    }
}

/// One command with its optional argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub kind: CommandKind,
    pub arg: Option<String>,
}

/// Parsed comment/submission used by `authorize`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment {
    pub id: i64,
    pub author: String,
    pub author_is_bot: bool,
    pub body: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Card run state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    Backlog,
    Running,
    AwaitingApproval,
    Blocked,
    Ready,
    Deploying,
    Done,
    Stopped,
    Discarded,
}

impl CardState {
    pub fn as_str(self) -> &'static str {
        match self {
            CardState::Backlog => "backlog",
            CardState::Running => "running",
            CardState::AwaitingApproval => "awaiting-approval",
            CardState::Blocked => "blocked",
            CardState::Ready => "ready",
            CardState::Deploying => "deploying",
            CardState::Done => "done",
            CardState::Stopped => "stopped",
            CardState::Discarded => "discarded",
        }
    }

    pub fn parse(text: &str) -> Option<CardState> {
        match text {
            "backlog" => Some(CardState::Backlog),
            "running" => Some(CardState::Running),
            "awaiting-approval" => Some(CardState::AwaitingApproval),
            "blocked" => Some(CardState::Blocked),
            "ready" => Some(CardState::Ready),
            "deploying" => Some(CardState::Deploying),
            "done" => Some(CardState::Done),
            "stopped" => Some(CardState::Stopped),
            "discarded" => Some(CardState::Discarded),
            _ => None,
        }
    }
}

/// Canonical card state list in reference order.
pub const CARD_STATES: &[&str] = &[
    "backlog",
    "running",
    "awaiting-approval",
    "blocked",
    "ready",
    "deploying",
    "done",
    "stopped",
    "discarded",
];

/// Canonical board columns in reference order.
pub const CARD_COLUMNS: &[&str] = &[
    "backlog",
    "ready",
    "running",
    "review",
    "done",
    "blocked",
    "discarded",
];

/// Board column derived from card state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardColumn {
    Backlog,
    Ready,
    Running,
    Review,
    Done,
    Blocked,
    Discarded,
}

impl CardColumn {
    pub fn as_str(self) -> &'static str {
        match self {
            CardColumn::Backlog => "backlog",
            CardColumn::Ready => "ready",
            CardColumn::Running => "running",
            CardColumn::Review => "review",
            CardColumn::Done => "done",
            CardColumn::Blocked => "blocked",
            CardColumn::Discarded => "discarded",
        }
    }
}

/// Single state-to-column map.
pub fn column_of(state: CardState) -> CardColumn {
    match state {
        CardState::Backlog => CardColumn::Backlog,
        CardState::Ready => CardColumn::Ready,
        CardState::Running | CardState::Deploying => CardColumn::Running,
        CardState::AwaitingApproval => CardColumn::Review,
        CardState::Blocked | CardState::Stopped => CardColumn::Blocked,
        CardState::Done => CardColumn::Done,
        CardState::Discarded => CardColumn::Discarded,
    }
}

/// Whether a string is a known card state.
pub fn is_card_state(value: &str) -> bool {
    CardState::parse(value).is_some()
}

/// Whether a string is a known workflow stage.
pub fn is_stage(value: &str) -> bool {
    Stage::parse(value).is_some()
}

/// Card canonical cursor: independent state and optional stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardCursor {
    pub state: CardState,
    pub stage: Option<Stage>,
}

/// Runtime validation of a persisted cursor (`state` plus nullable `stage`) before construction.
///
/// The strict accept/refuse result matches the reference; error messages quote the offending value
/// with Rust debug formatting, which matches `JSON.stringify` for ordinary identifiers but may
/// differ for control/invisible characters (for example `\u{1}` vs `\u0001`).
pub fn validate_card_cursor(state: &str, stage: Option<&str>) -> Option<String> {
    if !is_card_state(state) {
        return Some(format!("invalid card state {state:?}"));
    }
    if let Some(stage) = stage {
        if !is_stage(stage) {
            return Some(format!("invalid card stage {stage:?}"));
        }
    }
    None
}

/// Intent accepted by `apply_intent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardIntent {
    Command(Command),
    EnterStage { stage: String },
    FinishStage { outcome: String },
    AwaitApproval,
}

/// Result of applying an intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardIntentResult {
    Ok {
        intent: CardIntent,
        from: CardCursor,
        to: CardCursor,
    },
    Err {
        intent: CardIntent,
        reason: String,
    },
}

fn trim_end_js(text: &str) -> &str {
    text.trim_end_matches(is_js_whitespace)
}

/// Parse a comment/CLI line into a command (or `None` when malformed).
pub fn parse(body: &str) -> Option<Command> {
    let normalized = body.replace("\r\n", "\n");
    let break_at = normalized.find('\n');
    let first = match break_at {
        Some(index) => trim_end_js(&normalized[..index]),
        None => trim_end_js(&normalized),
    };
    let rest = match break_at {
        Some(index) => &normalized[index + 1..],
        None => "",
    };
    let space = first.find(' ');
    let word = match space {
        Some(index) => &first[..index],
        None => first,
    };
    let arg = match space {
        Some(index) => js_trim(&first[index + 1..]),
        None => "",
    };
    let command = candidate(word, arg, rest)?;
    if validate(&command).is_none() {
        Some(command)
    } else {
        None
    }
}

fn candidate(word: &str, arg: &str, rest: &str) -> Option<Command> {
    let optional_arg = if arg.is_empty() {
        None
    } else {
        Some(String::from(arg))
    };
    match word {
        "/add" => Some(Command {
            kind: CommandKind::Add,
            arg: optional_arg,
        }),
        "/retry" => Some(Command {
            kind: CommandKind::Retry,
            arg: optional_arg,
        }),
        "/stop" => Some(Command {
            kind: CommandKind::Stop,
            arg: optional_arg,
        }),
        "/review" => Some(Command {
            kind: CommandKind::Review,
            arg: optional_arg,
        }),
        "/deploy-confirm" => Some(Command {
            kind: CommandKind::DeployConfirm,
            arg: optional_arg,
        }),
        "/deploy" => Some(Command {
            kind: CommandKind::Deploy,
            arg: optional_arg,
        }),
        "/discard" => Some(Command {
            kind: CommandKind::Discard,
            arg: optional_arg,
        }),
        "/start" => Some(Command {
            kind: CommandKind::Start,
            arg: optional_arg,
        }),
        "/approve" => Some(Command {
            kind: CommandKind::Approve,
            arg: optional_arg,
        }),
        "/restart" => Some(Command {
            kind: CommandKind::Restart,
            arg: optional_arg,
        }),
        "/improve" => Some(Command {
            kind: CommandKind::Improve,
            arg: optional_arg,
        }),
        "/fix" => {
            let mut parts: Vec<&str> = Vec::new();
            if !arg.is_empty() {
                parts.push(arg);
            }
            let rest_trimmed = js_trim(rest);
            if !rest_trimmed.is_empty() {
                parts.push(rest_trimmed);
            }
            let text = parts.join("\n");
            Some(Command {
                kind: CommandKind::Fix,
                arg: if text.is_empty() { None } else { Some(text) },
            })
        }
        "/revise" => {
            let mut parts: Vec<&str> = Vec::new();
            if !arg.is_empty() {
                parts.push(arg);
            }
            let rest_trimmed = js_trim(rest);
            if !rest_trimmed.is_empty() {
                parts.push(rest_trimmed);
            }
            Some(Command {
                kind: CommandKind::Revise,
                arg: Some(parts.join("\n")),
            })
        }
        _ => None,
    }
}

/// Whether a permission string grants write access.
pub fn has_write_permission(permission: &str) -> bool {
    matches!(permission, "admin" | "maintain" | "write")
}

/// Validate command syntax; `None` when well formed.
pub fn validate(command: &Command) -> Option<String> {
    let kind = command.kind;
    let arg = command.arg.as_deref();
    match kind {
        CommandKind::Discard => {
            if let Some(text) = arg {
                if text.chars().any(|ch| ch == '\r' || ch == '\n') {
                    return Some(String::from("discard reason must be a single line"));
                }
                if text.len() <= MAX_DISCARD_REASON {
                    None
                } else {
                    Some(String::from("discard reason is over 500 bytes"))
                }
            } else {
                None
            }
        }
        CommandKind::Deploy => {
            if arg.is_none() || arg == Some("confirm") {
                None
            } else {
                Some(String::from("deploy takes no argument or confirm"))
            }
        }
        CommandKind::Start => match arg {
            None => None,
            Some(text) if !text.is_empty() && !text.chars().any(is_js_whitespace) => None,
            _ => Some(String::from("start takes at most one workflow name")),
        },
        CommandKind::Improve => match arg {
            None => None,
            Some(text) if text.len() <= MAX_FEEDBACK => None,
            _ => Some(String::from("improve text is over 16 KiB")),
        },
        CommandKind::Fix => match arg {
            None => None,
            Some(text) if text.len() <= MAX_FEEDBACK => None,
            _ => Some(String::from("fix text is over 16 KiB")),
        },
        CommandKind::Add
        | CommandKind::Retry
        | CommandKind::Stop
        | CommandKind::Review
        | CommandKind::DeployConfirm => {
            if arg.is_none() {
                None
            } else {
                Some(format!("{} takes no argument", kind.as_str()))
            }
        }
        CommandKind::Approve => match arg {
            Some(text) if !text.is_empty() && !text.chars().any(is_js_whitespace) => None,
            _ => Some(String::from("approve needs a selection id")),
        },
        CommandKind::Restart => match arg {
            Some("spec") | Some("plan") | Some("build") => None,
            _ => Some(String::from("restart needs spec, plan or build")),
        },
        CommandKind::Revise => match arg {
            None => Some(String::from("revise needs the feedback")),
            Some("") => Some(String::from("revise needs the feedback")),
            Some(text) if text.len() > MAX_FEEDBACK => {
                Some(String::from("revise feedback is over 16 KiB"))
            }
            Some(_) => None,
        },
    }
}

/// Authorize a comment command by operator, bot/self, edit timestamp and permission rules.
pub fn authorize(
    comment: &Comment,
    operators: &[String],
    permission: &str,
    bot_login: &str,
) -> bool {
    let author = comment.author.to_lowercase();
    let bot = bot_login.to_lowercase();
    let is_operator = operators
        .iter()
        .any(|operator| operator.to_lowercase() == author);
    !comment.author_is_bot
        && author != bot
        && comment.updated_at == comment.created_at
        && is_operator
        && has_write_permission(permission)
}

enum NextState {
    Same,
    State(CardState),
}

fn state_rule(kind: CommandKind) -> (&'static [CardState], NextState) {
    match kind {
        CommandKind::Add => (&[CardState::Backlog], NextState::State(CardState::Backlog)),
        CommandKind::Start => (
            &[CardState::Backlog, CardState::Stopped],
            NextState::State(CardState::Running),
        ),
        CommandKind::Approve => (
            &[CardState::AwaitingApproval],
            NextState::State(CardState::Running),
        ),
        CommandKind::Retry => (
            &[CardState::Blocked, CardState::Stopped],
            NextState::State(CardState::Running),
        ),
        CommandKind::Revise => (
            &[
                CardState::AwaitingApproval,
                CardState::Blocked,
                CardState::Ready,
                CardState::Stopped,
            ],
            NextState::State(CardState::Running),
        ),
        CommandKind::Restart => (
            &[
                CardState::Running,
                CardState::AwaitingApproval,
                CardState::Blocked,
                CardState::Ready,
                CardState::Stopped,
                CardState::Deploying,
            ],
            NextState::State(CardState::Running),
        ),
        CommandKind::Stop => (
            &[
                CardState::Backlog,
                CardState::Ready,
                CardState::Running,
                CardState::AwaitingApproval,
                CardState::Blocked,
                CardState::Deploying,
            ],
            NextState::State(CardState::Stopped),
        ),
        CommandKind::Discard => (
            &[
                CardState::Backlog,
                CardState::Running,
                CardState::AwaitingApproval,
                CardState::Blocked,
                CardState::Ready,
                CardState::Stopped,
                CardState::Deploying,
            ],
            NextState::State(CardState::Discarded),
        ),
        CommandKind::Review => (&[CardState::Ready, CardState::Done], NextState::Same),
        CommandKind::Fix => (
            &[CardState::Ready, CardState::Done],
            NextState::State(CardState::Running),
        ),
        CommandKind::Improve => (
            &[CardState::Backlog, CardState::Done],
            NextState::State(CardState::Running),
        ),
        CommandKind::Deploy => (&[CardState::Done], NextState::State(CardState::Deploying)),
        CommandKind::DeployConfirm => (&[CardState::Deploying], NextState::State(CardState::Done)),
    }
}

fn copy_cursor(cursor: &CardCursor) -> CardCursor {
    CardCursor {
        state: cursor.state,
        stage: cursor.stage,
    }
}

/// Single card-state/stage transition function for commands and workflow intents.
pub fn apply_intent(intent: &CardIntent, card: &CardCursor) -> CardIntentResult {
    let from = copy_cursor(card);
    match intent {
        CardIntent::EnterStage { stage } => {
            let Some(parsed_stage) = Stage::parse(stage) else {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: String::from("enter-stage needs a valid stage"),
                };
            };
            if card.state != CardState::Running {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: format!(
                        "enter-stage is not allowed in state {}",
                        card.state.as_str()
                    ),
                };
            }
            CardIntentResult::Ok {
                intent: intent.clone(),
                from,
                to: CardCursor {
                    state: card.state,
                    stage: Some(parsed_stage),
                },
            }
        }
        CardIntent::FinishStage { outcome } => {
            let next_state = match outcome.as_str() {
                "done" => CardState::Done,
                "blocked" => CardState::Blocked,
                _ => {
                    return CardIntentResult::Err {
                        intent: intent.clone(),
                        reason: String::from("finish-stage needs outcome done or blocked"),
                    };
                }
            };
            if card.state != CardState::Running {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: format!(
                        "finish-stage is not allowed in state {}",
                        card.state.as_str()
                    ),
                };
            }
            let Some(stage) = card.stage else {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: String::from("finish-stage requires a stage in state running"),
                };
            };
            CardIntentResult::Ok {
                intent: intent.clone(),
                from,
                to: CardCursor {
                    state: next_state,
                    stage: Some(stage),
                },
            }
        }
        CardIntent::AwaitApproval => {
            if card.state != CardState::Running {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: format!(
                        "await-approval is not allowed in state {}",
                        card.state.as_str()
                    ),
                };
            }
            let Some(stage) = card.stage else {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: String::from("await-approval requires a stage in state running"),
                };
            };
            CardIntentResult::Ok {
                intent: intent.clone(),
                from,
                to: CardCursor {
                    state: CardState::AwaitingApproval,
                    stage: Some(stage),
                },
            }
        }
        CardIntent::Command(command) => {
            if let Some(reason) = validate(command) {
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason,
                };
            }
            let (allowed, next) = state_rule(command.kind);
            if !allowed.contains(&card.state) {
                let allowed_text = allowed
                    .iter()
                    .map(|state| state.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return CardIntentResult::Err {
                    intent: intent.clone(),
                    reason: format!(
                        "{} is not allowed in state {} (allowed: {allowed_text})",
                        command.kind.as_str(),
                        card.state.as_str()
                    ),
                };
            }
            let next_state = match next {
                NextState::Same => card.state,
                NextState::State(state) => state,
            };
            CardIntentResult::Ok {
                intent: intent.clone(),
                from,
                to: CardCursor {
                    state: next_state,
                    stage: if command.kind == CommandKind::Discard {
                        None
                    } else {
                        card.stage
                    },
                },
            }
        }
    }
}
