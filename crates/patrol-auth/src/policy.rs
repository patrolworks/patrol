//! Pure authorization policy: private `Principal`, `Action` enum, `AdminProof` and `authorize`.

use std::fmt;

use patrol_store::UserRole;

use crate::error::AuthError;
use crate::headers::ValidatedHost;
use crate::secret::SecretString;

/// Actor kind accepted by the authentication core (`service`/`harness` are not authorized).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorKind {
    Human,
    System,
}

/// Credential audience/kind of an authenticated principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    WebSession,
    CliToken,
    AdminCli,
    System,
}

/// Closed action set for R1 authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Read,
    Command,
    Approve,
    AdminUsers,
    AdminSessions,
    AdminTokens,
    AdminConfig,
    Bootstrap,
    RecoverAdmin,
    Logout,
    ChangeOwnPassword,
    ListOwnTokens,
    RevokeOwnToken,
    RevokeAllOwnTokens,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Command => "command",
            Action::Approve => "approve",
            Action::AdminUsers => "admin_users",
            Action::AdminSessions => "admin_sessions",
            Action::AdminTokens => "admin_tokens",
            Action::AdminConfig => "admin_config",
            Action::Bootstrap => "bootstrap",
            Action::RecoverAdmin => "recover_admin",
            Action::Logout => "logout",
            Action::ChangeOwnPassword => "change_own_password",
            Action::ListOwnTokens => "list_own_tokens",
            Action::RevokeOwnToken => "revoke_own_token",
            Action::RevokeAllOwnTokens => "revoke_all_own_tokens",
        }
    }

    /// Web mutations require CSRF; pure reads (Read/ListOwnTokens) do not.
    pub const fn requires_web_csrf(self) -> bool {
        match self {
            Action::Read | Action::ListOwnTokens => false,
            Action::Command
            | Action::Approve
            | Action::AdminUsers
            | Action::AdminSessions
            | Action::AdminTokens
            | Action::AdminConfig
            | Action::Bootstrap
            | Action::RecoverAdmin
            | Action::Logout
            | Action::ChangeOwnPassword
            | Action::RevokeOwnToken
            | Action::RevokeAllOwnTokens => true,
        }
    }
}

/// Proof of verified admin CLI audience. Fields are private and there is no public constructor;
/// only the admin key + admin PAT verifier inside `patrol-auth` can create it.
pub struct AdminProof {
    key_fingerprint: [u8; 32],
}

impl AdminProof {
    pub(crate) fn issue(key_fingerprint: [u8; 32]) -> Self {
        Self { key_fingerprint }
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.key_fingerprint
    }
}

impl fmt::Debug for AdminProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminProof(<redacted>)")
    }
}

/// Authenticated principal with private fields. Constructed only by the auth service/verifier.
pub struct Principal {
    actor_id: String,
    username: Option<String>,
    actor_kind: ActorKind,
    role: Option<UserRole>,
    credential_kind: CredentialKind,
    credential_id: Option<String>,
    raw_session_token: Option<SecretString>,
    admin_proof: Option<AdminProof>,
}

impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Principal")
            .field("actor_id", &self.actor_id)
            .field("username", &self.username)
            .field("actor_kind", &self.actor_kind)
            .field("role", &self.role)
            .field("credential_kind", &self.credential_kind)
            .field("credential_id", &self.credential_id)
            .field("raw_session_token", &self.raw_session_token)
            .field("admin_proof", &self.admin_proof)
            .finish()
    }
}

impl Principal {
    /// Construct the internal system principal for trusted in-process bootstrap/recovery/reconcile
    /// callers.
    ///
    /// # Security
    /// Never derive this from an HTTP request, header, body, cookie, PAT, CSRF value or any other
    /// untrusted input; request authentication paths never return a system principal. System
    /// principals can only authorize `Bootstrap` and `RecoverAdmin`.
    pub fn system() -> Self {
        Self {
            actor_id: "system".to_string(),
            username: None,
            actor_kind: ActorKind::System,
            role: None,
            credential_kind: CredentialKind::System,
            credential_id: None,
            raw_session_token: None,
            admin_proof: None,
        }
    }

    pub(crate) fn human(
        actor_id: String,
        username: String,
        role: UserRole,
        credential_kind: CredentialKind,
        credential_id: String,
        raw_session_token: Option<SecretString>,
        admin_proof: Option<AdminProof>,
    ) -> Self {
        Self {
            actor_id,
            username: Some(username),
            actor_kind: ActorKind::Human,
            role: Some(role),
            credential_kind,
            credential_id: Some(credential_id),
            raw_session_token,
            admin_proof,
        }
    }

    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn actor_kind(&self) -> ActorKind {
        self.actor_kind
    }

    pub fn role(&self) -> Option<UserRole> {
        self.role
    }

    pub fn credential_kind(&self) -> CredentialKind {
        self.credential_kind
    }

    pub fn credential_id(&self) -> Option<&str> {
        self.credential_id.as_deref()
    }

    pub fn has_admin_proof(&self) -> bool {
        self.admin_proof.is_some()
    }

    /// CSRF token bound to this web session's raw token and a validated canonical host. None
    /// for non-web principals.
    pub fn csrf_token_for_host(&self, host: &ValidatedHost) -> Option<String> {
        self.raw_session_token
            .as_ref()
            .map(|secret| crate::headers::csrf_token(host, secret.expose()))
    }

    pub(crate) fn raw_session_token(&self) -> Option<&str> {
        self.raw_session_token.as_ref().map(SecretString::expose)
    }

    pub(crate) fn admin_proof(&self) -> Option<&AdminProof> {
        self.admin_proof.as_ref()
    }
}

/// Pure authorization matrix. `repo` is audit context only and never grants/denies ACL.
/// Returns `AuthError::Forbidden` (HTTP 403 in R1.6) on denial.
pub fn authorize(principal: &Principal, action: Action, repo: &str) -> Result<(), AuthError> {
    authorize_parts(
        principal.actor_kind,
        principal.role,
        principal.credential_kind,
        principal.admin_proof.is_some(),
        action,
        repo,
    )
}

pub(crate) fn authorize_parts(
    actor_kind: ActorKind,
    role: Option<UserRole>,
    credential_kind: CredentialKind,
    has_admin_proof: bool,
    action: Action,
    repo: &str,
) -> Result<(), AuthError> {
    let _ = repo;
    match actor_kind {
        ActorKind::System => match action {
            Action::Bootstrap | Action::RecoverAdmin => Ok(()),
            Action::Read
            | Action::Command
            | Action::Approve
            | Action::AdminUsers
            | Action::AdminSessions
            | Action::AdminTokens
            | Action::AdminConfig
            | Action::Logout
            | Action::ChangeOwnPassword
            | Action::ListOwnTokens
            | Action::RevokeOwnToken
            | Action::RevokeAllOwnTokens => Err(AuthError::Forbidden),
        },
        ActorKind::Human => {
            let role = role.ok_or(AuthError::Forbidden)?;
            match action {
                Action::Logout
                | Action::ChangeOwnPassword
                | Action::ListOwnTokens
                | Action::RevokeOwnToken
                | Action::RevokeAllOwnTokens => match credential_kind {
                    CredentialKind::WebSession
                    | CredentialKind::CliToken
                    | CredentialKind::AdminCli => Ok(()),
                    CredentialKind::System => Err(AuthError::Forbidden),
                },
                Action::Read => match role {
                    UserRole::Viewer | UserRole::Operator | UserRole::Admin => Ok(()),
                },
                Action::Command | Action::Approve => match role {
                    UserRole::Viewer => Err(AuthError::Forbidden),
                    UserRole::Operator | UserRole::Admin => match credential_kind {
                        CredentialKind::WebSession
                        | CredentialKind::CliToken
                        | CredentialKind::AdminCli => Ok(()),
                        CredentialKind::System => Err(AuthError::Forbidden),
                    },
                },
                Action::AdminUsers
                | Action::AdminSessions
                | Action::AdminTokens
                | Action::AdminConfig => match credential_kind {
                    CredentialKind::AdminCli => match role {
                        UserRole::Admin => {
                            if has_admin_proof {
                                Ok(())
                            } else {
                                Err(AuthError::Forbidden)
                            }
                        }
                        UserRole::Viewer | UserRole::Operator => Err(AuthError::Forbidden),
                    },
                    CredentialKind::WebSession
                    | CredentialKind::CliToken
                    | CredentialKind::System => Err(AuthError::Forbidden),
                },
                Action::Bootstrap | Action::RecoverAdmin => Err(AuthError::Forbidden),
            }
        }
    }
}
