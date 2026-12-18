//! Deterministic test hooks for engine checkpoints and effect-gate/withness pauses.
//!
//! Production (`NoopHooks`) never pauses, aborts or reads environment variables; only tests in
//! the same process or a SIGKILL test child inject custom hooks.

use std::path::Path;

/// Result of a hook point: `Continue` proceeds normally; `Abort` stops the worker right here
/// (used by deterministic crash/recovery tests to drop and reopen the store).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookAction {
    Continue,
    Abort,
}

/// Named checkpoint boundaries in engine command/worker/recovery transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineCheckpoint {
    AfterStartCommit,
    AfterRetryCommit,
    AfterStopCommit,
    AfterApproveCommit,
    AfterClaimCommit,
    AfterCreatingToProvisioning,
    AfterProvisioningToRunning,
    BeforeEffectGate,
    AfterEffectGate,
    BeforeClaimWrite,
    AfterRunningToCollecting,
    AfterTerminalCommit,
    BeforeRecovery,
    AfterRecoveryStep,
}

/// Test-only deterministic hooks. All default methods continue immediately.
pub trait EngineHooks: Send + Sync {
    fn checkpoint(&self, _point: EngineCheckpoint) -> HookAction {
        HookAction::Continue
    }

    fn witness_mid_write(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        HookAction::Continue
    }

    fn witness_before_link(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        HookAction::Continue
    }

    fn witness_after_link(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        HookAction::Continue
    }

    fn witness_after_dir_sync(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        HookAction::Continue
    }
}

/// Production no-op hooks.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopHooks;

impl EngineHooks for NoopHooks {}
