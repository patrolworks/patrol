//! Opaque authenticated SSE cursors: token validation, scope binding, sentinel head=0 and
//! snapshot-head helpers shared by `GET /api/events`, `GET /api/events/head` and board/card
//! snapshot responses.

use patrol_store::{CardEventRecord, Reader, StoreError, WriteTxn};

use crate::blind_key::BlindKey;

/// Max repo length accepted by explicit SSE scope validation.
pub const MAX_REPO_BYTES: usize = 256;
/// Sentinel cursor id (16 zero bytes) representing head=0; valid while no prune exists.
pub const SENTINEL_CURSOR_ID: [u8; 16] = [0u8; 16];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventScope {
    Global,
    Repo(String),
}

impl EventScope {
    pub fn parse(repo: Option<&str>) -> Result<Self, CursorError> {
        match repo {
            None => Ok(EventScope::Global),
            Some(value) => {
                if value.is_empty()
                    || value.len() > MAX_REPO_BYTES
                    || value.chars().any(|ch| ch.is_control())
                {
                    return Err(CursorError::ScopeInvalid);
                }
                Ok(EventScope::Repo(value.to_string()))
            }
        }
    }

    pub fn repo(&self) -> Option<&str> {
        match self {
            EventScope::Global => None,
            EventScope::Repo(repo) => Some(repo),
        }
    }

    pub fn material(&self) -> String {
        match self {
            EventScope::Global => "global".to_string(),
            EventScope::Repo(repo) => format!("repo:{repo}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorError {
    Malformed,
    Invalid,
    Ahead,
    ScopeConflict,
    ScopeInvalid,
    Expired,
    Unavailable,
}

impl CursorError {
    pub fn status_code(self) -> u16 {
        match self {
            CursorError::Expired => 410,
            CursorError::Malformed
            | CursorError::Invalid
            | CursorError::Ahead
            | CursorError::ScopeConflict
            | CursorError::ScopeInvalid => 400,
            CursorError::Unavailable => 503,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            CursorError::Expired => "cursor_expired",
            CursorError::Malformed
            | CursorError::Invalid
            | CursorError::Ahead
            | CursorError::ScopeConflict
            | CursorError::ScopeInvalid => "invalid_cursor",
            CursorError::Unavailable => "unavailable",
        }
    }
}

/// Store reads needed for cursor validation/snapshot-head; implemented for both `Reader` and
/// `WriteTxn` so snapshot endpoints can sign a head cursor in the same read/write snapshot.
pub trait EventRead {
    fn event_head(&self, repo: Option<&str>) -> Result<Option<CardEventRecord>, StoreError>;
    fn event_by_cursor_id(
        &self,
        cursor_id: &[u8; 16],
    ) -> Result<Option<CardEventRecord>, StoreError>;
    fn stream_epoch(&self) -> Result<[u8; 16], StoreError>;
}

impl EventRead for Reader<'_> {
    fn event_head(&self, repo: Option<&str>) -> Result<Option<CardEventRecord>, StoreError> {
        Reader::event_head(self, repo)
    }
    fn event_by_cursor_id(
        &self,
        cursor_id: &[u8; 16],
    ) -> Result<Option<CardEventRecord>, StoreError> {
        Reader::event_by_cursor_id(self, cursor_id)
    }
    fn stream_epoch(&self) -> Result<[u8; 16], StoreError> {
        Reader::stream_epoch(self)
    }
}

impl EventRead for WriteTxn<'_> {
    fn event_head(&self, repo: Option<&str>) -> Result<Option<CardEventRecord>, StoreError> {
        WriteTxn::event_head(self, repo)
    }
    fn event_by_cursor_id(
        &self,
        cursor_id: &[u8; 16],
    ) -> Result<Option<CardEventRecord>, StoreError> {
        // WriteTxn exposes read helpers; event lookup uses an equivalent direct query.
        // (Only cursor validation for SSE uses Reader; snapshot signing only needs event_head.)
        let _ = cursor_id;
        Err(StoreError::Validation(
            "cursor lookup is reader-only".to_string(),
        ))
    }
    fn stream_epoch(&self) -> Result<[u8; 16], StoreError> {
        WriteTxn::stream_epoch(self)
    }
}

/// Opaque token for the current head of `scope` (sentinel head=0 when no events exist in scope).
pub fn head_token<R: EventRead>(
    read: &R,
    key: &BlindKey,
    scope: &EventScope,
) -> Result<String, CursorError> {
    let epoch = read.stream_epoch().map_err(|_| CursorError::Unavailable)?;
    let cursor_id = match read
        .event_head(scope.repo())
        .map_err(|_| CursorError::Unavailable)?
    {
        Some(record) => record.cursor_id,
        None => SENTINEL_CURSOR_ID,
    };
    key.sse_cursor_token(&epoch, &scope.material(), &cursor_id)
        .map_err(|_| CursorError::Unavailable)
}

#[derive(Debug)]
pub struct ValidatedCursor {
    pub seq: i64,
    pub cursor_id: [u8; 16],
}

/// Validate token shape/MAC/epoch/scope/existence and return the internal sequence position.
/// 410 is reserved for epoch mismatch (real expiration); malformed/nonexistent/ahead/scope
/// conflicts are 400.
pub fn validate_cursor<R: EventRead>(
    read: &R,
    key: &BlindKey,
    scope: &EventScope,
    token: &str,
) -> Result<ValidatedCursor, CursorError> {
    let parts = key
        .verify_sse_cursor_token(&scope.material(), token)
        .map_err(|_| CursorError::Malformed)?;
    let epoch = read.stream_epoch().map_err(|_| CursorError::Unavailable)?;
    if parts.epoch != epoch {
        return Err(CursorError::Expired);
    }
    if parts.cursor_id == SENTINEL_CURSOR_ID {
        return Ok(ValidatedCursor {
            seq: 0,
            cursor_id: parts.cursor_id,
        });
    }
    let Some(record) = read
        .event_by_cursor_id(&parts.cursor_id)
        .map_err(|_| CursorError::Unavailable)?
    else {
        return Err(CursorError::Invalid);
    };
    if let Some(repo) = scope.repo() {
        if record.repo != repo {
            return Err(CursorError::ScopeConflict);
        }
    }
    let head_seq = read
        .event_head(scope.repo())
        .map_err(|_| CursorError::Unavailable)?
        .map(|record| record.seq)
        .unwrap_or(0);
    if record.seq > head_seq {
        return Err(CursorError::Ahead);
    }
    Ok(ValidatedCursor {
        seq: record.seq,
        cursor_id: parts.cursor_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use patrol_store::{CardEventKind, CardEventRecord, CardEventVisibility};

    struct FakeRead {
        epoch: [u8; 16],
        head: Option<CardEventRecord>,
        lookup: Option<CardEventRecord>,
    }

    impl EventRead for FakeRead {
        fn event_head(&self, _repo: Option<&str>) -> Result<Option<CardEventRecord>, StoreError> {
            Ok(self.head.clone())
        }

        fn event_by_cursor_id(
            &self,
            cursor_id: &[u8; 16],
        ) -> Result<Option<CardEventRecord>, StoreError> {
            Ok(self
                .lookup
                .clone()
                .filter(|record| record.cursor_id == *cursor_id))
        }

        fn stream_epoch(&self) -> Result<[u8; 16], StoreError> {
            Ok(self.epoch)
        }
    }

    fn record(seq: i64, cursor_id: [u8; 16], repo: &str) -> CardEventRecord {
        CardEventRecord {
            seq,
            card_id: "card-1".to_string(),
            version: 1,
            cursor_id,
            visibility: CardEventVisibility::Public,
            kind: CardEventKind::StateTransition,
            repo: repo.to_string(),
            created_at: 1,
        }
    }

    #[test]
    fn validate_cursor_distinguishes_410_expired_from_400_invalid_ahead_scope() {
        let key = BlindKey::for_test_bytes([7u8; 32]);
        let epoch = [0x11u8; 16];
        let cursor_id = [0x22u8; 16];
        let scope = EventScope::Global;
        let token = key
            .sse_cursor_token(&epoch, &scope.material(), &cursor_id)
            .unwrap();
        let read = FakeRead {
            epoch,
            head: Some(record(5, [0x33u8; 16], "repo")),
            lookup: Some(record(5, cursor_id, "repo")),
        };
        let valid = validate_cursor(&read, &key, &scope, &token).unwrap();
        assert_eq!(valid.seq, 5);
        // Exact head cursor replays nothing (no off-by-one).
        assert_eq!(valid.seq, read.head.as_ref().unwrap().seq);

        // Old epoch with a perfectly valid MAC is 410, never 400 or off-by-one.
        let old_epoch = [0x44u8; 16];
        let old_token = key
            .sse_cursor_token(&old_epoch, &scope.material(), &cursor_id)
            .unwrap();
        assert_eq!(
            validate_cursor(&read, &key, &scope, &old_token).unwrap_err(),
            CursorError::Expired
        );
        assert_eq!(CursorError::Expired.status_code(), 410);

        // Valid MAC for a cursor id that does not exist is 400 invalid.
        let unknown = [0x55u8; 16];
        let unknown_token = key
            .sse_cursor_token(&epoch, &scope.material(), &unknown)
            .unwrap();
        assert_eq!(
            validate_cursor(&read, &key, &scope, &unknown_token).unwrap_err(),
            CursorError::Invalid
        );
        // Tampered/malformed token is 400.
        assert_eq!(
            validate_cursor(&read, &key, &scope, "v1.bad").unwrap_err(),
            CursorError::Malformed
        );
        // Sentinel head=0 is authenticated and accepted even with no events.
        let sentinel_token = key
            .sse_cursor_token(&epoch, &scope.material(), &SENTINEL_CURSOR_ID)
            .unwrap();
        let empty = FakeRead {
            epoch,
            head: None,
            lookup: None,
        };
        assert_eq!(
            validate_cursor(&empty, &key, &scope, &sentinel_token)
                .unwrap()
                .seq,
            0
        );

        // Record ahead of head is 400 ahead (never waits/stalls).
        let mut ahead = FakeRead {
            epoch,
            head: Some(record(5, [0x33u8; 16], "repo")),
            lookup: Some(record(6, cursor_id, "repo")),
        };
        assert_eq!(
            validate_cursor(&ahead, &key, &scope, &token).unwrap_err(),
            CursorError::Ahead
        );
        // Repo scope conflict (record exists but belongs to another repo) is 400.
        ahead.head = Some(record(5, [0x33u8; 16], "repo-a"));
        ahead.lookup = Some(record(5, cursor_id, "repo-a"));
        let repo_scope = EventScope::Repo("repo-b".to_string());
        let repo_token = key
            .sse_cursor_token(&epoch, &repo_scope.material(), &cursor_id)
            .unwrap();
        assert_eq!(
            validate_cursor(&ahead, &key, &repo_scope, &repo_token).unwrap_err(),
            CursorError::ScopeConflict
        );
        // Wrong scope material is rejected by MAC before any lookup.
        assert_eq!(
            validate_cursor(&ahead, &key, &scope, &repo_token).unwrap_err(),
            CursorError::Malformed
        );
    }

    #[test]
    fn event_scope_validation_rejects_empty_long_and_control_repo() {
        assert_eq!(EventScope::parse(None).unwrap(), EventScope::Global);
        assert_eq!(
            EventScope::parse(Some("repo-a")).unwrap().material(),
            "repo:repo-a"
        );
        for bad in ["", "bad\nrepo", "bad\0repo"] {
            assert_eq!(
                EventScope::parse(Some(bad)).unwrap_err(),
                CursorError::ScopeInvalid
            );
        }
        let long = "x".repeat(MAX_REPO_BYTES + 1);
        assert_eq!(
            EventScope::parse(Some(&long)).unwrap_err(),
            CursorError::ScopeInvalid
        );
    }
}
