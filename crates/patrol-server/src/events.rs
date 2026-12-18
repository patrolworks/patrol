//! Card-change event hub for the minimal SSE stream (`GET /api/events`).
//!
//! Events carry only `{card_id, version}`. The hub is a bounded broadcast fan-out: publishing is
//! synchronous/non-blocking and never touches the store or waits for SSE clients.

use serde::Serialize;
use tokio::sync::broadcast;

/// Broadcast capacity for live card-change notifications (slow SSE clients are closed, never
/// allowed to block the writer/API or replay old events).
pub const CARD_EVENT_BUFFER: usize = 64;

/// Stable JSON event payload emitted by `GET /api/events`: exactly `{card_id, version}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CardEvent {
    pub card_id: String,
    pub version: i64,
    #[serde(skip)]
    pub spec_vertical: bool,
}

impl CardEvent {
    pub fn new(card_id: impl Into<String>, version: i64) -> Self {
        Self {
            card_id: card_id.into(),
            version,
            spec_vertical: false,
        }
    }

    pub fn with_spec(mut self) -> Self {
        self.spec_vertical = true;
        self
    }
}

/// Fan-out hub of live card-change events with no backlog/replay.
pub struct EventHub {
    tx: broadcast::Sender<CardEvent>,
}

impl EventHub {
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(CARD_EVENT_BUFFER);
        Self { tx }
    }

    /// Broadcast an event to current SSE subscribers; ignored when nobody is listening.
    pub fn publish(&self, event: CardEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CardEvent> {
        self.tx.subscribe()
    }
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}
