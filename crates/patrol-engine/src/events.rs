//! Post-commit event sink port for the functional core.
//!
//! The sink is only a notification boundary: the shell calls it after the durable transaction
//! commits and never from inside a `WriteTxn`. The event carries the minimal public card change
//! DTO; transport/SSE fan-out remains a server adapter.

/// Minimal committed card-change notification consumed by shell adapters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineCardEvent {
    pub card_id: String,
    pub version: i64,
}

impl EngineCardEvent {
    pub fn new(card_id: impl Into<String>, version: i64) -> Self {
        Self {
            card_id: card_id.into(),
            version,
        }
    }
}

/// Post-commit notification port (`Send + Sync`, non-blocking contract for adapters).
pub trait EventSink: Send + Sync {
    fn emit(&self, event: EngineCardEvent);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingSink {
        seen: Mutex<Vec<EngineCardEvent>>,
    }

    impl EventSink for RecordingSink {
        fn emit(&self, event: EngineCardEvent) {
            self.seen.lock().unwrap().push(event);
        }
    }

    #[test]
    fn event_sink_receives_minimal_card_change_dto() {
        let sink = RecordingSink {
            seen: Mutex::new(Vec::new()),
        };
        sink.emit(EngineCardEvent::new("card-1", 3));
        assert_eq!(
            sink.seen.lock().unwrap().as_slice(),
            &[EngineCardEvent::new("card-1", 3)]
        );
    }
}
