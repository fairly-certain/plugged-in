//! Headless `FakeEngine` enabled under `--features fake-engine` for UI shell development
//! (`somewhere-desktop` / `plugged-in-desktop`) and deterministic tests without OS TCC or sockets.

use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::focus::FocusOwner;
use crate::host::{EngineHost, EngineSnapshot};

/// In-memory fake engine mirroring [`crate::Engine`]'s `ArcSwap<EngineSnapshot>` boundary.
pub struct FakeEngine {
    snapshot: Arc<ArcSwap<EngineSnapshot>>,
    host: Arc<dyn EngineHost>,
}

impl FakeEngine {
    pub fn new(host: Arc<dyn EngineHost>) -> Self {
        let initial = EngineSnapshot {
            running: true,
            peer_connected: true,
            ..EngineSnapshot::default()
        };
        host.on_snapshot(initial.clone());
        Self {
            snapshot: Arc::new(ArcSwap::from_pointee(initial)),
            host,
        }
    }

    pub fn snapshot(&self) -> Arc<EngineSnapshot> {
        self.snapshot.load_full()
    }

    pub fn set_focus(&self, focus: FocusOwner) {
        let mut next = (*self.snapshot.load_full()).clone();
        match focus {
            FocusOwner::Remote { .. } => next.edge_crossings += 1,
            FocusOwner::Local => next.return_crossings += 1,
        }
        next.focus = focus;
        self.snapshot.store(Arc::new(next.clone()));
        self.host.on_snapshot(next);
    }

    pub fn record_forwarded(&self, count: u64) {
        let mut next = (*self.snapshot.load_full()).clone();
        next.events_forwarded += count;
        self.snapshot.store(Arc::new(next.clone()));
        self.host.on_snapshot(next);
    }

    pub fn shutdown(&self) {
        let mut next = (*self.snapshot.load_full()).clone();
        next.running = false;
        next.peer_connected = false;
        next.focus = FocusOwner::Local;
        self.snapshot.store(Arc::new(next.clone()));
        self.host.on_snapshot(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::SilentHost;

    #[test]
    fn fake_engine_publishes_lock_free_snapshots() {
        let engine = FakeEngine::new(Arc::new(SilentHost));
        assert!(engine.snapshot().running);
        engine.set_focus(FocusOwner::Remote {
            edge_normalized: 0.5,
        });
        assert_eq!(engine.snapshot().edge_crossings, 1);
        engine.record_forwarded(42);
        assert_eq!(engine.snapshot().events_forwarded, 42);
        engine.shutdown();
        assert!(!engine.snapshot().running);
    }
}
