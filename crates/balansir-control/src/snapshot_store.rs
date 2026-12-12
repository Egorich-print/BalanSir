// crates/balansir-control/src/snapshot_store.rs

use crate::error::ControlResult;
use crate::traits::SnapshotStore;
use async_trait::async_trait;
use balansir_common::Snapshot;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock as AsyncRwLock;

/// In-memory snapshot store for tests and single-node deployments.
#[derive(Debug, Default)]
pub struct MemorySnapshotStore {
    snapshots: Arc<AsyncRwLock<HashMap<u64, Snapshot>>>,
}

/// Keep only the most recent generations. Rollback only needs the previous
/// snapshot; without pruning, one snapshot per reconcile accumulates for the
/// whole process lifetime (≈2.8k/day with a 30 s cadence) and exhausts a 1 GB
/// device.
const MAX_SNAPSHOTS: usize = 64;

impl MemorySnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SnapshotStore for MemorySnapshotStore {
    async fn load(&self, generation: u64) -> ControlResult<Option<Snapshot>> {
        let snapshots = self.snapshots.read().await;
        Ok(snapshots.get(&generation).cloned())
    }

    async fn save(&self, snapshot: &Snapshot) -> ControlResult<()> {
        let mut snapshots = self.snapshots.write().await;
        snapshots.insert(snapshot.metadata.generation, snapshot.clone());
        if snapshots.len() > MAX_SNAPSHOTS {
            let mut generations: Vec<u64> = snapshots.keys().copied().collect();
            generations.sort_unstable();
            let drop_count = generations.len() - MAX_SNAPSHOTS;
            for generation in &generations[..drop_count] {
                snapshots.remove(generation);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(generation: u64) -> Snapshot {
        Snapshot::new(
            std::sync::Arc::new(balansir_common::DesiredState {
                rules: Vec::new(),
                drivers: Vec::new(),
            }),
            std::sync::Arc::new(balansir_common::ActualState {
                active_rules: Vec::new(),
            }),
            balansir_common::plan::PlanMetadata::new(generation),
        )
    }

    /// C4: saving many generations keeps only the newest `MAX_SNAPSHOTS`.
    #[tokio::test]
    async fn prunes_old_generations() {
        let store = MemorySnapshotStore::new();
        for g in 1..=(MAX_SNAPSHOTS as u64 + 20) {
            store.save(&snapshot(g)).await.unwrap();
        }
        let last = MAX_SNAPSHOTS as u64 + 20;
        assert!(store.load(last).await.unwrap().is_some(), "newest kept");
        assert!(store.load(1).await.unwrap().is_none(), "oldest evicted");
        // Exactly the newest `MAX_SNAPSHOTS` generations survive.
        assert!(store
            .load(last - MAX_SNAPSHOTS as u64 + 1)
            .await
            .unwrap()
            .is_some());
        assert!(store
            .load(last - MAX_SNAPSHOTS as u64)
            .await
            .unwrap()
            .is_none());
    }
}
