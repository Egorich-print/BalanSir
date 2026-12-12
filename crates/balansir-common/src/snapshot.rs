// crates/balansir-common/src/snapshot.rs

use crate::plan::PlanMetadata;
use crate::{ActualState, DesiredState};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// A consistent point-in-time snapshot: desired + actual + plan metadata.
///
/// Used for rollback (restore previous snapshot) and crash recovery.
///
/// `desired`/`actual` are shared (`Arc`) so the coordinator can hand the same
/// allocation to the planner, the snapshot and the rollback instead of cloning
/// the whole state on every reconcile (TECH_DEBT M2). `serde` serializes the
/// inner value transparently.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub desired: Arc<DesiredState>,
    pub actual: Arc<ActualState>,
    pub metadata: PlanMetadata,
}

impl Snapshot {
    pub fn new(
        desired: Arc<DesiredState>,
        actual: Arc<ActualState>,
        metadata: PlanMetadata,
    ) -> Self {
        Self {
            desired,
            actual,
            metadata,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::ReconciliationPlan;
    use crate::{Action, DesiredRule};
    use std::sync::Arc;

    #[test]
    fn test_snapshot_roundtrip_postcard() {
        let snapshot = Snapshot {
            desired: Arc::new(DesiredState {
                rules: vec![DesiredRule {
                    id: 1,
                    action: Action::Allow,
                    priority: 10,
                    flow: None,
                }],
                drivers: vec![],
            }),
            actual: Arc::new(ActualState {
                active_rules: vec![crate::ActualRule {
                    id: 1,
                    action: Action::Allow,
                    rule_id: Some(1),
                    flow: None,
                }],
            }),
            metadata: PlanMetadata::new(1),
        };

        let encoded = postcard::to_allocvec(&snapshot).unwrap();
        let decoded: Snapshot = postcard::from_bytes(&encoded).unwrap();

        assert_eq!(decoded.desired.rules.len(), 1);
        assert_eq!(decoded.actual.active_rules.len(), 1);
        assert_eq!(decoded.metadata.generation, 1);
        assert_eq!(decoded.metadata.plan_id, snapshot.metadata.plan_id);
    }

    #[test]
    fn test_plan_roundtrip_json() {
        let plan = ReconciliationPlan::new(
            3,
            vec![crate::plan::ReconciliationOperation::UpdatePolicy(
                DesiredRule {
                    id: 42,
                    action: Action::Block,
                    priority: 100,
                    flow: None,
                },
            )],
        );

        let json = serde_json::to_string(&plan).unwrap();
        let decoded: ReconciliationPlan = serde_json::from_str(&json).unwrap();

        assert_eq!(decoded.generation_before, 3);
        assert_eq!(decoded.generation_after, 4);
        assert_eq!(decoded.operations.len(), 1);
    }
}
