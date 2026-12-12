pub mod diff;
pub mod dns_log;
pub mod error;
pub mod gateway;
pub mod ipc;
pub mod metrics;
pub mod network;
pub mod paths;
pub mod plan;
pub mod qos;
pub mod snapshot;
pub mod state;
pub mod subsystems;
pub mod time;
pub mod types;
pub mod version;

/// Unified path-health model lives in `balansir-health`; re-exported here so
/// the existing `balansir_common::path_health::*` imports keep working.
pub use balansir_health as path_health;
pub use diff::StateDiff;
pub use error::{DriverError, Error, Result};
pub use metrics::Metrics;
pub use plan::{PlanMetadata, ReconciliationOperation, ReconciliationPlan};
pub use snapshot::Snapshot;
pub use types::*;
