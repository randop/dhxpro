//! FeOxDB-backed storage.
//!
//! Every mutation goes through [`StateCoordinator`], which owns the single
//! writer and the durable redo journal. [`Repo`] is the typed key-value layer.

mod coordinator;
mod index;
mod repo;
mod wal;

pub use coordinator::{Clock, Fault, StateCoordinator, StoreHealth, MIN_VALID_TIME};
pub use index::StateIndex;
pub use wal::WalStore;
pub use repo::{
    LeaseScan, Repo, StoreLock, StoreOptions, DEFAULT_CHECKPOINT_EVERY, LEASE_SCAN_PAGE,
};
