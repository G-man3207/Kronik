//! Kronik as a cluster (M16): the Raft core, the replicated log, the members
//! and their transport. In phase A the membership is kept in shard 0's log
//! (ADR 0169).

pub mod group;
pub mod member;
pub mod raft;
pub mod scope;
#[cfg(feature = "server")]
pub mod transport;
pub mod wire;
