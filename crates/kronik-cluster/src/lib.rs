//! Kronik as a cluster (M16): the Raft core, the replicated log and the
//! membership that the metadata group keeps.

pub mod group;
pub mod raft;
pub mod wire;
