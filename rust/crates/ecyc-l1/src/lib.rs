//! # ecyc-l1 — the minimal post-quantum settlement layer
//!
//! The L1-equivalent: ECyc-SIS quorum blocks, Bitcoin SPV anchoring,
//! peg-in/peg-out, L2 settlement registry, curve-continuation
//! attestations. Seven transaction types and NOTHING else — complex
//! operations belong to layer 2.

pub mod chain;
pub mod challenge;
pub mod merkle;
pub mod musig;
pub mod node;
pub mod p2p;
pub mod rpc;
pub mod sha256d;
pub mod spv;
pub mod state;
pub mod tx;

pub use chain::{Genesis, Block, BlockCore};
pub use state::ChainState;
pub use tx::{SigJson, Tx, Verifier};
