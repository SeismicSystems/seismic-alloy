//! Seismic preludes for different audiences.
//!
//! - `client` — User-facing SDK prelude (`use seismic_prelude::client::*`)
//! - `foundry` — Internal prelude for seismic-foundry
//! - `reth` — Internal prelude for seismic-reth
pub mod client;
pub mod foundry;
pub mod reth;

#[cfg(test)]
mod tests;
