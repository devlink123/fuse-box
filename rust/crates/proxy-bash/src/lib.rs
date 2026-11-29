//! Drop-in `bash`/tool shim for Fuse-Box guests: pushes commands down to the host over the
//! `fusebox-fused` control socket (wire-compatible with the Go `proxy-bash`).

pub mod runner;
pub mod shell;
pub mod sysvirt;
pub mod term;
pub mod venue;

pub use runner::{Env, Runner};
