//! Name resolution on WASI preview 1, which has none: the same as without
//! a system.

#[path = "../unsupported/resolve.rs"]
mod none;

pub(crate) use none::*;
