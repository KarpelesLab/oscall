//! `mem` without a system: the same as on WASI, where nothing can be mapped
//! either.

#[path = "../wasi/mem.rs"]
mod imp;

pub(crate) use imp::*;
