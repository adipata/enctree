//! enctree: a TUI inspector for encoded cryptographic structures.
//!
//! The library is split into strict layers (see `plan.md`):
//! `core` (document model), `wrap` (input wrappers), `format` (generic
//! decoders), `registry` (what is available, detection and nesting), `search` and `tui`.

pub mod core;
pub mod format;
pub mod registry;
pub mod search;
pub mod tui;
pub mod wrap;
