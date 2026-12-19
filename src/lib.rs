//! enctree: a TUI inspector and editor for encoded cryptographic structures.
//!
//! The library is split into strict layers (see `plan.md`):
//! `core` (document model), `wrap` (input wrappers), `format` (generic
//! decoders), `registry` (what is available, detection and nesting), `edit` (edit
//! operations and undo), `oid` (names of object identifiers), `search` and
//! `tui`.

pub mod core;
#[cfg(feature = "verify")]
pub mod crypto;
pub mod dump;
pub mod edit;
pub mod format;
pub mod interpret;
pub mod oid;
pub mod registry;
pub mod search;
#[cfg(feature = "sign")]
pub mod sign;
pub mod tui;
#[cfg(feature = "verify")]
pub mod verify;
pub mod wrap;
