//! Document model shared by every format: nodes in an arena, spans into the
//! original bytes, values and diagnostics.

mod arena;
mod diagnostic;
mod document;
pub mod render;

pub use arena::{Arena, NodeId};
pub use diagnostic::{Diagnostic, Severity};
pub use document::{
    BerHeader, Confidence, Document, Embedded, FormatId, Header, HexLayout, Label, LengthForm,
    Newline, Node, NodePath, Origin, Source, Span, Step, TagClass, TextStyle, Value, WrapperId,
};
