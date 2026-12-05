//! Generic formats: the structure of the bytes, without interpretation.

#[cfg(feature = "ber")]
pub mod ber;
#[cfg(feature = "pem")]
pub mod pem;
pub mod raw;

use std::collections::HashMap;

use crate::core::{Confidence, Document, FormatId, NodeId, WrapperId};

/// Limits that keep decoding bounded on hostile input.
#[derive(Debug, Clone)]
pub struct DecodeOpts {
    /// Containers nested deeper than this are left undecoded.
    pub max_depth: usize,
    /// Decoding stops once this many nodes exist.
    pub max_nodes: usize,
    /// Documents nested in documents deeper than this are not decoded.
    pub max_layers: usize,
}

impl Default for DecodeOpts {
    fn default() -> Self {
        DecodeOpts {
            max_depth: 128,
            max_nodes: 2_000_000,
            max_layers: 8,
        }
    }
}

/// A node whose content may hold a nested document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbedSite {
    pub node: NodeId,
    /// `Some`: the format knows that the content is text in this encoding
    /// (the body of a PEM block), and the nested document is always
    /// attached. `None`: the content may hold another encoding directly,
    /// and one is attached as a suggestion only if it parses cleanly.
    pub wrapper: Option<WrapperId>,
}

/// New content for host nodes whose nested document was re-encoded.
pub type ContentOverrides = HashMap<NodeId, Vec<u8>>;

pub trait Format: Sync {
    fn id(&self) -> FormatId;
    fn name(&self) -> &'static str;
    /// Whether the format is offered in the "decode as" dialogs.
    fn selectable(&self) -> bool {
        true
    }
    fn detect(&self, bytes: &[u8]) -> Confidence;
    /// Never fails outright: malformed input gives a partial tree with
    /// diagnostics. Nested documents are attached by the registry.
    fn decode(&self, bytes: &[u8], opts: &DecodeOpts) -> Document;
    /// Writes the document. Unmodified nodes are emitted from their
    /// original bytes; nodes listed in `overrides` take that content
    /// instead of their own. With `fresh`, every header is written anew
    /// from its decoded fields, as it would be after an edit.
    fn encode(&self, doc: &Document, overrides: &ContentOverrides, fresh: bool, out: &mut Vec<u8>);
    /// Nodes whose content may hold a nested document.
    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite>;
    /// Type shown in the tree, e.g. `SEQUENCE` or `[0]`.
    fn type_name(&self, doc: &Document, id: NodeId) -> String;
    /// Header fields for the detail pane, as name and value.
    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)>;
}

/// Encoder for formats whose nodes lie side by side in the buffer with
/// uninterpreted bytes between them: everything is copied, except content
/// that has an override.
pub(crate) fn encode_flat(doc: &Document, overrides: &ContentOverrides, out: &mut Vec<u8>) {
    let buffer = &doc.buffer;
    let mut pos = 0;
    for &id in &doc.roots {
        let span = doc.node(id).span;
        let Some(content) = overrides.get(&id) else {
            continue;
        };
        out.extend_from_slice(&buffer[pos..span.content().start]);
        out.extend_from_slice(content);
        pos = span.content().end;
    }
    out.extend_from_slice(&buffer[pos..]);
}
