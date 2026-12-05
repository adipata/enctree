//! Generic formats: the structure of the bytes, without interpretation.

pub mod ber;

use crate::core::{Confidence, Document, FormatId, Node};

/// Limits that keep decoding bounded on hostile input.
#[derive(Debug, Clone)]
pub struct DecodeOpts {
    /// Containers nested deeper than this are left undecoded.
    pub max_depth: usize,
    /// Decoding stops once this many nodes exist.
    pub max_nodes: usize,
}

impl Default for DecodeOpts {
    fn default() -> Self {
        DecodeOpts {
            max_depth: 128,
            max_nodes: 2_000_000,
        }
    }
}

pub trait Format: Sync {
    fn id(&self) -> FormatId;
    fn name(&self) -> &'static str;
    fn detect(&self, bytes: &[u8]) -> Confidence;
    /// Never fails outright: malformed input gives a partial tree with
    /// diagnostics.
    fn decode(&self, bytes: &[u8], opts: &DecodeOpts) -> Document;
    /// Type shown in the tree, e.g. `SEQUENCE` or `[0]`.
    fn type_name(&self, node: &Node) -> String;
    /// Header fields for the detail pane, as name and value.
    fn header_details(&self, node: &Node) -> Vec<(&'static str, String)>;
}
