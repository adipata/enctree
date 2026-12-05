use std::ops::Range;
use std::path::PathBuf;

use num_bigint::BigInt;

use super::{Arena, Diagnostic, NodeId, Severity};

/// Identifies a registered format, e.g. `ber`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormatId(pub &'static str);

/// Identifies a registered input wrapper, e.g. `hex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WrapperId(pub &'static str);

/// How sure a detector is that some bytes are in its format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    None,
    Low,
    Medium,
    High,
}

/// Where a document came from, with the file bytes exactly as read.
#[derive(Debug, Clone, Default)]
pub struct Source {
    pub path: Option<PathBuf>,
    pub bytes: Vec<u8>,
}

impl Source {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Source { path: None, bytes }
    }

    /// Short name for tabs: the file name, or `untitled`.
    pub fn name(&self) -> String {
        self.path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "untitled".to_string())
    }
}

/// Position of a node in the document buffer.
///
/// `trailer_len` covers bytes that close the node after its content, such as
/// the BER end-of-contents octets of an indefinite-length encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub offset: usize,
    pub header_len: usize,
    pub content_len: usize,
    pub trailer_len: usize,
}

impl Span {
    pub fn header(&self) -> Range<usize> {
        self.offset..self.offset + self.header_len
    }

    pub fn content(&self) -> Range<usize> {
        let start = self.offset + self.header_len;
        start..start + self.content_len
    }

    pub fn trailer(&self) -> Range<usize> {
        let start = self.offset + self.header_len + self.content_len;
        start..start + self.trailer_len
    }

    pub fn total_len(&self) -> usize {
        self.header_len + self.content_len + self.trailer_len
    }

    pub fn end(&self) -> usize {
        self.offset + self.total_len()
    }

    pub fn range(&self) -> Range<usize> {
        self.offset..self.end()
    }

    pub fn contains(&self, offset: usize) -> bool {
        self.range().contains(&offset)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagClass {
    Universal,
    Application,
    ContextSpecific,
    Private,
}

/// How a BER length was written, kept so that it can be reproduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthForm {
    Short,
    /// Long form with this many length octets after the first.
    Long(u8),
    Indefinite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerHeader {
    pub class: TagClass,
    pub constructed: bool,
    /// Tag number; saturates at `u64::MAX` (with a diagnostic).
    pub number: u64,
    pub length_form: LengthForm,
}

/// Format-specific header of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// No header could be read (error nodes).
    None,
    Ber(BerHeader),
}

/// Decoded value of a node. Byte-like values are not copied: their bytes are
/// the node's content in the document buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// The node's content is its children.
    Container,
    Bool(bool),
    Int(BigInt),
    Bytes,
    /// Content is one octet with the unused-bit count, then the bits.
    BitString {
        unused_bits: u8,
    },
    Text(String),
    /// Dotted form.
    Oid(String),
    /// The time as written, e.g. `260101120000Z`.
    Time(String),
    Null,
    /// The content could not be decoded as its type; shown as raw bytes.
    Invalid,
}

/// Name and description given to a node by an interpreter (later milestone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub span: Span,
    pub header: Header,
    pub value: Value,
    pub label: Option<Label>,
    pub diagnostics: Vec<Diagnostic>,
    pub modified: bool,
}

impl Node {
    pub fn new(parent: Option<NodeId>, span: Span, header: Header, value: Value) -> Self {
        Node {
            parent,
            children: Vec::new(),
            span,
            header,
            value,
            label: None,
            diagnostics: Vec::new(),
            modified: false,
        }
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.diagnostics.iter().map(|d| d.severity).max()
    }
}

/// One decoded layer: a byte buffer and the tree decoded from it.
#[derive(Debug, Clone)]
pub struct Document {
    pub source: Source,
    /// Wrapper removed from the source bytes to obtain `buffer`, if any.
    /// (M2 replaces this with embedded documents.)
    pub wrapper: Option<WrapperId>,
    /// Bytes of this layer; all spans refer to it.
    pub buffer: Vec<u8>,
    pub format: FormatId,
    /// Several roots are normal: concatenated DER, PEM bundles, CBOR sequences.
    pub roots: Vec<NodeId>,
    pub nodes: Arena<Node>,
    /// Diagnostics that belong to no single node.
    pub diagnostics: Vec<Diagnostic>,
    pub dirty: bool,
    /// Highest severity found in each node's subtree, filled by `finish`.
    subtree_severity: Vec<Option<Severity>>,
}

impl Document {
    pub fn new(format: FormatId, buffer: Vec<u8>) -> Self {
        Document {
            source: Source::default(),
            wrapper: None,
            buffer,
            format,
            roots: Vec::new(),
            nodes: Arena::new(),
            diagnostics: Vec::new(),
            dirty: false,
            subtree_severity: Vec::new(),
        }
    }

    /// Recomputes derived data. Decoders call this once the tree is complete.
    pub fn finish(&mut self) {
        let mut severity: Vec<Option<Severity>> =
            self.nodes.iter().map(|(_, n)| n.max_severity()).collect();
        // Children are allocated after their parents, so one reverse pass
        // carries every severity up to the roots.
        for id in self.nodes.ids().rev() {
            if let Some(parent) = self.nodes[id].parent {
                let s = severity[id.index()];
                if s > severity[parent.index()] {
                    severity[parent.index()] = s;
                }
            }
        }
        self.subtree_severity = severity;
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    /// Content bytes of a node.
    pub fn content(&self, id: NodeId) -> &[u8] {
        self.buffer
            .get(self.nodes[id].span.content())
            .unwrap_or(&[])
    }

    /// Highest severity among the diagnostics of a node and its descendants.
    pub fn subtree_severity(&self, id: NodeId) -> Option<Severity> {
        self.subtree_severity.get(id.index()).copied().flatten()
    }

    /// Number of diagnostics of the given severity in the whole document.
    pub fn count(&self, severity: Severity) -> usize {
        let in_nodes: usize = self
            .nodes
            .iter()
            .map(|(_, n)| {
                n.diagnostics
                    .iter()
                    .filter(|d| d.severity == severity)
                    .count()
            })
            .sum();
        in_nodes
            + self
                .diagnostics
                .iter()
                .filter(|d| d.severity == severity)
                .count()
    }

    /// The deepest node whose encoding covers the byte at `offset`.
    pub fn deepest_node_at(&self, offset: usize) -> Option<NodeId> {
        let mut level = &self.roots;
        let mut found = None;
        loop {
            // Siblings are ordered by offset and do not overlap.
            let idx = level.partition_point(|&id| self.nodes[id].span.end() <= offset);
            match level.get(idx) {
                Some(&id) if self.nodes[id].span.contains(offset) => {
                    found = Some(id);
                    level = &self.nodes[id].children;
                }
                _ => return found,
            }
        }
    }

    /// Ancestors of a node, nearest first.
    pub fn ancestors(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::successors(self.nodes[id].parent, move |&p| self.nodes[p].parent)
    }
}
