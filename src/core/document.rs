use std::collections::HashSet;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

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

/// The head of a CBOR data item: major type, additional information and
/// the argument that follows from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborHeader {
    /// 0 to 7.
    pub major: u8,
    /// The low five bits of the initial byte: 0 to 23 hold the argument,
    /// 24 to 27 say how many bytes follow with it, 31 is the indefinite
    /// form.
    pub info: u8,
    /// A length, a count, a tag number, a simple value, or the bits of a
    /// floating-point number.
    pub arg: u64,
}

impl CborHeader {
    pub fn indefinite(&self) -> bool {
        self.info == 31
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

/// What a JSON node is. The header bytes of a member of an object start
/// with its key and the colon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonHeader {
    pub kind: JsonKind,
    pub member: bool,
}

/// The head of a KMIP TTLV item. Its length field is always four bytes
/// and holds the length of the content, so nothing of it is kept here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlvHeader {
    /// Three bytes: `0x42007B`.
    pub tag: u32,
    /// The item type: 1 (Structure) to 11 (Date-Time Extended).
    pub kind: u8,
}

/// Format-specific header of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// No header could be read (error nodes).
    None,
    Ber(BerHeader),
    /// A PEM block: the header is the `-----BEGIN ...-----` line (and any
    /// encapsulated header lines), the trailer the `-----END ...-----` line.
    PemBlock,
    /// Free text, such as the lines between PEM blocks.
    Text,
    Cbor(CborHeader),
    /// A key and its value in a CBOR map. It has no bytes of its own.
    CborPair,
    Json(JsonHeader),
    Ttlv(TtlvHeader),
    /// Bytes with no header: the whole buffer of a `raw` document, which
    /// has no structure of its own, and the parts of a key that lie side
    /// by side.
    Raw,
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
    /// A number that is not an integer, as text: `1.5`, `NaN`.
    Float(String),
    Null,
    /// A CBOR simple value other than false, true and null.
    Simple(u8),
    /// The content is text that carries bytes in an encoding such as Base64
    /// or hex.
    Wrapped,
    /// The content could not be decoded as its type; shown as raw bytes.
    Invalid,
}

/// Line ending of encoded text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Newline {
    #[default]
    Lf,
    CrLf,
}

impl Newline {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Newline::Lf => b"\n",
            Newline::CrLf => b"\r\n",
        }
    }
}

/// Layout of hex text beyond digits and separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HexLayout {
    #[default]
    Plain,
    /// `xxd`: offset, colon, two-byte groups, ASCII column.
    Xxd,
    /// `hexdump -C`: offset, two groups of eight bytes, ASCII between
    /// bars, and a last line holding the length.
    HexdumpC,
}

/// How encoded text was laid out, kept so that re-encoding after a change
/// gives text of the same shape. Not every wrapper uses every field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TextStyle {
    /// Characters (Base64) or bytes (hex) per line; 0 for a single line.
    pub line_width: usize,
    pub newline: Newline,
    /// Whether the text ends with a line ending.
    pub final_newline: bool,
    /// Base64: `=` padding is written.
    pub padding: bool,
    /// Hex: upper-case digits.
    pub uppercase: bool,
    /// Hex: character between bytes.
    pub separator: Option<u8>,
    /// Hex: a dump with offset and ASCII columns.
    pub layout: HexLayout,
}

/// One step from a host node's content to the bytes of the document nested
/// in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub wrapper: WrapperId,
    pub style: TextStyle,
}

/// Who decided that a node's content holds a nested document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The host's format says so: a PEM block, or a file of hex text.
    Wrapper,
    /// A heuristic: the content happens to parse cleanly.
    Suggested,
    /// An interpreter (later milestone).
    Interpreter,
    /// The user chose "decode as".
    User,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Origin::Wrapper => "from the wrapper",
            Origin::Suggested => "suggested",
            Origin::Interpreter => "from the interpretation",
            Origin::User => "chosen",
        }
    }
}

/// A document decoded from a node's content. Offsets in it refer to its own
/// buffer, not to the host's.
#[derive(Debug, Clone)]
pub struct Embedded {
    /// Bytes at the start of the host's content that are not part of the
    /// nested document (the unused-bits octet of a BIT STRING).
    pub skip: usize,
    /// Applied in order to the host content to obtain `doc.buffer`. Empty
    /// when the content holds the nested bytes directly.
    pub steps: Vec<Step>,
    pub doc: Box<Document>,
    pub origin: Origin,
}

/// Address of a node in a document or in one of the documents nested in it:
/// the host nodes passed through, outermost first, then the node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodePath {
    pub hosts: Arc<[NodeId]>,
    pub id: NodeId,
}

impl NodePath {
    /// A node of the outermost document.
    pub fn top(id: NodeId) -> Self {
        NodePath {
            hosts: Arc::from([]),
            id,
        }
    }

    /// Number of layers above the node.
    pub fn depth(&self) -> usize {
        self.hosts.len()
    }
}

/// Name and description given to a node by its format or by an
/// interpreter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Label {
    pub name: String,
    pub description: Option<String>,
    /// What the value means, where that is more than the bytes say: the
    /// names of the bits set in a keyUsage, the name of an algorithm
    /// number, the text of an implicitly tagged string.
    pub meaning: Option<String>,
}

impl Label {
    pub fn new(name: impl Into<String>) -> Self {
        Label {
            name: name.into(),
            description: None,
            meaning: None,
        }
    }

    pub fn described(name: impl Into<String>, description: impl Into<String>) -> Self {
        Label {
            name: name.into(),
            description: Some(description.into()),
            meaning: None,
        }
    }
}

/// How the interpretation of a layer is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InterpChoice {
    /// Whatever detection proposes for each root.
    #[default]
    Auto,
    /// None: the generic structure only.
    Off,
    /// The host says what the content is: the label of a PEM block, the
    /// OID of an extension.
    Host(&'static str),
    /// The user chose.
    User(&'static str),
}

/// A node whose content an interpreter knows to be a document of some
/// kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    pub node: NodeId,
    pub format: FormatId,
    /// The kind of the nested document, where the host knows it.
    pub kind: Option<&'static str>,
}

/// The interpretation of a layer: what its roots are read as, and what
/// that reading left behind for the registry.
#[derive(Debug, Clone, Default)]
pub struct Interpretation {
    pub choice: InterpChoice,
    /// The kind each interpreted root was read as, e.g. `Certificate`.
    pub active: Vec<(NodeId, &'static str)>,
    /// The rule sets of the interpretations in use, e.g. `x509`.
    pub rule_sets: Vec<(&'static str, &'static str)>,
    /// Nested documents the interpretation points at.
    pub hints: Vec<Hint>,
    /// Digests of signed regions as they were read, and of those found
    /// changed since: see `Registry::refresh`.
    pub signed_ok: HashSet<u64>,
    pub signed_stale: HashSet<u64>,
}

/// The outcome of checking one signature or MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The node that holds the signature.
    pub node: NodeId,
    /// `None`: not checked (no key, or an algorithm that is not
    /// supported).
    pub ok: Option<bool>,
    /// Exactly what was checked, and with which key.
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub span: Span,
    pub header: Header,
    pub value: Value,
    pub label: Option<Label>,
    /// Nested document decoded from this node's content.
    pub embedded: Option<Embedded>,
    pub diagnostics: Vec<Diagnostic>,
    /// Written or changed by an edit since the document was last saved.
    pub modified: bool,
    /// No longer part of the tree: removed by an edit. The arena only
    /// grows, so removed nodes stay in it.
    pub detached: bool,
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
            embedded: None,
            diagnostics: Vec::new(),
            modified: false,
            detached: false,
        }
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.diagnostics.iter().map(|d| d.severity).max()
    }

    /// Content bytes in front of what a nested document would cover: the
    /// unused-bits octet of a BIT STRING.
    pub fn payload_skip(&self) -> usize {
        match self.value {
            Value::BitString { .. } => 1,
            _ => 0,
        }
    }
}

/// One decoded layer: a byte buffer and the tree decoded from it.
#[derive(Debug, Clone)]
pub struct Document {
    /// Set on the outermost document only.
    pub source: Source,
    /// Bytes of this layer; all spans refer to it.
    pub buffer: Vec<u8>,
    pub format: FormatId,
    /// Several roots are normal: concatenated DER, PEM bundles, CBOR sequences.
    pub roots: Vec<NodeId>,
    pub nodes: Arena<Node>,
    /// Diagnostics that belong to no single node.
    pub diagnostics: Vec<Diagnostic>,
    pub dirty: bool,
    /// New and changed nodes are written in canonical form (DER,
    /// deterministic CBOR) instead of in the style they had. Set on the
    /// outermost document; edits carry it to the documents nested in it.
    pub canonical: bool,
    /// The rule set the document was last checked against, e.g. `der`.
    pub rule_set: Option<&'static str>,
    /// What the roots are interpreted as.
    pub interp: Interpretation,
    /// Signatures checked since the last change to this layer.
    pub verified: Vec<Verification>,
    /// Highest severity found in each node's subtree, filled by `finish`.
    subtree_severity: Vec<Option<Severity>>,
    /// Whether a rule of `rule_set` is broken in each node's subtree.
    subtree_invalid: Vec<bool>,
    /// The same for the rule sets of the interpretation.
    subtree_misread: Vec<bool>,
}

impl Document {
    pub fn new(format: FormatId, buffer: Vec<u8>) -> Self {
        Document {
            source: Source::default(),
            buffer,
            format,
            roots: Vec::new(),
            nodes: Arena::new(),
            diagnostics: Vec::new(),
            dirty: false,
            canonical: false,
            rule_set: None,
            interp: Interpretation::default(),
            verified: Vec::new(),
            subtree_severity: Vec::new(),
            subtree_invalid: Vec::new(),
            subtree_misread: Vec::new(),
        }
    }

    /// Recomputes derived data. Decoders call this once the tree is
    /// complete, and it is called again when a nested document is attached
    /// or removed. Nested documents must be finished first.
    pub fn finish(&mut self) {
        let mut severity: Vec<Option<Severity>> = self
            .nodes
            .iter()
            .map(|(_, n)| {
                let nested = n.embedded.as_ref().and_then(|e| e.doc.max_severity());
                n.max_severity().max(nested)
            })
            .collect();
        // In tree order every node comes after its parent, so one reverse
        // pass carries every severity up to the roots. Allocation order
        // would not do: edits can put a node under a younger parent.
        let rule_set = self.rule_set;
        let mut invalid: Vec<bool> = self
            .nodes
            .iter()
            .map(|(_, n)| {
                rule_set.is_some_and(|set| n.diagnostics.iter().any(|d| d.rule_set() == set))
            })
            .collect();
        let sets = &self.interp.rule_sets;
        let mut misread: Vec<bool> = self
            .nodes
            .iter()
            .map(|(_, n)| {
                n.diagnostics.iter().any(|d| {
                    d.severity >= Severity::Warning
                        && sets.iter().any(|(set, _)| d.rule_set() == *set)
                })
            })
            .collect();
        let order = self.tree_order();
        for &id in order.iter().rev() {
            if let Some(parent) = self.nodes[id].parent {
                let s = severity[id.index()];
                if s > severity[parent.index()] {
                    severity[parent.index()] = s;
                }
                if invalid[id.index()] {
                    invalid[parent.index()] = true;
                }
                if misread[id.index()] {
                    misread[parent.index()] = true;
                }
            }
        }
        self.subtree_severity = severity;
        self.subtree_invalid = invalid;
        self.subtree_misread = misread;
    }

    /// The nodes of this layer in tree order, without nested documents.
    pub fn tree_order(&self) -> Vec<NodeId> {
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut stack: Vec<NodeId> = self.roots.iter().rev().copied().collect();
        while let Some(id) = stack.pop() {
            order.push(id);
            stack.extend(self.nodes[id].children.iter().rev());
        }
        order
    }

    /// The nodes that are part of the tree, in allocation order.
    pub fn live(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.nodes.iter().filter(|(_, n)| !n.detached)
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

    /// Whether the node or one below it breaks a rule of the document's
    /// rule set. Nested documents are judged on their own.
    pub fn subtree_invalid(&self, id: NodeId) -> bool {
        self.subtree_invalid
            .get(id.index())
            .copied()
            .unwrap_or(false)
    }

    /// Whether the node or one below it breaks a rule of the
    /// interpretation.
    pub fn subtree_misread(&self, id: NodeId) -> bool {
        self.subtree_misread
            .get(id.index())
            .copied()
            .unwrap_or(false)
    }

    /// The kind the root above a node is interpreted as.
    pub fn kind_of(&self, id: NodeId) -> Option<&'static str> {
        let root = self.ancestors(id).last().unwrap_or(id);
        self.interp
            .active
            .iter()
            .find(|(r, _)| *r == root)
            .map(|(_, kind)| *kind)
    }

    /// The child of a node that an interpreter gave this name.
    pub fn child_named(&self, id: NodeId, name: &str) -> Option<NodeId> {
        self.nodes[id]
            .children
            .iter()
            .copied()
            .find(|&c| self.nodes[c].label.as_ref().is_some_and(|l| l.name == name))
    }

    /// Follows names down from a node.
    pub fn descend(&self, id: NodeId, names: &[&str]) -> Option<NodeId> {
        names
            .iter()
            .try_fold(id, |at, name| self.child_named(at, name))
    }

    /// Whether the node, one below it, or a document nested under it was
    /// changed by an edit since the file was read or saved.
    pub fn subtree_modified(&self, id: NodeId) -> bool {
        let mut stack = vec![id];
        while let Some(at) = stack.pop() {
            let node = &self.nodes[at];
            if node.modified {
                return true;
            }
            if let Some(embedded) = &node.embedded
                && embedded
                    .doc
                    .roots
                    .iter()
                    .any(|&r| embedded.doc.subtree_modified(r))
            {
                return true;
            }
            stack.extend(&node.children);
        }
        false
    }

    /// Highest severity anywhere in the document, nested documents
    /// included. Valid after `finish`.
    pub fn max_severity(&self) -> Option<Severity> {
        let in_roots = self.roots.iter().map(|&r| self.subtree_severity(r)).max();
        let own = self.diagnostics.iter().map(|d| d.severity).max();
        in_roots.flatten().max(own)
    }

    /// Number of diagnostics of the given severity in the whole document,
    /// nested documents included.
    pub fn count(&self, severity: Severity) -> usize {
        let in_nodes: usize = self
            .live()
            .map(|(_, n)| {
                n.diagnostics
                    .iter()
                    .filter(|d| d.severity == severity)
                    .count()
                    + n.embedded.as_ref().map_or(0, |e| e.doc.count(severity))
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

    /// Calls `finish` on the layer reached through `hosts` and then on every
    /// layer above it, after a nested document changed.
    pub fn refinish(&mut self, hosts: &[NodeId]) {
        if let Some((&first, rest)) = hosts.split_first()
            && let Some(node) = self.nodes.items_mut().get_mut(first.index())
            && let Some(embedded) = &mut node.embedded
        {
            embedded.doc.refinish(rest);
        }
        self.finish();
    }

    /// Whether this document or one nested in it has unsaved changes.
    pub fn is_dirty(&self) -> bool {
        self.dirty
            || self
                .live()
                .filter_map(|(_, n)| n.embedded.as_ref())
                .any(|e| e.doc.is_dirty())
    }

    /// Number of nodes, nested documents included.
    pub fn total_nodes(&self) -> usize {
        self.live()
            .map(|(_, n)| 1 + n.embedded.as_ref().map_or(0, |e| e.doc.total_nodes()))
            .sum()
    }

    /// The document reached by descending through the given host nodes.
    pub fn layer(&self, hosts: &[NodeId]) -> Option<&Document> {
        let mut doc = self;
        for &host in hosts {
            doc = &doc.nodes.get(host)?.embedded.as_ref()?.doc;
        }
        Some(doc)
    }

    pub fn layer_mut(&mut self, hosts: &[NodeId]) -> Option<&mut Document> {
        let mut doc = self;
        for &host in hosts {
            if host.index() >= doc.nodes.len() {
                return None;
            }
            doc = &mut doc.nodes[host].embedded.as_mut()?.doc;
        }
        Some(doc)
    }

    /// The layer a path points into, and the node there.
    pub fn resolve(&self, path: &NodePath) -> Option<(&Document, &Node)> {
        let layer = self.layer(&path.hosts)?;
        Some((layer, layer.nodes.get(path.id)?))
    }

    /// Paths of the outermost roots.
    pub fn root_paths(&self) -> Vec<NodePath> {
        let hosts: Arc<[NodeId]> = Arc::from([]);
        self.roots
            .iter()
            .map(|&id| NodePath {
                hosts: hosts.clone(),
                id,
            })
            .collect()
    }

    /// What the tree shows under a node: its children, or the roots of the
    /// document nested in it.
    pub fn children_of(&self, path: &NodePath) -> Vec<NodePath> {
        let Some((_, node)) = self.resolve(path) else {
            return Vec::new();
        };
        if !node.children.is_empty() {
            return node
                .children
                .iter()
                .map(|&id| NodePath {
                    hosts: path.hosts.clone(),
                    id,
                })
                .collect();
        }
        let Some(embedded) = &node.embedded else {
            return Vec::new();
        };
        let hosts: Arc<[NodeId]> = path.hosts.iter().copied().chain([path.id]).collect();
        embedded
            .doc
            .roots
            .iter()
            .map(|&id| NodePath {
                hosts: hosts.clone(),
                id,
            })
            .collect()
    }

    pub fn has_children(&self, path: &NodePath) -> bool {
        self.resolve(path).is_some_and(|(_, node)| {
            !node.children.is_empty()
                || node
                    .embedded
                    .as_ref()
                    .is_some_and(|e| !e.doc.roots.is_empty())
        })
    }

    /// The node shown above this one in the tree: its parent, or the host
    /// of the layer it is a root of.
    pub fn parent_of(&self, path: &NodePath) -> Option<NodePath> {
        let (_, node) = self.resolve(path)?;
        if let Some(parent) = node.parent {
            return Some(NodePath {
                hosts: path.hosts.clone(),
                id: parent,
            });
        }
        let (&host, above) = path.hosts.split_last()?;
        Some(NodePath {
            hosts: Arc::from(above),
            id: host,
        })
    }

    /// Visits every node in tree order, nested documents included.
    pub fn walk(&self, mut visit: impl FnMut(&NodePath, &Document, &Node)) {
        let mut stack = self.root_paths();
        stack.reverse();
        while let Some(path) = stack.pop() {
            let Some((layer, node)) = self.resolve(&path) else {
                continue;
            };
            visit(&path, layer, node);
            let mut children = self.children_of(&path);
            children.reverse();
            stack.append(&mut children);
        }
    }
}
