//! Generic formats: the structure of the bytes, without interpretation.

#[cfg(feature = "ber")]
pub mod ber;
#[cfg(feature = "pem")]
pub mod pem;
pub mod raw;

use std::collections::HashMap;

use crate::core::{Confidence, Document, FormatId, Header, NodeId, WrapperId};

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

/// A way of editing a node. The format proposes the kinds that suit a node;
/// `Raw` is offered for every node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EditorKind {
    /// Decimal or `0x` hex, of any size.
    Number,
    /// Text, checked against the character set of the type.
    Text,
    /// The content as hex digits.
    Hex,
    /// Hex digits and the number of unused bits: `0380/7`.
    Bits,
    /// Dotted object identifier.
    Oid,
    /// A date and time.
    Time,
    /// Two-state values: applied at once, without typing.
    Toggle,
    /// The tag or type of the node.
    Tag,
    /// The whole encoding as hex digits, decoded again on commit.
    Raw,
}

impl EditorKind {
    pub fn label(self) -> &'static str {
        match self {
            EditorKind::Number => "number",
            EditorKind::Text => "text",
            EditorKind::Hex => "hex",
            EditorKind::Bits => "bits",
            EditorKind::Oid => "object identifier",
            EditorKind::Time => "time",
            EditorKind::Toggle => "toggle",
            EditorKind::Tag => "tag",
            EditorKind::Raw => "raw encoding",
        }
    }

    /// What to type, shown under the input.
    pub fn hint(self) -> &'static str {
        match self {
            EditorKind::Number => "decimal or 0x hex",
            EditorKind::Text => "text",
            EditorKind::Hex => "hex digits; spaces and colons are ignored",
            EditorKind::Bits => "hex digits, then /n for n unused bits",
            EditorKind::Oid => "dotted form, e.g. 1.2.840.113549.1.1.11",
            EditorKind::Time => "as encoded, or YYYY-MM-DD hh:mm:ss (UTC)",
            EditorKind::Toggle => "",
            EditorKind::Tag => "SEQUENCE, [0], [APPLICATION 1]; then constructed or primitive",
            EditorKind::Raw => "hex digits of the whole encoding",
        }
    }
}

/// What an editor produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    /// New content for the node.
    Content(Vec<u8>),
    /// A new header for the node; the content stays.
    Header(Header),
    /// A new encoding of the whole node.
    Node(Vec<u8>),
}

/// Input an editor does not accept. Where the input can still be encoded,
/// `forced` holds the result of committing it anyway: producing malformed
/// test inputs is a legitimate use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditError {
    pub message: String,
    pub forced: Option<Edit>,
}

impl EditError {
    pub fn new(message: impl Into<String>) -> Self {
        EditError {
            message: message.into(),
            forced: None,
        }
    }

    pub fn forcible(message: impl Into<String>, edit: Edit) -> Self {
        EditError {
            message: message.into(),
            forced: Some(edit),
        }
    }
}

/// Something that can be created: a name and its encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pub name: &'static str,
    pub bytes: Vec<u8>,
}

/// Upper-case hex digits without separators, as shown in the hex editors.
pub fn hex_text(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Reads what a hex editor holds. Nothing at all is no bytes.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    crate::wrap::hex::decode(text.as_bytes()).map_err(|e| e.message)
}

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

    /// Whether nodes of this format can be edited, added and removed.
    /// `raw` has nothing to edit: what it carries is edited instead.
    fn structural(&self) -> bool {
        true
    }
    /// Writes the header of a node for content of `content_len` bytes.
    /// Everything but the length is kept as it is in the buffer, and the
    /// length keeps its form where the new value fits. Returns the header
    /// as it now is: the form of the length may have changed.
    fn write_header(
        &self,
        doc: &Document,
        id: NodeId,
        _content_len: usize,
        out: &mut Vec<u8>,
    ) -> Header {
        out.extend_from_slice(&doc.buffer[doc.node(id).span.header()]);
        doc.node(id).header
    }
    /// The encoding of a node under a different header, with the content
    /// it has. `None` when the format has no such thing.
    fn retag(&self, _doc: &Document, _id: NodeId, _header: &Header) -> Option<Vec<u8>> {
        None
    }
    /// What can be created under `parent`, or at the top of the document.
    fn templates(&self, _doc: &Document, _parent: Option<NodeId>) -> Vec<Template> {
        Vec::new()
    }
    /// Editors for the value of a node; the first is the default. The tag
    /// editor and the raw editor are not listed.
    fn editors(&self, _doc: &Document, _id: NodeId) -> Vec<EditorKind> {
        Vec::new()
    }
    /// Whether the header of the node can be edited with
    /// [`EditorKind::Tag`].
    fn has_tag_editor(&self, _doc: &Document, _id: NodeId) -> bool {
        false
    }
    /// What to type into an editor of this kind.
    fn edit_hint(&self, kind: EditorKind) -> &'static str {
        kind.hint()
    }
    /// What an editor of this kind starts with.
    fn edit_text(&self, _doc: &Document, _id: NodeId, _kind: EditorKind) -> String {
        String::new()
    }
    /// Reads what was typed into an editor of this kind.
    fn parse_edit(
        &self,
        _doc: &Document,
        _id: NodeId,
        kind: EditorKind,
        _text: &str,
    ) -> Result<Edit, EditError> {
        Err(EditError::new(format!(
            "no {} editor for this node",
            kind.label()
        )))
    }
    /// Bytes of another format as a value of this one, for pasting across
    /// formats: an OCTET STRING in BER.
    fn carrier(&self, _bytes: &[u8]) -> Option<Vec<u8>> {
        None
    }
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
