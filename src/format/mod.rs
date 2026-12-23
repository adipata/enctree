//! Generic formats: the structure of the bytes, without interpretation.

#[cfg(feature = "ber")]
pub mod ber;
#[cfg(feature = "cbor")]
pub mod cbor;
pub mod curve;
#[cfg(feature = "jose")]
pub mod jose_compact;
#[cfg(feature = "json")]
pub mod json;
pub mod key;
#[cfg(feature = "pem")]
pub mod pem;
pub mod raw;
#[cfg(feature = "ttlv")]
pub mod ttlv;

use std::collections::HashMap;

use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, Label, Node, NodeId, Origin, WrapperId,
};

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
    /// The format of the nested document where the host's format knows it
    /// (the protected header of a COSE message is CBOR). `None`: whatever
    /// the bytes look most like.
    pub format: Option<FormatId>,
    /// On whose word the document is attached. A [`Origin::Suggested`]
    /// site is a guess and is dropped unless the content parses cleanly.
    pub origin: Origin,
    /// What the nested document is, where the host knows: the kind an
    /// interpreter reads it as, e.g. `Certificate` under `x5chain`.
    pub kind: Option<&'static str>,
}

impl EmbedSite {
    /// A guess: content that may hold another encoding directly.
    pub fn guess(node: NodeId) -> Self {
        EmbedSite {
            node,
            wrapper: None,
            format: None,
            origin: Origin::Suggested,
            kind: None,
        }
    }
}

/// A named set of rules a document can be checked against, on top of
/// being well-formed: DER for BER, deterministic encoding for CBOR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSet {
    /// Prefix of the rule ids, e.g. `der` for `der.length`.
    pub id: &'static str,
    /// Shown beside the verdict, e.g. `DER`.
    pub name: &'static str,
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
    /// The node written in the text notation of its format (CBOR
    /// diagnostic notation, JSON text), encoded again on commit.
    Notation,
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
            EditorKind::Notation => "notation",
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
            EditorKind::Oid => "dotted form or a name, e.g. 1.2.840.113549.1.1.11; Tab completes",
            EditorKind::Time => "as encoded, or YYYY-MM-DD hh:mm:ss (UTC)",
            EditorKind::Toggle => "",
            EditorKind::Tag => "SEQUENCE, [0], [APPLICATION 1]; then constructed or primitive",
            EditorKind::Notation => "the node in the text notation of its format",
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
    /// Whether the "decode as" dialogs offer the format for these bytes.
    /// A format that only ever fits bytes of a few sizes is left out
    /// for all others.
    fn offered_for(&self, _bytes: &[u8]) -> bool {
        true
    }
    fn detect(&self, bytes: &[u8]) -> Confidence;
    /// Whether the format only fits bytes of a few exact sizes. Where
    /// two formats are as sure of some bytes, such a format is
    /// believed over one that merely read part of them without error.
    fn exacting(&self) -> bool {
        false
    }
    /// Whether the tree of a document follows from all of its bytes
    /// together, so that no part can be read on its own: the layout of
    /// a key depends on its length. After any change such a document is
    /// read again as a whole.
    fn rigid(&self) -> bool {
        false
    }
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
    /// Whether a node carries a document depends on where it stands
    /// among the others, as the segments of a compact JWS do. An
    /// element decoded on its own, as a changed one is, may then be
    /// read otherwise than in its place: after an edit, what
    /// `embed_sites` no longer lists is dropped.
    fn sites_by_position(&self) -> bool {
        false
    }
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

    /// Decodes bytes that are to become children of `parent` (the top of
    /// the document when `None`). Formats in which the place decides how
    /// bytes are read (the entries of a CBOR map, the members of a JSON
    /// object) override this.
    fn decode_under(
        &self,
        _doc: &Document,
        _parent: Option<NodeId>,
        bytes: &[u8],
        opts: &DecodeOpts,
    ) -> Document {
        self.decode(bytes, opts)
    }
    /// The number of children a node always has: one for a CBOR tag.
    fn arity(&self, _doc: &Document, _parent: NodeId) -> Option<usize> {
        None
    }
    /// Whether `child`, a node decoded by this format, may be put under
    /// `parent`. The reason when it may not.
    fn accepts(
        &self,
        _doc: &Document,
        _parent: Option<NodeId>,
        _child: &Node,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Whether the header of a container no longer says what the node
    /// holds although the length of its content is the same: the count of
    /// a CBOR array.
    fn header_stale(&self, _doc: &Document, _id: NodeId) -> bool {
        false
    }
    /// The bytes that close a node, when they are no longer what is in the
    /// buffer: the end-of-contents octets of a length that became
    /// definite, the comma after what is now the last element of a JSON
    /// array. `None` keeps the bytes there are.
    fn trailer(&self, _doc: &Document, _id: NodeId) -> Option<Vec<u8>> {
        None
    }
    /// The bytes that close a node once its content is `content_len`
    /// bytes long, where they depend on that length: the padding of a
    /// TTLV item. `None` keeps the bytes there are.
    fn closing(&self, _doc: &Document, _id: NodeId, _content_len: usize) -> Option<Vec<u8>> {
        None
    }
    /// The rule set documents of this format are checked against.
    fn rule_set(&self) -> Option<RuleSet> {
        None
    }
    /// Whether a diagnostic comes from [`validate`](Self::validate): those
    /// are replaced each time the document is checked again.
    fn owns_rule(&self, rule_id: &str) -> bool {
        self.rule_set()
            .is_some_and(|set| rule_id.split('.').next() == Some(set.id))
    }
    /// Checks the document against its rules. Unlike the diagnostics of
    /// decoding, these can depend on how nodes relate (the order of the
    /// elements of a SET), so they are worked out again after every edit.
    fn validate(&self, _doc: &Document) -> Vec<Diagnostic> {
        Vec::new()
    }
    /// Names for nodes that the structure itself gives away: the parts of
    /// a COSE message. Called after decoding and after every edit, with
    /// the labels of the previous call removed.
    fn annotate(&self, _doc: &Document) -> Vec<(NodeId, Label)> {
        Vec::new()
    }
    /// The encoding of a node and everything under it in canonical form
    /// (DER, deterministic CBOR). `None` when the format has none.
    fn canonical(&self, _doc: &Document, _id: NodeId) -> Option<Vec<u8>> {
        None
    }
    /// What the tree shows beside the type of a node, where that is not
    /// the plain value: `1: -7` for an entry of a CBOR map.
    fn summary(&self, _doc: &Document, _id: NodeId) -> Option<String> {
        None
    }
    /// The name of the text notation nodes can be edited in with
    /// [`EditorKind::Notation`].
    fn notation(&self) -> Option<&'static str> {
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

/// Encoder for formats whose nodes carry all their bytes in header,
/// content and trailer, with uninterpreted bytes allowed between them:
/// everything is copied, except that a node with an override gets that
/// content and a header written for it.
#[cfg(any(feature = "cbor", feature = "json"))]
pub(crate) fn encode_spans(
    format: &dyn Format,
    doc: &Document,
    overrides: &ContentOverrides,
    out: &mut Vec<u8>,
) {
    enum Step {
        Open(NodeId),
        Copy(std::ops::Range<usize>),
    }
    let buffer = &doc.buffer;
    let mut stack = Vec::new();
    let mut pos = 0;
    for &root in &doc.roots {
        let span = doc.node(root).span;
        stack.push(Step::Copy(pos..span.offset.max(pos)));
        stack.push(Step::Open(root));
        pos = span.end();
    }
    stack.push(Step::Copy(pos..buffer.len().max(pos)));
    stack.reverse();
    while let Some(step) = stack.pop() {
        let id = match step {
            Step::Copy(range) => {
                out.extend_from_slice(buffer.get(range).unwrap_or(&[]));
                continue;
            }
            Step::Open(id) => id,
        };
        let node = doc.node(id);
        let span = node.span;
        if node.children.is_empty() {
            match overrides.get(&id) {
                Some(content) => {
                    format.write_header(doc, id, content.len(), out);
                    out.extend_from_slice(content);
                    out.extend_from_slice(&buffer[span.trailer()]);
                }
                None => out.extend_from_slice(&buffer[span.range()]),
            }
            continue;
        }
        // Children lie in the content in order; what is between them is
        // copied as it is.
        out.extend_from_slice(&buffer[span.header()]);
        stack.push(Step::Copy(span.trailer()));
        let mut end = span.content().end;
        for &child in node.children.iter().rev() {
            let c = doc.node(child).span;
            stack.push(Step::Copy(c.end().min(end)..end));
            stack.push(Step::Open(child));
            end = c.offset;
        }
        stack.push(Step::Copy(
            span.content().start..end.max(span.content().start),
        ));
    }
}
