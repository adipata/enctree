//! Bytes with no structure of their own: one node covering the whole
//! buffer. A file of hex or Base64 text is a `raw` document whose node
//! carries the decoded document; it is also the last resort when no other
//! format is compiled in.

use crate::core::{Confidence, Document, FormatId, Header, Node, NodeId, Span, Value};
use crate::format::{ContentOverrides, DecodeOpts, EmbedSite, Format, encode_flat};

pub const ID: FormatId = FormatId("raw");

pub struct Raw;

impl Format for Raw {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "raw"
    }

    fn selectable(&self) -> bool {
        false
    }

    fn structural(&self) -> bool {
        false
    }

    fn detect(&self, _bytes: &[u8]) -> Confidence {
        Confidence::None
    }

    fn decode(&self, bytes: &[u8], _opts: &DecodeOpts) -> Document {
        let mut doc = Document::new(ID, bytes.to_vec());
        if !bytes.is_empty() {
            let span = Span {
                offset: 0,
                header_len: 0,
                content_len: bytes.len(),
                trailer_len: 0,
            };
            let root = doc
                .nodes
                .alloc(Node::new(None, span, Header::Raw, Value::Bytes));
            doc.roots.push(root);
        }
        doc.finish();
        doc
    }

    fn encode(
        &self,
        doc: &Document,
        overrides: &ContentOverrides,
        _fresh: bool,
        out: &mut Vec<u8>,
    ) {
        encode_flat(doc, overrides, out);
    }

    fn embed_sites(&self, _doc: &Document) -> Vec<EmbedSite> {
        Vec::new()
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        let node = doc.node(id);
        let wrapper = node
            .embedded
            .as_ref()
            .and_then(|e| e.steps.first())
            .map(|step| step.wrapper.0);
        match (wrapper, &node.value) {
            (Some(wrapper), _) => format!("{wrapper} text"),
            (None, Value::Wrapped) => "text".to_string(),
            _ => "bytes".to_string(),
        }
    }

    fn header_details(&self, _doc: &Document, _id: NodeId) -> Vec<(&'static str, String)> {
        Vec::new()
    }
}
