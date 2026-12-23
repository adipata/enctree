//! The compact serialisations of JWS (RFC 7515) and JWE (RFC 7516):
//! base64url segments separated by dots.
//!
//! Each segment is a node whose content is its text and whose trailer is
//! the dot after it. The header segment always carries JSON, and so does a
//! JWS payload that decodes to JSON; other segments are opaque bytes.

use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, Label, Node, NodeId, Origin, Severity,
    Span, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, encode_spans,
    json,
};
use crate::wrap::Transform;
use crate::wrap::base64::{Base64Url, URL_ID};

pub const ID: FormatId = FormatId("jose");

pub struct JoseCompact;

fn is_base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

/// The token in `bytes` without the whitespace around it, and where it
/// starts.
fn token(bytes: &[u8]) -> (usize, &[u8]) {
    let lead = bytes.len() - bytes.trim_ascii_start().len();
    (lead, bytes.trim_ascii())
}

pub fn decode(bytes: &[u8], opts: &DecodeOpts) -> Document {
    let mut doc = Document::new(ID, bytes.to_vec());
    let (lead, text) = token(bytes);
    let mut offset = lead;
    let segments: Vec<&[u8]> = text.split(|&b| b == b'.').collect();
    let count = segments.len();
    for (i, segment) in segments.into_iter().enumerate() {
        let last = i + 1 == count;
        // Nothing after the last dot is no segment: the dot belongs to
        // the one in front of it.
        if (last && segment.is_empty() && count > 1) || doc.nodes.len() >= opts.max_nodes {
            break;
        }
        let span = Span {
            offset,
            header_len: 0,
            content_len: segment.len(),
            trailer_len: usize::from(!last),
        };
        offset = span.end();
        let id = doc
            .nodes
            .alloc(Node::new(None, span, Header::Text, Value::Wrapped));
        if let Some(bad) = segment.iter().find(|b| !is_base64url(**b)) {
            doc.nodes[id].diagnostics.push(Diagnostic {
                severity: Severity::Error,
                rule_id: "jose.segment",
                message: format!("{:?} is not a base64url character", *bad as char),
                node: Some(id),
                byte_range: span.content(),
            });
        }
        doc.roots.push(id);
    }
    doc.finish();
    doc
}

/// The names of the segments by how many there are: three in a JWS, five
/// in a JWE.
fn segment_names(count: usize) -> &'static [&'static str] {
    match count {
        5 => &[
            "header",
            "encrypted key",
            "initialization vector",
            "ciphertext",
            "authentication tag",
        ],
        _ => &["header", "payload", "signature"],
    }
}

/// Number of segments, counting an empty one after a last dot.
fn segment_count(doc: &Document) -> usize {
    let open = doc
        .roots
        .last()
        .is_some_and(|&last| doc.node(last).span.trailer_len > 0);
    doc.roots.len() + usize::from(open)
}

/// Whether a segment decodes from base64url to a JSON object or array.
fn carries_json(content: &[u8]) -> bool {
    Base64Url
        .decode(content)
        .is_ok_and(|bytes| json::Json.detect(&bytes) == Confidence::High)
}

impl Format for JoseCompact {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "JOSE compact"
    }

    /// Three or five base64url segments, the first of them JSON.
    fn detect(&self, bytes: &[u8]) -> Confidence {
        let (_, text) = token(bytes);
        let segments: Vec<&[u8]> = text.split(|&b| b == b'.').collect();
        if !matches!(segments.len(), 3 | 5)
            || !text.iter().all(|&b| is_base64url(b) || b == b'.')
            || !carries_json(segments[0])
        {
            return Confidence::None;
        }
        Confidence::High
    }

    fn decode(&self, bytes: &[u8], opts: &DecodeOpts) -> Document {
        decode(bytes, opts)
    }

    fn encode(
        &self,
        doc: &Document,
        overrides: &ContentOverrides,
        _fresh: bool,
        out: &mut Vec<u8>,
    ) {
        encode_spans(self, doc, overrides, out);
    }

    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite> {
        let jws = segment_count(doc) == 3;
        doc.roots
            .iter()
            .enumerate()
            .filter(|&(i, &id)| {
                let content = doc.content(id);
                // Only what base64url writes back the same is opened.
                let plain = Base64Url.decode(content).is_ok_and(|bytes| {
                    Base64Url.encode(&bytes, &Base64Url.style(content)) == content
                });
                plain && !content.is_empty() && (i == 0 || (i == 1 && jws && carries_json(content)))
            })
            .map(|(_, &node)| EmbedSite {
                node,
                wrapper: Some(URL_ID),
                format: Some(json::ID),
                origin: Origin::Wrapper,
                kind: None,
            })
            .collect()
    }

    fn sites_by_position(&self) -> bool {
        true
    }

    fn type_name(&self, _doc: &Document, _id: NodeId) -> String {
        "segment".to_string()
    }

    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        match Base64Url.decode(doc.content(id)) {
            Ok(bytes) => vec![("decoded", format!("{} bytes", bytes.len()))],
            Err(_) => Vec::new(),
        }
    }

    fn annotate(&self, doc: &Document) -> Vec<(NodeId, Label)> {
        let count = segment_count(doc);
        let kind = if count == 5 { "JWE" } else { "JWS" };
        doc.roots
            .iter()
            .zip(segment_names(count))
            .map(|(&id, name)| {
                let label = Label::described(*name, format!("{kind} {name}"));
                (id, label)
            })
            .collect()
    }

    fn editors(&self, _doc: &Document, _id: NodeId) -> Vec<EditorKind> {
        vec![EditorKind::Text]
    }

    fn edit_hint(&self, kind: EditorKind) -> &'static str {
        match kind {
            EditorKind::Text => "the segment as base64url text",
            other => other.hint(),
        }
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        match kind {
            EditorKind::Text => String::from_utf8_lossy(doc.content(id)).into_owned(),
            _ => String::new(),
        }
    }

    fn parse_edit(
        &self,
        _doc: &Document,
        _id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        if kind != EditorKind::Text {
            return Err(EditError::new(format!(
                "no {} editor for a segment",
                kind.label()
            )));
        }
        let typed = text.trim();
        match typed.bytes().find(|b| !is_base64url(*b)) {
            // A dot would make two segments of one.
            Some(b'.') => Err(EditError::new("a segment cannot contain a dot")),
            Some(bad) => Err(EditError::forcible(
                format!("{:?} is not a base64url character", bad as char),
                Edit::Content(typed.as_bytes().to_vec()),
            )),
            None => Ok(Edit::Content(typed.as_bytes().to_vec())),
        }
    }

    /// Keeps the dots right: one after every segment but the last.
    fn trailer(&self, doc: &Document, id: NodeId) -> Option<Vec<u8>> {
        let last = doc.roots.last() == Some(&id);
        let trailer = &doc.buffer[doc.node(id).span.trailer()];
        (!last && !trailer.contains(&b'.')).then(|| [b".", trailer].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments() {
        let doc = decode(b"eyJhIjoxfQ.e30.c2ln\n", &DecodeOpts::default());
        assert_eq!(doc.roots.len(), 3);
        let spans: Vec<_> = doc.roots.iter().map(|&r| doc.node(r).span).collect();
        assert_eq!((spans[0].content_len, spans[0].trailer_len), (10, 1));
        assert_eq!(
            (spans[2].offset, spans[2].content_len, spans[2].trailer_len),
            (15, 4, 0)
        );
        // An empty signature is no node; an empty segment in the middle
        // is one.
        assert_eq!(
            decode(b"eyJhIjoxfQ.e30.", &DecodeOpts::default())
                .roots
                .len(),
            2
        );
        assert_eq!(decode(b"a..b.c.d", &DecodeOpts::default()).roots.len(), 5);
    }

    #[test]
    fn detection() {
        assert_eq!(JoseCompact.detect(b"eyJhIjoxfQ.e30.c2ln"), Confidence::High);
        assert_eq!(JoseCompact.detect(b"eyJhIjoxfQ.e30."), Confidence::High);
        assert_eq!(JoseCompact.detect(b"eyJhIjoxfQ.e30"), Confidence::None);
        assert_eq!(JoseCompact.detect(b"www.example.com"), Confidence::None);
        assert_eq!(JoseCompact.detect(b"1.2.840"), Confidence::None);
    }
}
