//! PEM (RFC 7468, and the older RFC 1421 form with encapsulated headers):
//! text holding any number of `-----BEGIN label-----` blocks.
//!
//! Each block is a node whose content is the Base64 body; the registry
//! attaches the decoded document to it. Text outside blocks is kept as text
//! nodes, and nothing is normalised, so the file writes back unchanged.

use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, Node, NodeId, Severity, Span, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, encode_flat,
};
use crate::wrap::{self, Transform};

pub const ID: FormatId = FormatId("pem");

pub struct Pem;

/// The label of a `-----BEGIN label-----` or `-----END label-----` line.
fn boundary<'a>(line: &'a [u8], keyword: &str) -> Option<&'a str> {
    let line = std::str::from_utf8(line).ok()?.trim();
    let label = line
        .strip_prefix("-----")?
        .strip_prefix(keyword)?
        .strip_suffix("-----")?;
    // `-----BEGIN-----` has no label; otherwise a space separates it.
    if label.is_empty() {
        Some(label)
    } else {
        label.strip_prefix(' ').map(str::trim)
    }
}

/// Lines of `bytes` as ranges that include the line ending.
fn lines(bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| start + i + 1);
        out.push(start..end);
        start = end;
    }
    out
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|b| b.is_ascii_whitespace())
}

/// The label of the block a node covers.
pub fn block_label(doc: &Document, id: NodeId) -> Option<&str> {
    let node = doc.node(id);
    if node.header != Header::PemBlock {
        return None;
    }
    // Blank lines in front of the block may have been made part of its
    // header by an edit.
    let header = doc.buffer.get(node.span.header())?.trim_ascii_start();
    let first = header.split(|&b| b == b'\n').next()?;
    boundary(first, "BEGIN")
}

/// A block in the usual layout: 64 characters per line.
pub fn encode_block(label: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("-----BEGIN {label}-----\n").into_bytes();
    out.extend(wrap::base64::Base64.encode(bytes, &wrap::base64::PEM_STYLE));
    out.extend(format!("-----END {label}-----\n").into_bytes());
    out
}

/// Whether a label can be written on a boundary line.
pub fn label_problem(label: &str) -> Option<&'static str> {
    if label.contains("-----") {
        Some("a label cannot contain -----")
    } else if !label.chars().all(|c| (' '..='~').contains(&c)) {
        Some("a label is printable ASCII")
    } else if label != label.trim() {
        Some("a label does not start or end with a space")
    } else {
        None
    }
}

/// The block with another label on its BEGIN and END lines.
fn relabel(doc: &Document, id: NodeId, label: &str) -> Option<Vec<u8>> {
    let old = block_label(doc, id)?;
    let span = doc.node(id).span;
    let swap = |part: &[u8], keyword: &str| -> Vec<u8> {
        let text = String::from_utf8_lossy(part);
        let from = if old.is_empty() {
            format!("-----{keyword}-----")
        } else {
            format!("-----{keyword} {old}-----")
        };
        let to = if label.is_empty() {
            format!("-----{keyword}-----")
        } else {
            format!("-----{keyword} {label}-----")
        };
        text.replacen(&from, &to, 1).into_bytes()
    };
    let mut out = swap(&doc.buffer[span.header()], "BEGIN");
    out.extend_from_slice(&doc.buffer[span.content()]);
    out.extend(swap(&doc.buffer[span.trailer()], "END"));
    Some(out)
}

pub fn decode(bytes: &[u8], opts: &DecodeOpts) -> Document {
    let mut doc = Document::new(ID, bytes.to_vec());
    let lines = lines(bytes);
    let diag = |doc: &mut Document, id: NodeId, severity, rule_id, message: String| {
        let byte_range = doc.nodes[id].span.range();
        doc.nodes[id].diagnostics.push(Diagnostic {
            severity,
            rule_id,
            message,
            node: Some(id),
            byte_range,
        });
    };
    // Lines of text not yet attached to a node.
    let mut text_start: Option<usize> = None;
    let flush_text = |doc: &mut Document, start: &mut Option<usize>, end: usize| {
        let Some(from) = start.take() else { return };
        // Blank lines around the text stay out of the node.
        let chunk = &bytes[from..end];
        let trimmed = chunk.trim_ascii_end();
        if trimmed.is_empty() {
            return;
        }
        let lead = trimmed.len() - trimmed.trim_ascii_start().len();
        let span = Span {
            offset: from + lead,
            header_len: 0,
            content_len: trimmed.len() - lead,
            trailer_len: 0,
        };
        let text = String::from_utf8_lossy(&bytes[span.range()]).into_owned();
        let id = doc
            .nodes
            .alloc(Node::new(None, span, Header::Text, Value::Text(text)));
        doc.roots.push(id);
    };

    let mut i = 0;
    while i < lines.len() {
        let line = &bytes[lines[i].clone()];
        let Some(label) = boundary(line, "BEGIN") else {
            if text_start.is_none() && !is_blank(line) {
                text_start = Some(lines[i].start);
            }
            i += 1;
            continue;
        };
        if doc.nodes.len() >= opts.max_nodes {
            doc.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                rule_id: "limit.nodes",
                message: format!(
                    "node limit of {} reached; the rest of the file was not decoded",
                    opts.max_nodes
                ),
                node: None,
                byte_range: lines[i].start..bytes.len(),
            });
            break;
        }
        flush_text(&mut doc, &mut text_start, lines[i].start);
        let offset = lines[i].start;
        i += 1;

        // RFC 1421 encapsulated headers (`Proc-Type: 4,ENCRYPTED`), up to
        // the blank line that ends them.
        let mut has_headers = false;
        if lines
            .get(i)
            .is_some_and(|l| bytes[l.clone()].contains(&b':'))
        {
            has_headers = true;
            while let Some(l) = lines.get(i) {
                let line = &bytes[l.clone()];
                if boundary(line, "END").is_some() || boundary(line, "BEGIN").is_some() {
                    break;
                }
                i += 1;
                if is_blank(line) {
                    break;
                }
            }
        }
        let body_start = lines.get(i).map_or(bytes.len(), |l| l.start);

        // The body runs to the END line; a missing END line is an error and
        // the body then stops in front of the next block.
        let mut end_label = None;
        while let Some(l) = lines.get(i) {
            let line = &bytes[l.clone()];
            if let Some(found) = boundary(line, "END") {
                end_label = Some(found);
                break;
            }
            if boundary(line, "BEGIN").is_some() {
                break;
            }
            i += 1;
        }
        let body_end = lines.get(i).map_or(bytes.len(), |l| l.start);
        let trailer_len = match end_label {
            Some(_) => {
                // The line ending after the END line belongs to the block,
                // so that text between blocks does not start with it.
                let len = lines[i].len();
                i += 1;
                len
            }
            None => 0,
        };

        let span = Span {
            offset,
            header_len: body_start - offset,
            content_len: body_end - body_start,
            trailer_len,
        };
        let id = doc
            .nodes
            .alloc(Node::new(None, span, Header::PemBlock, Value::Wrapped));
        doc.roots.push(id);
        match end_label {
            None => diag(
                &mut doc,
                id,
                Severity::Error,
                "pem.end",
                format!("no `-----END {label}-----` line"),
            ),
            Some(end) if end != label => diag(
                &mut doc,
                id,
                Severity::Warning,
                "pem.label",
                format!("block begins as `{label}` and ends as `{end}`"),
            ),
            Some(_) => {}
        }
        if has_headers {
            diag(
                &mut doc,
                id,
                Severity::Info,
                "pem.headers",
                "encapsulated headers: the content may be encrypted".to_string(),
            );
        }
        if is_blank(&bytes[body_start..body_end]) {
            diag(
                &mut doc,
                id,
                Severity::Warning,
                "pem.empty",
                "block has no content".to_string(),
            );
        }
    }
    flush_text(&mut doc, &mut text_start, bytes.len());
    doc.finish();
    doc
}

impl Format for Pem {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "PEM"
    }

    fn detect(&self, bytes: &[u8]) -> Confidence {
        // Cheap test first: most files are not PEM.
        if !bytes.windows(11).any(|w| w == b"-----BEGIN ") {
            return Confidence::None;
        }
        let mut begins = 0;
        let mut ends = 0;
        for line in lines(bytes) {
            let line = &bytes[line];
            begins += usize::from(boundary(line, "BEGIN").is_some());
            ends += usize::from(boundary(line, "END").is_some());
        }
        match (begins, ends) {
            (0, _) => Confidence::None,
            (_, 0) => Confidence::Medium,
            _ => Confidence::High,
        }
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
        encode_flat(doc, overrides, out);
    }

    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite> {
        doc.roots
            .iter()
            .filter(|&&id| doc.node(id).header == Header::PemBlock)
            .filter(|&&id| !is_blank(doc.content(id)))
            .map(|&node| EmbedSite {
                node,
                wrapper: Some(wrap::base64::ID),
            })
            .collect()
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        match block_label(doc, id) {
            Some("") => "PEM".to_string(),
            Some(label) => format!("PEM {}", crate::core::render::printable(label)),
            None => "text".to_string(),
        }
    }

    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        match block_label(doc, id) {
            Some(label) => vec![("label", crate::core::render::printable(label))],
            None => Vec::new(),
        }
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        match doc.node(id).header {
            Header::Text => vec![EditorKind::Text],
            _ => Vec::new(),
        }
    }

    /// The "tag" of a block is its label.
    fn has_tag_editor(&self, doc: &Document, id: NodeId) -> bool {
        doc.node(id).header == Header::PemBlock
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        match kind {
            EditorKind::Text => String::from_utf8_lossy(doc.content(id)).into_owned(),
            EditorKind::Tag => block_label(doc, id).unwrap_or_default().to_string(),
            _ => String::new(),
        }
    }

    fn parse_edit(
        &self,
        doc: &Document,
        id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        match kind {
            EditorKind::Text => Ok(Edit::Content(text.as_bytes().to_vec())),
            EditorKind::Tag => {
                let label = text.trim();
                if let Some(problem) = label_problem(label) {
                    return Err(EditError::new(problem));
                }
                relabel(doc, id, label)
                    .map(Edit::Node)
                    .ok_or_else(|| EditError::new("the block has no BEGIN line"))
            }
            _ => Err(EditError::new(format!(
                "no {} editor for this node",
                kind.label()
            ))),
        }
    }
}
