use std::ops::Range;

use super::value;
use crate::core::{
    BerHeader, Diagnostic, Document, Header, LengthForm, Node, NodeId, Severity, Span, TagClass,
    Value,
};
use crate::format::DecodeOpts;

/// Decodes `bytes` as a sequence of BER encodings. Never fails: whatever
/// cannot be parsed becomes a node with diagnostics, and decoding continues
/// where that is possible.
pub fn decode(bytes: &[u8], opts: &DecodeOpts) -> Document {
    let mut parser = Parser {
        doc: Document::new(super::ID, bytes.to_vec()),
        buf: bytes,
        opts,
        limit_reported: false,
    };
    let (roots, _, _) = parser.parse_items(0, bytes.len(), None, 0, false);
    let mut doc = parser.doc;
    doc.roots = roots;
    doc.finish();
    doc
}

struct Parser<'a> {
    buf: &'a [u8],
    doc: Document,
    opts: &'a DecodeOpts,
    limit_reported: bool,
}

/// A successfully read identifier and length.
struct RawHeader {
    header: BerHeader,
    header_len: usize,
    /// `None` for the indefinite form.
    length: Option<usize>,
    /// Problems in the header itself: severity, rule, message.
    problems: Vec<(Severity, &'static str, String)>,
}

impl Parser<'_> {
    /// Parses encodings in `start..end`. With `indefinite`, stops in front of
    /// end-of-contents octets. Returns the nodes, the position reached and
    /// whether end-of-contents was found.
    fn parse_items(
        &mut self,
        start: usize,
        end: usize,
        parent: Option<NodeId>,
        depth: usize,
        indefinite: bool,
    ) -> (Vec<NodeId>, usize, bool) {
        let mut items = Vec::new();
        let mut pos = start;
        while pos < end {
            if indefinite && self.buf[pos] == 0 && pos + 1 < end && self.buf[pos + 1] == 0 {
                return (items, pos, true);
            }
            let id = self.parse_node(pos, end, parent, depth);
            // Every node covers at least one byte, so this always advances.
            pos = self.doc.nodes[id].span.end();
            items.push(id);
        }
        (items, pos, false)
    }

    fn diag(&mut self, id: NodeId, severity: Severity, rule_id: &'static str, message: String) {
        self.diag_at(id, severity, rule_id, message, None);
    }

    fn diag_at(
        &mut self,
        id: NodeId,
        severity: Severity,
        rule_id: &'static str,
        message: String,
        range: Option<Range<usize>>,
    ) {
        let node = &mut self.doc.nodes[id];
        let byte_range = range.unwrap_or_else(|| node.span.range());
        node.diagnostics.push(Diagnostic {
            severity,
            rule_id,
            message,
            node: Some(id),
            byte_range,
        });
    }

    /// A node for bytes that could not be decoded, covering `pos..end`.
    fn opaque_node(
        &mut self,
        pos: usize,
        end: usize,
        parent: Option<NodeId>,
        rule_id: &'static str,
        message: String,
    ) -> NodeId {
        let span = Span {
            offset: pos,
            header_len: 0,
            content_len: end - pos,
            trailer_len: 0,
        };
        let id = self
            .doc
            .nodes
            .alloc(Node::new(parent, span, Header::None, Value::Invalid));
        self.diag(id, Severity::Error, rule_id, message);
        id
    }

    fn parse_node(
        &mut self,
        pos: usize,
        end: usize,
        parent: Option<NodeId>,
        depth: usize,
    ) -> NodeId {
        if self.doc.nodes.len() >= self.opts.max_nodes {
            let message = format!(
                "node limit of {} reached; the remaining {} bytes were not decoded",
                self.opts.max_nodes,
                end - pos
            );
            if !self.limit_reported {
                self.limit_reported = true;
                self.doc.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    rule_id: "limit.nodes",
                    message: message.clone(),
                    node: None,
                    byte_range: pos..end,
                });
            }
            return self.opaque_node(pos, end, parent, "limit.nodes", message);
        }

        let raw = match read_header(self.buf, pos, end) {
            Ok(raw) => raw,
            Err(message) => return self.opaque_node(pos, end, parent, "ber.truncated", message),
        };
        let header = raw.header;
        let content_start = pos + raw.header_len;
        let available = end - content_start;

        let id = self.doc.nodes.alloc(Node::new(
            parent,
            Span {
                offset: pos,
                header_len: raw.header_len,
                content_len: 0,
                trailer_len: 0,
            },
            Header::Ber(header),
            Value::Invalid,
        ));
        for (severity, rule_id, message) in raw.problems {
            self.diag_at(id, severity, rule_id, message, Some(pos..content_start));
        }

        // Work out the content length; an indefinite length is resolved by
        // parsing the children.
        let too_deep = header.constructed && depth >= self.opts.max_depth;
        let decode_children = header.constructed && !too_deep;
        let content_len = match raw.length {
            Some(len) if len > available => {
                self.diag(
                    id,
                    Severity::Error,
                    "ber.length",
                    format!("length {len} exceeds the {available} bytes available"),
                );
                available
            }
            Some(len) => len,
            None if !header.constructed => {
                self.diag(
                    id,
                    Severity::Error,
                    "ber.length",
                    "indefinite length on a primitive encoding".to_string(),
                );
                available
            }
            None if too_deep => available,
            None => {
                let (children, reached, eoc) =
                    self.parse_items(content_start, end, Some(id), depth + 1, true);
                let node = &mut self.doc.nodes[id];
                node.children = children;
                node.value = Value::Container;
                node.span.content_len = reached - content_start;
                if eoc {
                    node.span.trailer_len = 2;
                } else {
                    self.diag(
                        id,
                        Severity::Error,
                        "ber.eoc",
                        "indefinite length without end-of-contents octets".to_string(),
                    );
                }
                return self.finish_node(id);
            }
        };
        self.doc.nodes[id].span.content_len = content_len;

        if too_deep {
            self.diag(
                id,
                Severity::Error,
                "limit.depth",
                format!(
                    "nesting deeper than {} levels; content not decoded",
                    self.opts.max_depth
                ),
            );
        } else if decode_children {
            let (children, _, _) = self.parse_items(
                content_start,
                content_start + content_len,
                Some(id),
                depth + 1,
                false,
            );
            let node = &mut self.doc.nodes[id];
            node.children = children;
            node.value = Value::Container;
        } else if raw.length.is_some() {
            let content = &self.buf[content_start..content_start + content_len];
            let (value, problems) = value::decode_primitive(&header, content);
            self.doc.nodes[id].value = value;
            for (severity, rule_id, message) in problems {
                self.diag(id, severity, rule_id, message);
            }
        }
        self.finish_node(id)
    }

    /// Checks that apply once a node's span and children are known.
    fn finish_node(&mut self, id: NodeId) -> NodeId {
        let Header::Ber(h) = self.doc.nodes[id].header else {
            return id;
        };
        if h.class == TagClass::Universal
            && let Some(message) = value::form_problem(&h)
        {
            self.diag(id, Severity::Error, "ber.form", message);
        }
        id
    }
}

/// Reads identifier and length octets at `pos`, not reading past `end`.
/// Fails only when the header itself is cut short.
fn read_header(buf: &[u8], pos: usize, end: usize) -> Result<RawHeader, String> {
    let mut problems = Vec::new();
    let first = buf[pos];
    let class = match first >> 6 {
        0 => TagClass::Universal,
        1 => TagClass::Application,
        2 => TagClass::ContextSpecific,
        _ => TagClass::Private,
    };
    let constructed = first & 0x20 != 0;
    let mut number = u64::from(first & 0x1f);
    let mut p = pos + 1;

    if number == 0x1f {
        number = 0;
        let mut overflow = false;
        let start = p;
        loop {
            let Some(&b) = buf[..end].get(p) else {
                return Err("truncated tag number".to_string());
            };
            p += 1;
            if number > u64::MAX >> 7 {
                overflow = true;
            }
            number = number << 7 | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
        if overflow {
            number = u64::MAX;
            problems.push((
                Severity::Error,
                "ber.tag",
                "tag number does not fit in 64 bits".to_string(),
            ));
        } else if buf[start] == 0x80 {
            problems.push((
                Severity::Warning,
                "ber.tag",
                "tag number has leading zero bits".to_string(),
            ));
        } else if number < 0x1f {
            problems.push((
                Severity::Warning,
                "ber.tag",
                format!("tag number {number} must use the single-octet form"),
            ));
        }
    }

    let Some(&l) = buf[..end].get(p) else {
        return Err("truncated: length octets missing".to_string());
    };
    p += 1;
    let (length_form, length) = match l {
        0..=0x7f => (LengthForm::Short, Some(usize::from(l))),
        0x80 => (LengthForm::Indefinite, None),
        _ => {
            let n = usize::from(l & 0x7f);
            if l == 0xff {
                problems.push((
                    Severity::Error,
                    "ber.length",
                    "first length octet 0xFF is reserved".to_string(),
                ));
            }
            let Some(octets) = buf[..end].get(p..p + n) else {
                return Err(format!("truncated: {n} length octets expected"));
            };
            p += n;
            // Saturate: a length that does not fit is certainly larger than
            // the input and is reported against the available bytes.
            let mut len: usize = 0;
            for &b in octets {
                len = if len > usize::MAX >> 8 {
                    usize::MAX
                } else {
                    len << 8 | usize::from(b)
                };
            }
            (LengthForm::Long(n as u8), Some(len))
        }
    };

    Ok(RawHeader {
        header: BerHeader {
            class,
            constructed,
            number,
            length_form,
        },
        header_len: p - pos,
        length,
        problems,
    })
}
