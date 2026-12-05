use super::{float_text, read_head};
use crate::core::{Diagnostic, Document, Header, Node, NodeId, Severity, Span, Value};
use crate::format::DecodeOpts;

/// Decodes `bytes` as a sequence of CBOR data items. Never fails: whatever
/// cannot be parsed becomes a node with diagnostics.
pub fn decode(bytes: &[u8], opts: &DecodeOpts) -> Document {
    decode_as(bytes, opts, false)
}

/// As [`decode`]; with `pairs`, the items are read as the entries of a
/// map: a key and a value each.
pub fn decode_as(bytes: &[u8], opts: &DecodeOpts, pairs: bool) -> Document {
    let mut parser = Parser {
        doc: Document::new(super::ID, bytes.to_vec()),
        buf: bytes,
        opts,
        limit_reported: false,
    };
    let (roots, _, _) = parser.items(0, None, 0, pairs, None, false);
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

impl Parser<'_> {
    fn diag(&mut self, id: NodeId, severity: Severity, rule_id: &'static str, message: String) {
        let node = &mut self.doc.nodes[id];
        let byte_range = node.span.range();
        node.diagnostics.push(Diagnostic {
            severity,
            rule_id,
            message,
            node: Some(id),
            byte_range,
        });
    }

    fn error(&mut self, id: NodeId, rule_id: &'static str, message: impl Into<String>) {
        self.diag(id, Severity::Error, rule_id, message.into());
    }

    /// A node for bytes that could not be decoded, from `pos` to `end`.
    fn opaque(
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
        self.error(id, rule_id, message);
        id
    }

    /// Reads items from `pos` on: `count` of them, or as many as there
    /// are. With `until_break`, stops in front of a break byte. Returns
    /// the nodes, the position reached and whether a break was found.
    fn items(
        &mut self,
        mut pos: usize,
        parent: Option<NodeId>,
        depth: usize,
        pairs: bool,
        count: Option<u64>,
        until_break: bool,
    ) -> (Vec<NodeId>, usize, bool) {
        let end = self.buf.len();
        let mut found = Vec::new();
        let mut left = count;
        while pos < end && left != Some(0) {
            if until_break && self.buf[pos] == 0xff {
                return (found, pos, true);
            }
            let id = if pairs {
                self.pair(pos, parent, depth, until_break)
            } else {
                self.item(pos, parent, depth)
            };
            // Every node covers at least one byte, so this always advances.
            pos = self.doc.nodes[id].span.end();
            found.push(id);
            left = left.map(|n| n - 1);
        }
        (found, pos, false)
    }

    /// A key and its value.
    fn pair(
        &mut self,
        pos: usize,
        parent: Option<NodeId>,
        depth: usize,
        in_indefinite: bool,
    ) -> NodeId {
        let span = Span {
            offset: pos,
            ..Span::default()
        };
        let id = self
            .doc
            .nodes
            .alloc(Node::new(parent, span, Header::CborPair, Value::Container));
        let key = self.item(pos, Some(id), depth + 1);
        let mut at = self.doc.nodes[key].span.end();
        let mut children = vec![key];
        let ends_here = at >= self.buf.len() || (in_indefinite && self.buf[at] == 0xff);
        if !ends_here {
            let value = self.item(at, Some(id), depth + 1);
            at = self.doc.nodes[value].span.end();
            children.push(value);
        }
        let node = &mut self.doc.nodes[id];
        node.span.content_len = at - pos;
        let complete = children.len() == 2;
        node.children = children;
        if !complete {
            self.error(id, "cbor.map", "a key without a value");
        }
        id
    }

    fn item(&mut self, pos: usize, parent: Option<NodeId>, depth: usize) -> NodeId {
        let end = self.buf.len();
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
            return self.opaque(pos, end, parent, "limit.nodes", message);
        }
        let (h, header_len) = match read_head(&self.buf[pos..]) {
            Ok(head) => head,
            Err(message) => return self.opaque(pos, end, parent, "cbor.truncated", message),
        };
        // A break outside an indefinite-length item, a reserved form, or
        // an indefinite form where there is none: one byte that means
        // nothing here.
        let stray = match (h.major, h.info) {
            (7, 31) => Some("break outside an indefinite-length item"),
            (_, 28..=30) => Some("reserved additional information"),
            (0 | 1 | 6, 31) => Some("this type has no indefinite-length form"),
            _ => None,
        };
        if let Some(message) = stray {
            return self.opaque(pos, pos + 1, parent, "cbor.head", message.to_string());
        }
        let content_start = pos + header_len;
        let container = matches!(h.major, 4..=6) || (h.indefinite() && matches!(h.major, 2 | 3));
        if container && depth >= self.opts.max_depth {
            let message = format!(
                "nesting deeper than {} levels; content not decoded",
                self.opts.max_depth
            );
            return self.opaque(pos, end, parent, "limit.depth", message);
        }

        let span = Span {
            offset: pos,
            header_len,
            content_len: 0,
            trailer_len: 0,
        };
        let id = self
            .doc
            .nodes
            .alloc(Node::new(parent, span, Header::Cbor(h), Value::Invalid));

        if container {
            let count = (!h.indefinite()).then_some(if h.major == 6 { 1 } else { h.arg });
            let (children, reached, broke) = self.items(
                content_start,
                Some(id),
                depth + 1,
                h.major == 5,
                count,
                h.indefinite(),
            );
            let got = children.len() as u64;
            if h.indefinite() && matches!(h.major, 2 | 3) {
                for &child in &children {
                    let chunk = self.doc.nodes[child].header;
                    let fits =
                        matches!(chunk, Header::Cbor(c) if c.major == h.major && !c.indefinite());
                    if !fits {
                        self.error(
                            child,
                            "cbor.chunk",
                            "a chunk must be a definite-length string of the same type",
                        );
                    }
                }
            }
            let node = &mut self.doc.nodes[id];
            node.children = children;
            node.value = Value::Container;
            node.span.content_len = reached - content_start;
            if broke {
                node.span.trailer_len = 1;
            } else if h.indefinite() {
                self.error(id, "cbor.break", "indefinite length without a break");
            } else if count.is_some_and(|n| got < n) {
                let what = match h.major {
                    4 => "elements",
                    5 => "entries",
                    _ => "tagged item",
                };
                let message = match h.major {
                    6 => "a tag without the item it applies to".to_string(),
                    _ => format!("{} {what} announced, {got} present", h.arg),
                };
                self.error(id, "cbor.truncated", message);
            }
            return id;
        }

        let (value, content_len) = match h.major {
            0 => (Value::Int(h.arg.into()), 0),
            1 => (Value::Int(-1 - num_bigint::BigInt::from(h.arg)), 0),
            2 | 3 => {
                let available = end - content_start;
                let len = usize::try_from(h.arg).unwrap_or(usize::MAX);
                if len > available {
                    self.error(
                        id,
                        "cbor.length",
                        format!("length {} exceeds the {available} bytes available", h.arg),
                    );
                }
                let len = len.min(available);
                let content = &self.buf[content_start..content_start + len];
                let value = if h.major == 2 {
                    Value::Bytes
                } else {
                    match std::str::from_utf8(content) {
                        Ok(text) => Value::Text(text.to_string()),
                        Err(_) => {
                            self.error(id, "cbor.utf8", "text string is not valid UTF-8");
                            Value::Invalid
                        }
                    }
                };
                (value, len)
            }
            _ => {
                let value = match h.info {
                    20 => Value::Bool(false),
                    21 => Value::Bool(true),
                    22 => Value::Null,
                    25..=27 => Value::Float(float_text(h.info, h.arg)),
                    24 if h.arg < 32 => {
                        self.error(
                            id,
                            "cbor.simple",
                            format!("simple value {} must be written in one byte", h.arg),
                        );
                        Value::Simple(h.arg as u8)
                    }
                    _ => Value::Simple(h.arg as u8),
                };
                (value, 0)
            }
        };
        let node = &mut self.doc.nodes[id];
        node.value = value;
        node.span.content_len = content_len;
        id
    }
}
