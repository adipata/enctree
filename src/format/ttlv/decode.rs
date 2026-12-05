use num_bigint::BigInt;

use super::{HEAD, kind, padding, time_text};
use crate::core::{Diagnostic, Document, Header, Node, NodeId, Severity, Span, TtlvHeader, Value};
use crate::format::DecodeOpts;

/// Decodes `bytes` as a sequence of TTLV items. Never fails: whatever
/// cannot be parsed becomes a node with diagnostics.
pub fn decode(bytes: &[u8], opts: &DecodeOpts) -> Document {
    let mut parser = Parser {
        doc: Document::new(super::ID, bytes.to_vec()),
        buf: bytes,
        opts,
        limit_reported: false,
    };
    let roots = parser.items(0, bytes.len(), None, 0);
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
    fn error(&mut self, id: NodeId, rule_id: &'static str, message: impl Into<String>) {
        let node = &mut self.doc.nodes[id];
        let byte_range = node.span.range();
        node.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            rule_id,
            message: message.into(),
            node: Some(id),
            byte_range,
        });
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

    /// Reads the items that fill `pos..end`.
    fn items(
        &mut self,
        mut pos: usize,
        end: usize,
        parent: Option<NodeId>,
        depth: usize,
    ) -> Vec<NodeId> {
        let mut found = Vec::new();
        while pos < end {
            let id = self.item(pos, end, parent, depth);
            // Every node covers at least one byte, so this always advances.
            pos = self.doc.nodes[id].span.end();
            found.push(id);
        }
        found
    }

    /// Reads one item that lies in `pos..end`.
    fn item(&mut self, pos: usize, end: usize, parent: Option<NodeId>, depth: usize) -> NodeId {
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
        if end - pos < HEAD {
            let message = format!(
                "truncated: {} bytes where the 8 of tag, type and length are expected",
                end - pos
            );
            return self.opaque(pos, end, parent, "ttlv.truncated", message);
        }
        let head = &self.buf[pos..pos + HEAD];
        let header = TtlvHeader {
            tag: u32::from_be_bytes([0, head[0], head[1], head[2]]),
            kind: head[3],
        };
        let declared = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let start = pos + HEAD;
        let available = end - start;
        let content_len = declared.min(available);
        let trailer_len = padding(declared).min(available - content_len);
        let span = Span {
            offset: pos,
            header_len: HEAD,
            content_len,
            trailer_len,
        };
        if header.kind == kind::STRUCTURE && depth >= self.opts.max_depth {
            let message = format!(
                "nesting deeper than {} levels; content not decoded",
                self.opts.max_depth
            );
            return self.opaque(pos, span.end(), parent, "limit.depth", message);
        }
        let id = self.doc.nodes.alloc(Node::new(
            parent,
            span,
            Header::Ttlv(header),
            Value::Invalid,
        ));
        if declared > available {
            self.error(
                id,
                "ttlv.truncated",
                format!("the length says {declared} bytes, but only {available} follow"),
            );
        } else if trailer_len < padding(declared) {
            self.error(
                id,
                "ttlv.truncated",
                format!(
                    "{} padding bytes are expected after the value, {trailer_len} follow",
                    padding(declared)
                ),
            );
        }
        if header.kind == kind::STRUCTURE {
            let children = self.items(start, start + content_len, Some(id), depth + 1);
            let node = &mut self.doc.nodes[id];
            node.children = children;
            node.value = Value::Container;
            return id;
        }
        if declared > available {
            // What is there of the value is shown as bytes.
            return id;
        }
        match self.value(header.kind, &self.buf[start..start + content_len]) {
            Ok(value) => self.doc.nodes[id].value = value,
            Err((rule_id, message)) => self.error(id, rule_id, message),
        }
        id
    }

    fn value(&self, item: u8, content: &[u8]) -> Result<Value, (&'static str, String)> {
        let sized = |want: usize| {
            if content.len() == want {
                Ok(())
            } else {
                Err((
                    "ttlv.length",
                    format!(
                        "{} has a length of {want}, not {}",
                        super::kind_name(item).unwrap_or("this type"),
                        content.len()
                    ),
                ))
            }
        };
        let word = || u32::from_be_bytes([content[0], content[1], content[2], content[3]]);
        let long = || {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(content);
            i64::from_be_bytes(bytes)
        };
        Ok(match item {
            kind::INTEGER => {
                sized(4)?;
                Value::Int(BigInt::from(word() as i32))
            }
            kind::ENUMERATION | kind::INTERVAL => {
                sized(4)?;
                Value::Int(BigInt::from(word()))
            }
            kind::LONG_INTEGER => {
                sized(8)?;
                Value::Int(BigInt::from(long()))
            }
            kind::BIG_INTEGER => {
                if content.is_empty() {
                    return Err(("ttlv.length", "a Big Integer has no bytes".to_string()));
                }
                Value::Int(BigInt::from_signed_bytes_be(content))
            }
            kind::BOOLEAN => {
                sized(8)?;
                Value::Bool(long() != 0)
            }
            kind::TEXT_STRING => match std::str::from_utf8(content) {
                Ok(text) => Value::Text(text.to_string()),
                Err(_) => {
                    return Err(("ttlv.utf8", "the text is not valid UTF-8".to_string()));
                }
            },
            kind::BYTE_STRING => Value::Bytes,
            kind::DATE_TIME | kind::DATE_TIME_EXTENDED => {
                sized(8)?;
                // Times outside the years 1970 to 9999 stay numbers.
                match time_text(item, long()) {
                    Some(text) => Value::Time(text),
                    None => Value::Int(BigInt::from(long())),
                }
            }
            other => {
                return Err((
                    "ttlv.type",
                    format!("0x{other:02X} is not an item type (1 to 11)"),
                ));
            }
        })
    }
}
