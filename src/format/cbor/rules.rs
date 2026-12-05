//! Deterministic encoding (RFC 8949 section 4.2) as a rule set on top of
//! CBOR, and the rewriting of an item into that form. Duplicate map keys
//! are found here too: like the order of keys they depend on how items
//! relate, so they are worked out again after every edit.

use std::collections::HashSet;

use super::edit::float_of;
use super::{cbor_header, minimal_info, shortest_float, write_head};
use crate::core::{Diagnostic, Document, Header, NodeId, Severity, Value};
use crate::format::RuleSet;

pub const RULES: RuleSet = RuleSet {
    id: "det",
    name: "deterministic CBOR",
};

/// The bytes of a map entry's key.
fn key_bytes(doc: &Document, entry: NodeId) -> Option<&[u8]> {
    let key = *doc.node(entry).children.first()?;
    doc.buffer.get(doc.node(key).span.range())
}

pub fn check(doc: &Document) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for id in doc.tree_order() {
        let node = doc.node(id);
        let Header::Cbor(h) = node.header else {
            continue;
        };
        let span = node.span;
        let mut report = |severity, rule_id: &'static str, message: &str, header_only: bool| {
            found.push(Diagnostic {
                severity,
                rule_id,
                message: message.to_string(),
                node: Some(id),
                byte_range: if header_only {
                    span.header()
                } else {
                    span.range()
                },
            });
        };
        let info = |rule_id, message: &str| (Severity::Info, rule_id, message.to_string());
        let mut notes = Vec::new();
        if h.indefinite() {
            notes.push(info(
                "det.indefinite",
                "deterministic encoding does not allow indefinite lengths",
            ));
        } else if h.major != 7 && (24..=27).contains(&h.info) && h.info > minimal_info(h.arg) {
            notes.push(info(
                "det.argument",
                "the argument is not written in the fewest bytes",
            ));
        }
        if let Some(value) = float_of(&h)
            && shortest_float(value).0 < h.info
        {
            notes.push(info("det.float", "a shorter float holds the same value"));
        }
        for (severity, rule_id, message) in notes {
            report(severity, rule_id, &message, true);
        }
        if h.major == 5 {
            let keys: Vec<&[u8]> = node
                .children
                .iter()
                .filter_map(|&entry| key_bytes(doc, entry))
                .collect();
            if keys.windows(2).any(|pair| pair[0] > pair[1]) {
                report(
                    Severity::Info,
                    "det.map-order",
                    "the keys of the map are not in the order of their encodings",
                    false,
                );
            }
            let mut seen = HashSet::new();
            if keys.iter().any(|key| !seen.insert(*key)) {
                report(
                    Severity::Warning,
                    "cbor.duplicate-key",
                    "the map has the same key more than once",
                    false,
                );
            }
        }
    }
    found
}

/// The chunks of an indefinite-length string, joined. `None` when
/// something in it is not a chunk.
fn joined(doc: &Document, id: NodeId) -> Option<Vec<u8>> {
    let major = cbor_header(doc, id)?.major;
    let mut out = Vec::new();
    for &child in &doc.node(id).children {
        let h = cbor_header(doc, child)?;
        if h.major != major || h.indefinite() {
            return None;
        }
        out.extend_from_slice(doc.content(child));
    }
    Some(out)
}

/// The deterministic encoding of an item and everything under it. Bytes
/// that could not be decoded are kept as they are.
pub fn canonical(doc: &Document, id: NodeId, out: &mut Vec<u8>) {
    let node = doc.node(id);
    let h = match node.header {
        Header::Cbor(h) => h,
        Header::CborPair => {
            for &child in &node.children {
                canonical(doc, child, out);
            }
            return;
        }
        _ => {
            out.extend_from_slice(&doc.buffer[node.span.range()]);
            return;
        }
    };
    match h.major {
        2 | 3 if node.value == Value::Container => match joined(doc, id) {
            Some(bytes) => {
                write_head(h.major, 0, bytes.len() as u64, out);
                out.extend_from_slice(&bytes);
            }
            None => out.extend_from_slice(&doc.buffer[node.span.range()]),
        },
        2 | 3 => {
            write_head(h.major, 0, node.span.content_len as u64, out);
            out.extend_from_slice(doc.content(id));
        }
        4 => {
            write_head(4, 0, node.children.len() as u64, out);
            for &child in &node.children {
                canonical(doc, child, out);
            }
        }
        5 => {
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = node
                .children
                .iter()
                .map(|&entry| {
                    let mut parts = doc.node(entry).children.iter().map(|&part| {
                        let mut bytes = Vec::new();
                        canonical(doc, part, &mut bytes);
                        bytes
                    });
                    let key = parts.next().unwrap_or_default();
                    (key, parts.flatten().collect())
                })
                .collect();
            // Stable: entries with the same key stay in the order they
            // had.
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            write_head(5, 0, entries.len() as u64, out);
            for (key, value) in entries {
                out.extend_from_slice(&key);
                out.extend_from_slice(&value);
            }
        }
        6 => {
            write_head(6, 0, h.arg, out);
            for &child in &node.children {
                canonical(doc, child, out);
            }
        }
        7 => match float_of(&h) {
            Some(value) => {
                let (info, bits) = shortest_float(value);
                out.push(0xe0 | info);
                let extra = 1usize << (info - 24);
                out.extend_from_slice(&bits.to_be_bytes()[8 - extra..]);
            }
            None => out.extend_from_slice(&doc.buffer[node.span.range()]),
        },
        _ => write_head(h.major, 0, h.arg, out),
    }
}
