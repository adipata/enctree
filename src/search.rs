//! Search over a document and the documents nested in it.
//!
//! A query matches a node when it occurs, ignoring case, in the node's
//! field name, type name or value (text, number in decimal, OID in dotted
//! form or by its name in the registry, time). A query that reads as hex bytes also matches the deepest
//! node at each place the bytes occur.

use std::collections::HashSet;
use std::sync::Arc;

use crate::core::render::pretty_time;
use crate::core::{Document, Node, NodeId, NodePath, Value};
use crate::registry::Registry;

/// Bytes a query stands for, if it reads as hex: at least two bytes of hex
/// digits, optionally separated by spaces or colons, or any number of bytes
/// after `0x`.
pub fn byte_pattern(query: &str) -> Option<Vec<u8>> {
    let query = query.trim();
    let (digits, prefixed) = match query
        .strip_prefix("0x")
        .or_else(|| query.strip_prefix("0X"))
    {
        Some(rest) => (rest, true),
        None => (query, false),
    };
    let digits: Vec<u8> = digits
        .bytes()
        .filter(|b| !matches!(b, b' ' | b':'))
        .collect();
    let long_enough = digits.len() >= if prefixed { 2 } else { 4 };
    if !long_enough || !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some((high << 4 | low) as u8)
        })
        .collect()
}

fn text_matches(
    registry: &Registry,
    layer: &Document,
    id: NodeId,
    node: &Node,
    needle: &str,
) -> bool {
    let contains = |text: &str| text.to_lowercase().contains(needle);
    // The name an interpretation gives, and what it reads the value as.
    if node
        .label
        .as_ref()
        .is_some_and(|l| contains(&l.name) || l.meaning.as_ref().is_some_and(|m| contains(m)))
    {
        return true;
    }
    if contains(&registry.type_name(layer, id)) {
        return true;
    }
    match &node.value {
        Value::Text(s) | Value::Float(s) => contains(s),
        Value::Oid(s) => contains(s) || crate::oid::matches(s, needle),
        Value::Time(s) => contains(s) || pretty_time(s).is_some_and(|p| contains(&p)),
        // Decimal of a huge number is slow to produce; hex search finds it.
        Value::Int(n) if n.bits() <= 4096 => n.to_string().contains(needle),
        Value::Bool(b) => contains(if *b { "TRUE" } else { "FALSE" }),
        _ => false,
    }
}

/// Collects, for every layer, the deepest node at each occurrence of
/// `pattern` in that layer's buffer.
fn byte_hits(doc: &Document, hosts: &Arc<[NodeId]>, pattern: &[u8], out: &mut HashSet<NodePath>) {
    let first = pattern[0];
    let buffer = &doc.buffer;
    let mut from = 0;
    while let Some(i) = buffer[from..].iter().position(|&b| b == first) {
        let at = from + i;
        if buffer[at..].starts_with(pattern)
            && let Some(id) = doc.deepest_node_at(at)
        {
            out.insert(NodePath {
                hosts: hosts.clone(),
                id,
            });
        }
        from = at + 1;
    }
    for (id, node) in doc.live() {
        if let Some(embedded) = &node.embedded {
            let inner: Arc<[NodeId]> = hosts.iter().copied().chain([id]).collect();
            byte_hits(&embedded.doc, &inner, pattern, out);
        }
    }
}

/// The nodes matching `query`, in tree order. An empty query matches
/// nothing.
pub fn find(registry: &Registry, doc: &Document, query: &str) -> Vec<NodePath> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut by_bytes = HashSet::new();
    if let Some(pattern) = byte_pattern(query) {
        byte_hits(doc, &Arc::from([]), &pattern, &mut by_bytes);
    }
    let mut hits = Vec::new();
    doc.walk(|path, layer, node| {
        if by_bytes.contains(path) || text_matches(registry, layer, path.id, node, &needle) {
            hits.push(path.clone());
        }
    });
    hits
}

#[cfg(test)]
mod tests {
    use super::byte_pattern;

    #[test]
    fn hex_queries() {
        assert_eq!(byte_pattern("2a8648"), Some(vec![0x2a, 0x86, 0x48]));
        assert_eq!(byte_pattern("2A 86:48"), Some(vec![0x2a, 0x86, 0x48]));
        assert_eq!(byte_pattern("0x05"), Some(vec![0x05]));
        // Too short to be meant as bytes, odd, or not hex at all.
        assert_eq!(byte_pattern("05"), None);
        assert_eq!(byte_pattern("2a864"), None);
        assert_eq!(byte_pattern("serial"), None);
        assert_eq!(byte_pattern(""), None);
    }
}
