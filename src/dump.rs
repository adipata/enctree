//! A node and everything under it as a table of text, to keep in a file
//! or to paste into a report: where each node starts, how long its
//! content is, how many bytes its length takes, and its type and value
//! indented by depth.

use crate::core::render::{pretty_time, printable};
use crate::core::{Document, Header, LengthForm, Node, NodePath, Origin, Value};
use crate::registry::Registry;

/// Spaces per level, and in front of the outermost node.
const INDENT: usize = 3;
/// Values longer than this go on lines of their own, this many
/// characters (32 bytes of hex) to a line.
const CHUNK: usize = 64;
/// The rule under the column titles is at least this wide.
const RULE: usize = 90;

/// One line of the table. Lines that continue a value have no numbers.
struct Row {
    offset: Option<usize>,
    length: Option<usize>,
    length_bytes: Option<usize>,
    text: String,
}

impl Row {
    fn text(depth: usize, text: &str) -> Self {
        Row {
            offset: None,
            length: None,
            length_bytes: None,
            text: format!("{}{text}", " ".repeat(INDENT * (depth + 1))),
        }
    }
}

/// What is written for the value of a node.
enum Shown {
    Nothing,
    /// On the line of the node, as it is.
    Plain(String),
    /// On the line of the node in quotes, or below it when it is long.
    Value(String),
    /// Always below the node, after a prefix.
    Below(String, String),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes the length of a node is written in.
fn length_bytes(node: &Node) -> Option<usize> {
    match node.header {
        Header::Ber(h) => Some(match h.length_form {
            LengthForm::Short | LengthForm::Indefinite => 1,
            LengthForm::Long(n) => 1 + usize::from(n),
        }),
        Header::Ttlv(_) => Some(4),
        // The length is in or after the initial byte.
        Header::Cbor(_) => Some(node.span.header_len.saturating_sub(1)),
        Header::Raw => Some(0),
        _ => None,
    }
}

/// Where the buffer of the layer reached through `hosts` starts, counted
/// in the nearest layer above whose bytes hold it as it is. Layers decoded
/// from text (Base64, hex) start again at 0.
fn layer_base(doc: &Document, path: &NodePath) -> usize {
    let mut base = 0;
    let mut layer = doc;
    for &host in path.hosts.iter() {
        let Some(node) = layer.nodes.get(host) else {
            break;
        };
        let Some(embedded) = &node.embedded else {
            break;
        };
        base = if embedded.steps.is_empty() {
            base + node.span.content().start + embedded.skip
        } else {
            0
        };
        layer = &embedded.doc;
    }
    base
}

fn shown(registry: &Registry, layer: &Document, path: &NodePath, descends: bool) -> Shown {
    let node = layer.node(path.id);
    let content = layer.content(path.id);
    if descends {
        return match node.value {
            Value::BitString { unused_bits } if node.children.is_empty() => {
                Shown::Plain(format!("(unused bits: {unused_bits})"))
            }
            _ => Shown::Nothing,
        };
    }
    let special = registry
        .format(layer.format)
        .and_then(|f| f.summary(layer, path.id));
    if let Some(summary) = special {
        return Shown::Value(summary);
    }
    let meaning = node.label.as_ref().is_some_and(|l| l.meaning.is_some());
    let text = match &node.value {
        Value::Container | Value::Null => return Shown::Nothing,
        Value::Wrapped => printable(String::from_utf8_lossy(content).trim_end()),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        // A BER INTEGER is of any size: its octets say most.
        Value::Int(_) if matches!(node.header, Header::Ber(_)) => hex(content),
        Value::Int(n) => n.to_string(),
        Value::Invalid => hex(content),
        // Bytes an interpretation can read are shown as read.
        Value::Bytes if meaning => return Shown::Nothing,
        Value::Bytes => hex(content),
        Value::BitString { unused_bits } => {
            return Shown::Below(
                format!("Unused bits: {unused_bits} : "),
                hex(content.get(1..).unwrap_or(&[])),
            );
        }
        Value::Float(s) => s.clone(),
        Value::Simple(n) => n.to_string(),
        Value::Text(s) => printable(s),
        Value::Oid(s) => match crate::oid::lookup(s) {
            Some(entry) => format!("{} ({s})", entry.name),
            None => s.clone(),
        },
        Value::Time(s) => pretty_time(s).unwrap_or_else(|| printable(s)),
    };
    if text.is_empty() {
        Shown::Nothing
    } else {
        Shown::Value(text)
    }
}

/// `text` in pieces of at most `first` and then `CHUNK` characters.
fn chunks(text: &str, first: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let (head, rest) = chars.split_at(first.min(chars.len()));
    let mut lines = vec![head.iter().collect::<String>()];
    lines.extend(rest.chunks(CHUNK).map(|c| c.iter().collect::<String>()));
    lines
}

/// The table for the node at `root` and what the tree shows under it.
/// Offsets count from the start of the file wherever the bytes of a
/// nested document are in the file as they are; a document decoded from
/// text has offsets of its own, and a line says so. A nested document
/// that is only a guess is included when `open_guess` says so for its
/// host.
pub fn dump(
    registry: &Registry,
    doc: &Document,
    root: &NodePath,
    open_guess: &dyn Fn(&NodePath) -> bool,
) -> String {
    let mut rows: Vec<Row> = Vec::new();
    let mut stack = vec![(root.clone(), 0usize, layer_base(doc, root))];
    while let Some((path, depth, base)) = stack.pop() {
        let Some((layer, node)) = doc.resolve(&path) else {
            continue;
        };
        let guess = node.children.is_empty()
            && node
                .embedded
                .as_ref()
                .is_some_and(|e| e.origin == Origin::Suggested);
        let children = if guess && !open_guess(&path) {
            Vec::new()
        } else {
            doc.children_of(&path)
        };

        let mut text = " ".repeat(INDENT * (depth + 1));
        if let Some(label) = &node.label {
            text.push_str(&printable(&label.name));
            text.push(' ');
        }
        text.push_str(&registry.type_name(layer, path.id));
        text.push_str(" :");
        let mut below = Vec::new();
        match shown(registry, layer, &path, !children.is_empty()) {
            Shown::Nothing => {}
            Shown::Plain(value) => text.push_str(&format!(" {value}")),
            Shown::Value(value) if value.chars().count() <= CHUNK => {
                text.push_str(&format!(" '{value}'"));
            }
            Shown::Value(value) => below = chunks(&value, CHUNK),
            Shown::Below(prefix, value) => {
                let first = CHUNK.saturating_sub(prefix.chars().count());
                below = chunks(&value, first);
                below[0].insert_str(0, &prefix);
            }
        }
        if let Some(meaning) = node.label.as_ref().and_then(|l| l.meaning.as_deref()) {
            let meaning = printable(meaning);
            text.push_str(&match node.value {
                Value::Bytes => format!(" '{meaning}'"),
                _ => format!(" ({meaning})"),
            });
        }
        rows.push(Row {
            offset: Some(base + node.span.offset),
            length: Some(node.span.content_len),
            length_bytes: length_bytes(node),
            text,
        });
        rows.extend(below.iter().map(|line| Row::text(depth + 1, line)));

        // Under a node without children of its own is the document
        // decoded from its content.
        let mut inner = base;
        if node.children.is_empty()
            && !children.is_empty()
            && let Some(embedded) = &node.embedded
        {
            if embedded.steps.is_empty() {
                inner = base + node.span.content().start + embedded.skip;
            } else {
                inner = 0;
                rows.push(Row::text(
                    depth + 1,
                    &format!(
                        "({}: offsets below count from the start of the decoded bytes)",
                        registry.describe_embedded(embedded)
                    ),
                ));
            }
        }
        stack.extend(
            children
                .into_iter()
                .rev()
                .map(|child| (child, depth + 1, inner)),
        );
    }

    let digits = |values: &mut dyn Iterator<Item = Option<usize>>, least: usize| {
        values
            .flatten()
            .map(|n| n.to_string().len())
            .max()
            .unwrap_or(0)
            .max(least)
    };
    let offset = digits(&mut rows.iter().map(|r| r.offset), "Offset".len());
    let length = digits(&mut rows.iter().map(|r| r.length), "Length".len());
    let bytes = "LenByte".len();
    let number = |n: Option<usize>, width: usize| match n {
        Some(n) => format!("{n:>width$}"),
        None => " ".repeat(width),
    };
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            format!(
                "{}|{}|{}|{}",
                number(row.offset, offset),
                number(row.length, length),
                number(row.length_bytes, bytes),
                row.text
            )
        })
        .collect();
    let columns = offset + length + bytes + 3;
    let widest = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let rule = widest.saturating_sub(columns).max(RULE);
    let mut out = format!(
        "{:>offset$}|{:>length$}|{:>bytes$}|\n{}+{}+{}+{}\n",
        "Offset",
        "Length",
        "LenByte",
        "=".repeat(offset),
        "=".repeat(length),
        "=".repeat(bytes),
        "=".repeat(rule),
    );
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    out
}
