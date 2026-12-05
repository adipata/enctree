//! KMIP TTLV: items of tag (three bytes), type (one), length (four) and
//! value, each padded with zeros to a multiple of eight bytes.
//!
//! The decoder keeps every byte, the padding included, and reports what
//! is not well-formed under the `ttlv` rule set. A file is read as a
//! sequence of items. The names of tags, enumeration values and mask bits
//! come from [`tables`]; what a message means is the business of the
//! KMIP interpreter.

mod decode;
pub mod edit;
pub mod tables;

pub use decode::decode;
pub use tables::{Names, Table};

use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, Label, NodeId, Severity, TtlvHeader, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, RuleSet, Template,
};

pub const ID: FormatId = FormatId("ttlv");

pub struct Ttlv;

/// Bytes of tag, type and length in front of every value.
pub const HEAD: usize = 8;

/// The item types.
pub mod kind {
    pub const STRUCTURE: u8 = 1;
    pub const INTEGER: u8 = 2;
    pub const LONG_INTEGER: u8 = 3;
    pub const BIG_INTEGER: u8 = 4;
    pub const ENUMERATION: u8 = 5;
    pub const BOOLEAN: u8 = 6;
    pub const TEXT_STRING: u8 = 7;
    pub const BYTE_STRING: u8 = 8;
    pub const DATE_TIME: u8 = 9;
    pub const INTERVAL: u8 = 10;
    pub const DATE_TIME_EXTENDED: u8 = 11;
}

const KINDS: [&str; 11] = [
    "Structure",
    "Integer",
    "Long Integer",
    "Big Integer",
    "Enumeration",
    "Boolean",
    "Text String",
    "Byte String",
    "Date-Time",
    "Interval",
    "Date-Time Extended",
];

const RULES: RuleSet = RuleSet {
    id: "ttlv",
    name: "TTLV",
};

/// The rules [`Format::validate`] checks; the decoder reports the rest.
const OWN_RULES: [&str; 4] = [
    "ttlv.padding",
    "ttlv.tag",
    "ttlv.boolean",
    "ttlv.big-integer",
];

/// The tag templates and carried bytes get until the user gives another.
pub const UNUSED: u32 = 0x42_0000;
const DATA: u32 = 0x42_00C2;

/// The name of an item type.
pub fn kind_name(item: u8) -> Option<&'static str> {
    KINDS.get(usize::from(item).checked_sub(1)?).copied()
}

/// Zero bytes after a value of `len` bytes.
pub fn padding(len: usize) -> usize {
    (8 - len % 8) % 8
}

/// A Date-Time (seconds since 1970) or Date-Time Extended (microseconds)
/// as text; `None` outside the years 1970 to 9999.
pub fn time_text(item: u8, value: i64) -> Option<String> {
    if item != kind::DATE_TIME_EXTENDED {
        return crate::interpret::epoch_text(value);
    }
    let text = crate::interpret::epoch_text(value.div_euclid(1_000_000))?;
    let whole = text.strip_suffix(" UTC")?;
    Some(format!("{whole}.{:06} UTC", value.rem_euclid(1_000_000)))
}

fn entry(tag: u32) -> Option<&'static (u32, &'static str, Names)> {
    let at = tables::TAGS.binary_search_by_key(&tag, |(t, ..)| *t).ok()?;
    tables::TAGS.get(at)
}

/// The name the specification gives a tag.
pub fn known_tag(tag: u32) -> Option<&'static str> {
    entry(tag).map(|(_, name, _)| *name)
}

/// A name for any tag: that of the specification, or its digits.
pub fn tag_name(tag: u32) -> String {
    match known_tag(tag) {
        Some(name) => name.to_string(),
        None if tag >> 16 == 0x54 => format!("Extension {tag:06X}"),
        None => format!("Tag {tag:06X}"),
    }
}

/// What the values under a tag are called.
pub fn names(tag: u32) -> Names {
    entry(tag).map_or(Names::None, |(_, _, names)| *names)
}

/// Letters and digits in lower case: how names are compared.
fn squeeze(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// The tag with a name, however it is spaced and capitalised.
pub fn tag_named(name: &str) -> Option<u32> {
    let wanted = squeeze(name);
    tables::TAGS
        .iter()
        .find(|(_, name, _)| squeeze(name) == wanted)
        .map(|(tag, ..)| *tag)
}

/// The name of a value in a table.
pub fn named(table: Table, value: i64) -> Option<&'static str> {
    table
        .iter()
        .find(|(v, _)| *v == value)
        .map(|(_, name)| *name)
}

/// The value with a name in a table.
pub fn value_named(table: Table, name: &str) -> Option<i64> {
    let wanted = squeeze(name);
    table
        .iter()
        .find(|(_, name)| squeeze(name) == wanted)
        .map(|(value, _)| *value)
}

/// The names of the bits set in a mask, and the bits that have none.
pub fn mask_text(table: Table, mask: i64) -> String {
    let mut parts: Vec<String> = table
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| name.to_string())
        .collect();
    let rest = table.iter().fold(mask, |rest, (bit, _)| rest & !bit);
    if rest != 0 {
        parts.push(format!("0x{rest:X}"));
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(" | ")
    }
}

pub(crate) fn ttlv_header(doc: &Document, id: NodeId) -> Option<TtlvHeader> {
    match doc.node(id).header {
        Header::Ttlv(h) => Some(h),
        _ => None,
    }
}

/// Whether a node is an item of this tag.
pub fn has_tag(doc: &Document, id: NodeId, tag: u32) -> bool {
    ttlv_header(doc, id).is_some_and(|h| h.tag == tag)
}

/// The number an Integer, Long Integer, Enumeration or Interval holds.
pub fn number(doc: &Document, id: NodeId) -> Option<i64> {
    let h = ttlv_header(doc, id)?;
    let content = doc.content(id);
    match (h.kind, content.len()) {
        (kind::INTEGER, 4) => Some(i64::from(i32::from_be_bytes(content.try_into().ok()?))),
        (kind::ENUMERATION | kind::INTERVAL, 4) => {
            Some(i64::from(u32::from_be_bytes(content.try_into().ok()?)))
        }
        (kind::LONG_INTEGER, 8) => Some(i64::from_be_bytes(content.try_into().ok()?)),
        _ => None,
    }
}

/// The name of a node's tag, and what its value is called where the
/// tables say.
pub fn label(doc: &Document, id: NodeId) -> Option<Label> {
    let h = ttlv_header(doc, id)?;
    let mut label = Label::new(tag_name(h.tag));
    label.meaning = match (names(h.tag), h.kind, number(doc, id)) {
        (Names::Values(table), kind::ENUMERATION, Some(n)) => named(table, n).map(str::to_string),
        (Names::Mask(table), kind::INTEGER, Some(n)) => Some(mask_text(table, n)),
        _ => None,
    };
    Some(label)
}

/// An item: head, value and padding.
pub fn item(tag: u32, item: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD + value.len() + padding(value.len()));
    write_head(tag, item, value.len(), &mut out);
    out.extend_from_slice(value);
    out.resize(out.len() + padding(value.len()), 0);
    out
}

pub fn structure(tag: u32, items: &[Vec<u8>]) -> Vec<u8> {
    item(tag, kind::STRUCTURE, &items.concat())
}

pub fn integer(tag: u32, value: i32) -> Vec<u8> {
    item(tag, kind::INTEGER, &value.to_be_bytes())
}

pub fn long_integer(tag: u32, value: i64) -> Vec<u8> {
    item(tag, kind::LONG_INTEGER, &value.to_be_bytes())
}

pub fn enumeration(tag: u32, value: u32) -> Vec<u8> {
    item(tag, kind::ENUMERATION, &value.to_be_bytes())
}

pub fn boolean(tag: u32, value: bool) -> Vec<u8> {
    item(tag, kind::BOOLEAN, &u64::from(value).to_be_bytes())
}

pub fn text_string(tag: u32, value: &str) -> Vec<u8> {
    item(tag, kind::TEXT_STRING, value.as_bytes())
}

pub fn byte_string(tag: u32, value: &[u8]) -> Vec<u8> {
    item(tag, kind::BYTE_STRING, value)
}

pub fn date_time(tag: u32, seconds: i64) -> Vec<u8> {
    item(tag, kind::DATE_TIME, &seconds.to_be_bytes())
}

fn write_head(tag: u32, item: u8, len: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&tag.to_be_bytes()[1..]);
    out.push(item);
    // A length beyond four bytes cannot be written; nothing that large is
    // ever held in memory.
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
}

fn encode_node(doc: &Document, id: NodeId, overrides: &ContentOverrides, out: &mut Vec<u8>) {
    let node = doc.node(id);
    let span = node.span;
    let Header::Ttlv(h) = node.header else {
        out.extend_from_slice(&doc.buffer[span.range()]);
        return;
    };
    let mut built = Vec::new();
    let content: &[u8] = if !node.children.is_empty() {
        for &child in &node.children {
            encode_node(doc, child, overrides, &mut built);
        }
        &built
    } else if let Some(replacement) = overrides.get(&id) {
        replacement
    } else {
        &doc.buffer[span.content()]
    };
    // The head says nothing but the length: what is there is kept, also
    // where it says more than follows.
    let same_length = content.len() == span.content_len;
    if same_length {
        out.extend_from_slice(&doc.buffer[span.header()]);
    } else {
        write_head(h.tag, h.kind, content.len(), out);
    }
    out.extend_from_slice(content);
    if same_length {
        out.extend_from_slice(&doc.buffer[span.trailer()]);
    } else {
        out.resize(out.len() + padding(content.len()), 0);
    }
}

impl Format for Ttlv {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "TTLV"
    }

    /// The first item must look like one: a tag of the specification or
    /// of an extension, a type that exists, a length that fits. Clean
    /// input of that shape is unlikely to be anything else.
    fn detect(&self, bytes: &[u8]) -> Confidence {
        let plausible = bytes.len() >= HEAD
            && matches!(bytes[0], 0x42 | 0x54)
            && kind_name(bytes[3]).is_some()
            && u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize
                <= bytes.len() - HEAD;
        if !plausible {
            return Confidence::None;
        }
        let opts = DecodeOpts {
            max_nodes: 50_000,
            ..DecodeOpts::default()
        };
        let doc = decode(bytes, &opts);
        let tagged = doc.roots.iter().all(|&root| {
            ttlv_header(&doc, root).is_some_and(|h| matches!(h.tag >> 16, 0x42 | 0x54))
        });
        if doc.count(Severity::Error) == 0 && tagged {
            Confidence::High
        } else if doc.subtree_severity(doc.roots[0]) < Some(Severity::Error) {
            Confidence::Medium
        } else {
            Confidence::Low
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
        for &root in &doc.roots {
            encode_node(doc, root, overrides, out);
        }
    }

    /// Any byte string may hold another encoding: a certificate, a key.
    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite> {
        doc.live()
            .filter(|(id, node)| {
                node.value == Value::Bytes
                    && node.span.content_len >= 2
                    && ttlv_header(doc, *id).is_some_and(|h| h.kind == kind::BYTE_STRING)
                    && node.max_severity() < Some(Severity::Error)
            })
            .map(|(id, _)| EmbedSite::guess(id))
            .collect()
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        match ttlv_header(doc, id) {
            Some(h) => match kind_name(h.kind) {
                Some(name) => name.to_string(),
                None => format!("type 0x{:02X}", h.kind),
            },
            None => "(undecoded)".to_string(),
        }
    }

    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        let Some(h) = ttlv_header(doc, id) else {
            return Vec::new();
        };
        let span = doc.node(id).span;
        let tag = match known_tag(h.tag) {
            Some(name) => format!("{:06X}  {name}", h.tag),
            None => format!("{:06X}", h.tag),
        };
        vec![
            ("tag", tag),
            (
                "type",
                format!("{:02X}  {}", h.kind, kind_name(h.kind).unwrap_or("unknown")),
            ),
            (
                "length",
                format!("{}, then {} of padding", span.content_len, span.trailer_len),
            ),
        ]
    }

    fn write_header(
        &self,
        doc: &Document,
        id: NodeId,
        content_len: usize,
        out: &mut Vec<u8>,
    ) -> Header {
        let node = doc.node(id);
        match node.header {
            Header::Ttlv(h) => write_head(h.tag, h.kind, content_len, out),
            _ => out.extend_from_slice(&doc.buffer[node.span.header()]),
        }
        node.header
    }

    fn retag(&self, doc: &Document, id: NodeId, header: &Header) -> Option<Vec<u8>> {
        let Header::Ttlv(h) = header else {
            return None;
        };
        ttlv_header(doc, id)?;
        Some(item(h.tag, h.kind, doc.content(id)))
    }

    fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        edit::templates(doc, parent)
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        edit::editors(doc, id)
    }

    fn has_tag_editor(&self, doc: &Document, id: NodeId) -> bool {
        ttlv_header(doc, id).is_some()
    }

    fn edit_hint(&self, kind: EditorKind) -> &'static str {
        match kind {
            EditorKind::Tag => {
                "a tag by name or as six hex digits, then a type to change it: Operation, 540001 Integer"
            }
            EditorKind::Number => {
                "decimal or 0x hex; a name for an enumeration; names joined by | for a mask"
            }
            EditorKind::Time => "YYYY-MM-DD hh:mm:ss (UTC), or a number of seconds since 1970",
            other => other.hint(),
        }
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        edit::edit_text(doc, id, kind)
    }

    fn parse_edit(
        &self,
        doc: &Document,
        id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        edit::parse_edit(doc, id, kind, text)
    }

    fn carrier(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(byte_string(DATA, bytes))
    }

    /// The padding follows from the length of the value.
    fn closing(&self, doc: &Document, id: NodeId, content_len: usize) -> Option<Vec<u8>> {
        ttlv_header(doc, id).map(|_| vec![0; padding(content_len)])
    }

    fn rule_set(&self) -> Option<RuleSet> {
        Some(RULES)
    }

    fn owns_rule(&self, rule_id: &str) -> bool {
        OWN_RULES.contains(&rule_id)
    }

    fn validate(&self, doc: &Document) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        for (id, node) in doc.live() {
            let Header::Ttlv(h) = node.header else {
                continue;
            };
            let mut warn = |rule_id, message: String| {
                found.push(Diagnostic {
                    severity: Severity::Warning,
                    rule_id,
                    message,
                    node: Some(id),
                    byte_range: node.span.range(),
                });
            };
            if !matches!(h.tag >> 16, 0x42 | 0x54) {
                warn(
                    "ttlv.tag",
                    format!(
                        "tag {:06X}: tags start with 42, those of extensions with 54",
                        h.tag
                    ),
                );
            }
            if doc.buffer[node.span.trailer()].iter().any(|&b| b != 0) {
                warn("ttlv.padding", "the padding bytes are not zero".to_string());
            }
            let content = doc.content(id);
            if h.kind == kind::BOOLEAN
                && content.len() == 8
                && u64::from_be_bytes(content.try_into().unwrap_or_default()) > 1
            {
                warn(
                    "ttlv.boolean",
                    "a Boolean is 0 or 1 in eight bytes".to_string(),
                );
            }
            if h.kind == kind::BIG_INTEGER && !content.len().is_multiple_of(8) {
                warn(
                    "ttlv.big-integer",
                    format!(
                        "the length of a Big Integer is a multiple of 8, not {}",
                        content.len()
                    ),
                );
            }
        }
        found
    }

    /// Every item is called by its tag, and a value by its name where the
    /// tables have one.
    fn annotate(&self, doc: &Document) -> Vec<(NodeId, Label)> {
        doc.live()
            .filter_map(|(id, _)| Some((id, label(doc, id)?)))
            .collect()
    }

    /// An interval in days, hours, minutes and seconds.
    fn summary(&self, doc: &Document, id: NodeId) -> Option<String> {
        let h = ttlv_header(doc, id)?;
        let seconds = number(doc, id).filter(|&n| h.kind == kind::INTERVAL && n >= 60)?;
        let parts = [
            (seconds / 86_400, "d"),
            (seconds / 3600 % 24, "h"),
            (seconds / 60 % 60, "m"),
            (seconds % 60, "s"),
        ];
        let spelled: Vec<String> = parts
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, unit)| format!("{n}{unit}"))
            .collect();
        Some(format!("{seconds}  ({})", spelled.join(" ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted_and_names_are_unique() {
        assert!(tables::TAGS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let mut names: Vec<String> = tables::TAGS.iter().map(|(_, n, _)| squeeze(n)).collect();
        names.sort();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count);
        assert_eq!(known_tag(0x42_007B), Some("Response Message"));
        assert_eq!(tag_named("response message"), Some(0x42_007B));
        assert_eq!(tag_named("TemplateAttribute"), Some(0x42_0091));
        assert_eq!(tag_name(0x54_0001), "Extension 540001");
    }

    #[test]
    fn values_and_masks_have_names() {
        let Names::Values(operations) = names(0x42_005C) else {
            panic!("Operation is an enumeration");
        };
        assert_eq!(named(operations, 1), Some("Create"));
        assert_eq!(value_named(operations, "get attributes"), Some(0xB));
        let Names::Mask(usage) = names(0x42_002C) else {
            panic!("Cryptographic Usage Mask is a mask");
        };
        assert_eq!(mask_text(usage, 0xC), "Encrypt | Decrypt");
        assert_eq!(mask_text(usage, 0), "none");
        assert_eq!(mask_text(usage, 0x4000_0001), "Sign | 0x40000000");
    }

    #[test]
    fn items_are_padded_to_eight_bytes() {
        assert_eq!(padding(0), 0);
        assert_eq!(padding(3), 5);
        assert_eq!(padding(8), 0);
        assert_eq!(
            integer(0x42_0020, 8),
            [0x42, 0, 0x20, 2, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 0]
        );
        assert_eq!(text_string(0x42_0020, "Hello World").len(), 24);
        assert_eq!(structure(0x42_0020, &[]).len(), 8);
    }

    #[test]
    fn times() {
        assert_eq!(
            time_text(kind::DATE_TIME, 0x47DA_67F8).unwrap(),
            "2008-03-14 11:56:40 UTC"
        );
        assert_eq!(
            time_text(kind::DATE_TIME_EXTENDED, 1_205_495_800_000_005).unwrap(),
            "2008-03-14 11:56:40.000005 UTC"
        );
        assert_eq!(time_text(kind::DATE_TIME, -1), None);
    }
}
