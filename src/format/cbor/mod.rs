//! CBOR (RFC 8949) as a generic tree of data items.
//!
//! The decoder keeps the form of every argument (a length written in more
//! bytes than needed stays that way), indefinite-length items, tags,
//! simple values and the three float sizes, and reads a file as a sequence
//! of items. Well-formedness is reported under the `cbor` rule set;
//! deterministic encoding is a rule set of its own in [`rules`].
//!
//! A map holds *entries*: nodes without bytes of their own, each with a key
//! and a value as children.

mod decode;
pub mod diag;
pub mod edit;
pub mod rules;

pub use decode::{decode, decode_as};

use crate::core::{
    CborHeader, Confidence, Diagnostic, Document, FormatId, Header, Label, Node, NodeId, Origin,
    Severity, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, RuleSet,
    Template, encode_spans,
};

pub const ID: FormatId = FormatId("cbor");

pub struct Cbor;

/// Reads the head of a data item: the initial byte and the argument bytes
/// that follow it. Fails only when the bytes end inside the head.
pub fn read_head(bytes: &[u8]) -> Result<(CborHeader, usize), String> {
    let Some(&first) = bytes.first() else {
        return Err("truncated: no data item".to_string());
    };
    let (major, info) = (first >> 5, first & 0x1f);
    let extra = match info {
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => 0,
    };
    let Some(octets) = bytes.get(1..1 + extra) else {
        return Err(format!(
            "truncated: {extra} argument byte{} expected",
            if extra == 1 { "" } else { "s" }
        ));
    };
    let arg = match extra {
        0 if info < 24 => u64::from(info),
        0 => 0,
        _ => octets.iter().fold(0u64, |acc, &b| acc << 8 | u64::from(b)),
    };
    Ok((CborHeader { major, info, arg }, 1 + extra))
}

/// The smallest additional information that holds an argument.
pub fn minimal_info(arg: u64) -> u8 {
    match arg {
        0..=23 => arg as u8,
        24..=0xff => 24,
        0x100..=0xffff => 25,
        0x1_0000..=0xffff_ffff => 26,
        _ => 27,
    }
}

/// Writes a head for `arg`. The argument takes as many bytes as `style`
/// says where that is enough, otherwise as few as it needs.
pub fn write_head(major: u8, style: u8, arg: u64, out: &mut Vec<u8>) {
    let minimal = minimal_info(arg);
    let info = match style {
        24..=27 if style > minimal => style,
        _ => minimal,
    };
    out.push(major << 5 | info);
    let extra = match info {
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => 0,
    };
    out.extend_from_slice(&arg.to_be_bytes()[8 - extra..]);
}

/// The value of a half-precision float.
pub fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = i32::from(bits >> 10 & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    let magnitude = match exponent {
        0 => fraction * 2f64.powi(-24),
        31 if fraction == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (fraction + 1024.0) * 2f64.powi(exponent - 25),
    };
    sign * magnitude
}

/// The half-precision float with exactly this value, if there is one.
pub fn f64_to_half(value: f64) -> Option<u16> {
    if value.is_nan() {
        return Some(0x7e00);
    }
    let single = value as f32;
    if f64::from(single) != value {
        return None;
    }
    let bits = single.to_bits();
    let sign = (bits >> 16 & 0x8000) as u16;
    let exponent = (bits >> 23 & 0xff) as i32;
    let fraction = bits & 0x7f_ffff;
    if exponent == 0xff {
        return Some(sign | 0x7c00);
    }
    if exponent == 0 {
        // Zero; a single-precision subnormal is far below half's range.
        return (fraction == 0).then_some(sign);
    }
    let e = exponent - 127;
    if (-14..=15).contains(&e) {
        return (fraction & 0x1fff == 0)
            .then_some(sign | ((e + 15) as u16) << 10 | (fraction >> 13) as u16);
    }
    if (-24..-14).contains(&e) {
        // Subnormal in half precision: the leading one moves into the
        // fraction.
        let shift = (-1 - e) as u32;
        let full = fraction | 0x80_0000;
        return (full & ((1 << shift) - 1) == 0).then_some(sign | (full >> shift) as u16);
    }
    None
}

/// The value of a float item from its additional information (25, 26 or
/// 27) and the bits of its argument.
pub fn float_value(info: u8, bits: u64) -> f64 {
    match info {
        25 => half_to_f64(bits as u16),
        26 => f64::from(f32::from_bits(bits as u32)),
        _ => f64::from_bits(bits),
    }
}

/// A float as diagnostic notation writes it.
pub fn float_text(info: u8, bits: u64) -> String {
    let value = float_value(info, bits);
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value > 0.0 { "Infinity" } else { "-Infinity" }.to_string()
    } else {
        format!("{value:?}")
    }
}

/// The head of the shortest float that holds `value` exactly: additional
/// information and argument.
pub fn shortest_float(value: f64) -> (u8, u64) {
    if let Some(half) = f64_to_half(value) {
        (25, u64::from(half))
    } else if f64::from(value as f32) == value {
        (26, u64::from((value as f32).to_bits()))
    } else {
        (27, value.to_bits())
    }
}

pub(crate) fn cbor_header(doc: &Document, id: NodeId) -> Option<CborHeader> {
    match doc.node(id).header {
        Header::Cbor(h) => Some(h),
        _ => None,
    }
}

pub(crate) fn is_major(doc: &Document, id: NodeId, major: u8) -> bool {
    cbor_header(doc, id).is_some_and(|h| h.major == major)
}

/// A byte string of definite length that decoded without errors.
pub(crate) fn is_bstr(doc: &Document, id: NodeId) -> bool {
    cbor_header(doc, id).is_some_and(|h| h.major == 2 && !h.indefinite())
        && doc.node(id).max_severity() < Some(Severity::Error)
}

/// The parts of a tagged COSE message (RFC 9052), in order.
fn cose_parts(tag: u64) -> Option<(&'static str, &'static [&'static str])> {
    Some(match tag {
        16 => ("COSE_Encrypt0", &["protected", "unprotected", "ciphertext"]),
        17 => ("COSE_Mac0", &["protected", "unprotected", "payload", "tag"]),
        18 => (
            "COSE_Sign1",
            &["protected", "unprotected", "payload", "signature"],
        ),
        96 => (
            "COSE_Encrypt",
            &["protected", "unprotected", "ciphertext", "recipients"],
        ),
        97 => (
            "COSE_Mac",
            &["protected", "unprotected", "payload", "tag", "recipients"],
        ),
        98 => (
            "COSE_Sign",
            &["protected", "unprotected", "payload", "signatures"],
        ),
        _ => return None,
    })
}

/// Whether an array starts the way every COSE structure does: a byte
/// string (the protected header) and a map (the unprotected one).
pub(crate) fn cose_shaped(doc: &Document, id: NodeId) -> bool {
    let node = doc.node(id);
    is_major(doc, id, 4)
        && node.children.len() >= 3
        && is_bstr(doc, node.children[0])
        && is_major(doc, node.children[1], 5)
}

impl Format for Cbor {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "CBOR"
    }

    /// Almost any bytes are a sequence of CBOR items, so only one item
    /// that is a non-empty array, map or tag and fills the input counts as
    /// a clean reading.
    fn detect(&self, bytes: &[u8]) -> Confidence {
        if bytes.is_empty() {
            return Confidence::None;
        }
        let opts = DecodeOpts {
            max_nodes: 50_000,
            ..DecodeOpts::default()
        };
        let doc = decode(bytes, &opts);
        let errors = doc.count(Severity::Error);
        let structured = |id: NodeId| {
            let node = doc.node(id);
            node.value == Value::Container && !node.children.is_empty()
        };
        match doc.roots.as_slice() {
            [root] if errors == 0 && structured(*root) => Confidence::High,
            _ if errors == 0 => Confidence::Low,
            [root, ..]
                if doc.subtree_severity(*root) < Some(Severity::Error) && structured(*root) =>
            {
                Confidence::Low
            }
            _ => Confidence::None,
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
        encode_spans(self, doc, overrides, out);
    }

    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite> {
        let firm = |node: NodeId, format: FormatId| EmbedSite {
            node,
            wrapper: None,
            format: Some(format),
            origin: Origin::Interpreter,
            kind: Some(if format == ID {
                "COSE header"
            } else {
                "Certificate"
            }),
        };
        let mut sites = Vec::new();
        let mut taken = std::collections::HashSet::new();
        for (id, node) in doc.live() {
            // The protected header of a COSE structure is a map in a byte
            // string.
            if cose_shaped(doc, id) {
                let protected = node.children[0];
                if self.detect(doc.content(protected)) == Confidence::High
                    && doc.content(protected)[0] >> 5 == 5
                {
                    taken.insert(protected);
                    sites.push(firm(protected, ID));
                }
            }
            // x5bag (32) and x5chain (33): a certificate, or an array of
            // them.
            if node.header == Header::CborPair
                && let [key, value] = node.children.as_slice()
                && matches!(doc.node(*key).value, Value::Int(ref n) if *n == 32.into() || *n == 33.into())
            {
                let certificate =
                    |id: NodeId| is_bstr(doc, id) && doc.content(id).first() == Some(&0x30);
                let holders: Vec<NodeId> = if is_major(doc, *value, 4) {
                    doc.node(*value).children.clone()
                } else {
                    vec![*value]
                };
                for holder in holders.into_iter().filter(|&h| certificate(h)) {
                    taken.insert(holder);
                    sites.push(firm(holder, FormatId("ber")));
                }
            }
        }
        // Any other byte string may hold an encoding: a guess.
        for (id, node) in doc.live() {
            if is_bstr(doc, id) && node.span.content_len >= 2 && !taken.contains(&id) {
                sites.push(EmbedSite::guess(id));
            }
        }
        sites
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        let h = match doc.node(id).header {
            Header::Cbor(h) => h,
            Header::CborPair => return "entry".to_string(),
            _ => return "(undecoded)".to_string(),
        };
        let name = match (h.major, h.info) {
            (0, _) => "uint",
            (1, _) => "nint",
            (2, _) => "bstr",
            (3, _) => "tstr",
            (4, _) => "array",
            (5, _) => "map",
            (6, _) => return format!("tag({})", h.arg),
            (_, 20 | 21) => "bool",
            (_, 22) => "null",
            (_, 23) => "undefined",
            (_, 25) => "float16",
            (_, 26) => "float32",
            (_, 27) => "float64",
            _ => return format!("simple({})", h.arg),
        };
        if h.indefinite() {
            format!("{name} (indefinite)")
        } else {
            name.to_string()
        }
    }

    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        let mut lines = Vec::new();
        if let Some(h) = cbor_header(doc, id) {
            let argument = match h.info {
                0..=23 => "in the initial byte".to_string(),
                24 => "1 byte".to_string(),
                25 => "2 bytes".to_string(),
                26 => "4 bytes".to_string(),
                27 => "8 bytes".to_string(),
                _ => "indefinite length".to_string(),
            };
            lines.push((
                "head",
                format!("major type {}, argument {argument}", h.major),
            ));
        }
        let notation = diag::print(doc, id, 400);
        if !notation.is_empty() {
            lines.push(("diag", notation));
        }
        lines
    }

    fn write_header(
        &self,
        doc: &Document,
        id: NodeId,
        content_len: usize,
        out: &mut Vec<u8>,
    ) -> Header {
        edit::rewrite_header(doc, id, content_len, out)
    }

    fn retag(&self, doc: &Document, id: NodeId, header: &Header) -> Option<Vec<u8>> {
        edit::retag(doc, id, header)
    }

    fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        edit::templates(doc, parent)
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        edit::editors(doc, id)
    }

    /// The "tag" of a tag item is its number.
    fn has_tag_editor(&self, doc: &Document, id: NodeId) -> bool {
        is_major(doc, id, 6)
    }

    fn edit_hint(&self, kind: EditorKind) -> &'static str {
        match kind {
            EditorKind::Tag => "the tag number",
            EditorKind::Number => "a number; decimal or 0x hex for integers",
            EditorKind::Notation => {
                "diagnostic notation, e.g. {1: -7, \"kid\": h'3131'}, [1, 2], 18([...])"
            }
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
        let mut out = Vec::with_capacity(bytes.len() + 9);
        write_head(2, 0, bytes.len() as u64, &mut out);
        out.extend_from_slice(bytes);
        Some(out)
    }

    fn decode_under(
        &self,
        doc: &Document,
        parent: Option<NodeId>,
        bytes: &[u8],
        opts: &DecodeOpts,
    ) -> Document {
        let pairs = parent.is_some_and(|p| is_major(doc, p, 5));
        decode_as(bytes, opts, pairs)
    }

    fn arity(&self, doc: &Document, parent: NodeId) -> Option<usize> {
        match doc.node(parent).header {
            Header::CborPair => Some(2),
            Header::Cbor(h) if h.major == 6 => Some(1),
            _ => None,
        }
    }

    fn accepts(&self, doc: &Document, parent: Option<NodeId>, child: &Node) -> Result<(), String> {
        let in_map = parent.is_some_and(|p| is_major(doc, p, 5));
        if in_map && (child.header != Header::CborPair || child.children.len() != 2) {
            return Err("a map holds entries: a key and a value each".to_string());
        }
        Ok(())
    }

    /// The count in the head of an array or a map.
    fn header_stale(&self, doc: &Document, id: NodeId) -> bool {
        let node = doc.node(id);
        match node.header {
            Header::Cbor(h) if matches!(h.major, 4 | 5) && !h.indefinite() => {
                h.arg != node.children.len() as u64
            }
            _ => false,
        }
    }

    /// A length that became definite has no break.
    fn trailer(&self, doc: &Document, id: NodeId) -> Option<Vec<u8>> {
        let node = doc.node(id);
        match node.header {
            Header::Cbor(h) if !h.indefinite() && node.span.trailer_len > 0 => Some(Vec::new()),
            _ => None,
        }
    }

    fn rule_set(&self) -> Option<RuleSet> {
        Some(rules::RULES)
    }

    fn owns_rule(&self, rule_id: &str) -> bool {
        rule_id.starts_with("det.") || rule_id == "cbor.duplicate-key"
    }

    fn validate(&self, doc: &Document) -> Vec<Diagnostic> {
        rules::check(doc)
    }

    /// The parts of COSE messages. A tagged message is named in full; an
    /// untagged array of the same shape only as far as the shape tells.
    fn annotate(&self, doc: &Document) -> Vec<(NodeId, Label)> {
        let label = |name: &str, description: String| Label::described(name, description);
        let mut labels = Vec::new();
        let mut named = std::collections::HashSet::new();
        let mut parts =
            |labels: &mut Vec<(NodeId, Label)>, array: NodeId, message: &str, names: &[&str]| {
                for (&part, name) in doc.node(array).children.iter().zip(names) {
                    if named.insert(part) {
                        labels.push((part, label(name, format!("{message} {name}"))));
                    }
                }
            };
        for (id, node) in doc.live() {
            let Some(h) = cbor_header(doc, id) else {
                continue;
            };
            if h.major == 6
                && let Some((message, names)) = cose_parts(h.arg)
                && let [array] = node.children.as_slice()
                && cose_shaped(doc, *array)
            {
                labels.push((id, label(message, "COSE message (RFC 9052)".to_string())));
                parts(&mut labels, *array, message, names);
                // Signatures and recipients are arrays of structures of
                // their own.
                let (list, item, inner): (usize, &str, &[&str]) = match h.arg {
                    98 => (
                        3,
                        "COSE_Signature",
                        &["protected", "unprotected", "signature"],
                    ),
                    96 => (
                        3,
                        "COSE_recipient",
                        &["protected", "unprotected", "ciphertext"],
                    ),
                    97 => (
                        4,
                        "COSE_recipient",
                        &["protected", "unprotected", "ciphertext"],
                    ),
                    _ => continue,
                };
                let Some(&list) = doc.node(*array).children.get(list) else {
                    continue;
                };
                for &entry in &doc.node(list).children {
                    if cose_shaped(doc, entry) {
                        parts(&mut labels, entry, item, inner);
                    }
                }
            }
        }
        for (id, _) in doc.live() {
            if cose_shaped(doc, id) {
                parts(&mut labels, id, "COSE", &["protected", "unprotected"]);
            }
        }
        labels
    }

    fn canonical(&self, doc: &Document, id: NodeId) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        rules::canonical(doc, id, &mut out);
        Some(out)
    }

    fn summary(&self, doc: &Document, id: NodeId) -> Option<String> {
        (doc.node(id).header == Header::CborPair).then(|| diag::print(doc, id, 80))
    }

    fn notation(&self) -> Option<&'static str> {
        Some("diagnostic notation")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_precision() {
        for (bits, value) in [
            (0x0000u16, 0.0),
            (0x3c00, 1.0),
            (0x3e00, 1.5),
            (0x7bff, 65504.0),
            (0x0001, 5.960464477539063e-8),
            (0x0400, 0.00006103515625),
            (0xc400, -4.0),
            (0x7c00, f64::INFINITY),
            (0xfc00, f64::NEG_INFINITY),
        ] {
            assert_eq!(half_to_f64(bits), value, "{bits:04x}");
            assert_eq!(f64_to_half(value), Some(bits), "{value}");
        }
        assert!(half_to_f64(0x7e00).is_nan());
        assert_eq!(f64_to_half(-0.0), Some(0x8000));
        assert_eq!(f64_to_half(100000.0), None);
        assert_eq!(f64_to_half(1.1), None);
        assert_eq!(f64_to_half(5.960464477539063e-8 / 2.0), None);
    }

    #[test]
    fn floats_take_the_shortest_form() {
        assert_eq!(shortest_float(1.5), (25, 0x3e00));
        assert_eq!(shortest_float(100000.0), (26, 0x47c3_5000));
        assert_eq!(shortest_float(1.1), (27, 0x3ff1_9999_9999_999a));
        assert_eq!(shortest_float(f64::NAN), (25, 0x7e00));
        assert_eq!(float_text(26, 0x47c3_5000), "100000.0");
        assert_eq!(float_text(27, 0x7e37_e43c_8800_759c), "1e300");
        assert_eq!(float_text(25, 0xfc00), "-Infinity");
    }

    #[test]
    fn heads() {
        let mut out = Vec::new();
        write_head(0, 0, 500, &mut out);
        assert_eq!(out, [0x19, 0x01, 0xf4]);
        // A wider argument is kept as a style; a narrower one cannot be.
        out.clear();
        write_head(2, 26, 5, &mut out);
        assert_eq!(out, [0x5a, 0, 0, 0, 5]);
        out.clear();
        write_head(2, 24, 70000, &mut out);
        assert_eq!(out, [0x5a, 0, 1, 0x11, 0x70]);
        assert_eq!(read_head(&[0x19, 0x01, 0xf4]).unwrap().0.arg, 500);
        assert!(read_head(&[0x19, 0x01]).is_err());
    }
}
