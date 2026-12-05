//! Editing CBOR: which editors suit an item, how typed input becomes
//! bytes, and what can be created.
//!
//! Integers, floats and simple values have no content: their value is in
//! the head. Editing one therefore replaces the whole item.

use num_bigint::BigInt;

use super::{cbor_header, diag, float_text, float_value, shortest_float, write_head};
use crate::core::{CborHeader, Document, Header, NodeId};
use crate::format::{Edit, EditError, EditorKind, Template};

pub fn editors(doc: &Document, id: NodeId) -> Vec<EditorKind> {
    use EditorKind::*;
    let h = match doc.node(id).header {
        Header::Cbor(h) => h,
        // An entry is typed as `key: value`.
        Header::CborPair => return vec![Notation],
        _ => return Vec::new(),
    };
    match (h.major, h.info) {
        (0 | 1, _) => vec![Number],
        (2, 0..=27) => vec![Hex, Text],
        (3, 0..=27) => vec![Text, Hex],
        (7, 20 | 21) => vec![Toggle],
        (7, 25..=27) => vec![Number],
        _ => Vec::new(),
    }
}

pub fn edit_text(doc: &Document, id: NodeId, kind: EditorKind) -> String {
    let Some(h) = cbor_header(doc, id) else {
        return match kind {
            EditorKind::Notation => diag::print(doc, id, usize::MAX),
            _ => String::new(),
        };
    };
    match kind {
        EditorKind::Number => match h.major {
            0 => h.arg.to_string(),
            1 => (-1 - i128::from(h.arg)).to_string(),
            _ => float_text(h.info, h.arg),
        },
        EditorKind::Text => String::from_utf8_lossy(doc.content(id)).into_owned(),
        EditorKind::Tag => h.arg.to_string(),
        EditorKind::Notation => diag::print(doc, id, usize::MAX),
        _ => String::new(),
    }
}

/// The head of an integer: major type and argument. `None` when the
/// number does not fit in 64 bits.
pub(super) fn integer_head(n: &BigInt) -> Option<(u8, u64)> {
    if let Ok(arg) = u64::try_from(n) {
        return Some((0, arg));
    }
    u64::try_from(-1 - n).ok().map(|arg| (1, arg))
}

/// Decimal or `0x` hex, with an optional sign.
pub(super) fn parse_integer(text: &str) -> Option<BigInt> {
    let compact: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    let (negative, digits) = match compact.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, compact.strip_prefix('+').unwrap_or(&compact)),
    };
    let (digits, radix) = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => (hex, 16),
        None => (digits, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let magnitude = BigInt::parse_bytes(digits.as_bytes(), radix)?;
    Some(if negative { -magnitude } else { magnitude })
}

/// A float as typed: a decimal number, `NaN`, `Infinity` or `-Infinity`.
pub(super) fn parse_float(text: &str) -> Option<f64> {
    let text = text.trim();
    match text {
        "NaN" => Some(f64::NAN),
        "Infinity" | "+Infinity" => Some(f64::INFINITY),
        "-Infinity" => Some(f64::NEG_INFINITY),
        _ => {
            let numeric = !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'));
            text.parse::<f64>().ok().filter(|_| numeric)
        }
    }
}

/// The head of a float holding `value`: in the size `style` (additional
/// information) when that holds it exactly, else in the shortest that
/// does.
fn float_head(value: f64, style: u8, out: &mut Vec<u8>) {
    let (shortest, bits) = shortest_float(value);
    let (info, bits) = match style {
        27 if shortest < 27 => (27, value.to_bits()),
        26 if shortest < 26 => (26, u64::from((value as f32).to_bits())),
        _ => (shortest, bits),
    };
    out.push(0xe0 | info);
    let extra = 1usize << (info - 24);
    out.extend_from_slice(&bits.to_be_bytes()[8 - extra..]);
}

pub fn parse_edit(
    doc: &Document,
    id: NodeId,
    kind: EditorKind,
    text: &str,
) -> Result<Edit, EditError> {
    let pair = doc.node(id).header == Header::CborPair;
    if kind == EditorKind::Notation {
        return diag::parse(text, pair)
            .map(Edit::Node)
            .map_err(EditError::new);
    }
    let Some(h) = cbor_header(doc, id) else {
        return Err(EditError::new("the node has no head; use the raw editor"));
    };
    // New and changed items are written the short way when the document
    // asks for canonical form.
    let style = if doc.canonical { 0 } else { h.info };
    let mut out = Vec::new();
    match kind {
        EditorKind::Number if h.major == 7 => {
            let value = parse_float(text)
                .ok_or_else(|| EditError::new(format!("\"{}\" is not a number", text.trim())))?;
            float_head(value, style, &mut out);
            Ok(Edit::Node(out))
        }
        EditorKind::Number => {
            let n = parse_integer(text).ok_or_else(|| {
                EditError::new(format!(
                    "\"{}\" is not an integer; use decimal or 0x hex",
                    text.trim()
                ))
            })?;
            let (major, arg) = integer_head(&n).ok_or_else(|| {
                EditError::new(
                    "the number does not fit in 64 bits; type it in the notation editor for a bignum",
                )
            })?;
            write_head(major, style, arg, &mut out);
            Ok(Edit::Node(out))
        }
        EditorKind::Text => {
            let bytes = text.as_bytes().to_vec();
            Ok(Edit::Content(bytes))
        }
        EditorKind::Toggle => Ok(Edit::Node(vec![if h.info == 21 { 0xf4 } else { 0xf5 }])),
        EditorKind::Tag => {
            let arg = text
                .trim()
                .parse::<u64>()
                .map_err(|_| EditError::new(format!("\"{}\" is not a tag number", text.trim())))?;
            Ok(Edit::Header(Header::Cbor(CborHeader { arg, ..h })))
        }
        _ => Err(EditError::new(format!(
            "no {} editor for this item",
            kind.label()
        ))),
    }
}

/// The head of a node for what it holds now: the length of a string, the
/// number of elements of an array, of entries of a map. The argument
/// keeps its size where the value fits.
pub fn rewrite_header(doc: &Document, id: NodeId, content_len: usize, out: &mut Vec<u8>) -> Header {
    let node = doc.node(id);
    let Header::Cbor(h) = node.header else {
        out.extend_from_slice(&doc.buffer[node.span.header()]);
        return node.header;
    };
    let arg = match h.major {
        2 | 3 => content_len as u64,
        4 | 5 => node.children.len() as u64,
        _ => h.arg,
    };
    // An indefinite length stays one, except that arrays and maps are
    // counted when the document asks for canonical form.
    let counted = doc.canonical && matches!(h.major, 4 | 5);
    if h.indefinite() && !counted {
        out.push(h.major << 5 | 31);
        return node.header;
    }
    if h.major == 7 {
        out.extend_from_slice(&doc.buffer[node.span.header()]);
        return node.header;
    }
    let style = if doc.canonical { 0 } else { h.info };
    let start = out.len();
    write_head(h.major, style, arg, out);
    Header::Cbor(CborHeader {
        major: h.major,
        info: out[start] & 0x1f,
        arg,
    })
}

/// The node under another head: a tag with another number, a string as
/// the other kind of string.
pub fn retag(doc: &Document, id: NodeId, header: &Header) -> Option<Vec<u8>> {
    let Header::Cbor(new) = header else {
        return None;
    };
    let old = cbor_header(doc, id)?;
    let same_shape = match (old.major, new.major) {
        (6, 6) => true,
        (2 | 3, 2 | 3) => old.indefinite() == new.indefinite(),
        _ => false,
    };
    if !same_shape {
        return None;
    }
    let node = doc.node(id);
    let mut out = Vec::with_capacity(node.span.total_len() + 8);
    if new.indefinite() {
        out.push(new.major << 5 | 31);
    } else {
        let arg = if new.major == 6 {
            new.arg
        } else {
            node.span.content_len as u64
        };
        write_head(new.major, new.info, arg, &mut out);
    }
    out.extend_from_slice(doc.content(id));
    out.extend_from_slice(&doc.buffer[node.span.trailer()]);
    Some(out)
}

/// What can be created under `parent`: entries in a map, nothing where
/// the number of children is fixed, items anywhere else.
pub fn templates(doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
    let items: &[(&'static str, &[u8])] = match parent.map(|p| doc.node(p).header) {
        Some(Header::CborPair) => &[],
        Some(Header::Cbor(h)) if h.major == 6 => &[],
        Some(Header::Cbor(h)) if h.major == 5 => &[
            ("entry with an integer key", &[0x00, 0xf6]),
            ("entry with a text key", &[0x60, 0xf6]),
        ],
        Some(Header::Cbor(h)) if h.major == 2 => &[("byte string chunk", &[0x40])],
        Some(Header::Cbor(h)) if h.major == 3 => &[("text string chunk", &[0x60])],
        _ => &[
            ("map", &[0xa0]),
            ("array", &[0x80]),
            ("unsigned integer", &[0x00]),
            ("negative integer", &[0x20]),
            ("byte string", &[0x40]),
            ("text string", &[0x60]),
            ("true", &[0xf5]),
            ("false", &[0xf4]),
            ("null", &[0xf6]),
            ("undefined", &[0xf7]),
            ("float", &[0xf9, 0x00, 0x00]),
            ("tag", &[0xc0, 0xf6]),
            ("map, indefinite length", &[0xbf, 0xff]),
            ("array, indefinite length", &[0x9f, 0xff]),
            ("byte string, indefinite length", &[0x5f, 0xff]),
            ("text string, indefinite length", &[0x7f, 0xff]),
        ],
    };
    items
        .iter()
        .map(|&(name, bytes)| Template {
            name,
            bytes: bytes.to_vec(),
        })
        .collect()
}

/// The value of a float node.
pub fn float_of(h: &CborHeader) -> Option<f64> {
    (h.major == 7 && (25..=27).contains(&h.info)).then(|| float_value(h.info, h.arg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers() {
        assert_eq!(integer_head(&parse_integer("0").unwrap()), Some((0, 0)));
        assert_eq!(integer_head(&parse_integer("-1").unwrap()), Some((1, 0)));
        assert_eq!(
            integer_head(&parse_integer("0xff").unwrap()),
            Some((0, 255))
        );
        assert_eq!(
            integer_head(&parse_integer("18446744073709551615").unwrap()),
            Some((0, u64::MAX))
        );
        assert_eq!(
            integer_head(&parse_integer("-18446744073709551616").unwrap()),
            Some((1, u64::MAX))
        );
        assert_eq!(
            integer_head(&parse_integer("18446744073709551616").unwrap()),
            None
        );
        for bad in ["", "-", "1.5", "0x", "ten"] {
            assert!(parse_integer(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn floats_keep_their_size_where_it_holds_the_value() {
        let mut out = Vec::new();
        float_head(1.5, 27, &mut out);
        assert_eq!(out, [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
        out.clear();
        float_head(1.5, 25, &mut out);
        assert_eq!(out, [0xf9, 0x3e, 0x00]);
        // 1.1 has no half-precision form.
        out.clear();
        float_head(1.1, 25, &mut out);
        assert_eq!(out[0], 0xfb);
        assert!(parse_float("NaN").unwrap().is_nan());
        assert_eq!(parse_float("-Infinity"), Some(f64::NEG_INFINITY));
        assert_eq!(parse_float("inf"), None);
    }
}
