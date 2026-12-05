//! DER as a rule set on top of BER: what a BER encoding must also satisfy
//! to be the one distinguished encoding of its value (X.690 sections 10
//! and 11), and how to rewrite an encoding so that it does.
//!
//! Without a schema some rules cannot be checked: whether a value equals
//! its DEFAULT, and whether a SET is a SET OF. The elements of every SET
//! are held to the order of their encodings, which is right for both.

use std::cmp::Ordering;

use num_bigint::BigInt;

use super::encode::write_header;
use crate::core::{
    BerHeader, Diagnostic, Document, Header, LengthForm, NodeId, Severity, TagClass, Value,
};
use crate::format::RuleSet;

pub const RULES: RuleSet = RuleSet {
    id: "der",
    name: "DER",
};

/// Universal types whose values are strings of octets or characters, and
/// may be split into segments in BER.
fn is_string(h: &BerHeader) -> bool {
    h.class == TagClass::Universal && matches!(h.number, 3 | 4 | 7 | 12 | 18..=22 | 25..=28 | 30)
}

/// The order of two encodings as elements of a SET OF: as octet strings,
/// the shorter padded with zero octets.
fn set_order(a: &[u8], b: &[u8]) -> Ordering {
    let len = a.len().max(b.len());
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    (0..len)
        .map(|i| at(a, i).cmp(&at(b, i)))
        .find(|o| *o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
}

/// What is wrong with a time value in DER: both types end in `Z`, have
/// seconds, and a GeneralizedTime fraction has no trailing zeros.
fn time_problem(content: &[u8], generalized: bool) -> Option<&'static str> {
    let Some(body) = content.strip_suffix(b"Z") else {
        return Some("the time must be in UTC and end with Z");
    };
    let whole = if generalized { 14 } else { 12 };
    let digits = body.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits < whole {
        return Some("the time must include seconds");
    }
    match &body[digits.min(whole)..] {
        [] => None,
        [b'.', fraction @ ..] if generalized && !fraction.is_empty() => {
            if !fraction.iter().all(|b| b.is_ascii_digit()) {
                Some("the fraction of a second must be digits")
            } else if fraction.ends_with(b"0") {
                Some("the fraction of a second must not end in 0")
            } else {
                None
            }
        }
        [b',', ..] if generalized => Some("the fraction must be written with a point"),
        _ => Some("the time is not in the DER form"),
    }
}

/// The time in its DER form, where that takes no calendar arithmetic:
/// seconds added, the fraction trimmed, a comma made a point. Times with
/// an offset from UTC are left as they are.
fn canonical_time(content: &[u8], generalized: bool) -> Vec<u8> {
    let Some(body) = content.strip_suffix(b"Z") else {
        return content.to_vec();
    };
    let whole = if generalized { 14 } else { 12 };
    let digits = body.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits != whole && digits != whole - 2 {
        return content.to_vec();
    }
    let mut out = body[..digits].to_vec();
    out.resize(whole, b'0');
    let rest = &body[digits..];
    match rest {
        [] => {}
        [b'.' | b',', fraction @ ..]
            if generalized
                && digits == whole
                && !fraction.is_empty()
                && fraction.iter().all(|b| b.is_ascii_digit()) =>
        {
            let kept = fraction.len() - fraction.iter().rev().take_while(|&&b| b == b'0').count();
            if kept > 0 {
                out.push(b'.');
                out.extend_from_slice(&fraction[..kept]);
            }
        }
        _ => return content.to_vec(),
    }
    out.push(b'Z');
    out
}

/// Checks every node of the document against the DER rules.
pub fn check(doc: &Document) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for id in doc.tree_order() {
        let node = doc.node(id);
        let Header::Ber(h) = node.header else {
            continue;
        };
        let span = node.span;
        let content = doc.content(id);
        let mut report = |rule_id: &'static str, message: String, header_only: bool| {
            found.push(Diagnostic {
                severity: Severity::Warning,
                rule_id,
                message,
                node: Some(id),
                byte_range: if header_only {
                    span.header()
                } else {
                    span.range()
                },
            });
        };

        match h.length_form {
            LengthForm::Indefinite => report(
                "der.length",
                "DER does not allow the indefinite length form".to_string(),
                true,
            ),
            LengthForm::Long(n) => {
                let needed = (usize::BITS - span.content_len.leading_zeros()).div_ceil(8);
                if span.content_len < 0x80 {
                    report(
                        "der.length",
                        "a length below 128 must use the short form".to_string(),
                        true,
                    );
                } else if u32::from(n) > needed {
                    report(
                        "der.length",
                        format!("the length is written in {n} octets where {needed} are enough"),
                        true,
                    );
                }
            }
            LengthForm::Short => {}
        }

        if h.constructed && is_string(&h) {
            report(
                "der.constructed",
                format!(
                    "DER requires the primitive form for {}",
                    super::type_name(&h)
                ),
                true,
            );
        }
        if h.class != TagClass::Universal {
            continue;
        }
        match (h.number, &node.value) {
            (1, Value::Bool(true)) if content != [0xff] => report(
                "der.boolean",
                "TRUE must be encoded as FF".to_string(),
                false,
            ),
            (3, Value::BitString { unused_bits }) if *unused_bits > 0 => {
                let mask = (1u8 << unused_bits) - 1;
                if content.last().is_some_and(|last| last & mask != 0) {
                    report(
                        "der.bitstring",
                        "the unused bits of a BIT STRING must be 0".to_string(),
                        false,
                    );
                }
            }
            (23 | 24, Value::Time(_)) => {
                if let Some(problem) = time_problem(content, h.number == 24) {
                    report("der.time", problem.to_string(), false);
                }
            }
            (17, Value::Container) => {
                let sorted = node.children.windows(2).all(|pair| {
                    let a = &doc.buffer[doc.node(pair[0]).span.range()];
                    let b = &doc.buffer[doc.node(pair[1]).span.range()];
                    set_order(a, b) != Ordering::Greater
                });
                if !sorted {
                    report(
                        "der.set-order",
                        "the elements of a SET must be in the order of their encodings".to_string(),
                        false,
                    );
                }
            }
            _ => {}
        }
    }
    found
}

/// The primitive content a constructed string stands for: its segments
/// joined. For a BIT STRING the unused-bits count of the last segment
/// leads. `None` when something in it is not a segment.
fn joined_string(doc: &Document, id: NodeId, number: u64, out: &mut Vec<u8>) -> Option<u8> {
    let mut unused = 0;
    for &child in &doc.node(id).children {
        let node = doc.node(child);
        let Header::Ber(h) = node.header else {
            return None;
        };
        if h.class != TagClass::Universal || !matches!(h.number, 3 | 4) && h.number != number {
            return None;
        }
        // Segments of a character string are OCTET STRINGs.
        let bits = number == 3;
        if (h.number == 3) != bits {
            return None;
        }
        if h.constructed {
            unused = joined_string(doc, child, number, out)?;
        } else if bits {
            let (first, rest) = doc.content(child).split_first()?;
            unused = *first;
            out.extend_from_slice(rest);
        } else {
            out.extend_from_slice(doc.content(child));
        }
    }
    Some(unused)
}

/// The DER encoding of a node and everything under it. Content that could
/// not be decoded, and what a nested document holds, is kept as it is.
pub fn canonical(doc: &Document, id: NodeId, out: &mut Vec<u8>) {
    let node = doc.node(id);
    let Header::Ber(h) = node.header else {
        out.extend_from_slice(&doc.buffer[node.span.range()]);
        return;
    };
    let mut header = BerHeader {
        length_form: LengthForm::Short,
        ..h
    };
    let universal = h.class == TagClass::Universal;
    let mut content = Vec::new();
    if h.constructed && is_string(&h) {
        let mut joined = Vec::new();
        match joined_string(doc, id, h.number, &mut joined) {
            Some(unused) => {
                header.constructed = false;
                if h.number == 3 {
                    content.push(unused);
                    if let Some(last) = joined.last_mut().filter(|_| (1..8).contains(&unused)) {
                        *last &= !((1u8 << unused) - 1);
                    }
                }
                content.append(&mut joined);
            }
            None => {
                for &child in &node.children {
                    canonical(doc, child, &mut content);
                }
            }
        }
    } else if node.value == Value::Container {
        let mut parts: Vec<Vec<u8>> = node
            .children
            .iter()
            .map(|&child| {
                let mut part = Vec::new();
                canonical(doc, child, &mut part);
                part
            })
            .collect();
        if universal && h.number == 17 {
            parts.sort_by(|a, b| set_order(a, b));
        }
        content = parts.concat();
    } else {
        content = doc.content(id).to_vec();
        if universal {
            match (h.number, &node.value) {
                (1, Value::Bool(true)) => content = vec![0xff],
                (2 | 10, Value::Int(n)) => content = BigInt::to_signed_bytes_be(n),
                (3, Value::BitString { unused_bits }) if *unused_bits > 0 => {
                    if let Some(last) = content.last_mut() {
                        *last &= !((1u8 << unused_bits) - 1);
                    }
                }
                (23 | 24, Value::Time(_)) => content = canonical_time(&content, h.number == 24),
                _ => {}
            }
        }
    }
    write_header(&header, content.len(), out);
    out.extend_from_slice(&content);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_elements_are_ordered_as_padded_octet_strings() {
        assert_eq!(set_order(&[2, 1, 1], &[2, 1, 2]), Ordering::Less);
        assert_eq!(set_order(&[2, 1, 1], &[2, 1, 1, 0]), Ordering::Equal);
        assert_eq!(set_order(&[4, 1, 1], &[2, 2, 0, 0]), Ordering::Greater);
    }

    #[test]
    fn times() {
        assert_eq!(time_problem(b"260131120000Z", false), None);
        assert_eq!(time_problem(b"20260131120000.5Z", true), None);
        assert!(time_problem(b"2601311200Z", false).is_some());
        assert!(time_problem(b"260131120000+0100", false).is_some());
        assert!(time_problem(b"20260131120000.50Z", true).is_some());
        assert!(time_problem(b"20260131120000,5Z", true).is_some());
        assert_eq!(canonical_time(b"2601311200Z", false), b"260131120000Z");
        assert_eq!(
            canonical_time(b"20260131120000.500Z", true),
            b"20260131120000.5Z"
        );
        assert_eq!(
            canonical_time(b"20260131120000.0Z", true),
            b"20260131120000Z"
        );
        // An offset needs calendar arithmetic: left alone.
        assert_eq!(
            canonical_time(b"260131120000+0100", false),
            b"260131120000+0100"
        );
    }
}
