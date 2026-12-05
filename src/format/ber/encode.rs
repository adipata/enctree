use crate::core::{BerHeader, Document, Header, LengthForm, NodeId, TagClass};
use crate::format::ContentOverrides;

/// Writes the document. A node whose content length did not change keeps
/// its header octets; otherwise, and always
/// with `fresh`, the header is written from its decoded fields. Bytes that
/// could not be decoded are copied.
pub fn encode(doc: &Document, overrides: &ContentOverrides, fresh: bool, out: &mut Vec<u8>) {
    for &root in &doc.roots {
        encode_node(doc, root, overrides, fresh, out);
    }
}

fn encode_node(
    doc: &Document,
    id: NodeId,
    overrides: &ContentOverrides,
    fresh: bool,
    out: &mut Vec<u8>,
) {
    let node = doc.node(id);
    let span = node.span;
    let Header::Ber(header) = node.header else {
        out.extend_from_slice(&doc.buffer[span.range()]);
        return;
    };

    let mut built = Vec::new();
    let content: &[u8] = if !node.children.is_empty() {
        for &child in &node.children {
            encode_node(doc, child, overrides, fresh, &mut built);
        }
        &built
    } else if let Some(replacement) = overrides.get(&id) {
        replacement
    } else {
        &doc.buffer[span.content()]
    };

    if fresh || content.len() != span.content_len {
        // The identifier octets are kept as they are: a tag number written
        // in more octets than it needs is not something the decoded
        // fields record.
        let old = &doc.buffer[span.header()];
        match identifier_len(old) {
            0 => write_identifier(&header, out),
            n => out.extend_from_slice(&old[..n]),
        }
        write_length(&header, content.len(), out);
    } else {
        out.extend_from_slice(&doc.buffer[span.header()]);
    }
    out.extend_from_slice(content);
    // End-of-contents octets of an indefinite length.
    out.extend_from_slice(&doc.buffer[span.trailer()]);
}

/// Writes identifier and length octets. The length keeps its recorded form
/// where the value fits; otherwise the shortest form that fits is used.
pub fn write_header(h: &BerHeader, content_len: usize, out: &mut Vec<u8>) {
    write_identifier(h, out);
    write_length(h, content_len, out);
}

/// Number of identifier octets at the start of a header.
pub fn identifier_len(header: &[u8]) -> usize {
    match header.first() {
        None => 0,
        Some(first) if first & 0x1f != 0x1f => 1,
        Some(_) => {
            let more = header[1..].iter().position(|b| b & 0x80 == 0);
            more.map_or(header.len(), |i| i + 2)
        }
    }
}

pub fn write_identifier(h: &BerHeader, out: &mut Vec<u8>) {
    let class = match h.class {
        TagClass::Universal => 0u8,
        TagClass::Application => 1,
        TagClass::ContextSpecific => 2,
        TagClass::Private => 3,
    };
    let lead = class << 6 | u8::from(h.constructed) << 5;
    if h.number < 0x1f {
        out.push(lead | h.number as u8);
    } else {
        out.push(lead | 0x1f);
        let groups = (64 - h.number.leading_zeros()).div_ceil(7);
        for i in (0..groups).rev() {
            let group = (h.number >> (7 * i)) as u8 & 0x7f;
            out.push(if i > 0 { group | 0x80 } else { group });
        }
    }
}

/// Writes the length octets and returns the form they have.
pub fn write_length(h: &BerHeader, content_len: usize, out: &mut Vec<u8>) -> LengthForm {
    let needed = (usize::BITS - content_len.leading_zeros())
        .div_ceil(8)
        .max(1) as usize;
    match h.length_form {
        LengthForm::Indefinite if h.constructed => {
            out.push(0x80);
            LengthForm::Indefinite
        }
        LengthForm::Short | LengthForm::Indefinite if content_len < 0x80 => {
            out.push(content_len as u8);
            LengthForm::Short
        }
        form => {
            let octets = match form {
                LengthForm::Long(n) if usize::from(n) >= needed && n < 0x7f => usize::from(n),
                _ => needed,
            };
            out.push(0x80 | octets as u8);
            for i in (0..octets).rev() {
                // Octets beyond the size of `usize` are leading zeros.
                let shift = 8 * i as u32;
                out.push(content_len.checked_shr(shift).unwrap_or(0) as u8);
            }
            LengthForm::Long(octets as u8)
        }
    }
}
