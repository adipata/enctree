//! Editing BER: which editors suit a node, what they start with, how typed
//! input becomes content octets, and what can be created.

use num_bigint::{BigInt, Sign};

use super::encode::{identifier_len, write_header, write_identifier, write_length};
use super::{type_name, universal_name, value};
use crate::core::{BerHeader, Document, Header, LengthForm, NodeId, TagClass, Value};
use crate::format::{Edit, EditError, EditorKind, Template, hex_text};

fn ber_header(doc: &Document, id: NodeId) -> Option<BerHeader> {
    match doc.node(id).header {
        Header::Ber(h) => Some(h),
        _ => None,
    }
}

/// Universal string types and the text editor's view of each.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Charset {
    Utf8,
    Numeric,
    Printable,
    Ia5,
    Visible,
    Latin1,
    Utf32,
    Utf16,
}

fn charset(h: &BerHeader) -> Option<Charset> {
    if h.class != TagClass::Universal {
        return None;
    }
    Some(match h.number {
        12 => Charset::Utf8,
        18 => Charset::Numeric,
        19 => Charset::Printable,
        22 => Charset::Ia5,
        26 => Charset::Visible,
        7 | 20 | 21 | 25 | 27 => Charset::Latin1,
        28 => Charset::Utf32,
        30 => Charset::Utf16,
        _ => return None,
    })
}

pub fn editors(doc: &Document, id: NodeId) -> Vec<EditorKind> {
    use EditorKind::*;
    let Some(h) = ber_header(doc, id) else {
        return Vec::new();
    };
    if h.constructed {
        return Vec::new();
    }
    if h.class != TagClass::Universal {
        return vec![Hex, Text, Number];
    }
    match h.number {
        1 => vec![Toggle, Hex],
        2 | 10 => vec![Number, Hex],
        3 => vec![Bits],
        4 => vec![Hex, Text],
        5 => vec![Hex],
        6 | 13 => vec![Oid, Hex],
        23 | 24 => vec![Time, Hex],
        _ if charset(&h).is_some() => vec![Text, Hex],
        _ => vec![Hex, Text],
    }
}

pub fn has_tag_editor(doc: &Document, id: NodeId) -> bool {
    ber_header(doc, id).is_some()
}

fn form_word(constructed: bool) -> &'static str {
    if constructed {
        "constructed"
    } else {
        "primitive"
    }
}

pub fn edit_text(doc: &Document, id: NodeId, kind: EditorKind) -> String {
    let node = doc.node(id);
    let content = doc.content(id);
    match kind {
        EditorKind::Number => {
            let n = BigInt::from_signed_bytes_be(content);
            if content.is_empty() {
                String::new()
            } else if n.bits() <= 64 {
                n.to_string()
            } else if n.sign() == Sign::Minus {
                format!("-0x{:X}", -n)
            } else {
                format!("0x{n:X}")
            }
        }
        EditorKind::Text => match &node.value {
            Value::Text(s) => s.clone(),
            _ => String::from_utf8_lossy(content).into_owned(),
        },
        EditorKind::Oid => match &node.value {
            Value::Oid(s) => s.clone(),
            _ => String::new(),
        },
        EditorKind::Time => match &node.value {
            Value::Time(s) => s.clone(),
            _ => String::from_utf8_lossy(content).into_owned(),
        },
        EditorKind::Bits => match content {
            [] => String::new(),
            [0, bits @ ..] => hex_text(bits),
            [unused, bits @ ..] => format!("{}/{unused}", hex_text(bits)),
        },
        EditorKind::Tag => match ber_header(doc, id) {
            Some(h) => format!("{} {}", type_name(&h), form_word(h.constructed)),
            None => String::new(),
        },
        EditorKind::Hex | EditorKind::Raw | EditorKind::Toggle | EditorKind::Notation => {
            String::new()
        }
    }
}

pub fn parse_edit(
    doc: &Document,
    id: NodeId,
    kind: EditorKind,
    text: &str,
) -> Result<Edit, EditError> {
    let Some(h) = ber_header(doc, id) else {
        return Err(EditError::new("the node has no header; use the raw editor"));
    };
    match kind {
        EditorKind::Number => parse_number(text).map(Edit::Content),
        EditorKind::Text => parse_text(&h, text).map(Edit::Content),
        EditorKind::Oid => {
            // A name from the registry stands for its identifier.
            let dotted = match crate::oid::resolve(text) {
                Some(dotted) if h.number != 13 => dotted,
                _ => text.trim().to_string(),
            };
            parse_oid(&dotted, h.number == 13)
                .map(Edit::Content)
                .map_err(|message| {
                    let named = text.trim().chars().any(|c| c.is_alphabetic());
                    EditError::new(if named {
                        format!(
                            "\"{}\" is not a known name; Tab completes names",
                            text.trim()
                        )
                    } else {
                        message
                    })
                })
        }
        EditorKind::Time => parse_time(text, h.number == 24).map(Edit::Content),
        EditorKind::Bits => parse_bits(text).map(Edit::Content),
        EditorKind::Toggle => {
            let now_true = doc.content(id).iter().any(|&b| b != 0);
            Ok(Edit::Content(vec![if now_true { 0x00 } else { 0xff }]))
        }
        EditorKind::Tag => parse_tag(&h, text)
            .map(|h| Edit::Header(Header::Ber(h)))
            .map_err(EditError::new),
        EditorKind::Hex | EditorKind::Raw => Err(EditError::new("handled by the caller")),
        EditorKind::Notation => Err(EditError::new("BER has no text notation")),
    }
}

fn parse_number(text: &str) -> Result<Vec<u8>, EditError> {
    let compact: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    let (negative, digits) = match compact.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, compact.strip_prefix('+').unwrap_or(&compact)),
    };
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let (digits, radix) = match hex {
        Some(hex) => (hex, 16),
        None => (digits, 10),
    };
    let all_digits = !digits.is_empty() && digits.chars().all(|c| c.is_digit(radix));
    let magnitude = all_digits
        .then(|| BigInt::parse_bytes(digits.as_bytes(), radix))
        .flatten()
        .ok_or_else(|| {
            EditError::new(format!(
                "\"{}\" is not a number; use decimal or 0x hex",
                text.trim()
            ))
        })?;
    let n = if negative { -magnitude } else { magnitude };
    Ok(n.to_signed_bytes_be())
}

fn parse_text(h: &BerHeader, text: &str) -> Result<Vec<u8>, EditError> {
    // Tagged and unknown types hold whatever the text is in UTF-8.
    let Some(charset) = charset(h) else {
        return Ok(text.as_bytes().to_vec());
    };
    let name = universal_name(h.number).unwrap_or("string");
    let latin1 = |text: &str| -> Option<Vec<u8>> {
        text.chars()
            .map(|c| u8::try_from(u32::from(c)).ok())
            .collect()
    };
    let allowed = |c: char| match charset {
        Charset::Numeric => c.is_ascii_digit() || c == ' ',
        Charset::Printable => c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c),
        Charset::Ia5 => c.is_ascii(),
        Charset::Visible => (' '..='~').contains(&c),
        Charset::Latin1 => u32::from(c) <= 0xff,
        Charset::Utf16 => u32::from(c) <= 0xffff,
        Charset::Utf8 | Charset::Utf32 => true,
    };
    let bytes = match charset {
        Charset::Utf8 => text.as_bytes().to_vec(),
        Charset::Utf32 => text
            .chars()
            .flat_map(|c| u32::from(c).to_be_bytes())
            .collect(),
        Charset::Utf16 => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        // Characters outside Latin-1 cannot be written in one octet.
        _ => match latin1(text) {
            Some(bytes) => bytes,
            None => {
                let bad = text.chars().find(|c| u32::from(*c) > 0xff).unwrap_or(' ');
                return Err(EditError::new(format!(
                    "'{bad}' cannot be written in a {name}"
                )));
            }
        },
    };
    match text.chars().find(|c| !allowed(*c)) {
        Some(bad) => Err(EditError::forcible(
            format!("{:?} is not allowed in a {name}", bad),
            Edit::Content(bytes),
        )),
        None => Ok(bytes),
    }
}

fn parse_oid(text: &str, relative: bool) -> Result<Vec<u8>, String> {
    let arcs: Vec<u128> = text
        .trim()
        .split('.')
        .map(|arc| {
            arc.parse::<u128>()
                .map_err(|_| format!("\"{arc}\" is not an arc; use dotted numbers such as 1.2.840"))
        })
        .collect::<Result<_, _>>()?;
    let subidentifiers: Vec<u128> = if relative {
        arcs
    } else {
        let [first, second, rest @ ..] = arcs.as_slice() else {
            return Err("an object identifier has at least two arcs".to_string());
        };
        if *first > 2 {
            return Err("the first arc is 0, 1 or 2".to_string());
        }
        if *first < 2 && *second >= 40 {
            return Err(format!("the second arc is below 40 under {first}"));
        }
        let packed = second
            .checked_add(first * 40)
            .ok_or("the second arc is too large")?;
        std::iter::once(packed)
            .chain(rest.iter().copied())
            .collect()
    };
    let mut out = Vec::new();
    for sub in subidentifiers {
        let groups = (128 - sub.leading_zeros()).div_ceil(7).max(1);
        for i in (0..groups).rev() {
            let group = (sub >> (7 * i)) as u8 & 0x7f;
            out.push(if i > 0 { group | 0x80 } else { group });
        }
    }
    Ok(out)
}

/// Days in a month of the proleptic Gregorian calendar.
fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        _ => 28,
    }
}

/// `YYYY-MM-DD hh:mm[:ss]`, optionally ending in `Z` or `UTC`, as the fields
/// of a UTC time.
fn friendly_time(text: &str) -> Option<[u32; 6]> {
    let text = text.trim();
    let text = text
        .strip_suffix("UTC")
        .or_else(|| text.strip_suffix('Z'))
        .unwrap_or(text)
        .trim();
    let (date, time) = text.split_once([' ', 'T'])?;
    let date: Vec<&str> = date.split('-').collect();
    let time: Vec<&str> = time.trim().split(':').collect();
    let [year, month, day] = date.as_slice() else {
        return None;
    };
    let (hour, minute, second) = match time.as_slice() {
        [h, m] => (h, m, &"00"),
        [h, m, s] => (h, m, s),
        _ => return None,
    };
    if year.len() != 4 {
        return None;
    }
    let mut fields = [0u32; 6];
    for (field, text) in fields
        .iter_mut()
        .zip([year, month, day, hour, minute, second])
    {
        if text.is_empty() || text.len() > 4 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *field = text.parse().ok()?;
    }
    Some(fields)
}

fn format_time([year, month, day, hour, minute, second]: [u32; 6], generalized: bool) -> String {
    if generalized {
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
    } else {
        format!(
            "{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z",
            year % 100
        )
    }
}

fn parse_time(text: &str, generalized: bool) -> Result<Vec<u8>, EditError> {
    let name = if generalized {
        "GeneralizedTime"
    } else {
        "UTCTime"
    };
    if let Some(fields) = friendly_time(text) {
        let [year, month, day, hour, minute, second] = fields;
        let in_range = (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day)
            && hour < 24
            && minute < 60
            && second < 60;
        if !in_range {
            return Err(EditError::new("no such date or time"));
        }
        if !generalized && !(1950..2050).contains(&year) {
            return Err(EditError::new(
                "UTCTime covers 1950 to 2049; retag as GeneralizedTime for other years",
            ));
        }
        return Ok(format_time(fields, generalized).into_bytes());
    }
    let typed = text.trim();
    if value::plausible_time(typed.as_bytes(), generalized) {
        return Ok(typed.as_bytes().to_vec());
    }
    let message = format!("not a {name}; use YYYY-MM-DD hh:mm:ss or the encoded form");
    if typed.is_ascii() {
        Err(EditError::forcible(
            message,
            Edit::Content(typed.as_bytes().to_vec()),
        ))
    } else {
        Err(EditError::new(message))
    }
}

fn parse_bits(text: &str) -> Result<Vec<u8>, EditError> {
    let (hex, unused) = match text.split_once('/') {
        Some((hex, unused)) => (hex, unused.trim()),
        None => (text, "0"),
    };
    let unused: u8 = unused
        .parse()
        .map_err(|_| EditError::new(format!("\"{unused}\" is not a number of unused bits")))?;
    let bits = crate::format::parse_hex(hex).map_err(EditError::new)?;
    let mut content = vec![unused];
    content.extend_from_slice(&bits);
    if unused > 7 {
        Err(EditError::forcible(
            "at most 7 bits can be unused",
            Edit::Content(content),
        ))
    } else if unused > 0 && bits.is_empty() {
        Err(EditError::forcible(
            "no bits, so none can be unused",
            Edit::Content(content),
        ))
    } else {
        Ok(content)
    }
}

/// Reads `SEQUENCE`, `[0]`, `[APPLICATION 1]`, `[PRIVATE 2]` or
/// `[UNIVERSAL 16]`, optionally followed by `constructed` or `primitive`.
/// Without that word the form stays as it is, except for universal types
/// that have only one.
fn parse_tag(current: &BerHeader, text: &str) -> Result<BerHeader, String> {
    let text = text.trim();
    let lower = text.to_ascii_lowercase();
    let (tag, form) = if let Some(rest) = lower.strip_suffix("constructed") {
        (rest.trim_end(), Some(true))
    } else if let Some(rest) = lower.strip_suffix("primitive") {
        (rest.trim_end(), Some(false))
    } else {
        (lower.as_str(), None)
    };
    let number = |text: &str| {
        text.trim()
            .parse::<u64>()
            .map_err(|_| format!("\"{}\" is not a tag number", text.trim()))
    };
    let (class, number) = if let Some(inner) = tag.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .ok_or("the tag needs a closing bracket")?
            .trim();
        if let Some(n) = inner.strip_prefix("application") {
            (TagClass::Application, number(n)?)
        } else if let Some(n) = inner.strip_prefix("private") {
            (TagClass::Private, number(n)?)
        } else if let Some(n) = inner.strip_prefix("universal") {
            (TagClass::Universal, number(n)?)
        } else {
            let n = inner.strip_prefix("context").unwrap_or(inner);
            (TagClass::ContextSpecific, number(n)?)
        }
    } else {
        let squeeze = |s: &str| s.replace([' ', '-', '_'], "").to_ascii_lowercase();
        let wanted = squeeze(tag);
        let found =
            (1..=36u64).find(|&n| universal_name(n).is_some_and(|name| squeeze(name) == wanted));
        match found {
            Some(n) => (TagClass::Universal, n),
            None => {
                return Err(format!(
                    "\"{text}\" is not a type; use a name such as SEQUENCE, or [0], [APPLICATION 1]"
                ));
            }
        }
    };
    let mut header = BerHeader {
        class,
        number,
        ..*current
    };
    header.constructed = match form {
        Some(constructed) => constructed,
        None if class == TagClass::Universal => {
            let probe = |constructed| {
                value::form_problem(&BerHeader {
                    constructed,
                    ..header
                })
                .is_none()
            };
            // Only one form is right for most universal types.
            if probe(current.constructed) {
                current.constructed
            } else {
                !current.constructed
            }
        }
        None => current.constructed,
    };
    if !header.constructed && header.length_form == LengthForm::Indefinite {
        header.length_form = LengthForm::Short;
    }
    Ok(header)
}

/// The node's encoding under another header, with the content it has.
pub fn retag(doc: &Document, id: NodeId, header: &Header) -> Option<Vec<u8>> {
    let Header::Ber(h) = header else {
        return None;
    };
    let content = doc.content(id);
    let mut out = Vec::with_capacity(content.len() + 6);
    write_header(h, content.len(), &mut out);
    out.extend_from_slice(content);
    if h.constructed && h.length_form == LengthForm::Indefinite {
        out.extend_from_slice(&[0, 0]);
    }
    Some(out)
}

/// The node's header for a new content length: identifier octets as they
/// are in the buffer, length in its recorded form where it fits.
pub fn rewrite_header(doc: &Document, id: NodeId, content_len: usize, out: &mut Vec<u8>) -> Header {
    let node = doc.node(id);
    let old = &doc.buffer[node.span.header()];
    match node.header {
        Header::Ber(h) => {
            let identifier = identifier_len(old);
            if identifier == 0 {
                write_identifier(&h, out);
            } else {
                out.extend_from_slice(&old[..identifier]);
            }
            // A long form of the smallest size is the plain way to write
            // the length the node has: it is not a style to keep, and the
            // new length is written the plain way too, so that DER stays
            // DER. A padded long form is kept.
            let needed = (usize::BITS - node.span.content_len.leading_zeros()).div_ceil(8);
            let plain =
                node.span.content_len >= 0x80 && h.length_form == LengthForm::Long(needed as u8);
            let style = BerHeader {
                length_form: if plain || doc.canonical {
                    LengthForm::Short
                } else {
                    h.length_form
                },
                ..h
            };
            let length_form = write_length(&style, content_len, out);
            Header::Ber(BerHeader { length_form, ..h })
        }
        other => {
            out.extend_from_slice(old);
            other
        }
    }
}

/// A primitive OCTET STRING holding `bytes`.
pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    let header = BerHeader {
        class: TagClass::Universal,
        constructed: false,
        number: 4,
        length_form: LengthForm::Short,
    };
    let mut out = Vec::with_capacity(bytes.len() + 6);
    write_header(&header, bytes.len(), &mut out);
    out.extend_from_slice(bytes);
    out
}

/// The current time as the fields of a UTC date and time.
fn now() -> [u32; 6] {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86_400, (seconds % 86_400) as u32);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (yoe + era * 400 + u64::from(month <= 2)) as u32;
    [year, month, day, rest / 3600, rest / 60 % 60, rest % 60]
}

/// What can be created anywhere in a BER document. Values start out as the
/// simplest valid ones; times as the current time.
pub fn templates() -> Vec<Template> {
    let tlv = |tag: u8, content: &[u8]| {
        let mut bytes = vec![tag, content.len() as u8];
        bytes.extend_from_slice(content);
        bytes
    };
    let now = now();
    // UTCTime cannot hold years from 2050 on.
    let utc = if now[0] < 2050 {
        format_time(now, false)
    } else {
        "490101000000Z".to_string()
    };
    let items: [(&'static str, Vec<u8>); 17] = [
        ("SEQUENCE", tlv(0x30, &[])),
        ("SET", tlv(0x31, &[])),
        ("INTEGER", tlv(0x02, &[0])),
        ("OBJECT IDENTIFIER", tlv(0x06, &[0])),
        ("OCTET STRING", tlv(0x04, &[])),
        ("BIT STRING", tlv(0x03, &[0])),
        ("NULL", tlv(0x05, &[])),
        ("BOOLEAN", tlv(0x01, &[0xff])),
        ("UTF8String", tlv(0x0c, &[])),
        ("PrintableString", tlv(0x13, &[])),
        ("IA5String", tlv(0x16, &[])),
        ("UTCTime", tlv(0x17, utc.as_bytes())),
        (
            "GeneralizedTime",
            tlv(0x18, format_time(now, true).as_bytes()),
        ),
        ("ENUMERATED", tlv(0x0a, &[0])),
        ("[0] constructed", tlv(0xa0, &[])),
        ("[0] primitive", tlv(0x80, &[])),
        ("BMPString", tlv(0x1e, &[])),
    ];
    items
        .into_iter()
        .map(|(name, bytes)| Template { name, bytes })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(number: u64) -> BerHeader {
        BerHeader {
            class: TagClass::Universal,
            constructed: false,
            number,
            length_form: LengthForm::Short,
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_number("0").unwrap(), [0]);
        assert_eq!(parse_number("127").unwrap(), [0x7f]);
        assert_eq!(parse_number("128").unwrap(), [0x00, 0x80]);
        assert_eq!(parse_number("-128").unwrap(), [0x80]);
        assert_eq!(parse_number("0xFF").unwrap(), [0x00, 0xff]);
        assert_eq!(parse_number(" -0x01 ").unwrap(), [0xff]);
        assert_eq!(
            parse_number("340282366920938463463374607431768211456").unwrap(),
            [&[1u8][..], &[0; 16]].concat()
        );
        for bad in ["", "-", "0x", "12a", "1.5", "--1"] {
            assert!(parse_number(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn oids() {
        assert_eq!(
            parse_oid("1.2.840.113549.1.1.11", false).unwrap(),
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        );
        assert_eq!(parse_oid("2.999", false).unwrap(), [0x88, 0x37]);
        assert_eq!(parse_oid("0.0", false).unwrap(), [0]);
        assert_eq!(parse_oid("1079.3", true).unwrap(), [0x88, 0x37, 0x03]);
        for bad in ["", "1", "3.1", "1.40", "1..2", "1.2.x"] {
            assert!(parse_oid(bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn times() {
        assert_eq!(
            parse_time("2026-01-31 12:00:05", false).unwrap(),
            b"260131120005Z"
        );
        assert_eq!(
            parse_time("2026-01-31T12:00Z", true).unwrap(),
            b"20260131120000Z"
        );
        assert_eq!(
            parse_time("260131120000Z", false).unwrap(),
            b"260131120000Z"
        );
        assert!(
            parse_time("2026-02-30 00:00", false)
                .unwrap_err()
                .forced
                .is_none()
        );
        assert!(parse_time("2050-01-01 00:00", false).is_err());
        assert!(parse_time("2050-01-01 00:00", true).is_ok());
        // Malformed, but it can be written.
        let error = parse_time("yesterday", false).unwrap_err();
        assert_eq!(error.forced, Some(Edit::Content(b"yesterday".to_vec())));
    }

    #[test]
    fn strings() {
        assert_eq!(
            parse_text(&header(19), "Example CA").unwrap(),
            b"Example CA"
        );
        let error = parse_text(&header(19), "a@b").unwrap_err();
        assert_eq!(error.forced, Some(Edit::Content(b"a@b".to_vec())));
        assert!(parse_text(&header(19), "€").unwrap_err().forced.is_none());
        assert_eq!(parse_text(&header(12), "é").unwrap(), [0xc3, 0xa9]);
        assert_eq!(parse_text(&header(30), "é").unwrap(), [0x00, 0xe9]);
        assert_eq!(parse_text(&header(28), "é").unwrap(), [0, 0, 0x00, 0xe9]);
    }

    #[test]
    fn bits() {
        assert_eq!(parse_bits("0560").unwrap(), [0, 0x05, 0x60]);
        assert_eq!(parse_bits("05 60 / 5").unwrap(), [5, 0x05, 0x60]);
        assert_eq!(parse_bits("").unwrap(), [0]);
        assert!(parse_bits("05/8").unwrap_err().forced.is_some());
        assert!(parse_bits("0/1").is_err());
    }

    #[test]
    fn tags() {
        let seq = BerHeader {
            constructed: true,
            ..header(16)
        };
        let parsed = parse_tag(&seq, "[0]").unwrap();
        assert_eq!(
            (parsed.class, parsed.number, parsed.constructed),
            (TagClass::ContextSpecific, 0, true)
        );
        let parsed = parse_tag(&seq, "[application 77] primitive").unwrap();
        assert_eq!(
            (parsed.class, parsed.number, parsed.constructed),
            (TagClass::Application, 77, false)
        );
        // A name brings the form its type requires.
        assert!(!parse_tag(&seq, "integer").unwrap().constructed);
        assert!(parse_tag(&header(2), "SET").unwrap().constructed);
        assert_eq!(parse_tag(&header(2), "octet string").unwrap().number, 4);
        assert_eq!(parse_tag(&header(2), "UTF8String").unwrap().number, 12);
        assert!(parse_tag(&seq, "[x]").is_err());
        assert!(parse_tag(&seq, "CERTIFICATE").is_err());
    }

    #[test]
    fn the_clock_gives_a_date() {
        let [year, month, day, hour, minute, second] = now();
        assert!(year >= 2025 && (1..=12).contains(&month) && (1..=31).contains(&day));
        assert!(hour < 24 && minute < 60 && second < 60);
    }
}
