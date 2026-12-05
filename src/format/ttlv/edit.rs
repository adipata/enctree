//! Editing TTLV: which editors suit an item, what they start with, how
//! typed input becomes the bytes of a value, and what can be created.

use num_bigint::BigInt;

use super::{
    KINDS, Names, UNUSED, item, kind, kind_name, known_tag, mask_text, named, names, number,
    squeeze, tag_named, ttlv_header, value_named,
};
use crate::core::{Document, Header, NodeId, TtlvHeader, Value};
use crate::format::{Edit, EditError, EditorKind, Template};

pub fn editors(doc: &Document, id: NodeId) -> Vec<EditorKind> {
    use EditorKind::*;
    let Some(h) = ttlv_header(doc, id) else {
        return Vec::new();
    };
    match h.kind {
        kind::STRUCTURE => Vec::new(),
        kind::INTEGER
        | kind::LONG_INTEGER
        | kind::BIG_INTEGER
        | kind::ENUMERATION
        | kind::INTERVAL => vec![Number, Hex],
        kind::BOOLEAN => vec![Toggle, Hex],
        kind::TEXT_STRING => vec![Text, Hex],
        kind::BYTE_STRING => vec![Hex, Text],
        kind::DATE_TIME | kind::DATE_TIME_EXTENDED => vec![Time, Number, Hex],
        _ => vec![Hex],
    }
}

/// What the values of a node are called: by its tag, or for the value of
/// an attribute by the name beside it.
fn value_names(doc: &Document, id: NodeId) -> Names {
    const ATTRIBUTE_NAME: u32 = 0x42_000A;
    const ATTRIBUTE_VALUE: u32 = 0x42_000B;
    let Some(h) = ttlv_header(doc, id) else {
        return Names::None;
    };
    if h.tag != ATTRIBUTE_VALUE {
        return names(h.tag);
    }
    let siblings = doc.node(id).parent.map(|p| &doc.node(p).children);
    let name = siblings.into_iter().flatten().find_map(|&s| {
        match (&doc.node(s).value, super::has_tag(doc, s, ATTRIBUTE_NAME)) {
            (Value::Text(name), true) => Some(name.as_str()),
            _ => None,
        }
    });
    name.and_then(tag_named).map_or(Names::None, names)
}

/// The eight bytes of a Long Integer, Boolean or Date-Time.
fn long(content: &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(content.try_into().ok()?))
}

pub fn edit_text(doc: &Document, id: NodeId, editor: EditorKind) -> String {
    let Some(h) = ttlv_header(doc, id) else {
        return String::new();
    };
    let content = doc.content(id);
    match editor {
        EditorKind::Number => match (h.kind, value_names(doc, id), number(doc, id)) {
            (kind::ENUMERATION, Names::Values(table), Some(n)) => match named(table, n) {
                Some(name) => name.to_string(),
                None => format!("0x{n:08X}"),
            },
            (kind::ENUMERATION, _, Some(n)) => format!("0x{n:08X}"),
            (kind::INTEGER, Names::Mask(table), Some(n)) if n > 0 => mask_text(table, n),
            (_, _, Some(n)) => n.to_string(),
            (kind::DATE_TIME | kind::DATE_TIME_EXTENDED, ..) => {
                long(content).map_or(String::new(), |n| n.to_string())
            }
            (kind::BIG_INTEGER, ..) if !content.is_empty() => {
                let n = BigInt::from_signed_bytes_be(content);
                if n.bits() <= 64 {
                    n.to_string()
                } else if n.sign() == num_bigint::Sign::Minus {
                    format!("-0x{:X}", -n)
                } else {
                    format!("0x{n:X}")
                }
            }
            _ => String::new(),
        },
        EditorKind::Text => match &doc.node(id).value {
            Value::Text(text) => text.clone(),
            _ => String::from_utf8_lossy(content).into_owned(),
        },
        EditorKind::Time => match &doc.node(id).value {
            Value::Time(text) => text.trim_end_matches(" UTC").to_string(),
            _ => long(content).map_or(String::new(), |n| n.to_string()),
        },
        EditorKind::Tag => {
            let tag = known_tag(h.tag).map_or(format!("{:06X}", h.tag), str::to_string);
            match kind_name(h.kind) {
                Some(name) => format!("{tag} {name}"),
                None => tag,
            }
        }
        _ => String::new(),
    }
}

/// A whole number: decimal or `0x` hex, with an optional sign.
fn parse_int(text: &str) -> Option<BigInt> {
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

fn not_a_number(text: &str) -> EditError {
    EditError::new(format!(
        "\"{}\" is not a number; use decimal or 0x hex",
        text.trim()
    ))
}

/// A number, or names from the table of the tag: one for an enumeration,
/// any joined by `|` for a mask.
fn parse_named(h: &TtlvHeader, names: Names, text: &str) -> Result<BigInt, EditError> {
    if let Some(n) = parse_int(text) {
        return Ok(n);
    }
    let tag = super::tag_name(h.tag);
    match (h.kind, names) {
        (kind::ENUMERATION, Names::Values(table)) => {
            value_named(table, text).map(BigInt::from).ok_or_else(|| {
                EditError::new(format!(
                    "\"{}\" is not a number or a value of {tag}",
                    text.trim()
                ))
            })
        }
        (kind::INTEGER, Names::Mask(table)) => {
            let mut mask = 0i64;
            for part in text.split(['|', ',', '+']) {
                let part = part.trim();
                let bits = match parse_int(part) {
                    Some(n) => i64::try_from(n).ok(),
                    None if squeeze(part) == "none" => Some(0),
                    None => value_named(table, part),
                };
                mask |= bits.ok_or_else(|| {
                    EditError::new(format!("\"{part}\" is not a number or a bit of {tag}"))
                })?;
            }
            Ok(BigInt::from(mask))
        }
        _ => Err(not_a_number(text)),
    }
}

fn parse_number(h: &TtlvHeader, names: Names, text: &str) -> Result<Vec<u8>, EditError> {
    let n = parse_named(h, names, text)?;
    let range = |what: &str| EditError::new(format!("out of range for {what}"));
    Ok(match h.kind {
        kind::INTEGER => i32::try_from(&n)
            // A mask with the top bit set is typed as an unsigned number.
            .or_else(|_| u32::try_from(&n).map(|u| u as i32))
            .map_err(|_| range("an Integer: four bytes"))?
            .to_be_bytes()
            .to_vec(),
        kind::ENUMERATION => u32::try_from(&n)
            .map_err(|_| range("an Enumeration: 0 to 0xFFFFFFFF"))?
            .to_be_bytes()
            .to_vec(),
        kind::INTERVAL => u32::try_from(&n)
            .map_err(|_| range("an Interval: 0 to 4294967295 seconds"))?
            .to_be_bytes()
            .to_vec(),
        kind::LONG_INTEGER | kind::DATE_TIME | kind::DATE_TIME_EXTENDED => i64::try_from(&n)
            .map_err(|_| range("eight bytes"))?
            .to_be_bytes()
            .to_vec(),
        kind::BIG_INTEGER => {
            // Sign-extended to a multiple of eight bytes.
            let bytes = n.to_signed_bytes_be();
            let fill = if n.sign() == num_bigint::Sign::Minus {
                0xff
            } else {
                0
            };
            let mut out = vec![fill; super::padding(bytes.len())];
            out.extend_from_slice(&bytes);
            out
        }
        _ => return Err(EditError::new("this type does not hold a number")),
    })
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD hh:mm[:ss[.ffffff]]`, optionally ending in `Z` or `UTC`,
/// as seconds since 1970 and microseconds.
fn parse_time(text: &str) -> Option<(i64, i64)> {
    let text = text.trim();
    let text = text
        .strip_suffix("UTC")
        .or_else(|| text.strip_suffix('Z'))
        .unwrap_or(text)
        .trim();
    let (date, time) = text.split_once([' ', 'T'])?;
    let (time, fraction) = time.trim().split_once('.').unwrap_or((time.trim(), ""));
    let number = |text: &str, digits: std::ops::RangeInclusive<usize>| {
        (digits.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse::<i64>().ok())
            .flatten()
    };
    let date: Vec<&str> = date.split('-').collect();
    let time: Vec<&str> = time.split(':').collect();
    let [year, month, day] = date.as_slice() else {
        return None;
    };
    let (hour, minute, second) = match time.as_slice() {
        [h, m] => (h, m, &"00"),
        [h, m, s] => (h, m, s),
        _ => return None,
    };
    let (year, month, day) = (
        number(year, 4..=4)?,
        number(month, 1..=2)?,
        number(day, 1..=2)?,
    );
    let (hour, minute, second) = (
        number(hour, 1..=2)?,
        number(minute, 1..=2)?,
        number(second, 1..=2)?,
    );
    let micros = match fraction {
        "" => 0,
        digits => number(&format!("{digits:0<6}"), 6..=6)?,
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some((seconds, micros))
}

/// Reads a tag by name or as six hex digits, optionally followed by the
/// name of a type. Without one the type stays as it is.
fn parse_tag(current: &TtlvHeader, text: &str) -> Result<TtlvHeader, String> {
    let tag = |text: &str| -> Option<u32> {
        let text = text.trim();
        let digits = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return u32::from_str_radix(digits, 16).ok();
        }
        tag_named(text)
    };
    if let Some(tag) = tag(text) {
        return Ok(TtlvHeader { tag, ..*current });
    }
    // The longest type name the text ends with: "Date-Time Extended"
    // before "Extended".
    let lower = text.trim().to_lowercase();
    let mut kinds: Vec<(u8, &str)> = (1u8..).zip(KINDS).collect();
    kinds.sort_by_key(|(_, name)| std::cmp::Reverse(name.len()));
    for (item, name) in kinds {
        let spellings = [name.to_lowercase(), squeeze(name)];
        for spelling in spellings {
            if let Some(rest) = lower.strip_suffix(&spelling)
                && let Some(tag) = tag(rest)
            {
                return Ok(TtlvHeader { tag, kind: item });
            }
        }
    }
    Err(format!(
        "\"{}\" is not a tag; use a name such as Operation or six hex digits such as 42005C, then optionally a type",
        text.trim()
    ))
}

pub fn parse_edit(
    doc: &Document,
    id: NodeId,
    editor: EditorKind,
    text: &str,
) -> Result<Edit, EditError> {
    let Some(h) = ttlv_header(doc, id) else {
        return Err(EditError::new("the node has no header; use the raw editor"));
    };
    match editor {
        EditorKind::Number => parse_number(&h, value_names(doc, id), text).map(Edit::Content),
        EditorKind::Text => Ok(Edit::Content(text.as_bytes().to_vec())),
        EditorKind::Time => {
            let extended = h.kind == kind::DATE_TIME_EXTENDED;
            let value = match parse_time(text) {
                Some((seconds, micros)) if extended => seconds * 1_000_000 + micros,
                Some((seconds, _)) => seconds,
                None => parse_int(text)
                    .and_then(|n| i64::try_from(n).ok())
                    .ok_or_else(|| {
                        EditError::new(if extended {
                            "not a time; use YYYY-MM-DD hh:mm:ss.ffffff or microseconds since 1970"
                        } else {
                            "not a time; use YYYY-MM-DD hh:mm:ss or seconds since 1970"
                        })
                    })?,
            };
            Ok(Edit::Content(value.to_be_bytes().to_vec()))
        }
        EditorKind::Toggle => {
            let now_true = doc.content(id).iter().any(|&b| b != 0);
            Ok(Edit::Content(u64::from(!now_true).to_be_bytes().to_vec()))
        }
        EditorKind::Tag => parse_tag(&h, text)
            .map(|h| Edit::Header(Header::Ttlv(h)))
            .map_err(EditError::new),
        EditorKind::Hex | EditorKind::Raw => Err(EditError::new("handled by the caller")),
        other => Err(EditError::new(format!(
            "TTLV has no {} editor",
            other.label()
        ))),
    }
}

/// One item of each type, under the tag nothing uses: `t` gives it the
/// tag it is meant to have.
pub fn templates(doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
    if parent.is_some_and(|p| doc.node(p).value != Value::Container) {
        return Vec::new();
    }
    let values: [&[u8]; 11] = [
        &[],
        &[0; 4],
        &[0; 8],
        &[0; 8],
        &[0, 0, 0, 1],
        &[0; 8],
        &[],
        &[],
        &[0; 8],
        &[0; 4],
        &[0; 8],
    ];
    (1u8..)
        .zip(KINDS)
        .zip(values)
        .map(|((kind, name), value)| Template {
            name,
            bytes: item(UNUSED, kind, value),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_take_the_size_of_their_type() {
        let h = |tag, kind| TtlvHeader { tag, kind };
        let parse_number = |h: &TtlvHeader, text: &str| parse_number(h, names(h.tag), text);
        let plain = h(UNUSED, kind::INTEGER);
        assert_eq!(parse_number(&plain, "8").unwrap(), [0, 0, 0, 8]);
        assert_eq!(parse_number(&plain, "-1").unwrap(), [0xff; 4]);
        assert!(parse_number(&plain, "0x1FFFFFFFF").is_err());
        assert_eq!(
            parse_number(
                &h(UNUSED, kind::BIG_INTEGER),
                "1234567890000000000000000000"
            )
            .unwrap(),
            [
                0, 0, 0, 0, 3, 0xfd, 0x35, 0xeb, 0x6b, 0xc2, 0xdf, 0x46, 0x18, 0x08, 0, 0
            ]
        );
        assert_eq!(
            parse_number(&h(UNUSED, kind::BIG_INTEGER), "-1").unwrap(),
            [0xff; 8]
        );
        let operation = h(0x42_005C, kind::ENUMERATION);
        assert_eq!(parse_number(&operation, "Get").unwrap(), [0, 0, 0, 0xa]);
        assert_eq!(
            parse_number(&operation, "0x80000001").unwrap(),
            [0x80, 0, 0, 1]
        );
        assert!(parse_number(&operation, "Fetch").is_err());
        let mask = h(0x42_002C, kind::INTEGER);
        assert_eq!(
            parse_number(&mask, "Encrypt | decrypt").unwrap(),
            [0, 0, 0, 0xc]
        );
        assert!(parse_number(&mask, "Encrypt | Cook").is_err());
    }

    #[test]
    fn times_are_read_as_utc() {
        assert_eq!(parse_time("2008-03-14 11:56:40"), Some((0x47DA_67F8, 0)));
        assert_eq!(parse_time("1970-01-01T00:00Z"), Some((0, 0)));
        assert_eq!(
            parse_time("2024-02-29 12:34:56.5 UTC"),
            Some((1_709_210_096, 500_000))
        );
        assert_eq!(parse_time("1969-12-31 23:59:59"), Some((-1, 0)));
        for bad in [
            "2023-02-29 00:00",
            "2024-13-01 00:00",
            "today",
            "2024-01-01",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn tags_are_typed_by_name_or_digits() {
        let current = TtlvHeader {
            tag: UNUSED,
            kind: kind::INTEGER,
        };
        let parsed = |text| parse_tag(&current, text).map(|h| (h.tag, h.kind));
        assert_eq!(parsed("Batch Count"), Ok((0x42_000D, kind::INTEGER)));
        assert_eq!(parsed("42005c"), Ok((0x42_005C, kind::INTEGER)));
        assert_eq!(
            parsed("operation enumeration"),
            Ok((0x42_005C, kind::ENUMERATION))
        );
        assert_eq!(
            parsed("0x540001 Date-Time Extended"),
            Ok((0x54_0001, kind::DATE_TIME_EXTENDED))
        );
        // A name that ends like a type is still a name.
        assert_eq!(
            parsed("Extension Enumeration"),
            Ok((0x42_0129, kind::INTEGER))
        );
        assert!(parsed("Nothing At All").is_err());
        assert!(parsed("4200").is_err());
    }
}
