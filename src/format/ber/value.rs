//! Decoding of primitive universal types into [`Value`]s.

use num_bigint::BigInt;

use super::universal_name;
use crate::core::{BerHeader, Severity, TagClass, Value};

type Problems = Vec<(Severity, &'static str, String)>;

/// A universal type encoded in a form (primitive / constructed) it may not
/// take.
pub fn form_problem(h: &BerHeader) -> Option<String> {
    let name = universal_name(h.number)?;
    let must_be_primitive = matches!(h.number, 0 | 1 | 2 | 5 | 6 | 9 | 10 | 13 | 14 | 31..=36);
    let must_be_constructed = matches!(h.number, 8 | 11 | 16 | 17 | 29);
    if h.constructed && must_be_primitive {
        Some(format!("{name} must have a primitive encoding"))
    } else if !h.constructed && must_be_constructed {
        Some(format!("{name} must have a constructed encoding"))
    } else {
        None
    }
}

/// Decodes the content of a primitive encoding. Content that does not fit
/// its type yields [`Value::Invalid`] and an explanation.
pub fn decode_primitive(h: &BerHeader, content: &[u8]) -> (Value, Problems) {
    let mut problems = Problems::new();
    if h.class != TagClass::Universal {
        return (Value::Bytes, problems);
    }
    let mut error = |rule: &'static str, message: String| {
        problems.push((Severity::Error, rule, message));
        Value::Invalid
    };
    let value = match h.number {
        0 if content.is_empty() => error(
            "ber.eoc",
            "end-of-contents octets outside an indefinite-length encoding".to_string(),
        ),
        0 => error("ber.tag", "universal tag 0 is reserved".to_string()),
        1 => match content {
            [b] => Value::Bool(*b != 0),
            _ => error(
                "ber.boolean",
                format!("BOOLEAN must be 1 octet, found {}", content.len()),
            ),
        },
        2 | 10 => {
            if content.is_empty() {
                error("ber.integer", "integer with no content octets".to_string())
            } else {
                if let [a, b, ..] = content
                    && ((*a == 0x00 && b & 0x80 == 0) || (*a == 0xff && b & 0x80 != 0))
                {
                    problems.push((
                        Severity::Warning,
                        "ber.integer",
                        "integer is not encoded in the fewest octets".to_string(),
                    ));
                }
                Value::Int(BigInt::from_signed_bytes_be(content))
            }
        }
        3 => match content {
            [] => error(
                "ber.bitstring",
                "BIT STRING without the unused-bits octet".to_string(),
            ),
            [unused, bits @ ..] if *unused > 7 || (*unused > 0 && bits.is_empty()) => error(
                "ber.bitstring",
                format!("invalid unused-bits count {unused}"),
            ),
            [unused, ..] => Value::BitString {
                unused_bits: *unused,
            },
        },
        5 => {
            if !content.is_empty() {
                problems.push((
                    Severity::Error,
                    "ber.null",
                    format!("NULL must be empty, found {} octets", content.len()),
                ));
            }
            Value::Null
        }
        6 | 13 => match decode_oid(content, h.number == 13) {
            Ok(oid) => Value::Oid(oid),
            Err(message) => error("ber.oid", message),
        },
        12 => match std::str::from_utf8(content) {
            Ok(s) => Value::Text(s.to_string()),
            Err(_) => error("ber.string", "UTF8String is not valid UTF-8".to_string()),
        },
        18 | 19 | 22 | 26 => {
            if !content.is_ascii() {
                problems.push((
                    Severity::Warning,
                    "ber.string",
                    "string contains octets outside ASCII".to_string(),
                ));
            }
            Value::Text(latin1(content))
        }
        7 | 20 | 21 | 25 | 27 => Value::Text(latin1(content)),
        23 | 24 => {
            let text = latin1(content);
            if !plausible_time(content, h.number == 24) {
                problems.push((
                    Severity::Warning,
                    "ber.time",
                    "not a well-formed time value".to_string(),
                ));
            }
            Value::Time(text)
        }
        28 => match decode_wide(content, 4) {
            Some(s) => Value::Text(s),
            None => error(
                "ber.string",
                "UniversalString is not valid UTF-32".to_string(),
            ),
        },
        30 => match decode_wide(content, 2) {
            Some(s) => Value::Text(s),
            None => error("ber.string", "BMPString is not valid UTF-16".to_string()),
        },
        // The form problem for a primitive SEQUENCE or SET is reported by
        // the caller.
        8 | 11 | 16 | 17 | 29 => Value::Invalid,
        _ => Value::Bytes,
    };
    (value, problems)
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn decode_wide(content: &[u8], width: usize) -> Option<String> {
    if !content.len().is_multiple_of(width) {
        return None;
    }
    if width == 2 {
        let units: Vec<u16> = content
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
    } else {
        content
            .chunks(4)
            .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
            .collect()
    }
}

fn decode_oid(content: &[u8], relative: bool) -> Result<String, String> {
    if content.is_empty() {
        return Err("object identifier with no content octets".to_string());
    }
    let mut arcs: Vec<u128> = Vec::new();
    let mut acc: u128 = 0;
    let mut in_arc = false;
    for &b in content {
        if !in_arc && b == 0x80 {
            return Err("subidentifier has leading zero bits".to_string());
        }
        if acc > u128::MAX >> 7 {
            return Err("subidentifier does not fit in 128 bits".to_string());
        }
        acc = acc << 7 | u128::from(b & 0x7f);
        in_arc = b & 0x80 != 0;
        if !in_arc {
            if arcs.is_empty() && !relative {
                // The first subidentifier packs the first two arcs.
                let first = (acc / 40).min(2);
                arcs.push(first);
                arcs.push(acc - first * 40);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    if in_arc {
        return Err("object identifier ends inside a subidentifier".to_string());
    }
    Ok(arcs
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

/// Loose shape check for UTCTime and GeneralizedTime: digits, an optional
/// fraction (GeneralizedTime only), then `Z`, a `+hhmm`/`-hhmm` offset, or
/// nothing (GeneralizedTime local time).
pub(super) fn plausible_time(content: &[u8], generalized: bool) -> bool {
    let digits = content.iter().take_while(|b| b.is_ascii_digit()).count();
    let mut rest = &content[digits..];
    let digits_ok = if generalized {
        matches!(digits, 10 | 12 | 14)
    } else {
        matches!(digits, 10 | 12)
    };
    if !digits_ok {
        return false;
    }
    if generalized && matches!(rest.first(), Some(b'.' | b',')) {
        let frac = rest[1..].iter().take_while(|b| b.is_ascii_digit()).count();
        if frac == 0 {
            return false;
        }
        rest = &rest[1 + frac..];
    }
    match rest {
        [] => generalized,
        [b'Z'] => true,
        [b'+' | b'-', offset @ ..] => offset.len() == 4 && offset.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids() {
        assert_eq!(
            decode_oid(
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
                false
            )
            .unwrap(),
            "1.2.840.113549.1.1.11"
        );
        assert_eq!(decode_oid(&[0x55, 0x04, 0x03], false).unwrap(), "2.5.4.3");
        // 2.999: first subidentifier 80 + 999 = 1079.
        assert_eq!(decode_oid(&[0x88, 0x37], false).unwrap(), "2.999");
        assert_eq!(decode_oid(&[0x88, 0x37, 0x03], true).unwrap(), "1079.3");
        assert!(decode_oid(&[], false).is_err());
        assert!(decode_oid(&[0x2a, 0x86], false).is_err());
        assert!(decode_oid(&[0x2a, 0x80, 0x01], false).is_err());
        assert!(decode_oid(&[0xff; 30], false).is_err());
    }

    #[test]
    fn times() {
        assert!(plausible_time(b"260131120000Z", false));
        assert!(plausible_time(b"2601311200+0100", false));
        assert!(!plausible_time(b"260131120000", false));
        assert!(plausible_time(b"20260131120000.5Z", true));
        assert!(plausible_time(b"2026013112", true));
        assert!(!plausible_time(b"2026-01-31", true));
    }
}
