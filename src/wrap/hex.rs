//! Hex text: tolerates spaces, colons, `0x` prefixes, line breaks, and the
//! offset and ASCII columns of `xxd` and `hexdump -C` style dumps.

use super::{Transform, TransformError, join_lines, line_style};
use crate::core::{Confidence, HexLayout, TextStyle, WrapperId};

pub const ID: WrapperId = WrapperId("hex");

pub struct Hex;

impl Transform for Hex {
    fn id(&self) -> WrapperId {
        ID
    }

    fn name(&self) -> &'static str {
        "hex"
    }

    fn detect(&self, text: &[u8]) -> Confidence {
        match decode(text) {
            Ok(_) => Confidence::High,
            Err(_) => Confidence::None,
        }
    }

    fn decode(&self, text: &[u8]) -> Result<Vec<u8>, TransformError> {
        decode(text)
    }

    fn style(&self, text: &[u8]) -> TextStyle {
        style(text)
    }

    fn encode(&self, bytes: &[u8], style: &TextStyle) -> Vec<u8> {
        encode(bytes, style)
    }
}

/// Lower-case hex, 32 bytes per line.
pub const DEFAULT_STYLE: TextStyle = TextStyle {
    line_width: 32,
    newline: crate::core::Newline::Lf,
    final_newline: true,
    padding: false,
    uppercase: false,
    separator: None,
    layout: HexLayout::Plain,
};

/// Layout of hex text: case, the separator between bytes and the number of
/// bytes per line. A dump exactly as `xxd` or `hexdump -C` writes it is
/// recognised as such and written back the same way; other dumps with
/// offset columns and `0x` lists are described by the nearest plain layout.
pub fn style(text: &[u8]) -> TextStyle {
    let lines = line_style(text);
    if let Ok(bytes) = decode(text) {
        for layout in [HexLayout::Xxd, HexLayout::HexdumpC] {
            let dump = TextStyle {
                layout,
                line_width: 16,
                ..lines
            };
            if encode(&bytes, &dump) == text {
                return dump;
            }
        }
    }
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    let separator = match text {
        [a, b, sep @ (b' ' | b':' | b'-'), ..]
            if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() =>
        {
            Some(*sep)
        }
        _ => None,
    };
    let per_byte = if separator.is_some() { 3 } else { 2 };
    TextStyle {
        // A separated line of n bytes is 3n - 1 characters, or 3n when the
        // separator is also written at the end of the line.
        line_width: (lines.line_width + per_byte - 2) / per_byte,
        uppercase: text.iter().any(|b| (b'A'..=b'F').contains(b)),
        separator,
        ..lines
    }
}

/// The ASCII column of a dump line.
fn ascii_column(chunk: &[u8]) -> impl Iterator<Item = u8> + '_ {
    chunk
        .iter()
        .map(|&b| if (0x20..0x7f).contains(&b) { b } else { b'.' })
}

/// A dump with offset and ASCII columns, sixteen bytes per line.
fn encode_dump(bytes: &[u8], style: &TextStyle) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let mut line = format!("{:08x}", i * 16).into_bytes();
        let mut hex = String::new();
        if style.layout == HexLayout::Xxd {
            line.extend_from_slice(b": ");
            for (j, b) in chunk.iter().enumerate() {
                if j > 0 && j % 2 == 0 {
                    hex.push(' ');
                }
                hex.push_str(&format!("{b:02x}"));
            }
            line.extend(format!("{hex:<39}  ").into_bytes());
            line.extend(ascii_column(chunk));
        } else {
            line.extend_from_slice(b"  ");
            for (j, b) in chunk.iter().enumerate() {
                if j == 8 {
                    hex.push(' ');
                }
                hex.push_str(&format!("{b:02x} "));
            }
            line.extend(format!("{hex:<50}|").into_bytes());
            line.extend(ascii_column(chunk));
            line.push(b'|');
        }
        lines.push(line);
    }
    if style.layout == HexLayout::HexdumpC {
        lines.push(format!("{:08x}", bytes.len()).into_bytes());
    }
    let mut out = Vec::new();
    join_lines(lines.iter().map(|l| l.as_slice()), style, &mut out);
    out
}

pub fn encode(bytes: &[u8], style: &TextStyle) -> Vec<u8> {
    if style.layout != HexLayout::Plain {
        return encode_dump(bytes, style);
    }
    let digits: &[u8; 16] = if style.uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let per_line = if style.line_width == 0 {
        bytes.len().max(1)
    } else {
        style.line_width
    };
    let lines: Vec<Vec<u8>> = bytes
        .chunks(per_line)
        .map(|chunk| {
            let mut line = Vec::with_capacity(chunk.len() * 3);
            for (i, b) in chunk.iter().enumerate() {
                if let Some(sep) = style.separator.filter(|_| i > 0) {
                    line.push(sep);
                }
                line.push(digits[(b >> 4) as usize]);
                line.push(digits[(b & 15) as usize]);
            }
            line
        })
        .collect();
    let mut out = Vec::new();
    join_lines(lines.iter().map(|l| l.as_slice()), style, &mut out);
    out
}

pub fn decode(text: &[u8]) -> Result<Vec<u8>, TransformError> {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    let text = std::str::from_utf8(text)
        .ok()
        .filter(|t| t.is_ascii())
        .ok_or_else(|| TransformError::new("not ASCII text"))?;
    let lines: Vec<&str> = text
        .lines()
        // Anything after `|` is the ASCII column of a `hexdump -C` dump.
        .map(|l| l.split('|').next().unwrap_or(""))
        .collect();
    let bytes = match decode_dump(&lines) {
        Some(bytes) => bytes,
        None => decode_plain(&lines)?,
    };
    if bytes.is_empty() {
        return Err(TransformError::new("no hex digits"));
    }
    Ok(bytes)
}

fn nibble(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn is_hex(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Appends the bytes of an even-length run of hex digits.
fn push_pairs(token: &str, out: &mut Vec<u8>) -> bool {
    if !is_hex(token) || !token.len().is_multiple_of(2) {
        return false;
    }
    for pair in token.as_bytes().chunks(2) {
        out.push(nibble(pair[0]).unwrap() << 4 | nibble(pair[1]).unwrap());
    }
    true
}

/// Decodes a hex dump with an offset column. Returns `None` when the text is
/// not such a dump. An offset column is recognised by its values: each must
/// equal the first offset plus the number of bytes decoded before that line.
fn decode_dump(lines: &[&str]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut base: Option<u64> = None;
    let mut data_lines = 0usize;
    let mut colon_style = false;
    let mut first_offset_zero = false;

    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (first, rest) = match line.split_once(char::is_whitespace) {
            Some((first, rest)) => (first, rest.trim_start()),
            None => (line, ""),
        };
        let (offset_text, has_colon) = match first.strip_suffix(':') {
            Some(t) => (t, true),
            None => (first, false),
        };
        if !is_hex(offset_text) || offset_text.len() < 4 || offset_text.len() > 16 {
            return None;
        }
        let offset = u64::from_str_radix(offset_text, 16).ok()?;
        let expected = *base.get_or_insert(offset) + out.len() as u64;
        if offset != expected {
            return None;
        }
        if data_lines == 0 {
            colon_style = has_colon;
            first_offset_zero = offset == 0 && offset_text.len() >= 6;
        }
        // `xxd` separates its ASCII column from the hex groups by two spaces.
        let data = if has_colon {
            rest.split("  ").next().unwrap_or("")
        } else {
            rest
        };
        let mut any = false;
        for token in data.split_whitespace() {
            if !push_pairs(token, &mut out) {
                return None;
            }
            any = true;
        }
        if any {
            data_lines += 1;
        }
    }

    // One line is weak evidence: `30820122 3003` is more likely plain hex
    // than a dump starting at offset 0x30820122.
    let convincing = data_lines >= 2 || (data_lines == 1 && (colon_style || first_offset_zero));
    convincing.then_some(out)
}

/// Decodes hex digits separated by whitespace and punctuation. Digits form
/// one stream, so a line break may fall inside a byte; `0x`-prefixed tokens
/// are separate values and may have an odd number of digits.
fn decode_plain(lines: &[&str]) -> Result<Vec<u8>, TransformError> {
    let mut out = Vec::new();
    let mut pending: Option<u8> = None;
    let odd = || TransformError::new("odd number of hex digits");

    for (line_no, line) in lines.iter().enumerate() {
        let tokens = line
            .split(|c: char| c.is_whitespace() || matches!(c, ':' | '-' | ',' | ';'))
            .filter(|t| !t.is_empty());
        for token in tokens {
            let prefixed = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"));
            let digits = prefixed.unwrap_or(token);
            if !is_hex(digits) {
                return Err(TransformError::new(format!(
                    "line {}: `{}` is not hex",
                    line_no + 1,
                    token.chars().take(20).collect::<String>()
                )));
            }
            if prefixed.is_some() {
                if pending.is_some() {
                    return Err(odd());
                }
                if digits.len() % 2 != 0 {
                    out.push(nibble(digits.as_bytes()[0]).unwrap());
                    push_pairs(&digits[1..], &mut out);
                } else {
                    push_pairs(digits, &mut out);
                }
                continue;
            }
            for c in digits.bytes() {
                let n = nibble(c).unwrap();
                match pending.take() {
                    Some(high) => out.push(high << 4 | n),
                    None => pending = Some(n),
                }
            }
        }
    }
    if pending.is_some() {
        return Err(odd());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BYTES: &[u8] = &[0x30, 0x82, 0x03, 0x4a, 0x30, 0x0d, 0x06, 0x09];

    #[test]
    fn plain_forms() {
        for text in [
            "3082034a300d0609",
            "30 82 03 4A 30 0D 06 09\n",
            "30:82:03:4a:30:0d:06:09",
            "0x30, 0x82, 0x03, 0x4a,\r\n0x30, 0x0d, 0x06, 0x09",
            "3082034\na300d0609",
            "\u{feff}30-82-03-4a 300d0609",
        ] {
            assert_eq!(decode(text.as_bytes()).unwrap(), BYTES, "{text:?}");
        }
    }

    #[test]
    fn single_group_line_is_not_an_offset() {
        assert_eq!(
            decode(b"30820122 3003").unwrap(),
            [0x30, 0x82, 0x01, 0x22, 0x30, 0x03]
        );
    }

    #[test]
    fn odd_prefixed_value() {
        assert_eq!(decode(b"0x5 0xA 0x10").unwrap(), [0x05, 0x0a, 0x10]);
    }

    #[test]
    fn xxd_dump() {
        let text = "00000000: 3082 034a 300d 0609 2a86 4886 f70d 0101  0..J0...*.H.....\n\
                    00000010: 0b05 00                                  ...\n";
        let bytes = decode(text.as_bytes()).unwrap();
        assert_eq!(bytes.len(), 19);
        assert_eq!(&bytes[..8], BYTES);
        assert_eq!(&bytes[16..], [0x0b, 0x05, 0x00]);
    }

    #[test]
    fn hexdump_c_dump() {
        let text = "00000000  30 82 03 4a 30 0d 06 09  2a 86 48 86 f7 0d 01 01  |0..J0...*.H.....|\n\
                    00000010  0b 05 00                                          |...|\n\
                    00000013\n";
        let bytes = decode(text.as_bytes()).unwrap();
        assert_eq!(bytes.len(), 19);
        assert_eq!(&bytes[..8], BYTES);
    }

    #[test]
    fn dumps_are_reproduced() {
        let bytes: Vec<u8> = (0u8..=255).chain(0..19).collect();
        let xxd = "00000000: 3082 034a 300d 0609 2a86 4886 f70d 0101  0..J0...*.H.....\n\
                   00000010: 0b05 00                                  ...\n";
        let hexdump = "00000000  30 82 03 4a 30 0d 06 09  2a 86 48 86 f7 0d 01 01  |0..J0...*.H.....|\n\
                       00000010  0b 05 00                                          |...|\n\
                       00000013\n";
        for (text, layout) in [(xxd, HexLayout::Xxd), (hexdump, HexLayout::HexdumpC)] {
            let found = style(text.as_bytes());
            assert_eq!(found.layout, layout);
            let again = encode(&decode(text.as_bytes()).unwrap(), &found);
            assert_eq!(String::from_utf8(again).unwrap(), text);
            // Other content in the same layout reads back as the same bytes.
            let other = encode(&bytes, &found);
            assert_eq!(decode(&other).unwrap(), bytes);
            assert_eq!(style(&other), found);
        }
        // Another dump layout is not claimed.
        let plain = style(b"00000000 30 82 03 4A 30 0D 06 09\n00000008 2A 86\n");
        assert_eq!(plain.layout, HexLayout::Plain);
    }

    #[test]
    fn dump_without_ascii_column() {
        let text = "00000000 30 82 03 4A 30 0D 06 09\n00000008 2A 86\n";
        assert_eq!(decode(text.as_bytes()).unwrap().len(), 10);
    }

    #[test]
    fn rejects_non_hex() {
        assert!(decode(b"").is_err());
        assert!(decode(b"  \n").is_err());
        assert!(decode(b"hello").is_err());
        assert!(decode(b"308").is_err());
        assert!(decode(&[0x30, 0x82, 0xff]).is_err());
        assert!(decode(b"-----BEGIN CERTIFICATE-----").is_err());
    }

    #[test]
    fn encode_round_trips() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&bytes, &DEFAULT_STYLE)).unwrap(), bytes);
    }

    #[test]
    fn plain_layouts_are_reproduced() {
        for text in [
            "3082034a300d0609",
            "3082034a300d0609\n",
            "3082034A\n300D0609\n",
            "3082034a\r\n300d0609\r\n",
            "30 82 03 4A\n30 0D 06 09",
            "30:82:03:4a:30:0d:06:09\n",
            "3082\n034a\n30\n",
        ] {
            let bytes = decode(text.as_bytes()).unwrap();
            let again = encode(&bytes, &style(text.as_bytes()));
            assert_eq!(String::from_utf8(again).unwrap(), text);
        }
    }
}
