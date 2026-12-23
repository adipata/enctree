//! Base64 (RFC 4648 section 4) and Base64url (section 5) text. Whitespace
//! is ignored and padding is optional when decoding.

use base64::Engine;
use base64::alphabet::{self, Alphabet};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use super::{Transform, TransformError, join_lines, line_style};
use crate::core::{Confidence, Newline, TextStyle, WrapperId};

pub const ID: WrapperId = WrapperId("base64");
pub const URL_ID: WrapperId = WrapperId("base64url");

/// PEM layout: 64 characters per line, padded.
pub const PEM_STYLE: TextStyle = TextStyle {
    line_width: 64,
    newline: Newline::Lf,
    final_newline: true,
    padding: true,
    uppercase: false,
    separator: None,
    layout: crate::core::HexLayout::Plain,
};

pub struct Base64;
pub struct Base64Url;

/// A PEM block in the usual layout: 64 characters per line.
pub fn pem_block(label: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("-----BEGIN {label}-----\n").into_bytes();
    out.extend(Base64.encode(bytes, &PEM_STYLE));
    out.extend(format!("-----END {label}-----\n").into_bytes());
    out
}

/// Why a label cannot be written on a PEM boundary line, if it cannot.
pub fn pem_label_problem(label: &str) -> Option<&'static str> {
    if label.contains("-----") {
        Some("a label cannot contain -----")
    } else if !label.chars().all(|c| (' '..='~').contains(&c)) {
        Some("a label is printable ASCII")
    } else if label != label.trim() {
        Some("a label does not start or end with a space")
    } else {
        None
    }
}

fn engine(alphabet: &Alphabet, padding: bool) -> GeneralPurpose {
    // Trailing bits that are not zero are accepted on input: tools produce
    // them and the bytes are still unambiguous.
    let config = GeneralPurposeConfig::new()
        .with_encode_padding(padding)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    GeneralPurpose::new(alphabet, config)
}

fn decode(alphabet: &Alphabet, name: &str, text: &[u8]) -> Result<Vec<u8>, TransformError> {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    let compact: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(TransformError::new(format!("no {name} characters")));
    }
    engine(alphabet, true)
        .decode(&compact)
        .map_err(|e| TransformError::new(format!("not {name}: {e}")))
}

/// `padded` is what the alphabet usually goes with: text of a length
/// that needs no padding does not say whether padding is written, and
/// once an edit changes the length it has to be one or the other. PEM
/// readers refuse Base64 without it; JOSE writes Base64url without.
fn style(text: &[u8], padded: bool) -> TextStyle {
    let characters = text.iter().filter(|b| !b.is_ascii_whitespace()).count();
    TextStyle {
        padding: text.contains(&b'=') || (padded && characters % 4 == 0),
        ..line_style(text)
    }
}

fn encode(alphabet: &Alphabet, bytes: &[u8], style: &TextStyle) -> Vec<u8> {
    let text = engine(alphabet, style.padding).encode(bytes).into_bytes();
    let width = if style.line_width == 0 {
        text.len().max(1)
    } else {
        style.line_width
    };
    let mut out = Vec::with_capacity(text.len() + text.len() / width * 2 + 2);
    join_lines(text.chunks(width), style, &mut out);
    out
}

fn detect(result: Result<Vec<u8>, TransformError>) -> Confidence {
    match result {
        Ok(_) => Confidence::High,
        Err(_) => Confidence::None,
    }
}

impl Transform for Base64 {
    fn id(&self) -> WrapperId {
        ID
    }

    fn name(&self) -> &'static str {
        "Base64"
    }

    fn detect(&self, text: &[u8]) -> Confidence {
        detect(self.decode(text))
    }

    fn decode(&self, text: &[u8]) -> Result<Vec<u8>, TransformError> {
        decode(&alphabet::STANDARD, "Base64", text)
    }

    fn style(&self, text: &[u8]) -> TextStyle {
        style(text, true)
    }

    fn encode(&self, bytes: &[u8], style: &TextStyle) -> Vec<u8> {
        encode(&alphabet::STANDARD, bytes, style)
    }
}

impl Transform for Base64Url {
    fn id(&self) -> WrapperId {
        URL_ID
    }

    fn name(&self) -> &'static str {
        "Base64url"
    }

    fn detect(&self, text: &[u8]) -> Confidence {
        detect(self.decode(text))
    }

    fn decode(&self, text: &[u8]) -> Result<Vec<u8>, TransformError> {
        decode(&alphabet::URL_SAFE, "Base64url", text)
    }

    fn style(&self, text: &[u8]) -> TextStyle {
        style(text, false)
    }

    fn encode(&self, bytes: &[u8], style: &TextStyle) -> Vec<u8> {
        encode(&alphabet::URL_SAFE, bytes, style)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_with_and_without_padding() {
        assert_eq!(Base64.decode(b"MIIB").unwrap(), [0x30, 0x82, 0x01]);
        assert_eq!(Base64.decode(b"MII=").unwrap(), [0x30, 0x82]);
        assert_eq!(Base64.decode(b"MII").unwrap(), [0x30, 0x82]);
        assert_eq!(Base64.decode(b" MI\r\nI= \n").unwrap(), [0x30, 0x82]);
        assert_eq!(Base64.decode(b"+/8=").unwrap(), [0xfb, 0xff]);
        assert_eq!(Base64Url.decode(b"-_8").unwrap(), [0xfb, 0xff]);
    }

    #[test]
    fn rejects_other_text() {
        assert!(Base64.decode(b"").is_err());
        assert!(Base64.decode(b" \n").is_err());
        assert!(Base64.decode(b"-_8").is_err());
        assert!(Base64Url.decode(b"+/8=").is_err());
        assert!(Base64.decode(b"M").is_err());
        assert!(Base64.decode(b"-----BEGIN X-----").is_err());
        assert!(Base64.decode(&[0x30, 0x82, 0xff]).is_err());
    }

    #[test]
    fn layouts_are_reproduced() {
        let bytes: Vec<u8> = (0..200).collect();
        for style in [
            PEM_STYLE,
            TextStyle {
                line_width: 76,
                newline: Newline::CrLf,
                ..PEM_STYLE
            },
            TextStyle {
                line_width: 0,
                final_newline: false,
                padding: false,
                ..PEM_STYLE
            },
            TextStyle {
                line_width: 0,
                ..PEM_STYLE
            },
        ] {
            for transform in [&Base64 as &dyn Transform, &Base64Url] {
                let text = transform.encode(&bytes, &style);
                assert_eq!(transform.decode(&text).unwrap(), bytes);
                assert_eq!(transform.style(&text), style);
                assert_eq!(transform.encode(&bytes, &transform.style(&text)), text);
            }
        }
    }
}
