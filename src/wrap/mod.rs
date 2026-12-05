//! Input wrappers: how the bytes of a structure were carried in text.
//!
//! A wrapper is a reversible text encoding. It is applied to a whole file
//! (hex or Base64 text), to part of one (the body of a PEM block) or to the
//! content of a node the user chose to decode.

pub mod base64;
pub mod hex;

use crate::core::{Confidence, Newline, TextStyle, WrapperId};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct TransformError {
    pub message: String,
}

impl TransformError {
    pub fn new(message: impl Into<String>) -> Self {
        TransformError {
            message: message.into(),
        }
    }
}

/// A reversible text encoding of bytes.
pub trait Transform: Sync {
    fn id(&self) -> WrapperId;
    fn name(&self) -> &'static str;
    /// How likely it is that `text` is in this encoding.
    fn detect(&self, text: &[u8]) -> Confidence;
    fn decode(&self, text: &[u8]) -> Result<Vec<u8>, TransformError>;
    /// The layout of `text`: line width, line ending, padding and so on.
    /// For regularly laid out text, `encode(decode(text), style(text))`
    /// gives `text` back.
    fn style(&self, text: &[u8]) -> TextStyle;
    fn encode(&self, bytes: &[u8], style: &TextStyle) -> Vec<u8>;
}

/// Line structure shared by every wrapper: the length of the first line when
/// there are several, the line ending, and whether the text ends with one.
/// `line_width` is in characters; 0 when the text is a single line.
pub(crate) fn line_style(text: &[u8]) -> TextStyle {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    let final_newline = text.ends_with(b"\n");
    let first_break = text.iter().position(|&b| b == b'\n');
    let (first_line, newline) = match first_break {
        Some(i) if i > 0 && text[i - 1] == b'\r' => (&text[..i - 1], Newline::CrLf),
        Some(i) => (&text[..i], Newline::Lf),
        None => (text, Newline::Lf),
    };
    let several_lines = first_break.is_some_and(|i| i + 1 < text.len());
    TextStyle {
        line_width: if several_lines { first_line.len() } else { 0 },
        newline,
        final_newline,
        ..TextStyle::default()
    }
}

/// Joins encoded lines with the style's line ending.
pub(crate) fn join_lines<'a>(
    lines: impl Iterator<Item = &'a [u8]>,
    style: &TextStyle,
    out: &mut Vec<u8>,
) {
    let mut first = true;
    for line in lines {
        if !first {
            out.extend_from_slice(style.newline.as_bytes());
        }
        first = false;
        out.extend_from_slice(line);
    }
    if style.final_newline {
        out.extend_from_slice(style.newline.as_bytes());
    }
}
