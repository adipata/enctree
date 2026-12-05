//! Text renderings of values, shared by every view.

use num_bigint::Sign;

use super::{Document, NodeId, Value};

/// Upper-case hex of at most `max` bytes, with `…` when cut.
pub fn hex_preview(bytes: &[u8], max: usize) -> String {
    let mut s: String = bytes.iter().take(max).map(|b| format!("{b:02X}")).collect();
    if bytes.len() > max {
        s.push('…');
    }
    s
}

/// Text with control characters made visible, so that a value never breaks
/// the layout of a line.
pub fn printable(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// `2026-01-31 12:00:00 UTC` for the DER forms `YYMMDDhhmmssZ` and
/// `YYYYMMDDhhmmssZ`; `None` for anything else.
pub fn pretty_time(text: &str) -> Option<String> {
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match digits.len() {
        12 => {
            // RFC 5280: two-digit years 50..99 are 19xx, 00..49 are 20xx.
            let yy: u32 = digits[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        14 => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    Some(format!(
        "{year:04}-{}-{} {}:{}:{} UTC",
        &rest[0..2],
        &rest[2..4],
        &rest[4..6],
        &rest[6..8],
        &rest[8..10]
    ))
}

/// The first non-empty line of `text`, cut to `max` characters.
fn first_line(text: &str, max: usize) -> &str {
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    match line.char_indices().nth(max) {
        Some((end, _)) => &line[..end],
        None => line,
    }
}

impl Document {
    /// One-line rendering of a node's value for the tree. Empty for
    /// containers and NULL.
    pub fn value_summary(&self, id: NodeId) -> String {
        let content = self.content(id);
        match &self.node(id).value {
            Value::Container | Value::Null | Value::Wrapped => String::new(),
            Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
            Value::Int(n) if n.bits() <= 64 || content.is_empty() => n.to_string(),
            Value::Int(_) => format!("0x{}", hex_preview(content, 12)),
            Value::Float(s) => s.clone(),
            Value::Simple(n) => n.to_string(),
            Value::Bytes | Value::Invalid => hex_preview(content, 16),
            Value::BitString { .. } => hex_preview(content.get(1..).unwrap_or(&[]), 16),
            Value::Text(s) => printable(first_line(s, 80)),
            Value::Oid(s) => match crate::oid::lookup(s) {
                Some(entry) => format!("{s}  {}", entry.name),
                None => s.clone(),
            },
            Value::Time(s) => pretty_time(s).unwrap_or_else(|| printable(s)),
        }
    }

    /// Fuller rendering for the detail pane, as name and value lines.
    pub fn value_details(&self, id: NodeId) -> Vec<(&'static str, String)> {
        const MAX_BYTES: usize = 256;
        let content = self.content(id);
        let node = self.node(id);
        let sized_hex = |bytes: &[u8]| {
            if bytes.is_empty() {
                "(empty)".to_string()
            } else {
                hex_preview(bytes, MAX_BYTES)
            }
        };
        match &node.value {
            Value::Container => {
                let n = node.children.len();
                vec![(
                    "value",
                    format!("{n} {}", if n == 1 { "element" } else { "elements" }),
                )]
            }
            Value::Null => Vec::new(),
            Value::Wrapped => {
                let shown = &content[..content.len().min(MAX_BYTES)];
                let mut text = printable(String::from_utf8_lossy(shown).trim_end());
                if content.len() > MAX_BYTES {
                    text.push('…');
                }
                vec![("text", text)]
            }
            Value::Bool(b) => vec![(
                "value",
                format!(
                    "{} (0x{})",
                    if *b { "TRUE" } else { "FALSE" },
                    hex_preview(content, 1)
                ),
            )],
            Value::Float(s) => vec![("value", s.clone())],
            Value::Simple(n) => vec![("value", n.to_string())],
            // The number is in the header (CBOR) or is written in decimal
            // (JSON): there are no content octets to show.
            Value::Int(n) if content.is_empty() || self.format.0 == "json" => {
                let mut lines = vec![("value", n.to_string())];
                if n.sign() != Sign::Minus && n.bits() <= 4096 {
                    lines.push(("hex", format!("0x{n:X}")));
                }
                lines
            }
            Value::Int(n) => {
                let mut lines = vec![("value", format!("0x{}", hex_preview(content, MAX_BYTES)))];
                // Decimal of a very large number is slow to produce and
                // unreadable; hex is enough there.
                if n.bits() <= 4096 {
                    lines.push(("decimal", n.to_string()));
                }
                if n.sign() != Sign::Minus {
                    lines.push(("bits", n.bits().to_string()));
                }
                lines
            }
            Value::Bytes | Value::Invalid => {
                let mut lines = vec![("value", sized_hex(content))];
                if !content.is_empty() && content.iter().all(|b| (0x20..0x7f).contains(b)) {
                    lines.push(("text", String::from_utf8_lossy(content).into_owned()));
                }
                lines
            }
            Value::BitString { unused_bits } => {
                let bits = content.get(1..).unwrap_or(&[]);
                vec![
                    ("value", sized_hex(bits)),
                    (
                        "bits",
                        format!(
                            "{} ({unused_bits} unused)",
                            (bits.len() * 8).saturating_sub(usize::from(*unused_bits))
                        ),
                    ),
                ]
            }
            Value::Text(s) => vec![("value", printable(s))],
            Value::Oid(s) => {
                let mut lines = vec![("value", s.clone())];
                if let Some(entry) = crate::oid::lookup(s) {
                    lines.push(("name", entry.name.to_string()));
                    if !entry.description.is_empty() {
                        lines.push(("about", entry.description.to_string()));
                    }
                }
                lines
            }
            Value::Time(s) => {
                let mut lines = vec![("value", printable(s))];
                if let Some(pretty) = pretty_time(s) {
                    lines.push(("time", pretty));
                }
                lines
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(
            pretty_time("260131120000Z").unwrap(),
            "2026-01-31 12:00:00 UTC"
        );
        assert_eq!(
            pretty_time("19991231235959Z").unwrap(),
            "1999-12-31 23:59:59 UTC"
        );
        assert_eq!(pretty_time("2601311200Z"), None);
        assert_eq!(pretty_time("26013112000ZZ"), None);
    }

    #[test]
    fn previews() {
        assert_eq!(hex_preview(&[0x04, 0xa1, 0xff], 2), "04A1…");
        assert_eq!(printable("a\nb\u{7}"), "a\\nb\\u{7}");
    }
}
