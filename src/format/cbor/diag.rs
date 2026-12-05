//! CBOR diagnostic notation (RFC 8949 section 8): printing a tree, and
//! reading typed notation into bytes.
//!
//! What is read: integers (decimal or `0x`), floats, `h'..'`, `b64'..'`
//! and `'text'` byte strings, `"text"` strings, `[..]`, `{k: v}`,
//! `tag(item)`, `true`, `false`, `null`, `undefined`, `simple(n)`, and the
//! indefinite forms `[_ ..]`, `{_ ..}` and `(_ chunk, ..)`. Everything is
//! encoded the short way; integers beyond 64 bits become bignums.

use num_bigint::{BigInt, Sign};

use super::edit::integer_head;
use super::{float_text, shortest_float, write_head};
use crate::core::{Document, Header, NodeId, Value};
use crate::wrap::Transform;

/// The notation of a node and everything under it, cut with `…` once it
/// is longer than `max` bytes.
pub fn print(doc: &Document, id: NodeId, max: usize) -> String {
    let mut out = String::new();
    write(doc, id, max, &mut out);
    if out.len() > max {
        let mut end = max;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push('…');
    }
    out
}

fn quoted(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn hex(bytes: &[u8], out: &mut String) {
    out.push_str("h'");
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out.push('\'');
}

fn write(doc: &Document, id: NodeId, max: usize, out: &mut String) {
    if out.len() > max {
        return;
    }
    let node = doc.node(id);
    let list = |out: &mut String| {
        for (i, &child) in node.children.iter().enumerate() {
            if out.len() > max {
                return;
            }
            if i > 0 {
                out.push_str(", ");
            }
            write(doc, child, max, out);
        }
    };
    let h = match node.header {
        Header::Cbor(h) => h,
        Header::CborPair => {
            for (i, &child) in node.children.iter().enumerate() {
                if i > 0 {
                    out.push_str(": ");
                }
                write(doc, child, max, out);
            }
            return;
        }
        _ => {
            hex(&doc.buffer[node.span.range()], out);
            return;
        }
    };
    let mark = if h.indefinite() { "_ " } else { "" };
    match h.major {
        0 => out.push_str(&h.arg.to_string()),
        1 => out.push_str(&(-1 - i128::from(h.arg)).to_string()),
        2 | 3 if node.value == Value::Container => {
            out.push_str("(_ ");
            list(out);
            out.push(')');
        }
        2 => hex(doc.content(id), out),
        3 => match &node.value {
            Value::Text(text) => quoted(text, out),
            _ => quoted(&String::from_utf8_lossy(doc.content(id)), out),
        },
        4 => {
            out.push('[');
            out.push_str(mark);
            list(out);
            out.push(']');
        }
        5 => {
            out.push('{');
            out.push_str(mark);
            list(out);
            out.push('}');
        }
        6 => {
            out.push_str(&format!("{}(", h.arg));
            list(out);
            out.push(')');
        }
        _ => match h.info {
            20 => out.push_str("false"),
            21 => out.push_str("true"),
            22 => out.push_str("null"),
            23 => out.push_str("undefined"),
            25..=27 => out.push_str(&float_text(h.info, h.arg)),
            _ => out.push_str(&format!("simple({})", h.arg)),
        },
    }
}

/// Reads notation into bytes: items separated by commas, or with `pairs`
/// the entries of a map, `key: value` each.
pub fn parse(text: &str, pairs: bool) -> Result<Vec<u8>, String> {
    let mut reader = Reader {
        chars: text.chars().collect(),
        pos: 0,
    };
    let mut out = Vec::new();
    reader.sequence(pairs, None, &mut out, 0)?;
    if out.is_empty() {
        return Err("nothing to encode".to_string());
    }
    Ok(out)
}

/// Deepest nesting that is read.
const MAX_DEPTH: usize = 128;

struct Reader {
    chars: Vec<char>,
    pos: usize,
}

impl Reader {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn skip_space(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, c: char) -> bool {
        self.skip_space();
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(self.unexpected(&format!("'{c}'")))
        }
    }

    fn unexpected(&self, wanted: &str) -> String {
        match self.peek() {
            Some(found) => format!(
                "expected {wanted} at position {}, found '{found}'",
                self.pos + 1
            ),
            None => format!("expected {wanted} at the end"),
        }
    }

    /// Items (or entries) separated by commas, up to `close` or the end.
    /// Returns how many were read.
    fn sequence(
        &mut self,
        pairs: bool,
        close: Option<char>,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<u64, String> {
        let mut count = 0;
        loop {
            self.skip_space();
            if self.peek() == close {
                self.pos += usize::from(close.is_some());
                return Ok(count);
            }
            if count > 0 {
                self.expect(',')?;
                self.skip_space();
                // A comma may end the list.
                if self.peek() == close {
                    self.pos += usize::from(close.is_some());
                    return Ok(count);
                }
            }
            self.item(out, depth)?;
            if pairs {
                self.expect(':')?;
                self.item(out, depth)?;
            }
            count += 1;
        }
    }

    /// `_` in front of the contents: the indefinite-length form.
    fn indefinite(&mut self) -> bool {
        self.skip_space();
        let marked = self.peek() == Some('_')
            && self
                .chars
                .get(self.pos + 1)
                .is_none_or(|c| c.is_whitespace() || matches!(c, ']' | '}' | ')'));
        if marked {
            self.pos += 1;
        }
        marked
    }

    /// Text up to the closing quote, which is consumed. Escapes are read
    /// as in JSON.
    fn quoted(&mut self, quote: char) -> Result<String, String> {
        let mut text = String::new();
        loop {
            let c = self.peek().ok_or("the string is not closed")?;
            self.pos += 1;
            if c == quote {
                return Ok(text);
            }
            if c != '\\' {
                text.push(c);
                continue;
            }
            let escape = self.peek().ok_or("the string is not closed")?;
            self.pos += 1;
            match escape {
                'n' => text.push('\n'),
                'r' => text.push('\r'),
                't' => text.push('\t'),
                'b' => text.push('\u{8}'),
                'f' => text.push('\u{c}'),
                'u' => {
                    let mut code = self.hex4()?;
                    // A surrogate pair is one character.
                    if (0xd800..0xdc00).contains(&code)
                        && self.chars.get(self.pos..self.pos + 2) == Some(&['\\', 'u'])
                    {
                        self.pos += 2;
                        let low = self.hex4()?;
                        code =
                            0x10000 + ((code - 0xd800) << 10) + (low.wrapping_sub(0xdc00) & 0x3ff);
                    }
                    text.push(char::from_u32(code).ok_or("\\u is not a character")?);
                }
                other => text.push(other),
            }
        }
    }

    /// The four hex digits of a `\u` escape.
    fn hex4(&mut self) -> Result<u32, String> {
        let digits: String = self.chars.iter().skip(self.pos).take(4).collect();
        self.pos += 4;
        u32::from_str_radix(&digits, 16)
            .ok()
            .filter(|_| digits.len() == 4)
            .ok_or_else(|| "\\u needs four hex digits".to_string())
    }

    fn word(&mut self) -> String {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '.' | '+' | '-' | '_'))
        {
            self.pos += 1;
        }
        self.chars[start..self.pos].iter().collect()
    }

    fn item(&mut self, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(format!("nested deeper than {MAX_DEPTH} levels"));
        }
        self.skip_space();
        let Some(c) = self.peek() else {
            return Err(self.unexpected("an item"));
        };
        match c {
            '[' | '{' => {
                self.pos += 1;
                let (major, close) = if c == '[' { (4, ']') } else { (5, '}') };
                let indefinite = self.indefinite();
                let mut inner = Vec::new();
                let count = self.sequence(major == 5, Some(close), &mut inner, depth + 1)?;
                if indefinite {
                    out.push(major << 5 | 31);
                    out.append(&mut inner);
                    out.push(0xff);
                } else {
                    write_head(major, 0, count, out);
                    out.append(&mut inner);
                }
            }
            '(' => {
                self.pos += 1;
                if !self.indefinite() {
                    return Err(self.unexpected("'_' for a string in chunks"));
                }
                let mut inner = Vec::new();
                self.sequence(false, Some(')'), &mut inner, depth + 1)?;
                // The chunks say which kind of string this is.
                let major = inner.first().map_or(2, |b| b >> 5);
                if !matches!(major, 2 | 3) {
                    return Err("the chunks of a string must be strings".to_string());
                }
                out.push(major << 5 | 31);
                out.append(&mut inner);
                out.push(0xff);
            }
            '"' => {
                self.pos += 1;
                let text = self.quoted('"')?;
                write_head(3, 0, text.len() as u64, out);
                out.extend_from_slice(text.as_bytes());
            }
            '\'' => {
                self.pos += 1;
                let text = self.quoted('\'')?;
                write_head(2, 0, text.len() as u64, out);
                out.extend_from_slice(text.as_bytes());
            }
            _ => {
                let start = self.pos;
                let word = self.word();
                if self.peek() == Some('\'') && matches!(word.as_str(), "h" | "b64") {
                    self.pos += 1;
                    let text = self.quoted('\'')?;
                    let bytes = if word == "h" {
                        crate::format::parse_hex(&text)?
                    } else {
                        let standard = crate::wrap::base64::Base64.decode(text.as_bytes());
                        standard
                            .or_else(|_| crate::wrap::base64::Base64Url.decode(text.as_bytes()))
                            .map_err(|e| e.message)?
                    };
                    write_head(2, 0, bytes.len() as u64, out);
                    out.extend_from_slice(&bytes);
                    return Ok(());
                }
                self.atom(&word, start, out, depth)?;
            }
        }
        Ok(())
    }

    /// A number, a tag in front of its item, or a name.
    fn atom(
        &mut self,
        word: &str,
        start: usize,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), String> {
        match word {
            "false" => out.push(0xf4),
            "true" => out.push(0xf5),
            "null" => out.push(0xf6),
            "undefined" => out.push(0xf7),
            "simple" => {
                self.expect('(')?;
                self.skip_space();
                let n: u8 = self
                    .word()
                    .parse()
                    .map_err(|_| "simple(n) takes a number from 0 to 255".to_string())?;
                self.expect(')')?;
                if (24..32).contains(&n) {
                    return Err("simple values 24 to 31 are reserved".to_string());
                }
                write_head(7, 0, u64::from(n), out);
            }
            "" => {
                self.pos = start;
                return Err(self.unexpected("an item"));
            }
            _ => {
                if let Some(n) = super::edit::parse_integer(word) {
                    self.skip_space();
                    if self.peek() == Some('(') {
                        self.pos += 1;
                        let tag = u64::try_from(&n).map_err(|_| "no such tag number")?;
                        write_head(6, 0, tag, out);
                        self.item(out, depth + 1)?;
                        return self.expect(')');
                    }
                    integer(&n, out);
                } else if let Some(value) = super::edit::parse_float(word) {
                    let (info, bits) = shortest_float(value);
                    out.push(0xe0 | info);
                    let extra = 1usize << (info - 24);
                    out.extend_from_slice(&bits.to_be_bytes()[8 - extra..]);
                } else {
                    return Err(format!(
                        "\"{word}\" at position {} is not a number or a name",
                        start + 1
                    ));
                }
            }
        }
        Ok(())
    }
}

/// An integer of any size: beyond 64 bits as a bignum (tag 2 or 3).
fn integer(n: &BigInt, out: &mut Vec<u8>) {
    if let Some((major, arg)) = integer_head(n) {
        write_head(major, 0, arg, out);
        return;
    }
    let (tag, magnitude) = match n.sign() {
        Sign::Minus => (3, -1 - n),
        _ => (2, n.clone()),
    };
    let (_, bytes) = magnitude.to_bytes_be();
    out.push(0xc0 | tag);
    write_head(2, 0, bytes.len() as u64, out);
    out.extend_from_slice(&bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::DecodeOpts;

    fn roundtrip(notation: &str, hex: &str) {
        let bytes = crate::format::parse_hex(hex).unwrap();
        assert_eq!(parse(notation, false).unwrap(), bytes, "{notation}");
        let doc = super::super::decode(&bytes, &DecodeOpts::default());
        assert_eq!(print(&doc, doc.roots[0], usize::MAX), notation);
    }

    #[test]
    fn notation_and_bytes_agree() {
        // RFC 8949, appendix A.
        for (notation, hex) in [
            ("0", "00"),
            ("23", "17"),
            ("24", "1818"),
            ("1000000", "1a000f4240"),
            ("18446744073709551615", "1bffffffffffffffff"),
            ("-1", "20"),
            ("-1000", "3903e7"),
            ("-18446744073709551616", "3bffffffffffffffff"),
            ("1.5", "f93e00"),
            ("100000.0", "fa47c35000"),
            ("1.1", "fb3ff199999999999a"),
            ("-4.1", "fbc010666666666666"),
            ("Infinity", "f97c00"),
            ("NaN", "f97e00"),
            ("false", "f4"),
            ("null", "f6"),
            ("undefined", "f7"),
            ("simple(16)", "f0"),
            ("simple(255)", "f8ff"),
            (
                "0(\"2013-03-21T20:04:00Z\")",
                "c074323031332d30332d32315432303a30343a30305a",
            ),
            ("23(h'01020304')", "d74401020304"),
            ("h''", "40"),
            ("\"\\\"\\\\\"", "62225c"),
            ("\"ü\"", "62c3bc"),
            ("[]", "80"),
            ("[1, [2, 3], [4, 5]]", "8301820203820405"),
            ("{1: 2, 3: 4}", "a201020304"),
            ("{\"a\": 1, \"b\": [2, 3]}", "a26161016162820203"),
            ("(_ h'0102', h'030405')", "5f42010243030405ff"),
            ("(_ \"strea\", \"ming\")", "7f657374726561646d696e67ff"),
            ("[_ ]", "9fff"),
            ("[_ 1, [2, 3], [_ 4, 5]]", "9f018202039f0405ffff"),
            ("{_ \"a\": 1, \"b\": [_ 2, 3]}", "bf61610161629f0203ffff"),
        ] {
            roundtrip(notation, hex);
        }
    }

    #[test]
    fn reading_is_lenient_where_printing_is_not() {
        let hex = |text: &str| crate::format::parse_hex(text).unwrap();
        assert_eq!(parse(" [1,2 , 3,] ", false).unwrap(), hex("83010203"));
        assert_eq!(parse("0x10", false).unwrap(), hex("10"));
        assert_eq!(parse("'abc'", false).unwrap(), hex("43616263"));
        assert_eq!(parse("b64'AQID'", false).unwrap(), hex("43010203"));
        assert_eq!(parse("h'01 02'", false).unwrap(), hex("420102"));
        assert_eq!(
            parse("\"\\u00fc\\ud83d\\ude00\"", false).unwrap(),
            hex("66c3bcf09f9880")
        );
        // Bignums, RFC 8949 appendix A.
        assert_eq!(
            parse("18446744073709551616", false).unwrap(),
            hex("c249010000000000000000")
        );
        assert_eq!(
            parse("-18446744073709551617", false).unwrap(),
            hex("c349010000000000000000")
        );
        // Entries of a map, and several items.
        assert_eq!(
            parse("1: -7, 4: h'3131'", true).unwrap(),
            hex("01260442 3131")
        );
        assert_eq!(parse("1, 2", false).unwrap(), hex("0102"));
    }

    #[test]
    fn mistakes_are_named() {
        for bad in [
            "",
            "[1, 2",
            "{1}",
            "{1: }",
            "h'0'",
            "tru",
            "1 2",
            "(1)",
            "simple(24)",
            "\"open",
        ] {
            assert!(parse(bad, false).is_err(), "{bad}");
        }
        assert!(parse("1", true).is_err());
    }
}
