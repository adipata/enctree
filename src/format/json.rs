//! JSON (RFC 8259) as a tree over the text exactly as written.
//!
//! Nothing is normalised: whitespace, key order, duplicate keys, number
//! lexemes and escapes stay as they are, so unmodified text writes back
//! byte for byte and an edit changes only what it touches.
//!
//! Every byte inside an array or object belongs to a node. The header of
//! a node is what comes before its value: the key and colon of a member,
//! the opening quote of a string, the opening bracket of a container and
//! the whitespace after it. The trailer is what closes it (quote, bracket)
//! followed by the separator: the comma and the whitespace up to the next
//! element. The content of a string is the text between the quotes, with
//! its escapes; of a number or literal, its lexeme.

use std::ops::Range;

use num_bigint::BigInt;

use crate::core::render::printable;
use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, JsonHeader, JsonKind, Label, Node, NodeId,
    Origin, Severity, Span, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, Template,
    encode_spans,
};
use crate::wrap::Transform;

pub const ID: FormatId = FormatId("json");

pub struct Json;

/// How a piece of text is read: a whole document, or what is to go inside
/// an array or an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Values separated by whitespace; the whitespace around them belongs
    /// to no node.
    Top,
    /// Values separated by commas, all bytes covered by nodes.
    Elements,
    /// `"key": value` members separated by commas, all bytes covered.
    Members,
}

pub fn decode(bytes: &[u8], opts: &DecodeOpts) -> Document {
    decode_as(bytes, opts, Mode::Top)
}

pub fn decode_as(bytes: &[u8], opts: &DecodeOpts, mode: Mode) -> Document {
    let mut parser = Parser {
        doc: Document::new(ID, bytes.to_vec()),
        buf: bytes,
        opts,
        pos: 0,
    };
    let mut roots = Vec::new();
    let mut start = 0;
    loop {
        parser.space();
        if parser.pos >= bytes.len() {
            break;
        }
        let id = match mode {
            Mode::Top => parser.value(parser.pos, None, 0, false),
            Mode::Elements => parser.value(start, None, 0, false),
            Mode::Members => parser.member(start, None, 0),
        };
        roots.push(id);
        if mode != Mode::Top {
            // The separator goes with the node in front of it.
            let from = parser.pos;
            parser.space();
            if parser.peek() == Some(b',') {
                parser.pos += 1;
                parser.space();
            }
            parser.doc.nodes[id].span.trailer_len += parser.pos - from;
            start = parser.pos;
        }
    }
    let mut doc = parser.doc;
    doc.roots = roots;
    doc.finish();
    doc
}

struct Parser<'a> {
    buf: &'a [u8],
    doc: Document,
    opts: &'a DecodeOpts,
    pos: usize,
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whether `text` is a number as JSON writes them.
pub fn valid_number(text: &[u8]) -> bool {
    let mut rest = text.strip_prefix(b"-").unwrap_or(text);
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let whole = digits(rest);
    if whole == 0 || (whole > 1 && rest[0] == b'0') {
        return false;
    }
    rest = &rest[whole..];
    if let Some(fraction) = rest.strip_prefix(b".") {
        let n = digits(fraction);
        if n == 0 {
            return false;
        }
        rest = &fraction[n..];
    }
    if let [b'e' | b'E', exponent @ ..] = rest {
        let exponent = match exponent {
            [b'+' | b'-', digits @ ..] => digits,
            other => other,
        };
        let n = digits(exponent);
        if n == 0 {
            return false;
        }
        rest = &exponent[n..];
    }
    rest.is_empty()
}

/// The text a string stands for, and what is wrong with how it is
/// written, if anything.
pub fn unescape(content: &[u8]) -> (String, Option<&'static str>) {
    let mut problem = None;
    let text = match std::str::from_utf8(content) {
        Ok(text) => std::borrow::Cow::Borrowed(text),
        Err(_) => {
            problem = Some("the string is not valid UTF-8");
            String::from_utf8_lossy(content)
        }
    };
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let hex4 = |chars: &mut std::iter::Peekable<std::str::Chars>| -> Option<u32> {
        let mut code = 0;
        for _ in 0..4 {
            code = code << 4 | chars.next()?.to_digit(16)?;
        }
        Some(code)
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            if (c as u32) < 0x20 {
                problem = problem.or(Some("control characters must be escaped"));
            }
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let Some(mut code) = hex4(&mut chars) else {
                    problem = problem.or(Some("\\u needs four hex digits"));
                    out.push('\u{fffd}');
                    continue;
                };
                // A surrogate pair is one character.
                if (0xd800..0xdc00).contains(&code) {
                    let mut ahead = chars.clone();
                    if ahead.next() == Some('\\')
                        && ahead.next() == Some('u')
                        && let Some(low) = hex4(&mut ahead).filter(|l| (0xdc00..0xe000).contains(l))
                    {
                        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                        chars = ahead;
                    }
                }
                match char::from_u32(code) {
                    Some(c) => out.push(c),
                    None => {
                        problem = problem.or(Some("\\u escape is half of a surrogate pair"));
                        out.push('\u{fffd}');
                    }
                }
            }
            _ => {
                problem = problem.or(Some("unknown escape"));
                out.push('\u{fffd}');
            }
        }
    }
    (out, problem)
}

/// Text as the inside of a JSON string.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The end of the string whose opening quote is at `open`: the position of
/// the closing quote, or the end of the text when there is none.
fn string_end(buf: &[u8], open: usize) -> usize {
    let mut pos = open + 1;
    while let Some(&b) = buf.get(pos) {
        match b {
            b'"' => return pos,
            b'\\' => pos += 2,
            _ => pos += 1,
        }
    }
    buf.len()
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn space(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.pos += 1;
        }
    }

    fn error(&mut self, id: NodeId, message: impl Into<String>) {
        let node = &mut self.doc.nodes[id];
        let byte_range = node.span.range();
        node.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            rule_id: "json.syntax",
            message: message.into(),
            node: Some(id),
            byte_range,
        });
    }

    /// A node for text that is not a value: from `start`, with the text
    /// from `token` to the current position as its content.
    fn invalid(
        &mut self,
        start: usize,
        token: usize,
        parent: Option<NodeId>,
        message: impl Into<String>,
    ) -> NodeId {
        let span = Span {
            offset: start,
            header_len: token - start,
            content_len: self.pos - token,
            trailer_len: 0,
        };
        let id = self
            .doc
            .nodes
            .alloc(Node::new(parent, span, Header::None, Value::Invalid));
        self.error(id, message);
        id
    }

    /// Moves past the container that opens at the current position,
    /// without building nodes.
    fn skip_container(&mut self) {
        let mut depth = 0usize;
        while let Some(b) = self.peek() {
            match b {
                b'"' => self.pos = string_end(self.buf, self.pos),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        self.pos += 1;
                        return;
                    }
                }
                _ => {}
            }
            self.pos = (self.pos + 1).min(self.buf.len());
        }
    }

    /// A member of an object, at its key. `start` is where the node
    /// begins.
    fn member(&mut self, start: usize, parent: Option<NodeId>, depth: usize) -> NodeId {
        if self.peek() != Some(b'"') {
            let id = self.value(start, parent, depth, false);
            self.error(id, "a member needs a key: \"key\": value");
            return id;
        }
        let key = self.pos;
        self.pos = (string_end(self.buf, key) + 1).min(self.buf.len());
        self.space();
        if self.peek() != Some(b':') {
            // Not a key after all: a string where a member should be.
            self.pos = key;
            let id = self.value(start, parent, depth, false);
            self.error(id, "expected ':' and a value after the key");
            return id;
        }
        self.pos += 1;
        self.space();
        if matches!(self.peek(), None | Some(b',' | b']' | b'}')) {
            let at = self.pos;
            return self.invalid(start, at, parent, "the member has no value");
        }
        self.value(start, parent, depth, true)
    }

    /// A value at the current position, which is not whitespace. `start`
    /// is where the node begins: in front of the whitespace or the key
    /// that leads up to the value.
    fn value(
        &mut self,
        start: usize,
        parent: Option<NodeId>,
        depth: usize,
        member: bool,
    ) -> NodeId {
        let at = self.pos;
        let Some(first) = self.peek() else {
            return self.invalid(start, at, parent, "a value is missing");
        };
        if self.doc.nodes.len() >= self.opts.max_nodes {
            self.pos = self.buf.len();
            let message = format!(
                "node limit of {} reached; the rest was not decoded",
                self.opts.max_nodes
            );
            return self.invalid(start, at, parent, message);
        }
        let header = |kind| Header::Json(JsonHeader { kind, member });
        let leaf = |parser: &mut Self, kind, content: Range<usize>, value| {
            let span = Span {
                offset: start,
                header_len: content.start - start,
                content_len: content.len(),
                trailer_len: parser.pos - content.end,
            };
            parser
                .doc
                .nodes
                .alloc(Node::new(parent, span, header(kind), value))
        };
        match first {
            b'{' | b'[' if depth >= self.opts.max_depth => {
                self.skip_container();
                let message = format!(
                    "nesting deeper than {} levels; content not decoded",
                    self.opts.max_depth
                );
                self.invalid(start, at, parent, message)
            }
            b'{' | b'[' => {
                let kind = if first == b'{' {
                    JsonKind::Object
                } else {
                    JsonKind::Array
                };
                self.container(start, parent, depth, header(kind), kind)
            }
            b'"' => {
                let end = string_end(self.buf, at);
                self.pos = (end + 1).min(self.buf.len());
                let content = at + 1..end.max(at + 1).min(self.buf.len());
                let (text, problem) = unescape(&self.buf[content.clone()]);
                let id = leaf(self, JsonKind::String, content, Value::Text(text));
                if end >= self.buf.len() {
                    self.error(id, "the string is not closed");
                } else if let Some(problem) = problem {
                    self.error(id, problem);
                }
                id
            }
            b'-' | b'0'..=b'9' => {
                while self.peek().is_some_and(|b| {
                    b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E')
                }) {
                    self.pos += 1;
                }
                let lexeme = &self.buf[at..self.pos];
                let text = String::from_utf8_lossy(lexeme).into_owned();
                let valid = valid_number(lexeme);
                let whole = lexeme.iter().all(|b| b.is_ascii_digit() || *b == b'-');
                let value = if !valid {
                    Value::Invalid
                } else if whole && lexeme.len() <= 20 {
                    match text.parse::<BigInt>() {
                        Ok(n) if n.bits() <= 64 => Value::Int(n),
                        _ => Value::Float(text),
                    }
                } else {
                    Value::Float(text)
                };
                let id = leaf(self, JsonKind::Number, at..self.pos, value);
                if !valid {
                    self.error(id, "not a number as JSON writes them");
                }
                id
            }
            _ => {
                let rest = &self.buf[at..];
                let word = [
                    (&b"true"[..], JsonKind::Bool, Value::Bool(true)),
                    (b"false", JsonKind::Bool, Value::Bool(false)),
                    (b"null", JsonKind::Null, Value::Null),
                ]
                .into_iter()
                .find(|(word, _, _)| {
                    rest.starts_with(word)
                        && !rest.get(word.len()).is_some_and(u8::is_ascii_alphanumeric)
                });
                match word {
                    Some((word, kind, value)) => {
                        self.pos += word.len();
                        leaf(self, kind, at..at + word.len(), value)
                    }
                    None => {
                        // At least one byte, up to what could end a value.
                        self.pos += 1;
                        while self
                            .peek()
                            .is_some_and(|b| !is_space(b) && !matches!(b, b',' | b']' | b'}'))
                            && !matches!(first, b',' | b']' | b'}' | b':')
                        {
                            self.pos += 1;
                        }
                        self.invalid(start, at, parent, "not a JSON value")
                    }
                }
            }
        }
    }

    fn container(
        &mut self,
        start: usize,
        parent: Option<NodeId>,
        depth: usize,
        header: Header,
        kind: JsonKind,
    ) -> NodeId {
        let id = self.doc.nodes.alloc(Node::new(
            parent,
            Span {
                offset: start,
                ..Span::default()
            },
            header,
            Value::Container,
        ));
        let close = if kind == JsonKind::Object { b'}' } else { b']' };
        self.pos += 1;
        let after_open = self.pos;
        self.space();
        let empty = matches!(self.peek(), None | Some(b']' | b'}'));
        if empty {
            // Whitespace in an empty container goes with the closing
            // bracket.
            self.pos = after_open;
        }
        let header_end = self.pos;
        let mut children = Vec::new();
        let mut missing_comma = false;
        let mut trailing_comma = false;
        loop {
            if empty {
                break;
            }
            let child = if kind == JsonKind::Object {
                self.member(self.pos, Some(id), depth + 1)
            } else {
                self.value(self.pos, Some(id), depth + 1, false)
            };
            children.push(child);
            let from = self.pos;
            self.space();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.space();
                    self.doc.nodes[child].span.trailer_len += self.pos - from;
                    match self.peek() {
                        None => break,
                        Some(b']' | b'}') => {
                            trailing_comma = true;
                            break;
                        }
                        Some(_) => {}
                    }
                }
                None | Some(b']' | b'}') => {
                    // Whitespace in front of the bracket goes with it.
                    self.pos = from;
                    break;
                }
                Some(_) => {
                    self.doc.nodes[child].span.trailer_len += self.pos - from;
                    missing_comma = true;
                }
            }
        }
        let content_end = self.pos;
        self.space();
        let closed = match self.peek() {
            Some(b) if b == close => Ok(()),
            Some(_) => Err("closed by the wrong bracket"),
            None => Err("not closed"),
        };
        if self.peek().is_some() {
            self.pos += 1;
        }
        let node = &mut self.doc.nodes[id];
        node.children = children;
        node.span.header_len = header_end - start;
        node.span.content_len = content_end - header_end;
        node.span.trailer_len = self.pos - content_end;
        let what = if kind == JsonKind::Object {
            "object"
        } else {
            "array"
        };
        if let Err(problem) = closed {
            self.error(id, format!("the {what} is {problem}"));
        }
        if missing_comma {
            self.error(id, format!("a comma is missing in the {what}"));
        }
        if trailing_comma {
            self.error(
                id,
                format!("a comma follows the last element of the {what}"),
            );
        }
        id
    }
}

fn json_header(doc: &Document, id: NodeId) -> Option<JsonHeader> {
    match doc.node(id).header {
        Header::Json(h) => Some(h),
        _ => None,
    }
}

fn is_kind(doc: &Document, id: NodeId, kind: JsonKind) -> bool {
    json_header(doc, id).is_some_and(|h| h.kind == kind)
}

/// The key of a member as it is written, quotes included: a range of the
/// buffer.
fn key_span(doc: &Document, id: NodeId) -> Option<Range<usize>> {
    if !json_header(doc, id)?.member {
        return None;
    }
    let header = doc.node(id).span.header();
    let bytes = doc.buffer.get(header.clone())?;
    let lead = bytes.iter().take_while(|b| is_space(**b)).count();
    if bytes.get(lead) != Some(&b'"') {
        return None;
    }
    let end = string_end(bytes, lead);
    (end < bytes.len()).then(|| header.start + lead..header.start + end + 1)
}

/// The key of a member.
pub fn key(doc: &Document, id: NodeId) -> Option<String> {
    let span = key_span(doc, id)?;
    Some(unescape(&doc.buffer[span.start + 1..span.end - 1]).0)
}

/// How many bytes at the start of a node's trailer close the node itself:
/// the quote of a string, a container's bracket and the whitespace in
/// front of it. The separator follows.
fn closing_len(doc: &Document, id: NodeId) -> usize {
    let trailer = &doc.buffer[doc.node(id).span.trailer()];
    match json_header(doc, id).map(|h| h.kind) {
        Some(JsonKind::String) => usize::from(trailer.first() == Some(&b'"')),
        Some(JsonKind::Array | JsonKind::Object) => trailer
            .iter()
            .position(|b| matches!(b, b']' | b'}'))
            .map_or(0, |i| i + 1),
        _ => 0,
    }
}

/// What follows a node up to the next one: the comma and whitespace.
fn separator(doc: &Document, id: NodeId) -> &[u8] {
    let trailer = &doc.buffer[doc.node(id).span.trailer()];
    &trailer[closing_len(doc, id).min(trailer.len())..]
}

/// The node as text without any whitespace between tokens, and without
/// the separator after it.
pub fn compact(doc: &Document, id: NodeId, out: &mut Vec<u8>) {
    let node = doc.node(id);
    let Some(h) = json_header(doc, id) else {
        out.extend_from_slice(doc.buffer[node.span.range()].trim_ascii());
        return;
    };
    if let Some(key) = key_span(doc, id) {
        out.extend_from_slice(&doc.buffer[key]);
        out.push(b':');
    }
    match h.kind {
        JsonKind::String => {
            out.push(b'"');
            out.extend_from_slice(doc.content(id));
            out.push(b'"');
        }
        JsonKind::Array | JsonKind::Object => {
            let (open, close) = if h.kind == JsonKind::Array {
                (b'[', b']')
            } else {
                (b'{', b'}')
            };
            out.push(open);
            for (i, &child) in node.children.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                compact(doc, child, out);
            }
            out.push(close);
        }
        _ => out.extend_from_slice(doc.content(id)),
    }
}

/// How bytes are read that are to go under `parent`.
fn mode_under(doc: &Document, parent: Option<NodeId>) -> Mode {
    match parent {
        Some(p) if is_kind(doc, p, JsonKind::Object) => Mode::Members,
        Some(_) => Mode::Elements,
        None => Mode::Top,
    }
}

/// Whether the text in a string decodes from base64url to a JSON object or
/// array.
fn carries_json(content: &[u8]) -> bool {
    crate::wrap::base64::Base64Url
        .decode(content)
        .is_ok_and(|bytes| Json.detect(&bytes) == Confidence::High)
}

impl Format for Json {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "JSON"
    }

    /// An object or array that parses is JSON. A lone number or string
    /// parses too, but so does it as many other things.
    fn detect(&self, bytes: &[u8]) -> Confidence {
        let text = bytes
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(bytes)
            .trim_ascii();
        let Some(&first) = text.first() else {
            return Confidence::None;
        };
        let opts = DecodeOpts {
            max_nodes: 50_000,
            ..DecodeOpts::default()
        };
        if !matches!(first, b'{' | b'[') {
            let scalar = matches!(first, b'"' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n');
            let clean = scalar && {
                let doc = decode(text, &opts);
                doc.roots.len() == 1 && doc.count(Severity::Error) == 0
            };
            return if clean {
                Confidence::Low
            } else {
                Confidence::None
            };
        }
        let doc = decode(text, &opts);
        let errors = doc.count(Severity::Error);
        match doc.roots.as_slice() {
            [_] if errors == 0 => Confidence::High,
            [root, ..] if !doc.node(*root).children.is_empty() => Confidence::Medium,
            _ => Confidence::Low,
        }
    }

    fn decode(&self, bytes: &[u8], opts: &DecodeOpts) -> Document {
        decode(bytes, opts)
    }

    fn encode(
        &self,
        doc: &Document,
        overrides: &ContentOverrides,
        _fresh: bool,
        out: &mut Vec<u8>,
    ) {
        encode_spans(self, doc, overrides, out);
    }

    /// What JOSE puts into strings: certificates in `x5c` (Base64 DER),
    /// and in the JSON serialisations of JWS and JWE the `protected`
    /// header and a JSON `payload` (base64url).
    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite> {
        let site = |node: NodeId, wrapper, format| EmbedSite {
            node,
            wrapper: Some(wrapper),
            format: Some(format),
            origin: Origin::Interpreter,
        };
        // Text with escapes is not what the string stands for.
        let plain = |id: NodeId| {
            is_kind(doc, id, JsonKind::String)
                && !doc.content(id).is_empty()
                && !doc.content(id).contains(&b'\\')
        };
        let mut sites = Vec::new();
        for (id, node) in doc.live() {
            let Some(key) = key(doc, id) else {
                continue;
            };
            match key.as_str() {
                "x5c" if is_kind(doc, id, JsonKind::Array) => {
                    for &entry in node.children.iter().filter(|&&e| plain(e)) {
                        sites.push(site(entry, crate::wrap::base64::ID, FormatId("ber")));
                    }
                }
                "protected" | "payload" if plain(id) && carries_json(doc.content(id)) => {
                    sites.push(site(id, crate::wrap::base64::URL_ID, ID));
                }
                _ => {}
            }
        }
        sites
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        match json_header(doc, id).map(|h| h.kind) {
            Some(JsonKind::Null) => "null",
            Some(JsonKind::Bool) => "boolean",
            Some(JsonKind::Number) => "number",
            Some(JsonKind::String) => "string",
            Some(JsonKind::Array) => "array",
            Some(JsonKind::Object) => "object",
            None => "(invalid)",
        }
        .to_string()
    }

    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        match key(doc, id) {
            Some(key) => vec![("key", printable(&key))],
            None => Vec::new(),
        }
    }

    fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        let values: [(&'static str, &'static str, &str); 7] = [
            ("object", "member: object", "{}"),
            ("array", "member: array", "[]"),
            ("string", "member: string", "\"\""),
            ("number", "member: number", "0"),
            ("true", "member: true", "true"),
            ("false", "member: false", "false"),
            ("null", "member: null", "null"),
        ];
        let members = mode_under(doc, parent) == Mode::Members;
        values
            .into_iter()
            .map(|(name, member_name, text)| Template {
                name: if members { member_name } else { name },
                bytes: if members {
                    format!("\"key\": {text}").into_bytes()
                } else {
                    text.as_bytes().to_vec()
                },
            })
            .collect()
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        match json_header(doc, id).map(|h| h.kind) {
            Some(JsonKind::String) => vec![EditorKind::Text],
            Some(JsonKind::Number) => vec![EditorKind::Number],
            Some(JsonKind::Bool) => vec![EditorKind::Toggle],
            _ => Vec::new(),
        }
    }

    /// The "tag" of a member is its key.
    fn has_tag_editor(&self, doc: &Document, id: NodeId) -> bool {
        key_span(doc, id).is_some()
    }

    fn edit_hint(&self, kind: EditorKind) -> &'static str {
        match kind {
            EditorKind::Tag => "the key of the member",
            EditorKind::Number => "a number as JSON writes them, e.g. -12.5e3",
            EditorKind::Text => "the text of the string; it is escaped for you",
            EditorKind::Notation => "JSON text; for a member, \"key\": value",
            other => other.hint(),
        }
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        match kind {
            EditorKind::Text => match &doc.node(id).value {
                Value::Text(text) => text.clone(),
                _ => String::new(),
            },
            EditorKind::Number => String::from_utf8_lossy(doc.content(id)).into_owned(),
            EditorKind::Tag => key(doc, id).unwrap_or_default(),
            EditorKind::Notation => {
                let mut out = Vec::new();
                compact(doc, id, &mut out);
                String::from_utf8_lossy(&out).into_owned()
            }
            _ => String::new(),
        }
    }

    fn parse_edit(
        &self,
        doc: &Document,
        id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        let node = doc.node(id);
        match kind {
            EditorKind::Text => Ok(Edit::Content(escape(text).into_bytes())),
            EditorKind::Number => {
                let typed = text.trim();
                if valid_number(typed.as_bytes()) {
                    Ok(Edit::Content(typed.as_bytes().to_vec()))
                } else {
                    Err(EditError::new(format!(
                        "\"{typed}\" is not a number as JSON writes them"
                    )))
                }
            }
            EditorKind::Toggle => {
                let now_true = node.value == Value::Bool(true);
                let word: &[u8] = if now_true { b"false" } else { b"true" };
                Ok(Edit::Content(word.to_vec()))
            }
            EditorKind::Tag => {
                let key = key_span(doc, id).ok_or_else(|| EditError::new("the node has no key"))?;
                let span = node.span;
                let mut bytes = doc.buffer[span.offset..key.start].to_vec();
                bytes.extend_from_slice(format!("\"{}\"", escape(text)).as_bytes());
                bytes.extend_from_slice(&doc.buffer[key.end..span.end()]);
                Ok(Edit::Node(bytes))
            }
            EditorKind::Notation => {
                let typed = text.trim();
                if typed.is_empty() {
                    return Err(EditError::new(
                        "no text; press Esc and d to remove the node",
                    ));
                }
                // Around what was typed, the whitespace and the separator
                // the node had.
                let header = &doc.buffer[node.span.header()];
                let lead = header.iter().take_while(|b| is_space(**b)).count();
                let mut bytes = header[..lead].to_vec();
                bytes.extend_from_slice(typed.as_bytes());
                bytes.extend_from_slice(separator(doc, id));
                let mode = mode_under(doc, node.parent);
                let read = decode_as(typed.as_bytes(), &DecodeOpts::default(), mode);
                let problem = read
                    .live()
                    .find_map(|(_, n)| n.diagnostics.first().map(|d| d.message.clone()));
                match (read.roots.len(), problem) {
                    (1, None) => Ok(Edit::Node(bytes)),
                    (_, Some(problem)) => Err(EditError::forcible(problem, Edit::Node(bytes))),
                    _ => Err(EditError::new("one value at a time")),
                }
            }
            _ => Err(EditError::new(format!(
                "no {} editor for this node",
                kind.label()
            ))),
        }
    }

    fn decode_under(
        &self,
        doc: &Document,
        parent: Option<NodeId>,
        bytes: &[u8],
        opts: &DecodeOpts,
    ) -> Document {
        decode_as(bytes, opts, mode_under(doc, parent))
    }

    fn accepts(&self, doc: &Document, parent: Option<NodeId>, child: &Node) -> Result<(), String> {
        let member = matches!(child.header, Header::Json(h) if h.member);
        match mode_under(doc, parent) {
            Mode::Members if !member => Err("an object holds members: \"key\": value".to_string()),
            Mode::Elements | Mode::Top if member => {
                Err("a member with a key belongs in an object".to_string())
            }
            _ => Ok(()),
        }
    }

    /// Keeps the commas right: one after every element but the last.
    /// A separator that has to be made up is copied from a sibling, so
    /// that indented text stays indented.
    fn trailer(&self, doc: &Document, id: NodeId) -> Option<Vec<u8>> {
        let node = doc.node(id);
        let siblings = match node.parent {
            Some(parent) => &doc.node(parent).children,
            None => &doc.roots,
        };
        let last = siblings.last() == Some(&id);
        let trailer = &doc.buffer[node.span.trailer()];
        let closing = &trailer[..closing_len(doc, id).min(trailer.len())];
        let own = separator(doc, id);
        let has_comma = own.contains(&b',');
        let Some(parent) = node.parent else {
            // Values at the top are kept apart by whitespace.
            return (!last && own.is_empty()).then(|| [closing, b"\n"].concat());
        };
        if last {
            return has_comma.then(|| closing.to_vec());
        }
        if has_comma {
            return None;
        }
        let borrowed = siblings
            .iter()
            .map(|&s| separator(doc, s))
            .find(|s| s.contains(&b','));
        let made = match borrowed {
            Some(separator) => separator.to_vec(),
            None => {
                // As the whitespace after the opening bracket.
                let header = &doc.buffer[doc.node(parent).span.header()];
                let indent = header.len() - header.trim_ascii_end().len();
                [b",", &header[header.len() - indent..]].concat()
            }
        };
        Some([closing, made.as_slice()].concat())
    }

    fn owns_rule(&self, rule_id: &str) -> bool {
        matches!(rule_id, "json.duplicate-key" | "json.multiple-values")
    }

    fn validate(&self, doc: &Document) -> Vec<Diagnostic> {
        let warning = |id: NodeId, rule_id, message: &str| Diagnostic {
            severity: Severity::Warning,
            rule_id,
            message: message.to_string(),
            node: Some(id),
            byte_range: doc.node(id).span.range(),
        };
        let mut found = Vec::new();
        for &extra in doc.roots.iter().skip(1) {
            found.push(warning(
                extra,
                "json.multiple-values",
                "a JSON text is one value; this is another",
            ));
        }
        for (id, node) in doc.live() {
            if !is_kind(doc, id, JsonKind::Object) {
                continue;
            }
            let mut seen = std::collections::HashSet::new();
            let duplicate = node
                .children
                .iter()
                .filter_map(|&member| key(doc, member))
                .any(|key| !seen.insert(key));
            if duplicate {
                found.push(warning(
                    id,
                    "json.duplicate-key",
                    "the object has the same key more than once",
                ));
            }
        }
        found
    }

    /// Members are shown by their keys.
    fn annotate(&self, doc: &Document) -> Vec<(NodeId, Label)> {
        doc.live()
            .filter_map(|(id, _)| {
                let name = printable(&key(doc, id)?);
                Some((
                    id,
                    Label {
                        name,
                        description: None,
                    },
                ))
            })
            .collect()
    }

    fn notation(&self) -> Option<&'static str> {
        Some("JSON text")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        for good in ["0", "-0", "12", "1.5", "-1.5e10", "1E+2", "0.001", "1e-2"] {
            assert!(valid_number(good.as_bytes()), "{good}");
        }
        for bad in [
            "", "-", "01", "1.", ".5", "1e", "1e+", "+1", "0x10", "1.2.3", "--1",
        ] {
            assert!(!valid_number(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn escapes() {
        assert_eq!(
            unescape(br#"a\"b\\c\/d\n"#),
            ("a\"b\\c/d\n".to_string(), None)
        );
        assert_eq!(unescape(b"\\u00fc\\ud83d\\ude00").0, "ü😀");
        assert!(unescape(br#"\x"#).1.is_some());
        assert!(unescape(br#"\ud83d"#).1.is_some());
        assert!(unescape(b"a\tb").1.is_some());
        assert_eq!(escape("a\"b\\c\n\u{1}ü"), "a\\\"b\\\\c\\n\\u0001ü");
        assert_eq!(
            unescape(escape("tab\there \"quoted\"").as_bytes()).0,
            "tab\there \"quoted\""
        );
    }

    fn tiled(doc: &Document, id: NodeId) {
        let node = doc.node(id);
        let mut at = node.span.content().start;
        for &child in &node.children {
            assert_eq!(doc.node(child).span.offset, at);
            at = doc.node(child).span.end();
            tiled(doc, child);
        }
        if node.value == Value::Container {
            assert_eq!(at, node.span.content().end);
        }
    }

    #[test]
    fn every_byte_inside_a_container_belongs_to_a_node() {
        for text in [
            r#"{"a": 1, "b": [true, null, "x"], "c": {}}"#,
            "[\n  1,\n  [ ],\n  {\"k\" : \"v\"}\n]\n",
            "[1 2,,]",
            r#"{"a" 1, "b":, 5}"#,
            "[1, [2, {\"x\": [",
            "  42  ",
        ] {
            let doc = decode(text.as_bytes(), &DecodeOpts::default());
            for &root in &doc.roots {
                tiled(&doc, root);
            }
            let mut out = Vec::new();
            Json.encode(&doc, &ContentOverrides::new(), false, &mut out);
            assert_eq!(out, text.as_bytes(), "{text}");
        }
    }

    #[test]
    fn detection() {
        assert_eq!(Json.detect(br#" {"a": [1, 2]} "#), Confidence::High);
        assert_eq!(Json.detect(b"[]"), Confidence::High);
        assert_eq!(Json.detect(br#"{"a": [1, 2"#), Confidence::Medium);
        assert_eq!(Json.detect(b"12"), Confidence::Low);
        assert_eq!(Json.detect(b"hello"), Confidence::None);
        assert_eq!(Json.detect(b"\x30\x03\x02\x01\x05"), Confidence::None);
    }
}
