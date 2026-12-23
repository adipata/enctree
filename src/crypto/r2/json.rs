//! The JSON of the r2 API: a small reader and writer. Messages and key
//! labels come from tokens, so every string escape is read.

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn items(&self) -> &[Json] {
        match self {
            Json::Array(items) => items,
            _ => &[],
        }
    }

    /// The text of a member, if it is there and a string.
    pub fn member_text(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(Json::text)
    }

    pub fn parse(text: &str) -> Result<Json, String> {
        let mut reader = Reader {
            chars: text.char_indices().peekable(),
            depth: 0,
        };
        let value = reader.value()?;
        reader.space();
        match reader.chars.next() {
            None => Ok(value),
            Some((at, _)) => Err(format!("unexpected text after the JSON value at byte {at}")),
        }
    }
}

struct Reader<'a> {
    chars: std::iter::Peekable<std::str::CharIndices<'a>>,
    depth: usize,
}

impl Reader<'_> {
    fn space(&mut self) {
        while self
            .chars
            .next_if(|(_, c)| matches!(c, ' ' | '\t' | '\n' | '\r'))
            .is_some()
        {}
    }

    fn expect(&mut self, wanted: char) -> Result<(), String> {
        match self.chars.next() {
            Some((_, c)) if c == wanted => Ok(()),
            Some((at, c)) => Err(format!("expected {wanted:?} at byte {at}, found {c:?}")),
            None => Err(format!("expected {wanted:?}, found the end")),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        word.chars().try_for_each(|c| self.expect(c))?;
        Ok(value)
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.chars.peek().copied() {
            Some((_, 'n')) => self.word("null", Json::Null),
            Some((_, 't')) => self.word("true", Json::Bool(true)),
            Some((_, 'f')) => self.word("false", Json::Bool(false)),
            Some((_, '"')) => self.string().map(Json::Text),
            Some((_, '[')) => self.nested(|reader| {
                let mut items = Vec::new();
                reader.list(']', |reader| {
                    items.push(reader.value()?);
                    Ok(())
                })?;
                Ok(Json::Array(items))
            }),
            Some((_, '{')) => self.nested(|reader| {
                let mut members = Vec::new();
                reader.list('}', |reader| {
                    reader.space();
                    let name = reader.string()?;
                    reader.space();
                    reader.expect(':')?;
                    members.push((name, reader.value()?));
                    Ok(())
                })?;
                Ok(Json::Object(members))
            }),
            Some((_, c)) if c == '-' || c.is_ascii_digit() => {
                let mut number = String::new();
                while let Some((_, c)) = self.chars.next_if(|(_, c)| {
                    matches!(c, '-' | '+' | '.' | 'e' | 'E') || c.is_ascii_digit()
                }) {
                    number.push(c);
                }
                number
                    .parse()
                    .map(Json::Number)
                    .map_err(|_| format!("{number:?} is not a number"))
            }
            Some((at, c)) => Err(format!("unexpected {c:?} at byte {at}")),
            None => Err("the JSON text ends early".to_string()),
        }
    }

    fn nested(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<Json, String>,
    ) -> Result<Json, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("the JSON is nested too deeply".to_string());
        }
        let value = read(self);
        self.depth -= 1;
        value
    }

    /// The elements between an opening bracket and `close`.
    fn list(
        &mut self,
        close: char,
        mut element: impl FnMut(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        self.chars.next();
        self.space();
        if self.chars.next_if(|(_, c)| *c == close).is_some() {
            return Ok(());
        }
        loop {
            element(self)?;
            self.space();
            match self.chars.next() {
                Some((_, ',')) => {}
                Some((_, c)) if c == close => return Ok(()),
                Some((at, c)) => return Err(format!("unexpected {c:?} at byte {at}")),
                None => return Err("the JSON text ends early".to_string()),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = self
                .chars
                .next()
                .and_then(|(_, c)| c.to_digit(16))
                .ok_or("a \\u escape needs four hex digits")?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            match self.chars.next() {
                None => return Err("a string is not closed".to_string()),
                Some((_, '"')) => return Ok(out),
                Some((_, '\\')) => match self.chars.next().map(|(_, c)| c) {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{8}'),
                    Some('f') => out.push('\u{c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let mut code = self.hex4()?;
                        // A pair of surrogates is one character.
                        if (0xd800..0xdc00).contains(&code) {
                            let mut ahead = self.chars.clone();
                            if matches!(ahead.next(), Some((_, '\\')))
                                && matches!(ahead.next(), Some((_, 'u')))
                            {
                                self.chars.next();
                                self.chars.next();
                                let low = self.hex4()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                } else {
                                    out.push(char::REPLACEMENT_CHARACTER);
                                    code = low;
                                }
                            }
                        }
                        out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                    }
                    other => return Err(format!("unknown escape \\{}", other.unwrap_or(' '))),
                },
                Some((_, c)) => out.push(c),
            }
        }
    }
}

/// A string as JSON text, quotes included.
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_and_escapes_are_read() {
        let json = Json::parse(
            r#" {"a": [1, -2.5e1, true, false, null], "s": "q\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00\ud800x", "o": {}, "e": []} "#,
        )
        .unwrap();
        assert_eq!(
            json.get("a").unwrap().items(),
            [
                Json::Number(1.0),
                Json::Number(-25.0),
                Json::Bool(true),
                Json::Bool(false),
                Json::Null
            ]
        );
        assert_eq!(
            json.member_text("s"),
            Some("q\"\\/\u{8}\u{c}\n\r\té😀\u{fffd}x")
        );
        assert_eq!(json.get("o"), Some(&Json::Object(Vec::new())));
        assert_eq!(json.get("e").unwrap().items(), []);
        assert_eq!(json.get("missing"), None);
    }

    #[test]
    fn what_is_not_json_is_refused() {
        for text in [
            "",
            "{",
            "[1,]",
            "{\"a\" 1}",
            "\"open",
            "nul",
            "1 2",
            "\"\\x\"",
            "\"\\u12\"",
        ] {
            assert!(Json::parse(text).is_err(), "{text}");
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(Json::parse(&deep).is_err());
    }

    #[test]
    fn strings_are_written_so_that_they_read_back() {
        let text = "a \"label\" with \\ and \n\t\u{1} é 😀";
        assert_eq!(Json::parse(&quote(text)), Ok(Json::Text(text.to_string())));
    }
}
