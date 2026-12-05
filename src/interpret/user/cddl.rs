//! CDDL (RFC 8610) for CBOR documents: the rules of a file are parsed,
//! and a CBOR tree is read against them.
//!
//! What is read: type and group rules with `=`, `/=` and `//=`; choices
//! between types and between groups; maps, arrays and groups with
//! occurrences and member keys; values, ranges, tags, `#major.arg`
//! types, unwrapping, choices from groups, generics, the prelude, and
//! the controls `.size`, `.cbor`, `.cborseq`, `.within`, `.and`, `.lt`,
//! `.le`, `.gt`, `.ge`, `.eq`, `.ne` and `.default`. Other controls
//! (`.regexp`, `.bits`, ...) are accepted and not checked.
//!
//! Reading a tree gives the nodes the names of their rules and of
//! their member keys, opens byte strings that `.cbor` says hold CBOR,
//! and reports what does not fit.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

use super::{Schemas, intern};
use crate::core::{Confidence, Document, FormatId, Header, Hint, Label, NodeId, Value};
use crate::format::RuleSet;
use crate::format::cbor::{self, cbor_header};
use crate::interpret::cose::entries;
use crate::interpret::{Interpreter, Kind, Notes};

const RULES: RuleSet = RuleSet {
    id: "cddl",
    name: "CDDL",
};

/// The types every CDDL file starts with (RFC 8610 appendix D).
const PRELUDE: &str = r#"
any = #
uint = #0
nint = #1
int = uint / nint
bstr = #2
bytes = bstr
tstr = #3
text = tstr
tdate = #6.0(tstr)
time = #6.1(number)
number = int / float
biguint = #6.2(bstr)
bignint = #6.3(bstr)
bigint = biguint / bignint
integer = int / bigint
unsigned = uint / biguint
decfrac = #6.4([e10: int, m: integer])
bigfloat = #6.5([e2: int, m: integer])
eb64url = #6.21(any)
eb64legacy = #6.22(any)
eb16 = #6.23(any)
encoded-cbor = #6.24(bstr)
uri = #6.32(tstr)
b64url = #6.33(tstr)
b64legacy = #6.34(tstr)
regexp = #6.35(tstr)
mime-message = #6.36(tstr)
cbor-any = #6.55799(any)
float16 = #7.25
float32 = #7.26
float64 = #7.27
float16-32 = float16 / float32
float32-64 = float32 / float64
float = float16-32 / float64
false = #7.20
true = #7.21
bool = false / true
nil = #7.22
null = nil
undefined = #7.23
"#;

#[derive(Debug, Clone, PartialEq)]
enum Lit {
    Int(i128),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone)]
enum Type {
    Choice(Vec<Type>),
    Lit(Lit),
    /// A rule by name, with the arguments of a generic one.
    Ref(String, Vec<Type>),
    Map(Group),
    Array(Group),
    /// `~name`: what a tag is around, or the group of a map or array.
    Unwrap(Box<Type>),
    /// `&(...)`: one of the values of the entries of a group.
    Enum(Group),
    /// `#6.n(type)`; without a number, any tag.
    Tag(Option<u64>, Box<Type>),
    /// `#major.arg`.
    Major(u8, Option<u64>),
    Any,
    /// `low..high`, or `low...high` without the upper bound.
    Range(Box<Type>, Box<Type>, bool),
    Control(Box<Type>, String, Box<Type>),
}

/// The choices of a group, each a list of entries.
#[derive(Debug, Clone)]
struct Group(Vec<Vec<Entry>>);

#[derive(Debug, Clone)]
enum Key {
    /// `name:`, the text of a key and the name of the member.
    Bare(String),
    Type(Type),
}

#[derive(Debug, Clone)]
enum Member {
    Type(Type),
    Group(Group),
}

#[derive(Debug, Clone)]
struct Entry {
    min: u64,
    max: Option<u64>,
    key: Option<Key>,
    /// Whether a key that matches commits to this entry.
    cut: bool,
    member: Member,
}

#[derive(Debug, Clone)]
enum Body {
    Type(Type),
    Group(Group),
}

#[derive(Debug, Clone)]
struct Rule {
    params: Vec<String>,
    body: Body,
    prelude: bool,
}

#[derive(Debug, Default)]
pub struct Rules {
    map: HashMap<String, Rule>,
    /// The type rules of the file, in its order.
    order: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    Int(i128),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    /// A control operator: `.size`.
    Ctl(String),
    /// `#`, `#6`, `#6.24`.
    Hash(Option<u8>, Option<u64>),
    Sym(&'static str),
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    line: usize,
    /// Whether it follows the token before it without a space.
    glued: bool,
}

const SYMBOLS: [&str; 24] = [
    "//=", "/=", "//", "/", "=>", "=", "...", "..", ":", ",", "(", ")", "{", "}", "[", "]", "<",
    ">", "?", "*", "+", "^", "~", "&",
];

fn id_start(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '@' | '_' | '$')
}

fn id_char(c: char) -> bool {
    id_start(c) || c.is_ascii_digit()
}

/// The end of the identifier that starts at `i`: `-` and `.` belong to
/// it only between its other characters.
fn id_end(chars: &[char], mut i: usize) -> usize {
    loop {
        while i < chars.len() && id_char(chars[i]) {
            i += 1;
        }
        let mut j = i;
        while j < chars.len() && matches!(chars[j], '-' | '.') {
            j += 1;
        }
        if j > i && j < chars.len() && id_char(chars[j]) {
            i = j;
        } else {
            return i;
        }
    }
}

fn lex(text: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut i = 0;
    let mut space = true;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let glued = !space;
        space = false;
        let error = |message: &str| Err(format!("line {line}: {message}"));
        let quoted = |from: usize, quote: char| -> Option<(String, usize)> {
            let mut out = String::new();
            let mut j = from;
            while j < chars.len() && chars[j] != quote {
                if chars[j] == '\\' {
                    j += 1;
                    match chars.get(j)? {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'u' => {
                            let digits: String = chars.get(j + 1..j + 5)?.iter().collect();
                            out.push(char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?);
                            j += 4;
                        }
                        other => out.push(*other),
                    }
                } else {
                    out.push(chars[j]);
                }
                j += 1;
            }
            (j < chars.len()).then_some((out, j + 1))
        };
        let tok = if c == '\n' {
            line += 1;
            i += 1;
            space = true;
            continue;
        } else if c.is_whitespace() {
            i += 1;
            space = true;
            continue;
        } else if c == ';' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            space = true;
            continue;
        } else if c == '"' {
            let Some((value, end)) = quoted(i + 1, '"') else {
                return error("a text string is never closed");
            };
            line += chars[i..end].iter().filter(|c| **c == '\n').count();
            i = end;
            Tok::Text(value)
        } else if c == '\''
            || (c == 'h' && next == Some('\''))
            || (c == 'b' && chars[i..].starts_with(&['b', '6', '4', '\'']))
        {
            let open = i + chars[i..].iter().position(|c| *c == '\'').unwrap_or(0);
            let Some((value, end)) = quoted(open + 1, '\'') else {
                return error("a byte string is never closed");
            };
            let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = match c {
                '\'' => Some(value.into_bytes()),
                'h' => crate::format::parse_hex(&compact).ok(),
                _ => {
                    let trimmed = compact.trim_end_matches('=');
                    URL_SAFE_NO_PAD
                        .decode(trimmed)
                        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
                        .ok()
                }
            };
            let Some(bytes) = bytes else {
                return error("a byte string that cannot be decoded");
            };
            line += chars[i..end].iter().filter(|c| **c == '\n').count();
            i = end;
            Tok::Bytes(bytes)
        } else if id_start(c) {
            let end = id_end(&chars, i);
            let word: String = chars[i..end].iter().collect();
            i = end;
            Tok::Id(word)
        } else if c.is_ascii_digit() || (c == '-' && next.is_some_and(|n| n.is_ascii_digit())) {
            let start = i;
            i += 1;
            let radix = match (chars[start], chars.get(i)) {
                ('0', Some('x')) => 16,
                ('0', Some('b')) => 2,
                _ => 10,
            };
            let mut float = false;
            if radix != 10 {
                i += 1;
                while i < chars.len() && chars[i].is_digit(radix) {
                    i += 1;
                }
            } else {
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                let digit_at = |j: usize| chars.get(j).is_some_and(|c| c.is_ascii_digit());
                if chars.get(i) == Some(&'.') && digit_at(i + 1) {
                    float = true;
                    i += 1;
                    while digit_at(i) {
                        i += 1;
                    }
                }
                let signed = matches!(chars.get(i + 1), Some('+' | '-')) && digit_at(i + 2);
                if chars.get(i) == Some(&'e') && (digit_at(i + 1) || signed) {
                    float = true;
                    i += 2;
                    while digit_at(i) {
                        i += 1;
                    }
                }
            }
            let word: String = chars[start..i].iter().collect();
            let parsed = if float {
                word.parse().ok().map(Tok::Float)
            } else if radix == 10 {
                word.parse().ok().map(Tok::Int)
            } else {
                i128::from_str_radix(&word[2..], radix).ok().map(Tok::Int)
            };
            match parsed {
                Some(tok) => tok,
                None => return error("a number that cannot be read"),
            }
        } else if c == '#' {
            i += 1;
            let digits = |i: &mut usize| -> Option<u64> {
                let start = *i;
                while *i < chars.len() && chars[*i].is_ascii_digit() {
                    *i += 1;
                }
                chars[start..*i].iter().collect::<String>().parse().ok()
            };
            let major = digits(&mut i);
            let arg = if major.is_some() && chars.get(i) == Some(&'.') {
                i += 1;
                digits(&mut i)
            } else {
                None
            };
            match major {
                Some(major) if major > 7 => return error("a major type above 7"),
                major => Tok::Hash(major.map(|m| m as u8), arg),
            }
        } else if c == '.' && next.is_some_and(id_start) {
            let end = id_end(&chars, i + 1);
            let word: String = chars[i + 1..end].iter().collect();
            i = end;
            Tok::Ctl(word)
        } else {
            let rest: String = chars[i..chars.len().min(i + 3)].iter().collect();
            match SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
                Some(symbol) => {
                    i += symbol.len();
                    Tok::Sym(symbol)
                }
                None => return error(&format!("unexpected \"{c}\"")),
            }
        };
        tokens.push(Token { tok, line, glued });
    }
    Ok(tokens)
}

type Parsed<T> = Result<T, String>;

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    /// How many types deep the parser is.
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos).map(|t| &t.tok)
    }

    fn is_sym(&self, symbol: &str) -> bool {
        self.sym_at(0, symbol)
    }

    fn sym_at(&self, ahead: usize, symbol: &str) -> bool {
        matches!(self.tokens.get(self.pos + ahead), Some(Token { tok: Tok::Sym(s), .. }) if *s == symbol)
    }

    fn eat(&mut self, symbol: &str) -> bool {
        let found = self.is_sym(symbol);
        if found {
            self.pos += 1;
        }
        found
    }

    fn glued(&self) -> bool {
        self.tokens.get(self.pos).is_some_and(|t| t.glued)
    }

    fn fail<T>(&self, message: &str) -> Parsed<T> {
        let found = match self.peek() {
            Some(Tok::Id(word)) => format!("\"{word}\""),
            Some(Tok::Sym(symbol)) => format!("\"{symbol}\""),
            Some(Tok::Ctl(word)) => format!("\".{word}\""),
            Some(_) => "a value".to_string(),
            None => "the end of the text".to_string(),
        };
        let line = self
            .tokens
            .get(self.pos.min(self.tokens.len().saturating_sub(1)))
            .map_or(0, |t| t.line);
        Err(format!("line {line}: {message}, found {found}"))
    }

    fn expect(&mut self, symbol: &str) -> Parsed<()> {
        if self.eat(symbol) {
            Ok(())
        } else {
            self.fail(&format!("\"{symbol}\" expected"))
        }
    }

    /// Whether a rule starts here, or the text ends.
    fn at_rule(&self) -> bool {
        match self.peek() {
            None => true,
            Some(Tok::Id(_)) => {
                let mut ahead = 1;
                if self.sym_at(1, "<") {
                    while self.pos + ahead < self.tokens.len() && !self.sym_at(ahead, ">") {
                        ahead += 1;
                    }
                    ahead += 1;
                }
                ["=", "/=", "//="].iter().any(|op| self.sym_at(ahead, op))
            }
            Some(_) => false,
        }
    }

    fn rules(&mut self, prelude: bool, into: &mut Rules) -> Parsed<()> {
        while self.peek().is_some() {
            let Some(Tok::Id(name)) = self.peek().cloned() else {
                return self.fail("the name of a rule expected");
            };
            self.pos += 1;
            let mut params = Vec::new();
            if self.eat("<") {
                while let Some(Tok::Id(param)) = self.peek().cloned() {
                    self.pos += 1;
                    params.push(param);
                    self.eat(",");
                }
                self.expect(">")?;
            }
            let op = match self.peek() {
                Some(Tok::Sym(op @ ("=" | "/=" | "//="))) => *op,
                _ => return self.fail("\"=\" expected"),
            };
            self.pos += 1;
            // A type where the text can be read as one, a group entry
            // otherwise.
            let start = self.pos;
            let as_type = match op {
                "//=" => None,
                _ => self.ty().ok().filter(|_| self.at_rule()),
            };
            let body = match as_type {
                Some(ty) => Body::Type(ty),
                None => {
                    self.pos = start;
                    let entry = self.entry()?;
                    if !self.at_rule() {
                        return self.fail("a rule expected");
                    }
                    Body::Group(Group(vec![vec![entry]]))
                }
            };
            match (into.map.get_mut(&name), body) {
                (Some(rule), Body::Type(more)) if op == "/=" && !rule.prelude => {
                    match &mut rule.body {
                        Body::Type(Type::Choice(alternatives)) => alternatives.push(more),
                        Body::Type(first) => {
                            *first = Type::Choice(vec![first.clone(), more]);
                        }
                        Body::Group(_) => {}
                    }
                }
                (Some(rule), Body::Group(Group(mut more))) if op == "//=" && !rule.prelude => {
                    // What was read as a type in brackets is the first
                    // choice of the group.
                    if let Body::Type(first) = &rule.body {
                        rule.body = Body::Group(Group(vec![vec![Entry {
                            min: 1,
                            max: Some(1),
                            key: None,
                            cut: false,
                            member: Member::Type(first.clone()),
                        }]]));
                        into.order.retain(|known| *known != name);
                    }
                    if let Body::Group(Group(choices)) = &mut rule.body {
                        choices.append(&mut more);
                    }
                }
                (known, body) => {
                    // A file may define a name of the prelude anew.
                    if known.is_some_and(|rule| !rule.prelude) && op == "=" {
                        return Err(format!("{name} is defined twice"));
                    }
                    if !prelude && matches!(body, Body::Type(_)) && params.is_empty() {
                        into.order.push(name.clone());
                    }
                    into.map.insert(
                        name,
                        Rule {
                            params,
                            body,
                            prelude,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn ty(&mut self) -> Parsed<Type> {
        let first = self.type1()?;
        if !self.is_sym("/") {
            return Ok(first);
        }
        let mut alternatives = vec![first];
        while self.eat("/") {
            alternatives.push(self.type1()?);
        }
        Ok(Type::Choice(alternatives))
    }

    fn type1(&mut self) -> Parsed<Type> {
        let first = self.type2()?;
        if self.is_sym("..") || self.is_sym("...") {
            let inclusive = self.is_sym("..");
            self.pos += 1;
            let last = self.type2()?;
            return Ok(Type::Range(Box::new(first), Box::new(last), inclusive));
        }
        if let Some(Tok::Ctl(op)) = self.peek().cloned() {
            self.pos += 1;
            let argument = self.type2()?;
            return Ok(Type::Control(Box::new(first), op, Box::new(argument)));
        }
        Ok(first)
    }

    fn type2(&mut self) -> Parsed<Type> {
        if self.depth > 100 {
            return self.fail("types are nested too deep");
        }
        self.depth += 1;
        let ty = self.plain_type2();
        self.depth -= 1;
        ty
    }

    fn plain_type2(&mut self) -> Parsed<Type> {
        let Some(tok) = self.peek().cloned() else {
            return self.fail("a type expected");
        };
        self.pos += 1;
        Ok(match tok {
            Tok::Int(n) => Type::Lit(Lit::Int(n)),
            Tok::Float(n) => Type::Lit(Lit::Float(n)),
            Tok::Text(text) => Type::Lit(Lit::Text(text)),
            Tok::Bytes(bytes) => Type::Lit(Lit::Bytes(bytes)),
            Tok::Id(name) => {
                let mut arguments = Vec::new();
                if self.is_sym("<") && self.glued() {
                    self.pos += 1;
                    loop {
                        arguments.push(self.type1()?);
                        if !self.eat(",") {
                            break;
                        }
                    }
                    self.expect(">")?;
                }
                Type::Ref(name, arguments)
            }
            Tok::Sym("(") => {
                let ty = self.ty()?;
                self.expect(")")?;
                ty
            }
            Tok::Sym("{") => {
                let group = self.group()?;
                self.expect("}")?;
                Type::Map(group)
            }
            Tok::Sym("[") => {
                let group = self.group()?;
                self.expect("]")?;
                Type::Array(group)
            }
            Tok::Sym("~") => Type::Unwrap(Box::new(self.type2()?)),
            Tok::Sym("&") => {
                if self.eat("(") {
                    let group = self.group()?;
                    self.expect(")")?;
                    Type::Enum(group)
                } else {
                    let member = Member::Type(self.type2()?);
                    Type::Enum(Group(vec![vec![Entry {
                        min: 1,
                        max: Some(1),
                        key: None,
                        cut: false,
                        member,
                    }]]))
                }
            }
            Tok::Hash(None, _) => Type::Any,
            Tok::Hash(Some(6), number) => {
                let inner = if self.is_sym("(") && self.glued() {
                    self.pos += 1;
                    let ty = self.ty()?;
                    self.expect(")")?;
                    ty
                } else {
                    Type::Any
                };
                Type::Tag(number, Box::new(inner))
            }
            Tok::Hash(Some(major), argument) => Type::Major(major, argument),
            _ => {
                self.pos -= 1;
                return self.fail("a type expected");
            }
        })
    }

    fn group(&mut self) -> Parsed<Group> {
        let mut choices = Vec::new();
        loop {
            let mut entries = Vec::new();
            while self.peek().is_some() && ![")", "}", "]", "//"].iter().any(|end| self.is_sym(end))
            {
                entries.push(self.entry()?);
                self.eat(",");
            }
            choices.push(entries);
            if !self.eat("//") {
                return Ok(Group(choices));
            }
        }
    }

    /// `?`, `*`, `+`, `n*m`: how often an entry may occur.
    fn occurrence(&mut self) -> (u64, Option<u64>) {
        let count = |tok: Option<&Tok>| match tok {
            Some(Tok::Int(n)) => u64::try_from(*n).ok(),
            _ => None,
        };
        if self.eat("?") {
            return (0, Some(1));
        }
        if self.eat("+") {
            return (1, None);
        }
        let star_next = self.sym_at(1, "*") && self.tokens[self.pos + 1].glued;
        let min = match count(self.peek()) {
            Some(n) if star_next => {
                self.pos += 1;
                n
            }
            _ if self.is_sym("*") => 0,
            _ => return (1, Some(1)),
        };
        self.pos += 1;
        let max = count(self.peek()).filter(|_| self.glued());
        if max.is_some() {
            self.pos += 1;
        }
        (min, max)
    }

    fn entry(&mut self) -> Parsed<Entry> {
        let (min, max) = self.occurrence();
        let entry = |key, cut, member| Entry {
            min,
            max,
            key,
            cut,
            member,
        };
        // `name: type` and `value: type`.
        if self.sym_at(1, ":") {
            let key = match self.peek().cloned() {
                Some(Tok::Id(name)) => Some(Key::Bare(name)),
                Some(Tok::Int(n)) => Some(Key::Type(Type::Lit(Lit::Int(n)))),
                Some(Tok::Float(n)) => Some(Key::Type(Type::Lit(Lit::Float(n)))),
                Some(Tok::Text(text)) => Some(Key::Type(Type::Lit(Lit::Text(text)))),
                Some(Tok::Bytes(bytes)) => Some(Key::Type(Type::Lit(Lit::Bytes(bytes)))),
                _ => None,
            };
            if let Some(key) = key {
                self.pos += 2;
                return Ok(entry(Some(key), true, Member::Type(self.ty()?)));
            }
        }
        // A type, which may turn out to be a key; or a group in
        // brackets.
        let start = self.pos;
        let ty = match self.ty() {
            Ok(ty) => ty,
            Err(error) => {
                self.pos = start;
                if !self.eat("(") {
                    return Err(error);
                }
                let group = self.group()?;
                self.expect(")")?;
                return Ok(entry(None, false, Member::Group(group)));
            }
        };
        let cut = self.eat("^");
        if self.eat("=>") {
            return Ok(entry(Some(Key::Type(ty)), cut, Member::Type(self.ty()?)));
        }
        if cut {
            return self.fail("\"=>\" expected");
        }
        Ok(entry(None, false, Member::Type(ty)))
    }
}

/// The name of a rule without the arguments it was made with.
fn plain(name: &str) -> &str {
    name.split('<').next().unwrap_or(name)
}

impl Rules {
    /// Parses the rules of a file, over the prelude.
    pub fn parse(text: &str) -> Result<Rules, String> {
        let mut rules = Rules::default();
        let mut prelude = Parser {
            tokens: lex(PRELUDE)?,
            pos: 0,
            depth: 0,
        };
        prelude.rules(true, &mut rules)?;
        let mut parser = Parser {
            tokens: lex(text)?,
            pos: 0,
            depth: 0,
        };
        parser.rules(false, &mut rules)?;
        if rules.order.is_empty() {
            return Err("no rule that defines a type".to_string());
        }
        rules.instantiate();
        Ok(rules)
    }

    /// Makes a rule for each use of a generic one, with its parameters
    /// replaced by the arguments of the use.
    fn instantiate(&mut self) {
        fn replace(ty: &mut Type, from: &[String], to: &[Type]) {
            each(ty, &mut |ty| {
                if let Type::Ref(name, arguments) = ty
                    && arguments.is_empty()
                    && let Some(i) = from.iter().position(|p| p == name)
                    && let Some(argument) = to.get(i)
                {
                    *ty = argument.clone();
                }
            });
        }
        /// Calls `f` on a type and on every type in it, the inner ones
        /// after the outer.
        fn each(ty: &mut Type, f: &mut dyn FnMut(&mut Type)) {
            f(ty);
            match ty {
                Type::Choice(alternatives) => alternatives.iter_mut().for_each(|t| each(t, f)),
                Type::Ref(_, arguments) => arguments.iter_mut().for_each(|t| each(t, f)),
                Type::Map(group) | Type::Array(group) | Type::Enum(group) => each_group(group, f),
                Type::Unwrap(inner) | Type::Tag(_, inner) => each(inner, f),
                Type::Range(a, b, _) | Type::Control(a, _, b) => {
                    each(a, f);
                    each(b, f);
                }
                Type::Lit(_) | Type::Major(..) | Type::Any => {}
            }
        }
        fn each_group(group: &mut Group, f: &mut dyn FnMut(&mut Type)) {
            for entry in group.0.iter_mut().flatten() {
                if let Some(Key::Type(key)) = &mut entry.key {
                    each(key, f);
                }
                match &mut entry.member {
                    Member::Type(ty) => each(ty, f),
                    Member::Group(inner) => each_group(inner, f),
                }
            }
        }
        fn each_body(body: &mut Body, f: &mut dyn FnMut(&mut Type)) {
            match body {
                Body::Type(ty) => each(ty, f),
                Body::Group(group) => each_group(group, f),
            }
        }

        let mut pending: Vec<String> = self
            .map
            .iter()
            .filter(|(_, rule)| rule.params.is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        let mut made = 0;
        while let Some(name) = pending.pop() {
            let Some(mut rule) = self.map.remove(&name) else {
                continue;
            };
            let mut wanted = Vec::new();
            each_body(&mut rule.body, &mut |ty| {
                if let Type::Ref(target, arguments) = ty
                    && !arguments.is_empty()
                {
                    let instance = format!("{target}<{arguments:?}>");
                    wanted.push((target.clone(), std::mem::take(arguments), instance.clone()));
                    *target = instance;
                }
            });
            self.map.insert(name, rule);
            for (target, arguments, instance) in wanted {
                if self.map.contains_key(&instance) || made > 500 {
                    continue;
                }
                let Some(generic) = self.map.get(&target) else {
                    continue;
                };
                let mut rule = generic.clone();
                let params = std::mem::take(&mut rule.params);
                each_body(&mut rule.body, &mut |ty| replace(ty, &params, &arguments));
                self.map.insert(instance.clone(), rule);
                pending.push(instance);
                made += 1;
            }
        }
    }

    fn get(&self, name: &str) -> Option<&Rule> {
        self.map.get(name)
    }
}

/// A type as a message names it.
fn describe(ty: &Type) -> String {
    match ty {
        Type::Choice(alternatives) => {
            let mut parts: Vec<String> = alternatives.iter().take(4).map(describe).collect();
            if alternatives.len() > 4 {
                parts.push("...".to_string());
            }
            parts.join(" / ")
        }
        Type::Lit(Lit::Int(n)) => n.to_string(),
        Type::Lit(Lit::Float(n)) => n.to_string(),
        Type::Lit(Lit::Text(text)) => format!("\"{text}\""),
        Type::Lit(Lit::Bytes(bytes)) => format!("h'{}'", crate::format::hex_text(bytes)),
        Type::Ref(name, _) => plain(name).to_string(),
        Type::Map(_) => "a map".to_string(),
        Type::Array(_) => "an array".to_string(),
        Type::Unwrap(inner) => describe(inner),
        Type::Enum(_) => "one of a set of values".to_string(),
        Type::Tag(Some(number), _) => format!("tag {number}"),
        Type::Tag(None, _) => "a tag".to_string(),
        Type::Major(major, None) => format!("#{major}"),
        Type::Major(major, Some(argument)) => format!("#{major}.{argument}"),
        Type::Any => "any".to_string(),
        Type::Range(low, high, inclusive) => format!(
            "{}{}{}",
            describe(low),
            if *inclusive { ".." } else { "..." },
            describe(high)
        ),
        Type::Control(base, op, _) => format!("{} .{op}", describe(base)),
    }
}

/// An entry of a group with the occurrences it has once the groups
/// around it are taken into account.
#[derive(Clone, Copy)]
struct Flat {
    entry: &'static Entry,
    min: u64,
    max: Option<u64>,
}

impl Flat {
    fn ty(&self) -> Option<&'static Type> {
        match &self.entry.member {
            Member::Type(ty) => Some(ty),
            Member::Group(_) => None,
        }
    }

    fn name(&self) -> String {
        match (&self.entry.key, self.ty()) {
            (Some(Key::Bare(name)), _) => name.clone(),
            (Some(Key::Type(key)), _) => describe(key),
            (None, Some(ty)) => describe(ty),
            (None, None) => "a group".to_string(),
        }
    }
}

/// How many rules deep a node is read: more than a document can nest,
/// and enough to stop rules that only refer to each other.
const DEPTH: usize = 500;
const BUDGET: usize = 2_000_000;
/// Arrays longer than this are matched without trying again another
/// way: every way tried is a level of recursion per element.
const BACKTRACK: usize = 400;

/// A step of matching an array: what to do with the position reached.
type Then<'k> = &'k mut dyn FnMut(&mut Matcher, usize) -> bool;

struct Matcher<'d> {
    rules: &'static Rules,
    doc: &'d Document,
    budget: usize,
    /// The elements of the array being matched and the entries they
    /// were taken as.
    trail: Vec<(NodeId, &'static Entry)>,
    labels: HashMap<NodeId, Label>,
    problems: Vec<(NodeId, String)>,
    hints: Vec<(NodeId, Option<&'static str>)>,
}

/// The number a node holds.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Number {
    Int(i128),
    Float(f64),
}

impl Number {
    fn float(self) -> f64 {
        match self {
            Number::Int(n) => n as f64,
            Number::Float(n) => n,
        }
    }

    fn compare(self, other: Number) -> Option<std::cmp::Ordering> {
        match (self, other) {
            (Number::Int(a), Number::Int(b)) => Some(a.cmp(&b)),
            (a, b) => a.float().partial_cmp(&b.float()),
        }
    }
}

impl<'d> Matcher<'d> {
    fn new(rules: &'static Rules, doc: &'d Document) -> Self {
        Matcher {
            rules,
            doc,
            budget: BUDGET,
            trail: Vec::new(),
            labels: HashMap::new(),
            problems: Vec::new(),
            hints: Vec::new(),
        }
    }

    fn number(&self, id: NodeId) -> Option<Number> {
        match &self.doc.node(id).value {
            Value::Int(n) => i128::try_from(n.clone()).ok().map(Number::Int),
            Value::Float(text) => text.parse().ok().map(Number::Float),
            _ => None,
        }
    }

    /// The value a type stands for, where it is a single one.
    fn literal(&self, mut ty: &'static Type) -> Option<&'static Lit> {
        for _ in 0..32 {
            match ty {
                Type::Lit(lit) => return Some(lit),
                Type::Ref(name, _) => match &self.rules.get(name)?.body {
                    Body::Type(inner) => ty = inner,
                    Body::Group(_) => return None,
                },
                _ => return None,
            }
        }
        None
    }

    fn literal_number(&self, ty: &'static Type) -> Option<Number> {
        match self.literal(ty)? {
            Lit::Int(n) => Some(Number::Int(*n)),
            Lit::Float(n) => Some(Number::Float(*n)),
            _ => None,
        }
    }

    fn is_literal(&self, lit: &Lit, id: NodeId) -> bool {
        let node = self.doc.node(id);
        let major = cbor_header(self.doc, id).map(|h| h.major);
        match lit {
            Lit::Int(n) => matches!(self.number(id), Some(Number::Int(m)) if m == *n),
            Lit::Float(n) => matches!(self.number(id), Some(Number::Float(m)) if m == *n),
            Lit::Text(text) => matches!(&node.value, Value::Text(found) if found == text),
            Lit::Bytes(bytes) => major == Some(2) && self.doc.content(id) == bytes,
        }
    }

    /// What `~type` stands for where the type is a tag: what the tag is
    /// around.
    fn untagged(&self, mut ty: &'static Type) -> Option<&'static Type> {
        for _ in 0..32 {
            match ty {
                Type::Tag(_, inner) => return Some(inner),
                Type::Ref(name, _) => match &self.rules.get(name)?.body {
                    Body::Type(inner) => ty = inner,
                    Body::Group(_) => return None,
                },
                _ => return None,
            }
        }
        None
    }

    /// The group an entry stands for, where it is not a single element:
    /// a group in brackets, the name of a group rule, or the unwrapped
    /// name of a map or an array.
    fn as_group(&self, entry: &'static Entry) -> Option<&'static Group> {
        let ty = match &entry.member {
            Member::Group(group) => return Some(group),
            Member::Type(ty) => ty,
        };
        if entry.key.is_some() {
            return None;
        }
        match ty {
            Type::Ref(name, _) => match &self.rules.get(name)?.body {
                Body::Group(group) => Some(group),
                Body::Type(_) => None,
            },
            Type::Unwrap(inner) => {
                let mut ty = &**inner;
                for _ in 0..32 {
                    match ty {
                        Type::Map(group) | Type::Array(group) => return Some(group),
                        Type::Ref(name, _) => match &self.rules.get(name)?.body {
                            Body::Type(inner) => ty = inner,
                            Body::Group(group) => return Some(group),
                        },
                        _ => return None,
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// The entries of a group with the groups in it written out: one
    /// list for each way the choices can be taken.
    fn flatten(&self, group: &'static Group, depth: usize) -> Vec<Vec<Flat>> {
        const WAYS: usize = 64;
        let mut ways = Vec::new();
        for choice in &group.0 {
            let mut lists: Vec<Vec<Flat>> = vec![Vec::new()];
            for entry in choice {
                match self.as_group(entry).filter(|_| depth < 16) {
                    None => lists.iter_mut().for_each(|list| {
                        list.push(Flat {
                            entry,
                            min: entry.min,
                            max: entry.max,
                        });
                    }),
                    Some(inner) => {
                        let inner = self.flatten(inner, depth + 1);
                        let mut next = Vec::new();
                        for list in &lists {
                            for more in inner.iter().take(WAYS) {
                                let mut joined = list.clone();
                                joined.extend(more.iter().map(|flat| Flat {
                                    entry: flat.entry,
                                    min: if entry.min == 0 { 0 } else { flat.min },
                                    max: if entry.max == Some(1) { flat.max } else { None },
                                }));
                                next.push(joined);
                            }
                        }
                        next.truncate(WAYS);
                        lists = next;
                    }
                }
            }
            ways.extend(lists);
        }
        ways.truncate(WAYS);
        ways
    }

    fn spent(&mut self) -> bool {
        self.budget = self.budget.saturating_sub(1);
        self.budget == 0
    }

    /// Whether a node is of a type, with nothing amiss.
    fn fits(&mut self, ty: &'static Type, id: NodeId, depth: usize) -> bool {
        if self.spent() || depth > DEPTH {
            return false;
        }
        let Some(h) = cbor_header(self.doc, id) else {
            return false;
        };
        let doc = self.doc;
        match ty {
            Type::Choice(alternatives) => alternatives.iter().any(|a| self.fits(a, id, depth)),
            Type::Lit(lit) => self.is_literal(lit, id),
            Type::Ref(name, _) => match self.rules.get(name).map(|rule| &rule.body) {
                Some(Body::Type(inner)) => self.fits(inner, id, depth + 1),
                _ => false,
            },
            Type::Map(group) => h.major == 5 && self.map(group, id, depth).is_some(),
            Type::Array(group) => h.major == 4 && self.array(group, id, depth).is_some(),
            Type::Unwrap(inner) => match self.untagged(inner) {
                Some(inner) => self.fits(inner, id, depth + 1),
                None => self.fits(inner, id, depth + 1),
            },
            Type::Enum(group) => self.enumerated(group, id, depth).is_some(),
            Type::Tag(number, inner) => {
                h.major == 6
                    && number.is_none_or(|n| n == h.arg)
                    && matches!(doc.node(id).children.as_slice(), [child] if self.fits(inner, *child, depth))
            }
            Type::Major(major, argument) => {
                h.major == *major
                    && argument.is_none_or(|a| match major {
                        7 if a < 24 => h.info == a as u8,
                        7 if a < 32 => u64::from(h.info) == a,
                        7 => h.info == 24 && h.arg == a,
                        _ => h.arg == a,
                    })
            }
            Type::Any => true,
            Type::Range(low, high, inclusive) => {
                let (Some(low), Some(high), Some(n)) = (
                    self.literal_number(low),
                    self.literal_number(high),
                    self.number(id),
                ) else {
                    return false;
                };
                // A range of integers holds no floating-point numbers.
                let same = matches!(
                    (low, n),
                    (Number::Int(_), Number::Int(_)) | (Number::Float(_), Number::Float(_))
                );
                use std::cmp::Ordering::{Greater, Less};
                same && low.compare(n) != Some(Greater)
                    && match n.compare(high) {
                        Some(Less) => true,
                        Some(Greater) | None => false,
                        Some(_) => *inclusive,
                    }
            }
            Type::Control(base, op, argument) => {
                self.fits(base, id, depth) && self.control(op, argument, id, depth)
            }
        }
    }

    /// Whether a node that is of the base type of a control meets the
    /// control.
    fn control(&mut self, op: &str, argument: &'static Type, id: NodeId, depth: usize) -> bool {
        use std::cmp::Ordering::{Equal, Greater, Less};
        let node = self.doc.node(id);
        let compare = |m: &Self| m.number(id)?.compare(m.literal_number(argument)?);
        match op {
            "size" => {
                let major = cbor_header(self.doc, id).map(|h| h.major);
                let allowed = |n: i128| match argument {
                    Type::Range(low, high, inclusive) => {
                        match (self.literal_number(low), self.literal_number(high)) {
                            (Some(Number::Int(low)), Some(Number::Int(high))) => {
                                low <= n && (n < high || (*inclusive && n == high))
                            }
                            _ => true,
                        }
                    }
                    _ => match self.literal_number(argument) {
                        Some(Number::Int(size)) if major == Some(0) => {
                            // A number that fits in so many bytes.
                            size >= 16 || n < (1i128 << (8 * size))
                        }
                        Some(Number::Int(size)) => n == size,
                        _ => true,
                    },
                };
                match (major, &node.value) {
                    (Some(0), Value::Int(n)) => i128::try_from(n.clone()).is_ok_and(allowed),
                    (Some(3), Value::Text(text)) => allowed(text.len() as i128),
                    (Some(2), _) => {
                        // The chunks of an indefinite string are its
                        // children.
                        let length = if node.children.is_empty() {
                            self.doc.content(id).len()
                        } else {
                            let chunks = node.children.iter();
                            chunks.map(|c| self.doc.content(*c).len()).sum()
                        };
                        allowed(length as i128)
                    }
                    _ => true,
                }
            }
            "within" | "and" => self.fits(argument, id, depth),
            "lt" => compare(self) == Some(Less),
            "le" => matches!(compare(self), Some(Less | Equal)),
            "gt" => compare(self) == Some(Greater),
            "ge" => matches!(compare(self), Some(Greater | Equal)),
            "eq" => match self.literal(argument) {
                Some(lit) => self.is_literal(lit, id),
                None => true,
            },
            "ne" => match self.literal(argument) {
                Some(lit) => !self.is_literal(lit, id),
                None => true,
            },
            _ => true,
        }
    }

    fn key_fits(&mut self, key: &'static Key, id: NodeId, depth: usize) -> bool {
        match key {
            Key::Bare(name) => {
                matches!(&self.doc.node(id).value, Value::Text(text) if text == name)
            }
            Key::Type(ty) => self.fits(ty, id, depth),
        }
    }

    /// The entry of a group whose value a node is: `&(a: 1, b: 2)`.
    fn enumerated(
        &mut self,
        group: &'static Group,
        id: NodeId,
        depth: usize,
    ) -> Option<&'static Entry> {
        let ways = self.flatten(group, 0);
        ways.into_iter()
            .flatten()
            .map(|flat| flat.entry)
            .find(|entry| match &entry.member {
                Member::Type(ty) => self.fits(ty, id, depth),
                Member::Group(_) => false,
            })
    }

    /// Gives each pair of a map the entry it is one of. Fails where a
    /// pair is none, or an entry does not occur as often as it must.
    fn assign(
        &mut self,
        flats: &[Flat],
        pairs: &[(NodeId, NodeId, NodeId)],
        depth: usize,
    ) -> Option<Vec<usize>> {
        let mut counts = vec![0u64; flats.len()];
        let mut taken = Vec::with_capacity(pairs.len());
        for &(_, key, value) in pairs {
            let mut chosen = None;
            for (i, flat) in flats.iter().enumerate() {
                let (Some(wanted), Some(ty)) = (&flat.entry.key, flat.ty()) else {
                    continue;
                };
                if flat.max.is_some_and(|max| counts[i] >= max)
                    || !self.key_fits(wanted, key, depth)
                {
                    continue;
                }
                if self.fits(ty, value, depth) {
                    chosen = Some(i);
                    break;
                }
                if flat.entry.cut {
                    return None;
                }
            }
            let i = chosen?;
            counts[i] += 1;
            taken.push(i);
        }
        flats
            .iter()
            .zip(&counts)
            .all(|(flat, count)| *count >= flat.min)
            .then_some(taken)
    }

    /// The way of taking the choices of a group that a map fits, and
    /// the entry of each of its pairs.
    fn map(
        &mut self,
        group: &'static Group,
        id: NodeId,
        depth: usize,
    ) -> Option<(Vec<Flat>, Vec<usize>)> {
        let pairs = entries(self.doc, id);
        if pairs.len() != self.doc.node(id).children.len() {
            return None;
        }
        for flats in self.flatten(group, 0) {
            if let Some(taken) = self.assign(&flats, &pairs, depth) {
                return Some((flats, taken));
            }
        }
        None
    }

    /// The entry each element of an array is one of, where the array
    /// fits the group.
    fn array(
        &mut self,
        group: &'static Group,
        id: NodeId,
        depth: usize,
    ) -> Option<Vec<(NodeId, &'static Entry)>> {
        let doc = self.doc;
        let kids: &[NodeId] = &doc.node(id).children;
        let saved = std::mem::take(&mut self.trail);
        let fitted = self.greedy(group, kids, depth)
            || (kids.len() <= BACKTRACK && {
                self.trail.clear();
                let end = kids.len();
                self.group(group, kids, 0, depth, &mut |_, pos| pos == end)
            });
        let trail = std::mem::replace(&mut self.trail, saved);
        fitted.then_some(trail)
    }

    /// Matches an array against a group of plain entries by giving each
    /// entry as many elements as fit: enough for most arrays, and
    /// without recursion however long they are.
    fn greedy(&mut self, group: &'static Group, kids: &[NodeId], depth: usize) -> bool {
        let [entries] = group.0.as_slice() else {
            return false;
        };
        if entries.iter().any(|entry| self.as_group(entry).is_some()) {
            return false;
        }
        let mut pos = 0;
        for entry in entries {
            let Member::Type(ty) = &entry.member else {
                return false;
            };
            let mut count = 0;
            while pos < kids.len()
                && entry.max.is_none_or(|max| count < max)
                && self.fits(ty, kids[pos], depth)
            {
                self.trail.push((kids[pos], entry));
                pos += 1;
                count += 1;
            }
            if count < entry.min {
                return false;
            }
        }
        pos == kids.len()
    }

    fn group(
        &mut self,
        group: &'static Group,
        kids: &[NodeId],
        pos: usize,
        depth: usize,
        then: Then,
    ) -> bool {
        for choice in &group.0 {
            if self.entries(choice, 0, kids, pos, depth, then) {
                return true;
            }
        }
        false
    }

    fn entries(
        &mut self,
        entries: &'static [Entry],
        index: usize,
        kids: &[NodeId],
        pos: usize,
        depth: usize,
        then: Then,
    ) -> bool {
        match entries.get(index) {
            None => then(self, pos),
            Some(entry) => self.repeat(entry, 0, kids, pos, depth, &mut |m, reached| {
                m.entries(entries, index + 1, kids, reached, depth, then)
            }),
        }
    }

    /// One more occurrence of an entry where that leads somewhere, and
    /// otherwise on to what follows it.
    fn repeat(
        &mut self,
        entry: &'static Entry,
        count: u64,
        kids: &[NodeId],
        pos: usize,
        depth: usize,
        then: Then,
    ) -> bool {
        if self.spent() || depth > DEPTH {
            return false;
        }
        if entry.max.is_none_or(|max| count < max) {
            let more = self.once(entry, kids, pos, depth, &mut |m, reached| {
                // An occurrence that takes nothing would repeat for
                // ever.
                reached > pos && m.repeat(entry, count + 1, kids, reached, depth, then)
            });
            if more {
                return true;
            }
        }
        count >= entry.min && then(self, pos)
    }

    fn once(
        &mut self,
        entry: &'static Entry,
        kids: &[NodeId],
        pos: usize,
        depth: usize,
        then: Then,
    ) -> bool {
        if let Some(group) = self.as_group(entry) {
            return self.group(group, kids, pos, depth + 1, then);
        }
        let (Member::Type(ty), Some(&kid)) = (&entry.member, kids.get(pos)) else {
            return false;
        };
        if !self.fits(ty, kid, depth) {
            return false;
        }
        let mark = self.trail.len();
        self.trail.push((kid, entry));
        if then(self, pos + 1) {
            return true;
        }
        self.trail.truncate(mark);
        false
    }

    // What follows reads a tree that may not fit: it names what it can
    // and reports the rest.

    fn problem(&mut self, id: NodeId, message: String) {
        self.problems.push((id, message));
    }

    fn found(&self, id: NodeId) -> String {
        match cbor_header(self.doc, id).map(|h| h.major) {
            Some(0 | 1) => "an integer",
            Some(2) => "a byte string",
            Some(3) => "a text string",
            Some(4) => "an array",
            Some(5) => "a map",
            Some(6) => "a tag",
            Some(_) => "a simple value or float",
            None => "something that could not be decoded",
        }
        .to_string()
    }

    /// Gives a node the name of a rule or of a member: the first is its
    /// name, the next its description.
    fn name(&mut self, id: NodeId, name: &str) {
        match self.labels.get_mut(&id) {
            None => {
                self.labels.insert(id, Label::new(name));
            }
            Some(label) if label.description.is_none() && label.name != name => {
                label.description = Some(name.to_string());
            }
            Some(_) => {}
        }
    }

    /// Whether a node has the outer shape of a type: enough to read on
    /// into it and say what is wrong inside.
    fn shaped(&mut self, ty: &'static Type, id: NodeId, depth: usize) -> bool {
        let major = cbor_header(self.doc, id).map(|h| h.major);
        match ty {
            Type::Map(_) => major == Some(5),
            Type::Array(_) => major == Some(4),
            Type::Tag(number, _) => {
                major == Some(6)
                    && number.is_none_or(|n| cbor_header(self.doc, id).map(|h| h.arg) == Some(n))
            }
            Type::Ref(name, _) if depth < 32 => match self.rules.get(name).map(|rule| &rule.body) {
                Some(Body::Type(inner)) => self.shaped(inner, id, depth + 1),
                _ => false,
            },
            Type::Choice(alternatives) if depth < 32 => {
                alternatives.iter().any(|a| self.shaped(a, id, depth + 1))
            }
            _ => self.fits(ty, id, 0),
        }
    }

    fn read(&mut self, ty: &'static Type, id: NodeId, depth: usize) {
        if depth > DEPTH {
            return;
        }
        let Some(h) = cbor_header(self.doc, id) else {
            return;
        };
        let doc = self.doc;
        match ty {
            Type::Ref(name, _) => match self.rules.get(name) {
                Some(Rule {
                    body: Body::Type(inner),
                    prelude,
                    ..
                }) => {
                    // The types of the prelude are known by what they
                    // are, not by what they are made of.
                    if *prelude {
                        if !self.fits(ty, id, 0) {
                            let found = self.found(id);
                            self.problem(id, format!("{name} expected, found {found}"));
                        }
                        return;
                    }
                    if matches!(inner, Type::Lit(_))
                        && self.fits(inner, id, 0)
                        && let Some(label) = self.labels.get_mut(&id)
                    {
                        label.meaning = Some(plain(name).to_string());
                        return;
                    }
                    self.name(id, plain(name));
                    self.read(inner, id, depth + 1);
                }
                Some(_) => self.problem(id, format!("{} is a group, not a type", plain(name))),
                None => self.problem(id, format!("{} is not defined", plain(name))),
            },
            Type::Choice(alternatives) => {
                let chosen = alternatives
                    .iter()
                    .find(|a| self.fits(a, id, 0))
                    .or_else(|| alternatives.iter().find(|a| self.shaped(a, id, 0)));
                match chosen {
                    Some(alternative) => self.read(alternative, id, depth),
                    None => {
                        let found = self.found(id);
                        self.problem(id, format!("{} expected, found {found}", describe(ty)));
                    }
                }
            }
            Type::Map(group) if h.major == 5 => self.read_map(group, id, depth),
            Type::Array(group) if h.major == 4 => self.read_array(group, id, depth),
            Type::Tag(number, inner) if h.major == 6 && number.is_none_or(|n| n == h.arg) => {
                if let [child] = doc.node(id).children.as_slice() {
                    self.read(inner, *child, depth);
                }
            }
            Type::Unwrap(inner) => match self.untagged(inner) {
                Some(inner) => self.read(inner, id, depth + 1),
                None => self.read(inner, id, depth + 1),
            },
            Type::Control(base, op, argument) => {
                self.read(base, id, depth);
                if !self.fits(base, id, 0) {
                    return;
                }
                if !self.control(op, argument, id, 0) {
                    self.problem(id, format!("does not meet .{op} {}", describe(argument)));
                } else if matches!(op.as_str(), "cbor" | "cborseq") && h.major == 2 {
                    let kind = match &**argument {
                        Type::Ref(name, _) => Some(intern(name)),
                        _ => None,
                    };
                    self.hints.push((id, kind));
                }
            }
            Type::Enum(group) => match self.enumerated(group, id, 0) {
                Some(Entry {
                    key: Some(Key::Bare(name)),
                    ..
                }) => {
                    self.labels
                        .entry(id)
                        .or_insert_with(|| Label::new(name.as_str()))
                        .meaning = Some(name.clone());
                }
                Some(_) => {}
                None => {
                    let found = self.found(id);
                    self.problem(id, format!("{} expected, found {found}", describe(ty)));
                }
            },
            _ => {
                if !self.fits(ty, id, 0) {
                    let found = self.found(id);
                    self.problem(id, format!("{} expected, found {found}", describe(ty)));
                }
            }
        }
    }

    fn read_map(&mut self, group: &'static Group, id: NodeId, depth: usize) {
        let pairs = entries(self.doc, id);
        // The way of taking the choices that the map fits; failing
        // that, the first.
        let fitted = self.map(group, id, 0);
        let exact = fitted.is_some();
        let (flats, taken) = match fitted {
            Some((flats, taken)) => (flats, taken.into_iter().map(Some).collect()),
            None => {
                let Some(flats) = self.flatten(group, 0).into_iter().next() else {
                    return;
                };
                let mut counts = vec![0u64; flats.len()];
                let mut taken = Vec::new();
                for &(_, key, value) in &pairs {
                    let mut by_key = None;
                    let mut whole = None;
                    for (i, flat) in flats.iter().enumerate() {
                        let (Some(wanted), Some(ty)) = (&flat.entry.key, flat.ty()) else {
                            continue;
                        };
                        if !self.key_fits(wanted, key, 0) {
                            continue;
                        }
                        let room = flat.max.is_none_or(|max| counts[i] < max);
                        by_key = by_key.or(Some(i));
                        if room && self.fits(ty, value, 0) {
                            whole = Some(i);
                            break;
                        }
                        // A key that commits to its entry looks no
                        // further.
                        if flat.entry.cut {
                            break;
                        }
                    }
                    let chosen = whole.or(by_key);
                    if let Some(i) = chosen {
                        counts[i] += 1;
                    }
                    taken.push(chosen);
                }
                (flats, taken)
            }
        };
        let mut counts = vec![0u64; flats.len()];
        for (&(pair, _, value), chosen) in pairs.iter().zip(&taken) {
            let Some(i) = *chosen else {
                self.problem(pair, "not expected here".to_string());
                continue;
            };
            let flat = flats[i];
            counts[i] += 1;
            if flat.max.is_some_and(|max| counts[i] > max) {
                self.problem(pair, format!("{} occurs too often", flat.name()));
            }
            // A key given by the name of a rule names the pair.
            if let Some(Key::Type(Type::Ref(name, _))) = &flat.entry.key
                && self.rules.get(name).is_some_and(|rule| !rule.prelude)
                && self
                    .literal(match &flat.entry.key {
                        Some(Key::Type(ty)) => ty,
                        _ => continue,
                    })
                    .is_some()
            {
                self.name(pair, plain(name));
            }
            if let Some(ty) = flat.ty() {
                self.read(ty, value, depth);
            }
        }
        if !exact {
            for (flat, count) in flats.iter().zip(&counts) {
                if *count < flat.min {
                    self.problem(id, format!("{} is missing", flat.name()));
                }
            }
        }
    }

    fn read_array(&mut self, group: &'static Group, id: NodeId, depth: usize) {
        let doc = self.doc;
        let kids: &[NodeId] = &doc.node(id).children;
        let element = |m: &mut Self, kid: NodeId, entry: &'static Entry| {
            if let Some(Key::Bare(name)) = &entry.key {
                m.name(kid, name);
            }
            if let Member::Type(ty) = &entry.member {
                m.read(ty, kid, depth);
            }
        };
        if let Some(taken) = self.array(group, id, 0) {
            for (kid, entry) in taken {
                element(self, kid, entry);
            }
            return;
        }
        // The array does not fit: its elements are given to the
        // entries of the first way through the group, in order.
        let Some(flats) = self.flatten(group, 0).into_iter().next() else {
            return;
        };
        let mut pos = 0;
        for (i, flat) in flats.iter().enumerate() {
            let Some(ty) = flat.ty() else {
                continue;
            };
            let mut count = 0;
            while pos < kids.len()
                && flat.max.is_none_or(|max| count < max)
                && self.fits(ty, kids[pos], 0)
            {
                element(self, kids[pos], flat.entry);
                pos += 1;
                count += 1;
            }
            if count >= flat.min {
                continue;
            }
            // An element of the right shape, or the last there is
            // room for, is read as the entry for what is wrong in it.
            let later = flats[i + 1..].iter().filter(|f| f.min > 0).count();
            if pos < kids.len() && (self.shaped(ty, kids[pos], 0) || kids.len() - pos > later) {
                element(self, kids[pos], flat.entry);
                pos += 1;
            } else {
                self.problem(id, format!("{} is missing", flat.name()));
            }
        }
        for &extra in &kids[pos.min(kids.len())..] {
            self.problem(extra, "not expected here".to_string());
        }
    }
}

/// The rules of one CDDL file as an interpreter.
pub struct UserCddl {
    rules: &'static Rules,
    /// From the id of a kind to the rule it is.
    kinds: Vec<(Kind, &'static str)>,
}

impl UserCddl {
    pub fn new(file: &str, text: &str) -> Result<Self, String> {
        let rules: &'static Rules = Box::leak(Box::new(Rules::parse(text)?));
        let kinds = rules
            .order
            .iter()
            .map(|rule| {
                let kind = Kind {
                    id: intern(&format!("{file}#{rule}")),
                    name: intern(&format!("{rule} ({file})")),
                };
                (kind, intern(rule))
            })
            .collect();
        Ok(UserCddl { rules, kinds })
    }

    fn rule(&self, kind: &str) -> Option<&'static Type> {
        // A host names a rule by its own name: `.cbor name`.
        let (_, rule) = self
            .kinds
            .iter()
            .find(|(k, rule)| k.id == kind || *rule == kind)?;
        match &self.rules.get(rule)?.body {
            Body::Type(ty) => Some(ty),
            Body::Group(_) => None,
        }
    }
}

/// Compiles a file and adds its interpreter to `schemas`.
pub fn user(file: &str, text: &str, schemas: &mut Schemas) -> Result<(), String> {
    let interpreter = UserCddl::new(file, text).map_err(|e| format!("{file}: {e}"))?;
    schemas.summary.push(format!(
        "CDDL {file}: {} types, the first is {}",
        interpreter.kinds.len(),
        interpreter.kinds.first().map_or("?", |(_, rule)| rule)
    ));
    // What a rule refers to and nothing defines never matches.
    let mut missing: Vec<&str> = Vec::new();
    for rule in interpreter.rules.map.values() {
        let mut body = rule.body.clone();
        let mut check = |ty: &mut Type| {
            if let Type::Ref(name, _) = ty
                && !name.starts_with('$')
                && !rule.params.contains(name)
                && interpreter.rules.get(name).is_none()
            {
                missing.push(intern(plain(name)));
            }
        };
        visit(&mut body, &mut check);
    }
    missing.sort_unstable();
    missing.dedup();
    for name in missing {
        schemas
            .warnings
            .push(format!("{file}: {name} is not defined: it matches nothing"));
    }
    schemas.interpreters.push(Box::new(interpreter));
    Ok(())
}

/// Calls `f` on every type of a rule.
fn visit(body: &mut Body, f: &mut dyn FnMut(&mut Type)) {
    fn ty(t: &mut Type, f: &mut dyn FnMut(&mut Type)) {
        f(t);
        match t {
            Type::Choice(alternatives) => alternatives.iter_mut().for_each(|t| ty(t, f)),
            Type::Ref(_, arguments) => arguments.iter_mut().for_each(|t| ty(t, f)),
            Type::Map(g) | Type::Array(g) | Type::Enum(g) => group(g, f),
            Type::Unwrap(inner) | Type::Tag(_, inner) => ty(inner, f),
            Type::Range(a, b, _) | Type::Control(a, _, b) => {
                ty(a, f);
                ty(b, f);
            }
            Type::Lit(_) | Type::Major(..) | Type::Any => {}
        }
    }
    fn group(g: &mut Group, f: &mut dyn FnMut(&mut Type)) {
        for entry in g.0.iter_mut().flatten() {
            if let Some(Key::Type(key)) = &mut entry.key {
                ty(key, f);
            }
            match &mut entry.member {
                Member::Type(t) => ty(t, f),
                Member::Group(inner) => group(inner, f),
            }
        }
    }
    match body {
        Body::Type(t) => ty(t, f),
        Body::Group(g) => group(g, f),
    }
}

impl Interpreter for UserCddl {
    fn applies_to(&self) -> FormatId {
        cbor::ID
    }

    fn kinds(&self) -> Vec<Kind> {
        self.kinds.iter().map(|(kind, _)| *kind).collect()
    }

    fn kind(&self, id: &str) -> Option<Kind> {
        self.kinds
            .iter()
            .find(|(kind, rule)| kind.id == id || *rule == id)
            .map(|(kind, _)| *kind)
    }

    /// The first rule of a file is what the file describes.
    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        let (kind, _) = self.kinds.first()?;
        let ty = self.rule(kind.id)?;
        if doc.node(root).header == Header::None {
            return None;
        }
        Matcher::new(self.rules, doc)
            .fits(ty, root, 0)
            .then_some((kind.id, Confidence::Medium))
    }

    fn rule_set(&self, _kind: &str) -> RuleSet {
        RULES
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &[RULES]
    }

    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes) {
        let Some(ty) = self.rule(kind) else {
            return;
        };
        let Some((_, rule)) = self
            .kinds
            .iter()
            .find(|(k, rule)| k.id == kind || *rule == kind)
        else {
            return;
        };
        let mut matcher = Matcher::new(self.rules, doc);
        matcher.name(root, rule);
        matcher.read(ty, root, 0);
        for (id, message) in std::mem::take(&mut matcher.problems) {
            notes.warn(doc, id, "cddl.schema", message);
        }
        notes
            .hints
            .extend(matcher.hints.iter().map(|&(node, kind)| Hint {
                node,
                format: cbor::ID,
                kind,
            }));
        notes.labels.extend(matcher.labels);
    }
}
