//! ASN.1 modules in the basic notation (X.680, and the 1988 notation the
//! RFCs still use), compiled to the schema tables of
//! [`schema`](crate::interpret::schema).
//!
//! What is read: type assignments; SEQUENCE, SET and CHOICE with
//! OPTIONAL, DEFAULT, COMPONENTS OF, extension markers and version
//! brackets; SEQUENCE OF and SET OF; tags of every class, with the
//! tagging default of the module (EXPLICIT, IMPLICIT, AUTOMATIC); named
//! numbers and named bits; value ranges, SIZE and CONTAINING
//! constraints; ANY and ANY DEFINED BY; imports between the modules
//! loaded together; and the values of integers and object identifiers.
//!
//! What is not: information object classes and parameterised types. A
//! definition that uses them is skipped with a warning and the rest of
//! the module is still read; a field that refers to a class
//! (`ALGORITHM.&Type`) is read as ANY.
//!
//! A module may be given as it stands in an RFC: text around the
//! modules is passed over, and so are the page breaks of the RFC.

use std::collections::{HashMap, HashSet};

use super::intern;
use crate::core::TagClass;
use crate::interpret::schema::{Field, Limits, Schema, Tag, Ty};

/// What compiling a set of modules gave.
pub struct Compiled {
    pub schema: Schema,
    /// The modules read, each with its types as the schema names them
    /// (`Module.Type`), in the order of the file.
    pub modules: Vec<(String, Vec<&'static str>)>,
    /// The object identifiers the modules give a name: dotted form, name.
    pub oids: Vec<(String, String)>,
    /// What was skipped or could not be resolved.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// A type or module reference, or a keyword.
    Upper(String),
    /// An identifier or value reference.
    Lower(String),
    Number(String),
    /// A character, binary or hexadecimal string.
    Str,
    Sym(&'static str),
    Other,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    line: usize,
    /// Whether nothing but white space comes before it on its line.
    first: bool,
}

const SYMBOLS: [&str; 20] = [
    "::=", "...", "..", "{", "}", "(", ")", "[", "]", ",", ";", ":", ".", "|", "^", "@", "!", "<",
    ">", "-",
];

/// The header and footer lines an RFC puts around a page break.
fn page_furniture(line: &str) -> bool {
    let line = line.trim_end();
    if line.contains('\x0c') {
        return true;
    }
    let footer = line.ends_with(']')
        && line
            .rsplit_once("[Page ")
            .is_some_and(|(_, n)| n.trim_end_matches(']').chars().all(|c| c.is_ascii_digit()));
    let header = line.starts_with("RFC ")
        && line.len() > 12
        && line[line.len() - 4..].chars().all(|c| c.is_ascii_digit())
        && line[4..].starts_with(|c: char| c.is_ascii_digit());
    footer || header
}

fn lex(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut comment_depth = 0usize;
    for (number, line) in text.lines().enumerate() {
        if page_furniture(line) {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        let mut first = true;
        let mut push = |tok: Tok, first: &mut bool| {
            tokens.push(Token {
                tok,
                line: number + 1,
                first: *first,
            });
            *first = false;
        };
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if comment_depth > 0 {
                if c == '*' && next == Some('/') {
                    comment_depth -= 1;
                    i += 2;
                } else if c == '/' && next == Some('*') {
                    comment_depth += 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if c.is_whitespace() {
                i += 1;
            } else if c == '-' && next == Some('-') {
                // To the end of the line, or to the next pair of hyphens.
                i += 2;
                while i < chars.len() && !(chars[i] == '-' && chars.get(i + 1) == Some(&'-')) {
                    i += 1;
                }
                i = (i + 2).min(chars.len());
            } else if c == '/' && next == Some('*') {
                comment_depth += 1;
                i += 2;
            } else if c.is_ascii_alphabetic() {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric()
                        || (chars[i] == '-'
                            && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric())))
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let tok = if c.is_ascii_uppercase() {
                    Tok::Upper(word)
                } else {
                    Tok::Lower(word)
                };
                push(tok, &mut first);
            } else if c.is_ascii_digit() {
                let start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                push(Tok::Number(chars[start..i].iter().collect()), &mut first);
            } else if c == '"' || c == '\'' {
                i += 1;
                while i < chars.len() && chars[i] != c {
                    i += 1;
                }
                i = (i + 1).min(chars.len());
                // The letter that says what a quoted string is.
                if c == '\'' && matches!(chars.get(i), Some('B' | 'H')) {
                    i += 1;
                }
                push(Tok::Str, &mut first);
            } else {
                let rest: String = chars[i..chars.len().min(i + 3)].iter().collect();
                match SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
                    Some(symbol) => {
                        i += symbol.len();
                        push(Tok::Sym(symbol), &mut first);
                    }
                    None => {
                        i += 1;
                        push(Tok::Other, &mut first);
                    }
                }
            }
        }
    }
    tokens
}

#[derive(Debug, Clone)]
enum Num {
    Lit(i128),
    Ref(String),
}

#[derive(Debug, Clone)]
enum Constraint {
    /// Ranges of values or of sizes; a bound that is absent is MIN or
    /// MAX.
    Ranges {
        size: bool,
        ranges: Vec<(Option<Num>, Option<Num>)>,
    },
    Containing(Box<Expr>),
}

#[derive(Debug, Clone)]
enum Expr {
    /// A universal type by its tag number.
    Prim(u64),
    Any,
    Named(Box<Expr>, Vec<(String, Num)>),
    Bits(Vec<(String, Num)>),
    Seq(Vec<Comp>),
    Set(Vec<Comp>),
    Choice(Vec<Comp>),
    SeqOf(Box<Expr>),
    SetOf(Box<Expr>),
    /// A type by name, with its module where the reference says it.
    Ref(Option<String>, String),
    Tagged {
        class: TagClass,
        number: Num,
        explicit: Option<bool>,
        inner: Box<Expr>,
    },
    Limited(Box<Expr>, Constraint),
}

#[derive(Debug, Clone)]
enum Comp {
    Field {
        name: String,
        ty: Expr,
        optional: bool,
    },
    ComponentsOf(Expr),
}

#[derive(Debug, Clone)]
enum OidPart {
    Number(u64),
    Name(String),
}

#[derive(Debug, Clone)]
enum Val {
    Int(i128),
    Alias(String),
    Oid(Vec<OidPart>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tagging {
    Explicit,
    Implicit,
    Automatic,
}

struct Module {
    name: String,
    file: String,
    tagging: Tagging,
    /// From an imported symbol to the module it is from.
    imports: HashMap<String, String>,
    types: Vec<(String, Expr)>,
    values: HashMap<String, Val>,
}

type Parsed<T> = Result<T, String>;

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    /// Notes on what was read as something simpler than it is.
    notes: Vec<String>,
    /// How many types deep the parser is.
    depth: usize,
}

fn universal(word: &str) -> Option<u64> {
    Some(match word {
        "BOOLEAN" => 1,
        "NULL" => 5,
        "ObjectDescriptor" => 7,
        "EXTERNAL" => 8,
        "REAL" => 9,
        "UTF8String" => 12,
        "RELATIVE-OID" => 13,
        "TIME" => 14,
        "NumericString" => 18,
        "PrintableString" => 19,
        "TeletexString" | "T61String" => 20,
        "VideotexString" => 21,
        "IA5String" => 22,
        "UTCTime" => 23,
        "GeneralizedTime" => 24,
        "GraphicString" => 25,
        "VisibleString" | "ISO646String" => 26,
        "GeneralString" => 27,
        "UniversalString" => 28,
        "BMPString" => 30,
        _ => return None,
    })
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Parser {
            tokens,
            pos: 0,
            notes: Vec::new(),
            depth: 0,
        }
    }

    fn peek(&self) -> Option<&'a Tok> {
        self.tokens.get(self.pos).map(|t| &t.tok)
    }

    fn peek_at(&self, ahead: usize) -> Option<&'a Tok> {
        self.tokens.get(self.pos + ahead).map(|t| &t.tok)
    }

    fn line(&self) -> usize {
        let at = self.pos.min(self.tokens.len().saturating_sub(1));
        self.tokens.get(at).map_or(0, |t| t.line)
    }

    fn is_sym(&self, symbol: &str) -> bool {
        matches!(self.peek(), Some(Tok::Sym(s)) if *s == symbol)
    }

    fn sym_at(&self, ahead: usize, symbol: &str) -> bool {
        matches!(self.peek_at(ahead), Some(Tok::Sym(s)) if *s == symbol)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Tok::Upper(w)) if w == word)
    }

    fn eat_sym(&mut self, symbol: &str) -> bool {
        let found = self.is_sym(symbol);
        if found {
            self.pos += 1;
        }
        found
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let found = self.is_word(word);
        if found {
            self.pos += 1;
        }
        found
    }

    fn found(&self) -> String {
        match self.peek() {
            Some(Tok::Upper(w) | Tok::Lower(w) | Tok::Number(w)) => format!("\"{w}\""),
            Some(Tok::Sym(s)) => format!("\"{s}\""),
            Some(Tok::Str) => "a string".to_string(),
            Some(Tok::Other) => "an unknown character".to_string(),
            None => "the end of the text".to_string(),
        }
    }

    fn expect_sym(&mut self, symbol: &str) -> Parsed<()> {
        if self.eat_sym(symbol) {
            Ok(())
        } else {
            Err(format!("\"{symbol}\" expected, found {}", self.found()))
        }
    }

    fn expect_word(&mut self, word: &str) -> Parsed<()> {
        if self.eat_word(word) {
            Ok(())
        } else {
            Err(format!("{word} expected, found {}", self.found()))
        }
    }

    /// Passes over a group in brackets of any kind, from its opening
    /// bracket, and gives the tokens inside.
    fn group(&mut self) -> Parsed<&'a [Token]> {
        if !matches!(self.peek(), Some(Tok::Sym("{" | "(" | "["))) {
            return Err(format!("a bracket expected, found {}", self.found()));
        }
        let start = self.pos + 1;
        let mut depth = 0usize;
        while let Some(tok) = self.peek() {
            match tok {
                Tok::Sym("{" | "(" | "[") => depth += 1,
                Tok::Sym("}" | ")" | "]") => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        self.pos += 1;
                        return Ok(&self.tokens[start..self.pos - 1]);
                    }
                }
                _ => {}
            }
            self.pos += 1;
        }
        Err("a bracket is never closed".to_string())
    }

    /// Passes over a value that is not read: up to the comma or bracket
    /// that ends the component it is in.
    fn skip_value(&mut self) {
        let mut depth = 0usize;
        while let Some(tok) = self.peek() {
            match tok {
                Tok::Sym("{" | "(" | "[") => depth += 1,
                Tok::Sym("}" | ")" | "]") if depth == 0 => return,
                Tok::Sym("}" | ")" | "]") => depth -= 1,
                Tok::Sym(",") if depth == 0 => return,
                _ => {}
            }
            self.pos += 1;
        }
    }

    fn number(&mut self) -> Parsed<Num> {
        let negative = self.eat_sym("-");
        match self.peek() {
            Some(Tok::Number(digits)) => {
                self.pos += 1;
                let n: i128 = digits
                    .parse()
                    .map_err(|_| format!("{digits} is too large"))?;
                Ok(Num::Lit(if negative { -n } else { n }))
            }
            Some(Tok::Lower(name)) if !negative => {
                self.pos += 1;
                Ok(Num::Ref(name.clone()))
            }
            _ => Err(format!("a number expected, found {}", self.found())),
        }
    }

    /// `{ name(number), ... }` after INTEGER, BIT STRING or ENUMERATED.
    /// An item of an enumeration without a number takes the next one.
    fn named_numbers(&mut self) -> Parsed<Vec<(String, Num)>> {
        self.expect_sym("{")?;
        let mut items = Vec::new();
        let mut next = 0i128;
        loop {
            if self.eat_sym("}") {
                return Ok(items);
            }
            if self.eat_sym("...") {
                if self.eat_sym("!") {
                    self.skip_value();
                }
            } else {
                let Some(Tok::Lower(name)) = self.peek() else {
                    return Err(format!("a name expected, found {}", self.found()));
                };
                self.pos += 1;
                let number = if self.eat_sym("(") {
                    let number = self.number()?;
                    self.expect_sym(")")?;
                    number
                } else {
                    Num::Lit(next)
                };
                if let Num::Lit(n) = number {
                    next = n + 1;
                }
                items.push((name.clone(), number));
            }
            if !self.eat_sym(",") && !self.is_sym("}") {
                return Err(format!("\",\" or \"}}\" expected, found {}", self.found()));
            }
        }
    }

    /// The ranges of a constraint: `0..255`, `1 | 3 | 5..MAX`.
    fn ranges(&mut self) -> Parsed<Vec<(Option<Num>, Option<Num>)>> {
        let mut ranges = Vec::new();
        loop {
            let low = self.bound()?;
            let range = if self.sym_at(0, "..") || (self.sym_at(0, "<") && self.sym_at(1, "..")) {
                self.eat_sym("<");
                self.pos += 1;
                self.eat_sym("<");
                (low, self.bound()?)
            } else {
                (low.clone(), low)
            };
            ranges.push(range);
            if !(self.eat_sym("|") || self.eat_word("UNION")) {
                return Ok(ranges);
            }
        }
    }

    fn bound(&mut self) -> Parsed<Option<Num>> {
        if self.eat_word("MIN") || self.eat_word("MAX") {
            return Ok(None);
        }
        self.number().map(Some)
    }

    /// What the tokens inside the brackets of a constraint say, where
    /// that is something the matcher can check.
    fn constraint(inside: &'a [Token]) -> Option<Constraint> {
        let mut p = Parser::new(inside);
        let constraint = if p.eat_word("SIZE") {
            let mut inner = Parser::new(p.group().ok()?);
            let ranges = inner.ranges().ok()?;
            if inner.pos != inner.tokens.len() {
                return None;
            }
            Constraint::Ranges { size: true, ranges }
        } else if p.eat_word("CONTAINING") {
            let ty = p.ty().ok()?;
            // How the content is encoded is not said in a way that can
            // be used.
            return Some(Constraint::Containing(Box::new(ty)));
        } else {
            Constraint::Ranges {
                size: false,
                ranges: p.ranges().ok()?,
            }
        };
        // An extensible constraint allows what it does not list.
        (p.pos == p.tokens.len()).then_some(constraint)
    }

    /// The constraints after a type.
    fn constrained(&mut self, mut ty: Expr) -> Parsed<Expr> {
        while self.is_sym("(") {
            if let Some(constraint) = Self::constraint(self.group()?) {
                ty = Expr::Limited(Box::new(ty), constraint);
            }
        }
        Ok(ty)
    }

    fn ty(&mut self) -> Parsed<Expr> {
        if self.depth > 100 {
            return Err("types are nested too deep".to_string());
        }
        self.depth += 1;
        let ty = self.plain_type();
        self.depth -= 1;
        self.constrained(ty?)
    }

    fn plain_type(&mut self) -> Parsed<Expr> {
        if self.eat_sym("[") {
            let class = if self.eat_word("UNIVERSAL") {
                TagClass::Universal
            } else if self.eat_word("APPLICATION") {
                TagClass::Application
            } else if self.eat_word("PRIVATE") {
                TagClass::Private
            } else {
                TagClass::ContextSpecific
            };
            let number = self.number()?;
            self.expect_sym("]")?;
            let explicit = if self.eat_word("EXPLICIT") {
                Some(true)
            } else if self.eat_word("IMPLICIT") {
                Some(false)
            } else {
                None
            };
            return Ok(Expr::Tagged {
                class,
                number,
                explicit,
                inner: Box::new(self.ty()?),
            });
        }
        let word = match self.peek() {
            Some(Tok::Upper(word)) => word.as_str(),
            Some(Tok::Lower(_)) if self.sym_at(1, "<") => {
                return Err("selection types are not supported".to_string());
            }
            _ => return Err(format!("a type expected, found {}", self.found())),
        };
        self.pos += 1;
        if let Some(number) = universal(word) {
            return Ok(Expr::Prim(number));
        }
        Ok(match word {
            "INTEGER" => {
                if self.is_sym("{") {
                    Expr::Named(Box::new(Expr::Prim(2)), self.named_numbers()?)
                } else {
                    Expr::Prim(2)
                }
            }
            "ENUMERATED" => Expr::Named(Box::new(Expr::Prim(10)), self.named_numbers()?),
            "BIT" => {
                self.expect_word("STRING")?;
                if self.is_sym("{") {
                    Expr::Bits(self.named_numbers()?)
                } else {
                    Expr::Prim(3)
                }
            }
            "OCTET" => {
                self.expect_word("STRING")?;
                Expr::Prim(4)
            }
            "OBJECT" => {
                self.expect_word("IDENTIFIER")?;
                Expr::Prim(6)
            }
            "EMBEDDED" => {
                self.expect_word("PDV")?;
                Expr::Prim(11)
            }
            "CHARACTER" => {
                self.expect_word("STRING")?;
                Expr::Prim(29)
            }
            "ANY" => {
                if self.eat_word("DEFINED") {
                    self.expect_word("BY")?;
                    self.pos += 1;
                }
                Expr::Any
            }
            "INSTANCE" => {
                self.expect_word("OF")?;
                self.pos += 1;
                Expr::Prim(8)
            }
            "CHOICE" => Expr::Choice(self.components()?),
            "SEQUENCE" | "SET" => {
                let sequence = word == "SEQUENCE";
                if self.is_sym("{") {
                    let components = self.components()?;
                    if sequence {
                        Expr::Seq(components)
                    } else {
                        Expr::Set(components)
                    }
                } else {
                    // The constraint between the keyword and OF is on
                    // the number of elements.
                    let constraint = if self.eat_word("SIZE") {
                        let mut inner = Parser::new(self.group()?);
                        inner
                            .ranges()
                            .ok()
                            .filter(|_| inner.pos == inner.tokens.len())
                            .map(|ranges| Constraint::Ranges { size: true, ranges })
                    } else if self.is_sym("(") {
                        Self::constraint(self.group()?)
                    } else {
                        None
                    };
                    self.expect_word("OF")?;
                    // The elements may have a name.
                    if matches!(self.peek(), Some(Tok::Lower(_))) && !self.sym_at(1, "<") {
                        self.pos += 1;
                    }
                    let element = Box::new(self.ty()?);
                    let list = if sequence {
                        Expr::SeqOf(element)
                    } else {
                        Expr::SetOf(element)
                    };
                    match constraint {
                        Some(constraint) => Expr::Limited(Box::new(list), constraint),
                        None => list,
                    }
                }
            }
            _ if self.is_sym(".") => {
                self.pos += 1;
                match self.peek() {
                    Some(Tok::Upper(name)) => {
                        self.pos += 1;
                        Expr::Ref(Some(word.to_string()), name.clone())
                    }
                    // A field of an information object class: its
                    // type depends on an object that is not read.
                    Some(Tok::Other) => {
                        while matches!(self.peek(), Some(Tok::Other | Tok::Sym("."))) {
                            self.pos += 1;
                            if matches!(self.peek(), Some(Tok::Upper(_) | Tok::Lower(_))) {
                                self.pos += 1;
                            }
                        }
                        Expr::Any
                    }
                    _ => return Err(format!("a name expected, found {}", self.found())),
                }
            }
            _ if self.is_sym("{") => {
                self.group()?;
                self.notes.push(format!(
                    "{word} is used with parameters, which are not supported: read as ANY"
                ));
                Expr::Any
            }
            _ => Expr::Ref(None, word.to_string()),
        })
    }

    /// The components of a SEQUENCE or SET, or the alternatives of a
    /// CHOICE, from the opening bracket.
    fn components(&mut self) -> Parsed<Vec<Comp>> {
        self.expect_sym("{")?;
        let mut components = Vec::new();
        // What comes after an extension marker may be absent from an
        // encoding made to an earlier version.
        let mut extension = false;
        loop {
            if self.eat_sym("}") {
                return Ok(components);
            }
            if self.eat_sym("...") {
                extension = !extension;
                if self.eat_sym("!") {
                    self.skip_value();
                }
            } else if self.sym_at(0, "[") && self.sym_at(1, "[") {
                self.pos += 2;
                if matches!(self.peek(), Some(Tok::Number(_))) && self.sym_at(1, ":") {
                    self.pos += 2;
                }
                continue;
            } else if self.sym_at(0, "]") && self.sym_at(1, "]") {
                self.pos += 2;
            } else if self.eat_word("COMPONENTS") {
                self.expect_word("OF")?;
                components.push(Comp::ComponentsOf(self.ty()?));
            } else {
                let name = match self.peek() {
                    Some(Tok::Lower(name)) if !self.sym_at(1, "<") => {
                        self.pos += 1;
                        name.clone()
                    }
                    _ => String::new(),
                };
                let ty = self.ty()?;
                let mut optional = extension;
                if self.eat_word("OPTIONAL") {
                    optional = true;
                } else if self.eat_word("DEFAULT") {
                    optional = true;
                    self.skip_value();
                }
                components.push(Comp::Field { name, ty, optional });
            }
            let closing = self.is_sym("}") || (self.sym_at(0, "]") && self.sym_at(1, "]"));
            if !self.eat_sym(",") && !closing {
                return Err(format!("\",\" or \"}}\" expected, found {}", self.found()));
            }
        }
    }

    /// The value of a value assignment, where it is one that is used: an
    /// integer or an object identifier.
    fn value(&mut self) -> Parsed<Option<Val>> {
        if self.is_sym("{") {
            let inside = self.group()?;
            let mut p = Parser::new(inside);
            let mut parts = Vec::new();
            while let Some(tok) = p.peek() {
                p.pos += 1;
                match tok {
                    Tok::Number(digits) => match digits.parse() {
                        Ok(n) => parts.push(OidPart::Number(n)),
                        Err(_) => return Ok(None),
                    },
                    Tok::Lower(name) => {
                        if p.eat_sym("(") {
                            match p.number() {
                                Ok(Num::Lit(n)) if n >= 0 => parts.push(OidPart::Number(n as u64)),
                                Ok(Num::Ref(reference)) => parts.push(OidPart::Name(reference)),
                                _ => return Ok(None),
                            }
                            if !p.eat_sym(")") {
                                return Ok(None);
                            }
                        } else {
                            parts.push(OidPart::Name(name.clone()));
                        }
                    }
                    // `Module.value`: the value is what counts.
                    Tok::Upper(_) if p.is_sym(".") => p.pos += 1,
                    _ => return Ok(None),
                }
            }
            return Ok((!parts.is_empty()).then_some(Val::Oid(parts)));
        }
        let value = match self.peek() {
            Some(Tok::Number(_) | Tok::Sym("-")) => match self.number()? {
                Num::Lit(n) => Some(Val::Int(n)),
                Num::Ref(_) => None,
            },
            Some(Tok::Lower(name)) => {
                self.pos += 1;
                // The alternative of a CHOICE and its value.
                if self.eat_sym(":") {
                    self.value()?;
                    None
                } else {
                    Some(Val::Alias(name.clone()))
                }
            }
            Some(_) => {
                self.pos += 1;
                None
            }
            None => return Err("a value expected".to_string()),
        };
        Ok(value)
    }
}

/// Reads the modules of a text. Text that is not a module is passed
/// over.
fn modules(file: &str, text: &str, warnings: &mut Vec<String>) -> Vec<Module> {
    let tokens = lex(text);
    let mut found = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        if !matches!(&tokens[at].tok, Tok::Upper(w) if w == "DEFINITIONS") {
            at += 1;
            continue;
        }
        // The name is before the keyword, with the object identifier of
        // the module between them where there is one.
        let mut name_at = at.wrapping_sub(1);
        if matches!(tokens.get(name_at).map(|t| &t.tok), Some(Tok::Sym("}"))) {
            while name_at < tokens.len() && !matches!(tokens[name_at].tok, Tok::Sym("{")) {
                name_at = name_at.wrapping_sub(1);
            }
            name_at = name_at.wrapping_sub(1);
        }
        let Some(Tok::Upper(name)) = tokens.get(name_at).map(|t| &t.tok) else {
            at += 1;
            continue;
        };
        let mut p = Parser::new(&tokens);
        p.pos = at + 1;
        let mut tagging = Tagging::Explicit;
        let mut header = 0;
        while !p.is_sym("::=") && header < 8 {
            if p.is_word("IMPLICIT") {
                tagging = Tagging::Implicit;
            } else if p.is_word("AUTOMATIC") {
                tagging = Tagging::Automatic;
            }
            p.pos += 1;
            header += 1;
        }
        if !(p.eat_sym("::=") && p.eat_word("BEGIN")) {
            at += 1;
            continue;
        }
        let mut module = Module {
            name: name.clone(),
            file: file.to_string(),
            tagging,
            imports: HashMap::new(),
            types: Vec::new(),
            values: HashMap::new(),
        };
        body(&mut p, &mut module, warnings);
        at = p.pos.max(at + 1);
        found.push(module);
    }
    found
}

/// Moves to where the next assignment seems to start: a line that
/// begins a definition, or the end of the module.
fn resync(p: &mut Parser) {
    p.pos += 1;
    while let Some(token) = p.tokens.get(p.pos) {
        let assigns = p.tokens[p.pos..]
            .iter()
            .take_while(|t| t.line == token.line)
            .any(|t| t.tok == Tok::Sym("::="));
        let word = matches!(token.tok, Tok::Upper(_) | Tok::Lower(_));
        if token.first && word && (assigns || matches!(&token.tok, Tok::Upper(w) if w == "END")) {
            return;
        }
        p.pos += 1;
    }
}

/// The assignments of a module, after BEGIN, up to and including END.
fn body(p: &mut Parser, module: &mut Module, warnings: &mut Vec<String>) {
    if p.eat_word("EXPORTS") {
        while p.peek().is_some() && !p.eat_sym(";") {
            p.pos += 1;
        }
    }
    if p.eat_word("IMPORTS") {
        let mut symbols = Vec::new();
        while p.peek().is_some() && !p.eat_sym(";") {
            match p.peek() {
                Some(Tok::Upper(word)) if word == "FROM" => {
                    p.pos += 1;
                    if let Some(Tok::Upper(from)) = p.peek() {
                        p.pos += 1;
                        for symbol in symbols.drain(..) {
                            module.imports.insert(symbol, from.clone());
                        }
                    }
                    if p.is_sym("{") {
                        let _ = p.group();
                    }
                }
                Some(Tok::Upper(word) | Tok::Lower(word)) => {
                    symbols.push(word.clone());
                    p.pos += 1;
                }
                Some(Tok::Sym("{")) => {
                    let _ = p.group();
                }
                _ => p.pos += 1,
            }
        }
    }
    loop {
        let line = p.line();
        let start = p.pos;
        let (name, result) = match p.peek() {
            None => {
                warnings.push(format!(
                    "{}: module {} has no END",
                    module.file, module.name
                ));
                return;
            }
            Some(Tok::Upper(word)) if word == "END" => {
                p.pos += 1;
                return;
            }
            Some(Tok::Upper(name)) => (name.clone(), type_assignment(p, module, name)),
            Some(Tok::Lower(name)) => (name.clone(), value_assignment(p, module, name)),
            Some(_) => (
                String::new(),
                Err(format!("a definition expected, found {}", p.found())),
            ),
        };
        for note in p.notes.drain(..) {
            warnings.push(format!("{}:{line}: {name}: {note}", module.file));
        }
        if let Err(message) = result {
            let at = p.line();
            warnings.push(format!(
                "{}:{at}: {name} is skipped: {message}",
                module.file
            ));
            p.pos = p.pos.max(start);
            resync(p);
        }
    }
}

fn type_assignment(p: &mut Parser, module: &mut Module, name: &str) -> Parsed<()> {
    p.pos += 1;
    if p.is_sym("{") {
        return Err("parameterised definitions are not supported".to_string());
    }
    if !p.is_sym("::=") {
        return Err("information objects and value sets are not supported".to_string());
    }
    p.pos += 1;
    if p.is_word("CLASS") {
        return Err("information object classes are not supported".to_string());
    }
    let ty = p.ty()?;
    if module.types.iter().any(|(known, _)| known == name) {
        return Err("it is defined twice in its module".to_string());
    }
    module.types.push((name.to_string(), ty));
    Ok(())
}

fn value_assignment(p: &mut Parser, module: &mut Module, name: &str) -> Parsed<()> {
    p.pos += 1;
    p.ty()?;
    p.expect_sym("::=")?;
    if let Some(value) = p.value()? {
        module.values.insert(name.to_string(), value);
    }
    Ok(())
}

/// Where a reference to a type leads.
enum Target<'a> {
    /// A type of a module loaded with this one.
    Local(usize, &'a Expr),
    /// A type of the schema underneath: the built-in one.
    Parent(&'static str),
    Nowhere,
}

struct Compiler<'a> {
    modules: &'a [Module],
    parent: &'static Schema,
    warnings: Vec<String>,
    reported: HashSet<String>,
}

const DEPTH: usize = 32;

impl<'a> Compiler<'a> {
    fn module(&self, name: &str) -> Option<usize> {
        self.modules.iter().position(|m| m.name == name)
    }

    fn local(&self, module: usize, name: &str) -> Option<&'a Expr> {
        let modules: &'a [Module] = self.modules;
        modules[module]
            .types
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, expr)| expr)
    }

    fn warn(&mut self, module: usize, message: String) {
        let message = format!(
            "{}: {}: {message}",
            self.modules[module].file, self.modules[module].name
        );
        if self.reported.insert(message.clone()) {
            self.warnings.push(message);
        }
    }

    fn target(&mut self, module: usize, from: Option<&str>, name: &str) -> Target<'a> {
        let imported = self.modules[module].imports.get(name).cloned();
        let named = from.map(str::to_string).or_else(|| {
            // What the module defines itself comes before what it
            // imports.
            self.local(module, name)
                .is_none()
                .then_some(imported)
                .flatten()
        });
        let home = match &named {
            Some(other) => self.module(other),
            None => Some(module),
        };
        if let Some(home) = home
            && let Some(expr) = self.local(home, name)
        {
            return Target::Local(home, expr);
        }
        if let Some((known, _)) = self.parent.get(name) {
            return Target::Parent(known);
        }
        let message = match (&named, home) {
            (Some(other), None) => {
                format!("{name} is imported from {other}, which is not loaded: read as ANY")
            }
            (Some(other), Some(_)) => format!("{other} does not define {name}: read as ANY"),
            (None, _) => format!("{name} is not defined: read as ANY"),
        };
        self.warn(module, message);
        Target::Nowhere
    }

    /// Whether a type has no tag of its own to replace: a CHOICE or an
    /// open type. A tag on one is always explicit.
    fn untagged(&mut self, module: usize, expr: &Expr, depth: usize) -> bool {
        match expr {
            Expr::Choice(_) | Expr::Any => true,
            Expr::Limited(inner, _) | Expr::Named(inner, _) => self.untagged(module, inner, depth),
            Expr::Ref(from, name) if depth < DEPTH => {
                match self.target(module, from.as_deref(), name) {
                    Target::Local(home, expr) => self.untagged(home, expr, depth + 1),
                    Target::Parent(known) => {
                        let mut ty = self.parent.get(known).map(|(_, ty)| ty);
                        let mut steps = 0;
                        while let Some(Ty::Ref(next)) = ty
                            && steps < DEPTH
                        {
                            ty = self.parent.get(next).map(|(_, ty)| ty);
                            steps += 1;
                        }
                        matches!(ty, Some(Ty::Choice(_) | Ty::Any | Ty::Open { .. }))
                    }
                    Target::Nowhere => true,
                }
            }
            _ => false,
        }
    }

    fn integer(&self, module: usize, number: &Num) -> Option<i128> {
        let mut name = match number {
            Num::Lit(n) => return Some(*n),
            Num::Ref(name) => name.as_str(),
        };
        for _ in 0..DEPTH {
            let value = self.modules[module]
                .values
                .get(name)
                .or_else(|| self.modules.iter().find_map(|other| other.values.get(name)))?;
            match value {
                Val::Int(n) => return Some(*n),
                Val::Alias(next) => name = next,
                Val::Oid(_) => return None,
            }
        }
        None
    }

    /// The arcs of an object identifier value.
    fn oid(&self, module: usize, name: &str, depth: usize) -> Option<Vec<u64>> {
        if depth > DEPTH {
            return None;
        }
        let value = self.modules[module]
            .values
            .get(name)
            .or_else(|| self.modules.iter().find_map(|other| other.values.get(name)));
        let parts = match value {
            Some(Val::Oid(parts)) => parts,
            Some(Val::Alias(other)) => return self.oid(module, other, depth + 1),
            Some(Val::Int(_)) => return None,
            // A name the modules do not define may be one the registry
            // knows.
            None => {
                let entry = crate::oid::by_name(name)?;
                return entry.oid.split('.').map(|arc| arc.parse().ok()).collect();
            }
        };
        let mut arcs: Vec<u64> = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            match part {
                OidPart::Number(n) => arcs.push(*n),
                OidPart::Name(part) if i == 0 => match part.as_str() {
                    "itu-t" | "ccitt" => arcs.push(0),
                    "iso" => arcs.push(1),
                    "joint-iso-itu-t" | "joint-iso-ccitt" => arcs.push(2),
                    other => arcs.extend(self.oid(module, other, depth + 1)?),
                },
                OidPart::Name(part) => arcs.push(match (arcs.as_slice(), part.as_str()) {
                    ([0], "recommendation") | ([1], "standard") => 0,
                    ([0], "question") | ([1], "registration-authority") => 1,
                    ([0], "administration") | ([1], "member-body") => 2,
                    ([0], "network-operator") | ([1], "identified-organization") => 3,
                    ([0], "identified-organization") => 4,
                    _ => u64::try_from(self.integer(module, &Num::Ref(part.clone()))?).ok()?,
                }),
            }
        }
        (arcs.len() >= 2).then_some(arcs)
    }

    fn lower(&mut self, module: usize, expr: &Expr, depth: usize) -> Ty {
        if depth > DEPTH * 4 {
            return Ty::Any;
        }
        match expr {
            Expr::Prim(number) => Ty::Prim(*number),
            Expr::Any => Ty::Any,
            Expr::Named(inner, items) => {
                let values: Vec<(i64, &'static str)> = items
                    .iter()
                    .filter_map(|(name, number)| {
                        let value = i64::try_from(self.integer(module, number)?).ok()?;
                        Some((value, intern(name)))
                    })
                    .collect();
                let inner = Box::new(self.lower(module, inner, depth + 1));
                Ty::Named(inner, Vec::leak(values))
            }
            Expr::Bits(items) => {
                let mut names: Vec<&'static str> = Vec::new();
                for (name, number) in items {
                    let Some(bit) = self
                        .integer(module, number)
                        .and_then(|n| usize::try_from(n).ok())
                        .filter(|bit| *bit < 1024)
                    else {
                        continue;
                    };
                    while names.len() <= bit {
                        names.push(intern(&format!("bit {}", names.len())));
                    }
                    names[bit] = intern(name);
                }
                Ty::Bits(Vec::leak(names))
            }
            Expr::Seq(components) => Ty::Seq(self.fields(module, components, depth)),
            Expr::Set(components) => Ty::Set(self.fields(module, components, depth)),
            Expr::Choice(components) => Ty::Choice(self.fields(module, components, depth)),
            Expr::SeqOf(inner) => Ty::SeqOf(Box::new(self.lower(module, inner, depth + 1))),
            Expr::SetOf(inner) => Ty::SetOf(Box::new(self.lower(module, inner, depth + 1))),
            Expr::Ref(from, name) => match self.target(module, from.as_deref(), name) {
                Target::Local(home, _) => Ty::Ref(qualified(&self.modules[home].name, name)),
                Target::Parent(known) => Ty::Ref(known),
                Target::Nowhere => Ty::Any,
            },
            Expr::Tagged {
                class,
                number,
                explicit,
                inner,
            } => {
                let number = match self.integer(module, number).map(u64::try_from) {
                    Some(Ok(number)) => number,
                    _ => {
                        self.warn(module, "a tag number could not be resolved".to_string());
                        0
                    }
                };
                let tag = Tag {
                    class: *class,
                    number,
                };
                let explicit = explicit
                    .unwrap_or(self.modules[module].tagging == Tagging::Explicit)
                    || self.untagged(module, inner, 0);
                let inner = Box::new(self.lower(module, inner, depth + 1));
                if explicit {
                    Ty::Explicit(tag, inner)
                } else {
                    Ty::Implicit(tag, inner)
                }
            }
            Expr::Limited(inner, Constraint::Containing(content)) => {
                let mut base = &**inner;
                while let Expr::Limited(deeper, _) = base {
                    base = deeper;
                }
                match base {
                    Expr::Prim(4) => Ty::Octets(Box::new(self.lower(module, content, depth + 1))),
                    Expr::Prim(3) => Ty::BitsOf(Box::new(self.lower(module, content, depth + 1))),
                    _ => self.lower(module, inner, depth + 1),
                }
            }
            Expr::Limited(inner, Constraint::Ranges { size, ranges }) => {
                let lowered = self.lower(module, inner, depth + 1);
                let bound = |c: &Self, b: &Option<Num>| match b {
                    None => Some(None),
                    Some(number) => c.integer(module, number).map(Some),
                };
                let resolved: Option<Vec<_>> = ranges
                    .iter()
                    .map(|(low, high)| Some((bound(self, low)?, bound(self, high)?)))
                    .collect();
                // A string that holds an encoding has no size to check.
                match resolved {
                    Some(ranges) if !matches!(lowered, Ty::Octets(_) | Ty::BitsOf(_)) => Ty::Limit(
                        Box::new(lowered),
                        Limits {
                            size: *size,
                            ranges,
                        },
                    ),
                    _ => lowered,
                }
            }
        }
    }

    /// The fields of a SEQUENCE, SET or CHOICE, with those of the types
    /// that COMPONENTS OF names, and with the tags that automatic
    /// tagging gives them.
    fn fields(&mut self, module: usize, components: &[Comp], depth: usize) -> Vec<Field> {
        let mut fields = Vec::new();
        let mut untagged = Vec::new();
        self.expand(module, components, depth, &mut fields, &mut untagged);
        let tagged = components.iter().any(|c| {
            matches!(
                c,
                Comp::Field {
                    ty: Expr::Tagged { .. },
                    ..
                }
            )
        });
        if self.modules[module].tagging == Tagging::Automatic && !tagged {
            fields = fields
                .into_iter()
                .zip(untagged)
                .enumerate()
                .map(|(i, (field, untagged))| {
                    let tag = Tag::context(i as u64);
                    let inner = Box::new(field.ty);
                    Field {
                        ty: if untagged {
                            Ty::Explicit(tag, inner)
                        } else {
                            Ty::Implicit(tag, inner)
                        },
                        ..field
                    }
                })
                .collect();
        }
        fields
    }

    fn expand(
        &mut self,
        module: usize,
        components: &[Comp],
        depth: usize,
        fields: &mut Vec<Field>,
        untagged: &mut Vec<bool>,
    ) {
        for component in components {
            match component {
                Comp::Field { name, ty, optional } => {
                    let name = if name.is_empty() {
                        intern(&format!("element {}", fields.len() + 1))
                    } else {
                        intern(name)
                    };
                    untagged.push(self.untagged(module, ty, 0));
                    fields.push(Field {
                        name,
                        ty: self.lower(module, ty, depth + 1),
                        optional: *optional,
                    });
                }
                Comp::ComponentsOf(ty) => {
                    let mut home = module;
                    let mut expr = ty;
                    let mut steps = 0;
                    while let Expr::Ref(from, name) = expr
                        && steps < DEPTH
                    {
                        match self.target(home, from.as_deref(), name) {
                            Target::Local(other, found) => (home, expr) = (other, found),
                            _ => break,
                        }
                        steps += 1;
                    }
                    match expr {
                        Expr::Seq(inner) | Expr::Set(inner) if depth < DEPTH => {
                            self.expand(home, inner, depth + 1, fields, untagged);
                        }
                        _ => self.warn(
                            module,
                            "COMPONENTS OF a type that is not a SEQUENCE or SET of these modules"
                                .to_string(),
                        ),
                    }
                }
            }
        }
    }
}

/// The name a schema holds a type of a user module under.
pub fn qualified(module: &str, name: &str) -> &'static str {
    intern(&format!("{module}.{name}"))
}

/// Compiles the modules of some files, given as (file name, text). What
/// they refer to and do not define is looked up in `parent`.
pub fn compile(sources: &[(String, String)], parent: &'static Schema) -> Compiled {
    let mut warnings = Vec::new();
    let mut all: Vec<Module> = Vec::new();
    for (file, text) in sources {
        let found = modules(file, text, &mut warnings);
        if found.is_empty() {
            warnings.push(format!("{file}: no ASN.1 module found"));
        }
        for module in found {
            if all.iter().any(|known| known.name == module.name) {
                warnings.push(format!(
                    "{file}: module {} is already loaded; this one is skipped",
                    module.name
                ));
            } else {
                all.push(module);
            }
        }
    }
    let mut compiler = Compiler {
        modules: &all,
        parent,
        warnings: Vec::new(),
        reported: HashSet::new(),
    };
    let mut schema = Schema::over(parent);
    let mut listed = Vec::new();
    let mut oids = Vec::new();
    for (index, module) in all.iter().enumerate() {
        let mut names = Vec::new();
        for (name, expr) in &module.types {
            let full = qualified(&module.name, name);
            schema.define(full, compiler.lower(index, expr, 0));
            names.push(full);
        }
        listed.push((module.name.clone(), names));
        let mut values: Vec<&String> = module.values.keys().collect();
        values.sort();
        for name in values {
            if !matches!(module.values[name], Val::Int(_))
                && let Some(arcs) = compiler.oid(index, name, 0)
            {
                let dotted: Vec<String> = arcs.iter().map(u64::to_string).collect();
                oids.push((dotted.join("."), name.clone()));
            }
        }
    }
    warnings.append(&mut compiler.warnings);
    Compiled {
        schema,
        modules: listed,
        oids,
        warnings,
    }
}
