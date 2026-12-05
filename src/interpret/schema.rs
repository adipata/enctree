//! Declarative ASN.1 schema tables and the one matcher that walks a BER
//! tree against them.
//!
//! A table says what a type looks like:
//!
//! ```ignore
//! seq([
//!     field("version", explicit(0, INTEGER)).default("v1"),
//!     field("serialNumber", INTEGER),
//!     field("signature", ref_("AlgorithmIdentifier")),
//!     field("extensions", explicit(3, ref_("Extensions"))).optional(),
//! ])
//! ```
//!
//! The matcher attaches the names, resolves implicit tags, finds the type
//! of values that depend on an object identifier, marks the OCTET and BIT
//! STRINGs that hold nested encodings, and reports what does not fit. The
//! same tables give the fields that could still be added to a node.

use std::collections::HashMap;

use num_bigint::BigInt;

use super::{Missing, ValueNames};
use crate::core::{
    BerHeader, Document, Header, Label, LengthForm, NodeId, TagClass, Value, render::pretty_time,
};
use crate::format::ber;

/// From an object identifier (dotted) to the name of the type it selects.
pub type Table = fn(&str) -> Option<&'static str>;

#[derive(Debug)]
pub enum Ty {
    /// Anything.
    Any,
    /// A universal type by its tag number.
    Prim(u64),
    /// Any of the character string types.
    Text,
    Seq(Vec<Field>),
    SeqOf(Box<Ty>),
    SetOf(Box<Ty>),
    /// One of several types; the names are those of the alternatives.
    Choice(Vec<Field>),
    /// A type of the schema by name.
    Ref(&'static str),
    Explicit(u64, Box<Ty>),
    Implicit(u64, Box<Ty>),
    /// A type chosen by the object identifier in the field `by` of the
    /// SEQUENCE around it (`ANY DEFINED BY`). Where `by` is itself a
    /// SEQUENCE, its first element is the identifier: an
    /// AlgorithmIdentifier.
    Open {
        by: &'static str,
        table: Table,
    },
    /// An OCTET STRING whose content is the encoding of a type.
    Octets(Box<Ty>),
    /// A BIT STRING whose content is the encoding of a type.
    BitsOf(Box<Ty>),
    /// A BIT STRING of named bits, first bit first.
    Bits(&'static [&'static str]),
    /// A number whose values have names.
    Named(Box<Ty>, ValueNames),
}

#[derive(Debug)]
pub struct Field {
    pub name: &'static str,
    pub ty: Ty,
    pub optional: bool,
}

impl Field {
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    /// A field with a default value may be left out, like an optional
    /// one.
    pub fn default(self, _value: &'static str) -> Self {
        self.optional()
    }
}

pub const BOOLEAN: Ty = Ty::Prim(1);
pub const INTEGER: Ty = Ty::Prim(2);
pub const BIT_STRING: Ty = Ty::Prim(3);
pub const OCTET_STRING: Ty = Ty::Prim(4);
pub const NULL: Ty = Ty::Prim(5);
pub const OID: Ty = Ty::Prim(6);
pub const ENUMERATED: Ty = Ty::Prim(10);
pub const UTF8_STRING: Ty = Ty::Prim(12);
pub const IA5_STRING: Ty = Ty::Prim(22);
pub const UTC_TIME: Ty = Ty::Prim(23);
pub const GENERALIZED_TIME: Ty = Ty::Prim(24);
pub const ANY: Ty = Ty::Any;
pub const TEXT: Ty = Ty::Text;

pub fn field(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        ty,
        optional: false,
    }
}

pub fn seq<const N: usize>(fields: [Field; N]) -> Ty {
    Ty::Seq(fields.into())
}

pub fn choice<const N: usize>(alternatives: [Field; N]) -> Ty {
    Ty::Choice(alternatives.into())
}

pub fn seq_of(ty: Ty) -> Ty {
    Ty::SeqOf(Box::new(ty))
}

pub fn set_of(ty: Ty) -> Ty {
    Ty::SetOf(Box::new(ty))
}

pub fn ref_(name: &'static str) -> Ty {
    Ty::Ref(name)
}

pub fn explicit(number: u64, ty: Ty) -> Ty {
    Ty::Explicit(number, Box::new(ty))
}

pub fn implicit(number: u64, ty: Ty) -> Ty {
    Ty::Implicit(number, Box::new(ty))
}

pub fn open(by: &'static str, table: Table) -> Ty {
    Ty::Open { by, table }
}

pub fn octets(ty: Ty) -> Ty {
    Ty::Octets(Box::new(ty))
}

pub fn bits_of(ty: Ty) -> Ty {
    Ty::BitsOf(Box::new(ty))
}

pub fn bits(names: &'static [&'static str]) -> Ty {
    Ty::Bits(names)
}

pub fn named(ty: Ty, values: ValueNames) -> Ty {
    Ty::Named(Box::new(ty), values)
}

/// The types of a schema by name.
#[derive(Debug, Default)]
pub struct Schema {
    types: HashMap<&'static str, Ty>,
}

impl Schema {
    pub fn define(&mut self, name: &'static str, ty: Ty) {
        let replaced = self.types.insert(name, ty);
        debug_assert!(replaced.is_none(), "{name} is defined twice");
    }

    /// A type and its name as the schema holds it.
    pub fn get(&self, name: &str) -> Option<(&'static str, &Ty)> {
        self.types.get_key_value(name).map(|(k, v)| (*k, v))
    }

    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.types.keys().copied()
    }

    /// Every reference in the schema leads somewhere.
    pub fn dangling(&self) -> Vec<&'static str> {
        fn refs(ty: &Ty, out: &mut Vec<&'static str>) {
            match ty {
                Ty::Ref(name) => out.push(name),
                Ty::Seq(fields) | Ty::Choice(fields) => {
                    fields.iter().for_each(|f| refs(&f.ty, out));
                }
                Ty::SeqOf(t)
                | Ty::SetOf(t)
                | Ty::Explicit(_, t)
                | Ty::Implicit(_, t)
                | Ty::Octets(t)
                | Ty::BitsOf(t)
                | Ty::Named(t, _) => refs(t, out),
                _ => {}
            }
        }
        let mut all = Vec::new();
        self.types.values().for_each(|ty| refs(ty, &mut all));
        all.retain(|name| !self.types.contains_key(name));
        all
    }

    /// A minimal encoding of a type: its required fields, with the
    /// simplest values.
    pub fn skeleton(&self, ty: &Ty) -> Vec<u8> {
        match ty {
            Ty::Any | Ty::Open { .. } => tlv(0x05, &[]),
            Ty::Prim(n) => match n {
                1 | 2 | 3 | 6 | 10 => tlv(*n as u8, &[0]),
                23 => tlv(23, b"700101000000Z"),
                24 => tlv(24, b"19700101000000Z"),
                16 | 17 => tlv(*n as u8 | 0x20, &[]),
                _ => tlv(*n as u8, &[]),
            },
            Ty::Text => tlv(0x0c, &[]),
            Ty::Seq(fields) => {
                let content: Vec<u8> = fields
                    .iter()
                    .filter(|f| !f.optional)
                    .flat_map(|f| self.skeleton(&f.ty))
                    .collect();
                tlv(0x30, &content)
            }
            Ty::SeqOf(_) => tlv(0x30, &[]),
            Ty::SetOf(_) => tlv(0x31, &[]),
            Ty::Choice(alternatives) => alternatives
                .first()
                .map_or_else(|| tlv(0x05, &[]), |a| self.skeleton(&a.ty)),
            Ty::Ref(name) => match self.get(name) {
                Some((_, ty)) => self.skeleton(ty),
                None => tlv(0x05, &[]),
            },
            Ty::Explicit(n, inner) => tlv(0xa0 | (*n as u8 & 0x1f), &self.skeleton(inner)),
            Ty::Implicit(n, inner) => {
                let mut bytes = self.skeleton(inner);
                bytes[0] = 0x80 | (bytes[0] & 0x20) | (*n as u8 & 0x1f);
                bytes
            }
            Ty::Octets(_) => tlv(0x04, &[]),
            Ty::BitsOf(_) | Ty::Bits(_) => tlv(0x03, &[0]),
            Ty::Named(inner, _) => self.skeleton(inner),
        }
    }
}

/// A tag below 31 and content with a definite length in the fewest
/// octets.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let header = BerHeader {
        class: TagClass::Universal,
        constructed: false,
        number: 0,
        length_form: LengthForm::Short,
    };
    let mut out = vec![tag];
    ber::write_length(&header, content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

/// The encoding of an object identifier given in dotted form.
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|a| a.parse().ok()).collect();
    let mut content = Vec::new();
    let mut push = |mut arc: u64| {
        let mut octets = vec![(arc & 0x7f) as u8];
        arc >>= 7;
        while arc > 0 {
            octets.push((arc & 0x7f) as u8 | 0x80);
            arc >>= 7;
        }
        octets.reverse();
        content.extend(octets);
    };
    if let [first, second, rest @ ..] = arcs.as_slice() {
        push(first * 40 + second);
        rest.iter().for_each(|&arc| push(arc));
    }
    tlv(0x06, &content)
}

const STRING_TAGS: [u64; 9] = [12, 18, 19, 20, 22, 26, 27, 28, 30];

/// Walks a tree against a schema.
pub struct Matcher<'a> {
    schema: &'static Schema,
    doc: &'a Document,
    /// Stop at the first thing that does not fit: for detection.
    strict: bool,
    pub labels: HashMap<NodeId, Label>,
    /// What does not fit the schema, by node.
    pub problems: Vec<(NodeId, String)>,
    /// Strings that hold the encoding of a type.
    pub embeds: Vec<(NodeId, &'static str)>,
    /// The named types matched, in the order the walk met them.
    pub typed: Vec<(NodeId, &'static str)>,
    pub bits: Vec<(NodeId, &'static [&'static str])>,
    pub values: Vec<(NodeId, ValueNames)>,
    pub missing: Vec<Missing>,
}

/// The fields matched so far in the SEQUENCE around a node.
type Scope = [(&'static str, NodeId)];

impl<'a> Matcher<'a> {
    pub fn new(schema: &'static Schema, doc: &'a Document) -> Self {
        Matcher {
            schema,
            doc,
            strict: false,
            labels: HashMap::new(),
            problems: Vec::new(),
            embeds: Vec::new(),
            typed: Vec::new(),
            bits: Vec::new(),
            values: Vec::new(),
            missing: Vec::new(),
        }
    }

    /// Whether a node is of a type without anything amiss.
    pub fn fits(schema: &'static Schema, doc: &'a Document, id: NodeId, type_name: &str) -> bool {
        let mut matcher = Matcher::new(schema, doc);
        matcher.strict = true;
        matcher.run(id, type_name);
        matcher.problems.is_empty()
    }

    /// Matches a node against a type of the schema.
    pub fn run(&mut self, id: NodeId, type_name: &str) {
        if let Some((name, ty)) = self.schema.get(type_name) {
            self.typed.push((id, name));
            self.name(id, None, Some(name));
            self.walk(ty, Some(name), id, None, false, &[]);
        }
    }

    fn failed(&self) -> bool {
        self.strict && !self.problems.is_empty()
    }

    fn header(&self, id: NodeId) -> Option<BerHeader> {
        match self.doc.node(id).header {
            Header::Ber(h) => Some(h),
            _ => None,
        }
    }

    /// Follows references to the type they stand for, with the last name
    /// on the way.
    fn peel(&self, mut ty: &'static Ty) -> Option<(&'static Ty, Option<&'static str>)> {
        let mut name = None;
        let mut steps = 0;
        while let Ty::Ref(r) = ty {
            let (n, t) = self.schema.get(r)?;
            (ty, name) = (t, Some(n));
            steps += 1;
            if steps > 32 {
                return None;
            }
        }
        Some((ty, name))
    }

    /// Gives a node the name of its field, or failing that of its type.
    /// What is not used as the name goes into the description.
    fn name(&mut self, id: NodeId, field: Option<&'static str>, type_name: Option<&'static str>) {
        if self.strict {
            return;
        }
        match self.labels.get_mut(&id) {
            None => {
                let Some(name) = field.or(type_name) else {
                    return;
                };
                let mut label = Label::new(name);
                label.description = type_name.filter(|t| *t != name).map(str::to_string);
                self.labels.insert(id, label);
            }
            Some(label) if label.description.is_none() => {
                label.description = [field, type_name]
                    .into_iter()
                    .flatten()
                    .find(|n| *n != label.name)
                    .map(str::to_string);
            }
            Some(_) => {}
        }
    }

    fn meaning(&mut self, id: NodeId, text: String) {
        if let Some(label) = self.labels.get_mut(&id) {
            label.meaning = Some(text);
        }
    }

    /// Whether the tag of a node is the one a type has.
    fn tag_fits(&self, ty: &'static Ty, h: &BerHeader) -> bool {
        let universal = |number: u64| h.class == TagClass::Universal && h.number == number;
        let context = |number: u64| h.class == TagClass::ContextSpecific && h.number == number;
        match ty {
            Ty::Any | Ty::Open { .. } => true,
            Ty::Prim(n) => universal(*n),
            Ty::Text => h.class == TagClass::Universal && STRING_TAGS.contains(&h.number),
            Ty::Seq(_) | Ty::SeqOf(_) => universal(16) && h.constructed,
            Ty::SetOf(_) => universal(17) && h.constructed,
            Ty::Choice(alternatives) => alternatives.iter().any(|a| self.tag_fits(&a.ty, h)),
            Ty::Ref(_) => self
                .peel(ty)
                .is_some_and(|(inner, _)| self.tag_fits(inner, h)),
            Ty::Explicit(n, _) => context(*n) && h.constructed,
            Ty::Implicit(n, _) => context(*n),
            Ty::Octets(_) => universal(4),
            Ty::BitsOf(_) | Ty::Bits(_) => universal(3),
            Ty::Named(inner, _) => self.tag_fits(inner, h),
        }
    }

    fn accepts(&self, ty: &'static Ty, id: NodeId) -> bool {
        self.header(id).is_some_and(|h| self.tag_fits(ty, &h))
    }

    /// What a type looks like, for messages.
    fn describe(&self, ty: &'static Ty) -> String {
        match ty {
            Ty::Any | Ty::Open { .. } => "a value".to_string(),
            Ty::Prim(n) => ber::universal_name(*n).unwrap_or("?").to_string(),
            Ty::Text => "a character string".to_string(),
            Ty::Seq(_) | Ty::SeqOf(_) => "SEQUENCE".to_string(),
            Ty::SetOf(_) => "SET".to_string(),
            Ty::Choice(alternatives) => {
                let names: Vec<&str> = alternatives.iter().map(|a| a.name).collect();
                format!("one of {}", names.join(", "))
            }
            Ty::Ref(name) => match self.peel(ty) {
                Some((inner, _)) if !matches!(inner, Ty::Choice(_)) => {
                    format!("{name} ({})", self.describe(inner))
                }
                _ => name.to_string(),
            },
            Ty::Explicit(n, _) | Ty::Implicit(n, _) => format!("[{n}]"),
            Ty::Octets(_) => "OCTET STRING".to_string(),
            Ty::BitsOf(_) | Ty::Bits(_) => "BIT STRING".to_string(),
            Ty::Named(inner, _) => self.describe(inner),
        }
    }

    /// The object identifier a field of the SEQUENCE around holds.
    fn oid_in(&self, by: &str, scope: &Scope) -> Option<&'a str> {
        let (_, id) = scope.iter().rev().find(|(name, _)| *name == by)?;
        let holder = match self.doc.node(*id).value {
            Value::Oid(_) => *id,
            _ => *self.doc.node(*id).children.first()?,
        };
        match &self.doc.node(holder).value {
            Value::Oid(oid) => Some(oid),
            _ => None,
        }
    }

    /// The value of a node as the universal type `number`, whatever its
    /// tag says.
    fn value_as(&self, id: NodeId, number: u64) -> Value {
        let header = BerHeader {
            class: TagClass::Universal,
            constructed: false,
            number,
            length_form: LengthForm::Short,
        };
        ber::decode_primitive(&header, self.doc.content(id)).0
    }

    fn walk(
        &mut self,
        ty: &'static Ty,
        type_name: Option<&'static str>,
        id: NodeId,
        field: Option<&'static str>,
        implicit: bool,
        scope: &Scope,
    ) {
        if self.failed() {
            return;
        }
        let Some((ty, peeled)) = self.peel(ty) else {
            return;
        };
        let type_name = peeled.or(type_name);
        if let Some(name) = peeled {
            self.typed.push((id, name));
        }
        self.name(id, field, type_name);
        let Some(h) = self.header(id) else {
            self.problems.push((id, "could not be decoded".to_string()));
            return;
        };
        if !implicit && !self.tag_fits(ty, &h) {
            let found = ber::type_name(&h);
            self.problems
                .push((id, format!("{} expected, found {found}", self.describe(ty))));
            return;
        }
        let doc = self.doc;
        let node = doc.node(id);
        match ty {
            Ty::Any | Ty::Text | Ty::Ref(_) => {}
            Ty::Prim(number) => {
                if implicit && node.children.is_empty() {
                    let text = match self.value_as(id, *number) {
                        Value::Text(s) => Some(s),
                        Value::Int(n) => Some(n.to_string()),
                        Value::Oid(s) => Some(match crate::oid::lookup(&s) {
                            Some(entry) => format!("{s} {}", entry.name),
                            None => s,
                        }),
                        Value::Time(s) => Some(pretty_time(&s).unwrap_or(s)),
                        Value::Bool(b) => Some(if b { "TRUE" } else { "FALSE" }.to_string()),
                        _ => None,
                    };
                    if let Some(text) = text {
                        self.meaning(id, text);
                    }
                }
            }
            Ty::Seq(fields) => {
                if !h.constructed {
                    self.problems
                        .push((id, "a SEQUENCE must be constructed".to_string()));
                    return;
                }
                self.seq(fields, type_name, id);
            }
            Ty::SeqOf(inner) | Ty::SetOf(inner) => {
                for &child in &node.children {
                    self.walk(inner, None, child, None, false, scope);
                }
            }
            Ty::Choice(alternatives) => {
                let chosen = alternatives.iter().find(|a| self.tag_fits(&a.ty, &h));
                if let Some(alternative) = chosen {
                    // An element known only by its type is better known
                    // by the alternative it took.
                    if field.is_none()
                        && let Some(label) = self.labels.get_mut(&id)
                        && Some(label.name.as_str()) == type_name
                    {
                        label.description = Some(std::mem::replace(
                            &mut label.name,
                            alternative.name.to_string(),
                        ));
                    }
                    self.walk(
                        &alternative.ty,
                        None,
                        id,
                        Some(alternative.name),
                        false,
                        scope,
                    );
                }
            }
            Ty::Explicit(_, inner) => match node.children.as_slice() {
                [one] => self.walk(inner, None, *one, field, false, scope),
                _ => self
                    .problems
                    .push((id, "an explicit tag holds exactly one element".to_string())),
            },
            Ty::Implicit(_, inner) => self.walk(inner, None, id, field, true, scope),
            Ty::Open { by, table } => {
                let chosen = self.oid_in(by, scope).and_then(table);
                if let Some((name, inner)) = chosen.and_then(|name| self.schema.get(name)) {
                    self.typed.push((id, name));
                    self.name(id, field, Some(name));
                    self.walk(inner, Some(name), id, field, implicit, scope);
                }
            }
            Ty::Octets(inner) | Ty::BitsOf(inner) => {
                let kind = match &**inner {
                    Ty::Ref(name) => self.schema.get(name).map(|(name, _)| name),
                    Ty::Open { by, table } => self.oid_in(by, scope).and_then(table),
                    _ => None,
                };
                if let Some(kind) = kind
                    && node.children.is_empty()
                {
                    self.embeds.push((id, kind));
                }
            }
            Ty::Bits(names) => {
                self.bits.push((id, names));
                if let [_, octets @ ..] = doc.content(id) {
                    let set: Vec<String> = (0..octets.len() * 8)
                        .filter(|bit| octets[bit / 8] & (0x80 >> (bit % 8)) != 0)
                        .map(|bit| match names.get(bit) {
                            Some(name) => name.to_string(),
                            None => format!("bit {bit}"),
                        })
                        .collect();
                    self.meaning(
                        id,
                        if set.is_empty() {
                            "no bits set".to_string()
                        } else {
                            set.join(", ")
                        },
                    );
                }
            }
            Ty::Named(inner, values) => {
                self.walk(inner, None, id, field, implicit, scope);
                self.values.push((id, values));
                let number = match &node.value {
                    Value::Int(n) => Some(n.clone()),
                    _ if implicit => match self.value_as(id, 2) {
                        Value::Int(n) => Some(n),
                        _ => None,
                    },
                    _ => None,
                };
                let name = number.and_then(|n| {
                    values
                        .iter()
                        .find(|(value, _)| BigInt::from(*value) == n)
                        .map(|(_, name)| *name)
                });
                if let Some(name) = name {
                    self.meaning(id, name.to_string());
                }
            }
        }
    }

    fn seq(&mut self, fields: &'static [Field], type_name: Option<&'static str>, id: NodeId) {
        let children = &self.doc.node(id).children;
        let mut scope = Vec::with_capacity(fields.len());
        let mut next = 0;
        for field in fields {
            match children.get(next) {
                Some(&child) if self.accepts(&field.ty, child) => {
                    scope.push((field.name, child));
                    self.walk(&field.ty, None, child, Some(field.name), false, &scope);
                    next += 1;
                }
                _ => {
                    if !field.optional {
                        self.problems
                            .push((id, format!("{} is missing", field.name)));
                    }
                    if !self.strict {
                        self.missing.push(Missing {
                            parent: id,
                            index: next,
                            name: field.name,
                            bytes: self.schema.skeleton(&field.ty),
                        });
                    }
                }
            }
            if self.failed() {
                return;
            }
        }
        for &extra in &children[next..] {
            let place = type_name.map_or(String::new(), |t| format!(" in {t}"));
            self.problems
                .push((extra, format!("not expected here{place}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        assert_eq!(
            oid("1.2.840.113549.1.1.11"),
            [
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
            ]
        );
        assert_eq!(oid("2.5.4.3"), [0x06, 0x03, 0x55, 0x04, 0x03]);
        assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
    }

    #[test]
    fn skeletons() {
        let mut schema = Schema::default();
        schema.define(
            "T",
            seq([
                field("a", explicit(0, INTEGER)).optional(),
                field("b", INTEGER),
                field("c", implicit(1, seq_of(ANY))),
                field("d", ref_("U")),
            ]),
        );
        schema.define("U", choice([field("x", OID), field("y", NULL)]));
        let (_, ty) = schema.get("T").unwrap();
        assert_eq!(
            schema.skeleton(ty),
            [0x30, 0x08, 0x02, 0x01, 0x00, 0xa1, 0x00, 0x06, 0x01, 0x00]
        );
        assert!(schema.dangling().is_empty());
    }
}
