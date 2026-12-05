//! The types of the user's ASN.1 modules as an interpreter: BER trees
//! read against the schema compiled from them.

use super::schema;
use crate::core::{Confidence, Document, FormatId, Hint, NodeId};
use crate::format::{RuleSet, Template};
use crate::interpret::schema::{Matcher, Schema, Ty, short};
use crate::interpret::user::{Schemas, asn1::compile, intern};
use crate::interpret::{Interpreter, Kind, Notes};

const RULES: RuleSet = RuleSet {
    id: "asn1",
    name: "ASN.1 schema",
};

pub struct UserAsn1 {
    schema: &'static Schema,
    /// Every type, those nothing else refers to first.
    kinds: Vec<Kind>,
    /// The types detection tries: those nothing else refers to and that
    /// have a shape of their own.
    detected: Vec<&'static str>,
}

/// Whether fitting a type says something: a SEQUENCE or SET with a
/// field that must be there, or a tag of a class of its own.
fn distinctive<'a>(schema: &'a Schema, mut ty: &'a Ty) -> bool {
    for _ in 0..32 {
        match ty {
            Ty::Ref(name) => match schema.get(name) {
                Some((_, inner)) => ty = inner,
                None => return false,
            },
            Ty::Limit(inner, _) => ty = inner,
            Ty::Seq(fields) | Ty::Set(fields) => return fields.iter().any(|f| !f.optional),
            Ty::Explicit(..) | Ty::Implicit(..) => return true,
            _ => return false,
        }
    }
    false
}

/// Compiles the modules and adds their interpreter to `schemas`. The
/// object identifiers the modules name join the registry, where it has
/// no name for them yet.
pub fn user(sources: &[(String, String)], schemas: &mut Schemas) {
    let compiled = compile(sources, schema());
    schemas.warnings.extend(compiled.warnings);
    let named: String = compiled
        .oids
        .iter()
        .filter(|(dotted, _)| crate::oid::lookup(dotted).is_none())
        .map(|(dotted, name)| format!("{dotted} {name}\n"))
        .collect();
    let _ = crate::oid::load(&named);
    let schema: &'static Schema = Box::leak(Box::new(compiled.schema));
    let top = schema.unreferenced();
    let mut kinds = Vec::new();
    let mut detected = Vec::new();
    for (module, types) in &compiled.modules {
        schemas
            .summary
            .push(format!("ASN.1 module {module}: {} types", types.len()));
        let kind = |id: &'static str| Kind {
            id,
            name: intern(&format!("{} ({module})", short(id))),
        };
        let (first, rest): (Vec<&'static str>, Vec<&'static str>) =
            types.iter().partition(|id| top.contains(id));
        for &id in &first {
            if schema
                .get(id)
                .is_some_and(|(_, ty)| distinctive(schema, ty))
            {
                detected.push(id);
            }
        }
        kinds.extend(first.into_iter().chain(rest).map(kind));
    }
    if !kinds.is_empty() {
        schemas.interpreters.push(Box::new(UserAsn1 {
            schema,
            kinds,
            detected,
        }));
    }
}

impl Interpreter for UserAsn1 {
    fn applies_to(&self) -> FormatId {
        FormatId("ber")
    }

    fn kinds(&self) -> Vec<Kind> {
        self.kinds.clone()
    }

    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        // The built-in kinds are surer of what they recognise.
        self.detected
            .iter()
            .find(|id| Matcher::fits(self.schema, doc, root, id))
            .map(|id| (*id, Confidence::Medium))
    }

    fn rule_set(&self, _kind: &str) -> RuleSet {
        RULES
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &[RULES]
    }

    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes) {
        let mut matcher = Matcher::new(self.schema, doc);
        matcher.run(root, kind);
        for (id, message) in std::mem::take(&mut matcher.problems) {
            notes.warn(doc, id, "asn1.schema", message);
        }
        notes
            .hints
            .extend(matcher.embeds.iter().map(|&(node, kind)| Hint {
                node,
                format: FormatId("ber"),
                kind: Some(kind),
            }));
        notes.labels.extend(matcher.labels);
        notes.bits.extend(matcher.bits);
        notes.values.extend(matcher.values);
        notes.missing.extend(matcher.missing);
    }

    fn templates(&self, _doc: &Document, _parent: Option<NodeId>) -> Vec<Template> {
        self.detected
            .iter()
            .filter_map(|id| {
                let (_, ty) = self.schema.get(id)?;
                Some(Template {
                    name: intern(&format!("{} (required fields)", short(id))),
                    bytes: self.schema.skeleton(ty),
                })
            })
            .collect()
    }
}
