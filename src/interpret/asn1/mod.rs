//! The ASN.1 interpreter: BER trees read against the schema tables for
//! X.509, PKCS and CMS.

mod cms;
mod pkcs;
mod rules;
mod user;
pub mod x509;

pub use user::user;

use std::collections::HashMap;
use std::sync::LazyLock;

use super::schema::{Matcher, Schema, oid, tlv};
use super::{Interpreter, Kind, Notes, Signed};
use crate::core::{Confidence, Document, FormatId, Hint, NodeId, Severity, Value};
use crate::format::{RuleSet, Template};

pub struct Asn1;

const X509: RuleSet = RuleSet {
    id: "x509",
    name: "X.509",
};
const PKCS: RuleSet = RuleSet {
    id: "pkcs",
    name: "PKCS",
};
const CMS: RuleSet = RuleSet {
    id: "cms",
    name: "CMS",
};
const RULE_SETS: [RuleSet; 3] = [X509, PKCS, CMS];

struct Tables {
    schema: Schema,
    /// The rule set of each type: that of the table that defines it.
    sets: HashMap<&'static str, RuleSet>,
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let mut schema = Schema::default();
    let mut sets = HashMap::new();
    type Define = fn(&mut Schema);
    let parts: [(Define, RuleSet); 3] = [
        (x509::define, X509),
        (pkcs::define, PKCS),
        (cms::define, CMS),
    ];
    for (define, set) in parts {
        define(&mut schema);
        for name in schema.names() {
            sets.entry(name).or_insert(set);
        }
    }
    Tables { schema, sets }
});

pub fn schema() -> &'static Schema {
    &TABLES.schema
}

/// The kinds a file can be, in the order detection tries them, with the
/// names they are shown under.
const KINDS: [Kind; 12] = [
    Kind {
        id: "Certificate",
        name: "X.509 certificate",
    },
    Kind {
        id: "CertificationRequest",
        name: "PKCS#10 certification request",
    },
    Kind {
        id: "CertificateList",
        name: "X.509 CRL",
    },
    Kind {
        id: "ContentInfo",
        name: "CMS",
    },
    Kind {
        id: "PrivateKeyInfo",
        name: "PKCS#8 private key",
    },
    Kind {
        id: "EncryptedPrivateKeyInfo",
        name: "PKCS#8 encrypted private key",
    },
    Kind {
        id: "RSAPrivateKey",
        name: "PKCS#1 RSA private key",
    },
    Kind {
        id: "ECPrivateKey",
        name: "SEC1 EC private key",
    },
    Kind {
        id: "SubjectPublicKeyInfo",
        name: "public key (SubjectPublicKeyInfo)",
    },
    // Too plain to be told from their shape: two integers. Offered, and
    // used where a host names them.
    Kind {
        id: "RSAPublicKey",
        name: "PKCS#1 RSA public key",
    },
    Kind {
        id: "ECDSA-Sig-Value",
        name: "ECDSA signature value",
    },
    Kind {
        id: "SignedData",
        name: "CMS SignedData",
    },
];

/// How many of [`KINDS`] detection proposes.
const DETECTED: usize = 9;

fn rule_id(set: RuleSet, rule: &str) -> &'static str {
    match (set.id, rule) {
        ("x509", "schema") => "x509.schema",
        ("pkcs", "schema") => "pkcs.schema",
        _ => "cms.schema",
    }
}

/// Short names of the attributes of a distinguished name (RFC 4514).
fn attribute_short(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        "1.2.840.113549.1.9.1" => "emailAddress",
        _ => return None,
    })
}

pub(crate) fn oid_name(oid: &str) -> String {
    crate::oid::lookup(oid).map_or_else(|| oid.to_string(), |entry| entry.name.to_string())
}

/// `CN=example` for an AttributeTypeAndValue.
fn attribute_text(doc: &Document, id: NodeId) -> Option<String> {
    let [kind, value] = doc.node(id).children.as_slice() else {
        return None;
    };
    let Value::Oid(oid) = &doc.node(*kind).value else {
        return None;
    };
    let name = attribute_short(oid).map_or_else(|| oid_name(oid), str::to_string);
    Some(format!("{name}={}", doc.value_summary(*value)))
}

/// A distinguished name on one line: `CN=example, O=Example Org`.
pub fn name_text(doc: &Document, name: NodeId) -> String {
    let parts: Vec<String> = doc
        .node(name)
        .children
        .iter()
        .map(|&rdn| {
            let attributes: Vec<String> = doc
                .node(rdn)
                .children
                .iter()
                .filter_map(|&a| attribute_text(doc, a))
                .collect();
            attributes.join("+")
        })
        .collect();
    parts.join(", ")
}

impl Interpreter for Asn1 {
    fn applies_to(&self) -> FormatId {
        FormatId("ber")
    }

    fn kinds(&self) -> Vec<Kind> {
        KINDS.to_vec()
    }

    /// Any type of the schema can be asked for by name.
    fn kind(&self, id: &str) -> Option<Kind> {
        let on_curve = || {
            let kinds = crate::format::key::curve_kinds()
                .iter()
                .find(|k| k.private == id)?;
            Some(Kind {
                id: kinds.private,
                name: kinds.private_name,
            })
        };
        KINDS
            .iter()
            .copied()
            .find(|k| k.id == id)
            .or_else(on_curve)
            .or_else(|| schema().get(id).map(|(name, _)| Kind { id: name, name }))
    }

    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        KINDS[..DETECTED]
            .iter()
            .find(|kind| Matcher::fits(schema(), doc, root, kind.id))
            .map(|kind| (kind.id, Confidence::High))
    }

    fn rule_set(&self, kind: &str) -> RuleSet {
        TABLES.sets.get(kind).copied().unwrap_or(X509)
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &RULE_SETS
    }

    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes) {
        let set = self.rule_set(kind);
        let mut matcher = Matcher::new(schema(), doc);
        matcher.run(root, kind);

        // What a name or an identified value says, beside its type.
        for &(id, type_name) in &matcher.typed {
            let first_oid = || {
                let first = *doc.node(id).children.first()?;
                match &doc.node(first).value {
                    Value::Oid(oid) => Some(oid.as_str()),
                    _ => None,
                }
            };
            let meaning = match type_name {
                "Name" => Some(name_text(doc, id)).filter(|text| !text.is_empty()),
                "AttributeTypeAndValue" => attribute_text(doc, id),
                "Extension" => first_oid().map(|oid| {
                    let critical = doc
                        .node(id)
                        .children
                        .iter()
                        .any(|&c| doc.node(c).value == Value::Bool(true));
                    format!(
                        "{}{}",
                        oid_name(oid),
                        if critical { ", critical" } else { "" }
                    )
                }),
                "AlgorithmIdentifier"
                | "Attribute"
                | "AccessDescription"
                | "PolicyInformation"
                | "ContentInfo"
                | "EncapsulatedContentInfo" => first_oid().map(oid_name),
                _ => None,
            };
            if let Some(meaning) = meaning
                && let Some(label) = matcher.labels.get_mut(&id)
                && label.meaning.is_none()
            {
                label.meaning = Some(meaning);
            }
        }

        for (id, message) in std::mem::take(&mut matcher.problems) {
            notes.warn(doc, id, rule_id(set, "schema"), message);
        }
        rules::check(doc, &matcher, notes);
        signed(doc, &matcher, notes);
        // CMS may be BER; what is signed, and the certificates and CRLs
        // it carries, must be DER.
        if matcher.typed.iter().any(|(_, t)| *t == "SignedData") || kind == "ContentInfo" {
            let scope = notes.scope.get_or_insert_with(Vec::new);
            for &(id, type_name) in &matcher.typed {
                match type_name {
                    "Certificate" | "CertificateList" => scope.push(id),
                    "SignerInfo" => scope.extend(matcher_child(&matcher, doc, id, "signedAttrs")),
                    _ => {}
                }
            }
        }

        notes
            .hints
            .extend(matcher.embeds.iter().map(|&(node, kind)| {
                // A key that is a plain byte string is read by the format
                // for such keys, which is told the parameter set.
                let host = doc.node(node);
                let len = host.span.content_len.saturating_sub(host.payload_skip());
                match crate::format::key::site(kind, len) {
                    Some((format, set)) => Hint {
                        node,
                        format,
                        kind: set.or_else(|| curve_near(doc, node)),
                    },
                    None => Hint {
                        node,
                        format: FormatId("ber"),
                        kind: Some(on_curve(doc, node, kind)),
                    },
                }
            }));
        notes.labels.extend(matcher.labels);
        notes.bits.extend(matcher.bits);
        notes.values.extend(matcher.values);
        notes.missing.extend(matcher.missing);
    }

    fn templates(&self, _doc: &Document, _parent: Option<NodeId>) -> Vec<Template> {
        templates()
    }
}

/// The curve a point belongs to: the one named beside it, in the
/// parameters of the algorithm of a SubjectPublicKeyInfo or in those of
/// a SEC 1 private key.
fn curve_near(doc: &Document, point: NodeId) -> Option<&'static str> {
    let named = |id: NodeId| match &doc.node(id).value {
        Value::Oid(oid) => crate::format::key::curve(oid),
        _ => None,
    };
    doc.ancestors(point).take(2).find_map(|holder| {
        let children = &doc.node(holder).children;
        children.iter().find_map(|&child| {
            named(child).or_else(|| doc.node(child).children.iter().find_map(|&c| named(c)))
        })
    })
}

/// What an ECPrivateKey is read as where the curve is named beside it,
/// in the AlgorithmIdentifier of a PKCS#8 structure: the ECPrivateKey
/// of that curve, whose point is named after it.
fn on_curve(doc: &Document, node: NodeId, kind: &'static str) -> &'static str {
    if kind != "ECPrivateKey" {
        return kind;
    }
    curve_near(doc, node)
        .and_then(|curve| {
            crate::format::key::curve_kinds()
                .iter()
                .find(|k| k.curve == curve)
        })
        .map_or(kind, |kinds| kinds.private)
}

/// The child of a node that the matcher gave a name.
pub(super) fn matcher_child(
    matcher: &Matcher,
    doc: &Document,
    id: NodeId,
    name: &str,
) -> Option<NodeId> {
    doc.node(id)
        .children
        .iter()
        .copied()
        .find(|c| matcher.labels.get(c).is_some_and(|l| l.name == name))
}

/// What each signature covers.
fn signed(doc: &Document, matcher: &Matcher, notes: &mut Notes) {
    let child = |id: NodeId, name: &str| matcher_child(matcher, doc, id, name);
    let mut content = None;
    for &(id, type_name) in &matcher.typed {
        let (body, signature) = match type_name {
            "Certificate" => ("tbsCertificate", "signatureValue"),
            "CertificateList" => ("tbsCertList", "signatureValue"),
            "CertificationRequest" => ("certificationRequestInfo", "signature"),
            "SignedData" => {
                content = child(id, "encapContentInfo").and_then(|info| child(info, "eContent"));
                continue;
            }
            "SignerInfo" => {
                if let Some(signature) = child(id, "signature") {
                    let covered = child(id, "signedAttrs").into_iter().chain(content);
                    notes.signed.push(Signed {
                        signature,
                        covered: covered.collect(),
                    });
                }
                continue;
            }
            _ => continue,
        };
        if let (Some(body), Some(signature)) = (child(id, body), child(id, signature)) {
            let algorithm = child(id, "signatureAlgorithm");
            notes.signed.push(Signed {
                signature,
                covered: [body].into_iter().chain(algorithm).collect(),
            });
        }
    }
}

/// Ready-made structures: common building blocks with sensible values,
/// and the top-level types with their required fields.
fn templates() -> Vec<Template> {
    let cat = |parts: &[Vec<u8>]| parts.concat();
    let sequence = |parts: &[Vec<u8>]| tlv(0x30, &parts.concat());
    let null = tlv(0x05, &[]);
    let atv =
        |attribute: &str, value: &[u8]| tlv(0x31, &sequence(&[oid(attribute), tlv(0x0c, value)]));
    let extension = |id: &str, critical: bool, value: Vec<u8>| {
        let mut parts = vec![oid(id)];
        if critical {
            parts.push(tlv(0x01, &[0xff]));
        }
        parts.push(tlv(0x04, &value));
        sequence(&parts)
    };
    let skeleton = |name: &str| {
        schema()
            .get(name)
            .map_or_else(Vec::new, |(_, ty)| schema().skeleton(ty))
    };
    let p256 = sequence(&[oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")]);
    let items: Vec<(&'static str, Vec<u8>)> = vec![
        (
            "AlgorithmIdentifier: sha256WithRSAEncryption",
            sequence(&[oid("1.2.840.113549.1.1.11"), null.clone()]),
        ),
        (
            "AlgorithmIdentifier: ecdsa-with-SHA256",
            sequence(&[oid("1.2.840.10045.4.3.2")]),
        ),
        ("Name: CN=example", sequence(&[atv("2.5.4.3", b"example")])),
        (
            "Name attribute (RDN): O=Example",
            atv("2.5.4.10", b"Example"),
        ),
        (
            "Validity",
            sequence(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z")]),
        ),
        (
            "SubjectPublicKeyInfo: EC P-256, empty key",
            sequence(&[p256, tlv(0x03, &[0])]),
        ),
        (
            "Extension: basicConstraints, CA",
            extension("2.5.29.19", true, sequence(&[tlv(0x01, &[0xff])])),
        ),
        (
            "Extension: keyUsage, digitalSignature",
            extension("2.5.29.15", true, tlv(0x03, &[0x07, 0x80])),
        ),
        (
            "Extension: subjectAltName, DNS name",
            extension("2.5.29.17", false, sequence(&[tlv(0x82, b"example.com")])),
        ),
        (
            "Extensions [3] for a certificate",
            tlv(0xa3, &tlv(0x30, &[])),
        ),
        (
            "Attribute: extensionRequest",
            sequence(&[oid("1.2.840.113549.1.9.14"), tlv(0x31, &tlv(0x30, &[]))]),
        ),
        ("Certificate (required fields)", skeleton("Certificate")),
        (
            "CertificationRequest (required fields)",
            skeleton("CertificationRequest"),
        ),
        (
            "CertificateList (required fields)",
            skeleton("CertificateList"),
        ),
        (
            "CMS SignedData in ContentInfo",
            sequence(&[
                oid("1.2.840.113549.1.7.2"),
                tlv(0xa0, &cat(&[skeleton("SignedData")])),
            ]),
        ),
    ];
    items
        .into_iter()
        .map(|(name, bytes)| Template { name, bytes })
        .collect()
}

/// Reports a problem under the rule set a type belongs to.
pub(super) fn severity_for(rule: &str) -> Severity {
    if rule.ends_with(".note") {
        Severity::Info
    } else {
        Severity::Warning
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_closed() {
        assert_eq!(schema().dangling(), Vec::<&str>::new());
        for kind in KINDS {
            assert!(schema().get(kind.id).is_some(), "{}", kind.id);
        }
    }

    #[test]
    fn templates_decode_cleanly() {
        for template in templates() {
            let doc = crate::format::ber::decode(&template.bytes, &Default::default());
            assert_eq!(doc.count(Severity::Error), 0, "{}", template.name);
            assert_eq!(doc.roots.len(), 1, "{}", template.name);
        }
    }
}
