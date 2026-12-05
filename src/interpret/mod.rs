//! Interpretation: what a generic tree means. An interpreter names the
//! nodes of a format's tree (serialNumber, issuer, `alg`), says which
//! values hold nested documents and of what kind, renders values (the
//! names of key-usage bits, times from epoch seconds), checks its own
//! rules, and points out what a signature covers.
//!
//! Interpreters are separate from formats: the same BER tree can be read
//! as a certificate or left alone. Detection proposes a reading for each
//! root; the host of a nested document (the label of a PEM block, the OID
//! of an extension) or the user can say otherwise.

#[cfg(feature = "ber")]
pub mod asn1;
#[cfg(feature = "cbor")]
pub mod cose;
#[cfg(feature = "json")]
pub mod jose;
#[cfg(feature = "ttlv")]
pub mod kmip;
#[cfg(feature = "ber")]
pub mod schema;
pub mod user;

use std::hash::{Hash, Hasher};

use crate::core::{Confidence, Diagnostic, Document, FormatId, Hint, Label, NodeId, Severity};
use crate::format::{RuleSet, Template};

/// A way of reading a root: `Certificate`, shown as "X.509 certificate".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub id: &'static str,
    pub name: &'static str,
}

/// A signature or MAC and the nodes whose bytes it was computed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub signature: NodeId,
    pub covered: Vec<NodeId>,
}

/// A field the schema allows under a node that is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    pub parent: NodeId,
    /// Where among the children of `parent` the field belongs.
    pub index: usize,
    pub name: &'static str,
    /// A minimal encoding of the field.
    pub bytes: Vec<u8>,
}

/// Names of the values a number can take.
pub type ValueNames = &'static [(i64, &'static str)];

/// Everything interpreting a layer produced.
#[derive(Debug, Default)]
pub struct Notes {
    pub labels: Vec<(NodeId, Label)>,
    pub diagnostics: Vec<Diagnostic>,
    pub hints: Vec<Hint>,
    pub signed: Vec<Signed>,
    /// Where the rule set of the format applies, when that is not
    /// everywhere: CMS may be BER except for the parts that are signed.
    pub scope: Option<Vec<NodeId>>,
    /// BIT STRINGs whose bits have names, first bit first.
    pub bits: Vec<(NodeId, &'static [&'static str])>,
    /// Numbers whose values have names.
    pub values: Vec<(NodeId, ValueNames)>,
    pub missing: Vec<Missing>,
}

impl Notes {
    pub fn label(&mut self, id: NodeId, label: Label) {
        self.labels.push((id, label));
    }

    pub fn problem(
        &mut self,
        doc: &Document,
        id: NodeId,
        severity: Severity,
        rule_id: &'static str,
        message: impl Into<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            severity,
            rule_id,
            message: message.into(),
            node: Some(id),
            byte_range: doc.node(id).span.range(),
        });
    }

    pub fn warn(
        &mut self,
        doc: &Document,
        id: NodeId,
        rule_id: &'static str,
        message: impl Into<String>,
    ) {
        self.problem(doc, id, Severity::Warning, rule_id, message);
    }
}

pub trait Interpreter: Sync {
    /// The format whose trees this interpreter reads.
    fn applies_to(&self) -> FormatId;
    /// The kinds offered to the user.
    fn kinds(&self) -> Vec<Kind>;
    /// A kind by its id. More kinds are known than are offered: a host
    /// can name any type of the schema.
    fn kind(&self, id: &str) -> Option<Kind> {
        self.kinds().into_iter().find(|k| k.id == id)
    }
    /// What a root looks like, and how sure that is.
    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)>;
    /// Reads a root as `kind`.
    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes);
    /// The rule set the diagnostics of a kind belong to.
    fn rule_set(&self, kind: &str) -> RuleSet;
    /// Every rule set this interpreter reports under.
    fn rule_sets(&self) -> &'static [RuleSet];
    /// Ready-made structures that can be created under `parent`.
    fn templates(&self, _doc: &Document, _parent: Option<NodeId>) -> Vec<Template> {
        Vec::new()
    }
}

/// The interpreters compiled into this build.
pub fn builtin() -> Vec<Box<dyn Interpreter>> {
    vec![
        #[cfg(feature = "ber")]
        Box::new(asn1::Asn1),
        #[cfg(feature = "cbor")]
        Box::new(cose::Cose),
        #[cfg(feature = "json")]
        Box::new(jose::Jose),
        #[cfg(feature = "jose")]
        Box::new(jose::Compact),
        #[cfg(feature = "ttlv")]
        Box::new(kmip::Kmip),
    ]
}

/// The rule under which a changed signed region is reported. It belongs
/// to no rule set: whether a signature matches is not a question of
/// validity.
pub const SIGNATURE_RULE: &str = "signature.changed";

/// The kind of document a PEM label announces (RFC 7468).
pub fn pem_kind(label: &str) -> Option<&'static str> {
    Some(match label {
        "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => "Certificate",
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => "CertificationRequest",
        "X509 CRL" => "CertificateList",
        "PUBLIC KEY" => "SubjectPublicKeyInfo",
        "RSA PUBLIC KEY" => "RSAPublicKey",
        "RSA PRIVATE KEY" => "RSAPrivateKey",
        "PRIVATE KEY" => "PrivateKeyInfo",
        "ENCRYPTED PRIVATE KEY" => "EncryptedPrivateKeyInfo",
        "EC PRIVATE KEY" => "ECPrivateKey",
        "EC PARAMETERS" => "ECParameters",
        "PKCS7" | "CMS" => "ContentInfo",
        _ => return None,
    })
}

/// Identifies the bytes a signature was made over together with the
/// signature itself, to tell whether either changed.
pub fn signed_digest(doc: &Document, signed: &Signed) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for &id in signed.covered.iter().chain([&signed.signature]) {
        doc.buffer
            .get(doc.node(id).span.range())
            .unwrap_or(&[])
            .hash(&mut hasher);
    }
    hasher.finish()
}

/// Seconds since 1970 as a date and time, for claims such as `exp`.
pub fn epoch_text(seconds: i64) -> Option<String> {
    if !(0..=253_402_300_799).contains(&seconds) {
        return None;
    }
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch() {
        assert_eq!(epoch_text(0).unwrap(), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            epoch_text(1_300_819_380).unwrap(),
            "2011-03-22 18:43:00 UTC"
        );
        assert_eq!(
            epoch_text(1_709_210_096).unwrap(),
            "2024-02-29 12:34:56 UTC"
        );
        assert_eq!(epoch_text(-1), None);
    }
}
