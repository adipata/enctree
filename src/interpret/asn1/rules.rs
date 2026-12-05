//! Rules of X.509, PKCS#10 and CMS that go beyond the shape of the types.

use std::collections::HashSet;

use num_bigint::{BigInt, Sign};

use super::{matcher_child, severity_for};
use crate::core::{Document, NodeId, Value, render::pretty_time};
use crate::interpret::Notes;
use crate::interpret::schema::Matcher;

struct Check<'a> {
    doc: &'a Document,
    matcher: &'a Matcher<'a>,
    notes: &'a mut Notes,
}

impl<'a> Check<'a> {
    fn child(&self, id: NodeId, name: &str) -> Option<NodeId> {
        matcher_child(self.matcher, self.doc, id, name)
    }

    fn report(&mut self, id: NodeId, rule: &'static str, message: impl Into<String>) {
        self.notes
            .problem(self.doc, id, severity_for(rule), rule, message);
    }

    fn bytes(&self, id: NodeId) -> &'a [u8] {
        &self.doc.buffer[self.doc.node(id).span.range()]
    }

    fn int(&self, id: NodeId) -> Option<&'a BigInt> {
        let doc = self.doc;
        match &doc.node(id).value {
            Value::Int(n) => Some(n),
            _ => None,
        }
    }

    /// The number under a field, through an explicit tag if there is one.
    fn number(&self, parent: NodeId, name: &str) -> Option<(NodeId, &'a BigInt)> {
        let field = self.child(parent, name)?;
        let holder = match self.doc.node(field).children.as_slice() {
            [inner] => *inner,
            _ => field,
        };
        Some((holder, self.int(holder)?))
    }

    fn oid(&self, id: NodeId) -> Option<&'a str> {
        let doc = self.doc;
        match &doc.node(id).value {
            Value::Oid(oid) => Some(oid),
            _ => None,
        }
    }

    /// The two copies of the signature algorithm must be the same.
    fn same_algorithm(&mut self, outer: NodeId, body: NodeId, rule: &'static str) {
        if let (Some(inside), Some(outside)) = (
            self.child(body, "signature"),
            self.child(outer, "signatureAlgorithm"),
        ) && self.bytes(inside) != self.bytes(outside)
        {
            self.report(
                outside,
                rule,
                "signatureAlgorithm differs from the signature field of the signed part",
            );
        }
    }

    fn extensions(&mut self, list: NodeId) {
        let doc = self.doc;
        if doc.node(list).children.is_empty() {
            self.report(list, "x509.extensions", "Extensions must not be empty");
        }
        let mut seen = HashSet::new();
        for &extension in &doc.node(list).children {
            let Some(id) = self.child(extension, "extnID") else {
                continue;
            };
            let Some(oid) = self.oid(id) else { continue };
            if !seen.insert(oid) {
                self.report(
                    extension,
                    "x509.extensions",
                    format!("extension {} appears more than once", super::oid_name(oid)),
                );
            }
            let Some(critical) = self.child(extension, "critical") else {
                continue;
            };
            match doc.node(critical).value {
                Value::Bool(false) => self.report(
                    critical,
                    "x509.default",
                    "critical is FALSE, the default: DER leaves it out",
                ),
                Value::Bool(true) if super::x509::extension(oid).is_none() => self.report(
                    extension,
                    "x509.critical.note",
                    format!(
                        "critical extension {} is not one this program interprets",
                        super::oid_name(oid)
                    ),
                ),
                _ => {}
            }
        }
    }

    fn certificate(&mut self, certificate: NodeId) {
        let Some(tbs) = self.child(certificate, "tbsCertificate") else {
            return;
        };
        self.same_algorithm(certificate, tbs, "x509.signature-algorithm");
        let version = self.number(tbs, "version").map(|(id, n)| (id, n.clone()));
        if let Some((id, n)) = &version {
            if *n == BigInt::from(0) {
                self.report(
                    *id,
                    "x509.default",
                    "version is v1, the default: DER leaves it out",
                );
            } else if *n > BigInt::from(2) {
                self.report(
                    *id,
                    "x509.version",
                    format!("there is no version {}", n + 1),
                );
            }
        }
        let version = version.map_or(BigInt::from(0), |(_, n)| n);
        if let Some(extensions) = self.child(tbs, "extensions") {
            if version != BigInt::from(2) {
                self.report(extensions, "x509.version", "extensions need version v3");
            }
            if let [list] = self.doc.node(extensions).children.as_slice() {
                self.extensions(*list);
            }
        }
        for name in ["issuerUniqueID", "subjectUniqueID"] {
            if let Some(unique) = self.child(tbs, name)
                && version == BigInt::from(0)
            {
                self.report(
                    unique,
                    "x509.version",
                    format!("{name} needs version v2 or v3"),
                );
            }
        }
        if let Some((id, serial)) = self.number(tbs, "serialNumber") {
            if serial.sign() != Sign::Plus {
                self.report(id, "x509.serial", "the serial number must be positive");
            } else if self.doc.node(id).span.content_len > 20 {
                self.report(
                    id,
                    "x509.serial",
                    "the serial number is longer than 20 octets",
                );
            }
        }
        if let Some(issuer) = self.child(tbs, "issuer")
            && self.doc.node(issuer).children.is_empty()
        {
            self.report(issuer, "x509.issuer", "the issuer name must not be empty");
        }
        if let Some(validity) = self.child(tbs, "validity") {
            let time = |name: &str| {
                let id = self.child(validity, name)?;
                match &self.doc.node(id).value {
                    Value::Time(text) => pretty_time(text),
                    _ => None,
                }
            };
            if let (Some(from), Some(to)) = (time("notBefore"), time("notAfter"))
                && from > to
            {
                self.report(validity, "x509.validity", "notAfter is before notBefore");
            }
        }
    }

    fn crl(&mut self, list: NodeId) {
        let Some(tbs) = self.child(list, "tbsCertList") else {
            return;
        };
        self.same_algorithm(list, tbs, "x509.signature-algorithm");
        let v2 = self
            .number(tbs, "version")
            .is_some_and(|(_, n)| *n == BigInt::from(1));
        let mut lists = Vec::new();
        if let Some(extensions) = self.child(tbs, "crlExtensions") {
            if !v2 {
                self.report(extensions, "x509.version", "CRL extensions need version v2");
            }
            lists.extend(self.doc.node(extensions).children.first().copied());
        }
        if let Some(revoked) = self.child(tbs, "revokedCertificates") {
            for &entry in &self.doc.node(revoked).children {
                lists.extend(self.child(entry, "crlEntryExtensions"));
            }
        }
        for list in lists {
            self.extensions(list);
        }
    }

    fn request(&mut self, request: NodeId) {
        if let Some(info) = self.child(request, "certificationRequestInfo")
            && let Some((id, version)) = self.number(info, "version")
            && *version != BigInt::from(0)
        {
            self.report(
                id,
                "pkcs.version",
                "the version of a certification request is 0 (v1)",
            );
        }
    }

    /// The object identifiers of the attributes in a set.
    fn attribute_types(&self, set: NodeId) -> Vec<&'a str> {
        let doc = self.doc;
        doc.node(set)
            .children
            .iter()
            .filter_map(|&a| self.oid(*doc.node(a).children.first()?))
            .collect()
    }

    fn signed_data(&mut self, data: NodeId) {
        let digests: Vec<Vec<u8>> = self
            .child(data, "digestAlgorithms")
            .map(|set| {
                self.doc
                    .node(set)
                    .children
                    .iter()
                    .filter_map(|&a| self.doc.node(a).children.first().copied())
                    .map(|oid| self.bytes(oid).to_vec())
                    .collect()
            })
            .unwrap_or_default();
        let Some(signers) = self.child(data, "signerInfos") else {
            return;
        };
        for &signer in &self.doc.node(signers).children.clone() {
            let by_key = self.child(signer, "sid").is_some_and(|sid| {
                self.matcher
                    .labels
                    .get(&sid)
                    .and_then(|l| l.description.as_deref())
                    == Some("subjectKeyIdentifier")
            });
            let wanted = if by_key { 3 } else { 1 };
            if let Some((id, version)) = self.number(signer, "version")
                && *version != BigInt::from(wanted)
            {
                let how = if by_key {
                    "a subject key identifier"
                } else {
                    "issuer and serial number"
                };
                self.report(
                    id,
                    "cms.version",
                    format!("a signer identified by {how} has version {wanted}"),
                );
            }
            if let Some(algorithm) = self.child(signer, "digestAlgorithm")
                && let Some(&oid) = self.doc.node(algorithm).children.first()
                && !digests.iter().any(|d| d == self.bytes(oid))
            {
                self.report(
                    algorithm,
                    "cms.digest-algorithms",
                    "the digest algorithm of the signer is not listed in digestAlgorithms",
                );
            }
            if let Some(attributes) = self.child(signer, "signedAttrs") {
                let types = self.attribute_types(attributes);
                for (oid, name) in [
                    ("1.2.840.113549.1.9.3", "content-type"),
                    ("1.2.840.113549.1.9.4", "message-digest"),
                ] {
                    if !types.contains(&oid) {
                        self.report(
                            attributes,
                            "cms.signed-attributes",
                            format!("signed attributes must include {name}"),
                        );
                    }
                }
            }
        }
    }
}

pub fn check(doc: &Document, matcher: &Matcher, notes: &mut Notes) {
    let mut check = Check {
        doc,
        matcher,
        notes,
    };
    for &(id, type_name) in &matcher.typed {
        match type_name {
            "Certificate" => check.certificate(id),
            "CertificateList" => check.crl(id),
            "CertificationRequest" => check.request(id),
            "SignedData" => check.signed_data(id),
            _ => {}
        }
    }
}
