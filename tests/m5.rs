//! Semantic views: interpreters, their rules and templates, what a
//! signature covers, and verification.
#![cfg(all(
    feature = "ber",
    feature = "pem",
    feature = "cbor",
    feature = "json",
    feature = "jose"
))]
// Some of the samples are only there to be verified.
#![cfg_attr(not(feature = "verify"), allow(dead_code))]

use enctree::core::{
    Confidence, Document, FormatId, InterpChoice, NodePath, Origin, Severity, Source,
};
use enctree::edit::{self, EditOp, Editor, TreePath, Undo};
use enctree::format::{DecodeOpts, Edit, EditorKind};
use enctree::interpret::SIGNATURE_RULE;
use enctree::registry::{Candidate, Registry};
use proptest::prelude::*;

const CERT: &[u8] = include_bytes!("data/cert.der");
const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");
const REQUEST: &[u8] = include_bytes!("data/request.pem");
const CRL: &[u8] = include_bytes!("data/crl.pem");
const CMS: &[u8] = include_bytes!("data/signed.pem");
const BER_CMS: &[u8] = include_bytes!("data/signed-ber.p7m");
const PUBKEY: &[u8] = include_bytes!("data/pubkey.pem");
const SIGN1: &[u8] = include_bytes!("data/sign1-es256.cose");
const SIGN1_UNTAGGED: &[u8] = include_bytes!("data/sign1-untagged.cose");
const SIGN1_X5CHAIN: &[u8] = include_bytes!("data/sign1-x5chain.cose");
const COSE_KEY: &[u8] = include_bytes!("data/key.cose");
const MAC0: &[u8] = include_bytes!("data/mac0.cose");
const JWS: &[u8] = include_bytes!("data/rfc7515-a1.jws");
const JWS_KEY: &[u8] = include_bytes!("data/rfc7515-a1-key.json");
const JWS_ES256: &[u8] = include_bytes!("data/es256-jwk.jws");
const JWS_JSON: &[u8] = include_bytes!("data/jws-signed.json");
const JWKS: &[u8] = include_bytes!("data/jwks.json");

struct Fixture {
    registry: Registry,
    opts: DecodeOpts,
}

fn hex(text: &str) -> Vec<u8> {
    enctree::format::parse_hex(text).unwrap()
}

impl Fixture {
    fn new() -> Self {
        Fixture {
            registry: Registry::builtin(),
            opts: DecodeOpts::default(),
        }
    }

    fn open(&self, bytes: &[u8]) -> Document {
        self.registry
            .open(Source::from_bytes(bytes.to_vec()), &self.opts)
    }

    fn open_as(&self, bytes: &[u8], format: &'static str) -> Document {
        let candidate = Candidate {
            wrapper: None,
            format: FormatId(format),
            confidence: Confidence::None,
        };
        self.registry
            .open_as(Source::from_bytes(bytes.to_vec()), &candidate, &self.opts)
    }

    fn editor(&self) -> Editor<'_> {
        Editor {
            registry: &self.registry,
            opts: &self.opts,
        }
    }

    fn apply(&self, doc: &mut Document, op: EditOp) -> Undo {
        self.editor().apply(doc, &op).expect("edit applies").inverse
    }

    /// Types `text` into an editor of a kind on the node at `at`.
    fn edit(&self, doc: &mut Document, at: &TreePath, kind: EditorKind, text: &str) -> Undo {
        let node = edit::node_at(doc, at).unwrap();
        let (layer, _) = doc.resolve(&node).unwrap();
        let format = self.registry.format(layer.format).unwrap();
        let (index, parent) = at.split_last().unwrap();
        let op = match format.parse_edit(layer, node.id, kind, text).unwrap() {
            Edit::Content(content) => EditOp::SetValue {
                at: at.clone(),
                content,
            },
            Edit::Header(header) => EditOp::SetHeader {
                at: at.clone(),
                header,
            },
            Edit::Node(bytes) => EditOp::ReplaceSubtree {
                parent: parent.to_vec(),
                index: *index,
                count: 1,
                bytes,
            },
        };
        self.apply(doc, op)
    }

    /// Replaces the content of the node at `at` with these bytes.
    fn set(&self, doc: &mut Document, at: &TreePath, hex_text: &str) -> Undo {
        self.apply(
            doc,
            EditOp::SetValue {
                at: at.clone(),
                content: hex(hex_text),
            },
        )
    }

    /// One line for each node: its name, type, value and meaning.
    fn tree(&self, doc: &Document) -> Vec<String> {
        let mut out = Vec::new();
        doc.walk(|path, layer, node| {
            let mut line = "  ".repeat(depth(doc, path));
            if let Some(label) = &node.label {
                line.push_str(&format!("{}: ", label.name));
            }
            line.push_str(&self.registry.type_name(layer, path.id));
            let summary = layer.value_summary(path.id);
            if !summary.is_empty() {
                line.push_str(&format!(" {summary}"));
            }
            if let Some(meaning) = node.label.as_ref().and_then(|l| l.meaning.as_ref()) {
                line.push_str(&format!(" ({meaning})"));
            }
            out.push(line);
        });
        out
    }

    /// The kind of every interpreted root, outermost first.
    fn kinds(&self, doc: &Document) -> Vec<&'static str> {
        let mut out = Vec::new();
        doc.walk(|path, layer, _| {
            out.extend(
                layer
                    .interp
                    .active
                    .iter()
                    .filter(|(root, _)| *root == path.id)
                    .map(|(_, kind)| *kind),
            );
        });
        out
    }

    /// Every diagnostic: rule and message.
    fn problems(&self, doc: &Document) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        doc.walk(|_, _, node| {
            out.extend(
                node.diagnostics
                    .iter()
                    .map(|d| (d.rule_id, d.message.clone())),
            );
        });
        out
    }

    fn rules(&self, doc: &Document) -> Vec<&'static str> {
        self.problems(doc)
            .into_iter()
            .map(|(rule, _)| rule)
            .collect()
    }
}

fn depth(doc: &Document, path: &NodePath) -> usize {
    std::iter::successors(doc.parent_of(path), |p| doc.parent_of(p)).count()
}

/// The `n`th node, in tree order, that an interpreter gave this name.
fn named_nth(doc: &Document, name: &str, n: usize) -> NodePath {
    let mut found = Vec::new();
    doc.walk(|path, _, node| {
        if node.label.as_ref().is_some_and(|l| l.name == name) {
            found.push(path.clone());
        }
    });
    found
        .get(n)
        .unwrap_or_else(|| panic!("no node {n} named {name}"))
        .clone()
}

fn named(doc: &Document, name: &str) -> NodePath {
    named_nth(doc, name, 0)
}

fn at(doc: &Document, name: &str) -> TreePath {
    edit::path_of(doc, &named(doc, name)).unwrap()
}

fn has_line(tree: &[String], line: &str) -> bool {
    tree.iter().any(|l| l.trim_start() == line)
}

// ------------------------------------------------------------ X.509 & co.

#[test]
fn a_certificate_is_named_field_by_field() {
    let f = Fixture::new();
    let doc = f.open(CERT);
    let tree = f.tree(&doc);
    assert_eq!(
        tree[..8],
        [
            "Certificate: SEQUENCE",
            "  tbsCertificate: SEQUENCE",
            "    version: [0]",
            "      version: INTEGER 2 (v3)",
            "    serialNumber: INTEGER 0x69339663FF4C391392098B96…",
            "    signature: SEQUENCE (ecdsa-with-SHA256)",
            "      algorithm: OBJECT IDENTIFIER 1.2.840.10045.4.3.2  ecdsa-with-SHA256",
            "    issuer: SEQUENCE (C=LU, O=enctree test, CN=example.test)",
        ]
    );
    for line in [
        "notBefore: UTCTime 2026-12-05 14:13:27 UTC",
        "subjectPublicKeyInfo: SEQUENCE",
        "parameters: OBJECT IDENTIFIER 1.2.840.10045.3.1.7  prime256v1",
        "Extension: SEQUENCE (basicConstraints, critical)",
        "critical: BOOLEAN TRUE",
        "cA: BOOLEAN TRUE",
        // An implicit tag hides the type; the schema knows it.
        "dNSName: [2] 6578616D706C652E74657374 (example.test)",
        "signatureAlgorithm: SEQUENCE (ecdsa-with-SHA256)",
        "r: INTEGER 0x00A9DCFE0D669A4014458FFA…",
    ] {
        assert!(has_line(&tree, line), "{line} in {tree:#?}");
    }
    // The certificate, each known extension, and the signature value.
    assert_eq!(
        f.kinds(&doc),
        [
            "Certificate",
            "SubjectKeyIdentifier",
            "AuthorityKeyIdentifier",
            "BasicConstraints",
            "GeneralNames",
            "ECDSA-Sig-Value"
        ]
    );
    assert_eq!(doc.interp.rule_sets, [("x509", "X.509")]);
    assert!(f.problems(&doc).is_empty(), "{:?}", f.problems(&doc));
    // The nested encodings are there on the word of the schema.
    let value = doc.resolve(&named(&doc, "extnValue")).unwrap().1;
    assert_eq!(value.embedded.as_ref().unwrap().origin, Origin::Interpreter);
    // Names carry their type where the two differ.
    let issuer = doc.resolve(&named(&doc, "issuer")).unwrap().1;
    assert_eq!(
        issuer.label.as_ref().unwrap().description.as_deref(),
        Some("Name")
    );
    assert_eq!(
        f.registry.kind_name(FormatId("ber"), "Certificate"),
        Some("X.509 certificate")
    );
}

#[test]
fn pem_labels_say_what_the_blocks_are() {
    let f = Fixture::new();
    for (bytes, kind, line) in [
        (BUNDLE, "Certificate", "KeyUsage: BIT STRING"),
        (
            REQUEST,
            "CertificationRequest",
            "subject: SEQUENCE (C=LU, O=enctree test, CN=leaf.example)",
        ),
        (CRL, "CertificateList", "version: INTEGER 1 (v2)"),
        (CMS, "ContentInfo", "ContentInfo: SEQUENCE (id-signedData)"),
        (
            PUBKEY,
            "SubjectPublicKeyInfo",
            "subjectPublicKey: BIT STRING",
        ),
    ] {
        let doc = f.open(bytes);
        assert_eq!(f.kinds(&doc)[0], kind);
        let tree = f.tree(&doc);
        assert!(
            tree.iter().any(|l| l.trim_start().starts_with(line)),
            "{line} in {tree:#?}"
        );
        assert!(
            f.problems(&doc).is_empty(),
            "{kind}: {:?}",
            f.problems(&doc)
        );
    }
    // The bits of a keyUsage by name.
    let tree = f.tree(&f.open(BUNDLE));
    assert!(has_line(
        &tree,
        "KeyUsage: BIT STRING 06 (keyCertSign, cRLSign)"
    ));
    assert!(has_line(
        &tree,
        "KeyUsage: BIT STRING 80 (digitalSignature)"
    ));
    // The CRL number, and the parts of the CMS.
    assert!(has_line(&f.tree(&f.open(CRL)), "CRLNumber: INTEGER 1"));
    let cms = f.tree(&f.open(CMS));
    for line in [
        "sid: SEQUENCE",
        "signedAttrs: [0]",
        "Attribute: SEQUENCE (contentType)",
        "Attribute: SEQUENCE (messageDigest)",
        "certificate: SEQUENCE",
    ] {
        assert!(has_line(&cms, line), "{line} in {cms:#?}");
    }

    // A label that is wrong for the content: the content is read as the
    // label says, and what does not fit is reported.
    let request = String::from_utf8(REQUEST.to_vec())
        .unwrap()
        .replace("CERTIFICATE REQUEST", "CERTIFICATE");
    let doc = f.open(request.as_bytes());
    assert_eq!(f.kinds(&doc)[0], "Certificate");
    assert!(f.rules(&doc).contains(&"x509.schema"));
    let inner = &doc.node(doc.roots[0]).embedded.as_ref().unwrap().doc;
    assert!(inner.subtree_misread(inner.roots[0]));
    assert_eq!(doc.count(Severity::Error), 0);
}

#[test]
fn key_formats_are_told_from_their_shape() {
    let f = Fixture::new();
    // Not real keys: the structures with small numbers in them.
    let rsa = hex("301b 020100 020121 020103 020107 020103 02010b 020101 020101 020101");
    let doc = f.open_as(&rsa, "ber");
    assert_eq!(f.kinds(&doc), ["RSAPrivateKey"]);
    let tree = f.tree(&doc);
    assert_eq!(tree[1], "  version: INTEGER 0 (two-prime)");
    assert_eq!(tree[4], "  privateExponent: INTEGER 7");

    // PKCS#8 around an Ed25519 key: the inner OCTET STRING is known,
    // by the algorithm, as the key of that curve.
    let pkcs8 = hex("302e 020100 3005 0603 2b6570 0422 0420 \
         0000000000000000000000000000000000000000000000000000000000000000");
    let doc = f.open_as(&pkcs8, "ber");
    assert_eq!(f.kinds(&doc), ["PrivateKeyInfo", "Ed25519-PrivateKey"]);
    assert!(has_line(
        &f.tree(&doc),
        "privateKeyAlgorithm: SEQUENCE (id-Ed25519)"
    ));

    // PKCS#8 around an RSA key.
    let inner = enctree::format::ber::edit::octet_string(&rsa);
    let pkcs8 = [hex("3030 020100 300d 0609 2a864886f70d010101 0500"), inner].concat();
    let doc = f.open_as(&pkcs8, "ber");
    assert_eq!(f.kinds(&doc), ["PrivateKeyInfo", "RSAPrivateKey"]);

    // SEC1 with its optional parts.
    let ec = hex("3013 020101 0401 2a a00a 0608 2a8648ce3d030107");
    let doc = f.open_as(&ec, "ber");
    assert_eq!(f.kinds(&doc), ["ECPrivateKey"]);
    assert!(has_line(
        &f.tree(&doc),
        "parameters: OBJECT IDENTIFIER 1.2.840.10045.3.1.7  prime256v1"
    ));

    // Two integers could be anything: nothing is claimed.
    let doc = f.open_as(&hex("3006 020103 020105"), "ber");
    assert!(f.kinds(&doc).is_empty());
    assert!(doc.node(doc.roots[0]).label.is_none());
}

#[test]
fn what_breaks_the_rules_is_reported() {
    let f = Fixture::new();
    let mut doc = f.open(CERT);
    let clean = doc.buffer.clone();

    // Version 1 cannot have extensions; and v1 is the default.
    let version = edit::path_of(&doc, &named_nth(&doc, "version", 1)).unwrap();
    let undo = f.edit(&mut doc, &version, EditorKind::Number, "0");
    let rules = f.rules(&doc);
    assert!(rules.contains(&"x509.version"), "{rules:?}");
    assert!(rules.contains(&"x509.default"), "{rules:?}");
    assert!(doc.subtree_misread(doc.roots[0]));
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, clean);
    assert!(f.rules(&doc).is_empty());
    assert!(!doc.subtree_misread(doc.roots[0]));

    // The two copies of the signature algorithm must agree.
    let algorithm = edit::path_of(&doc, &named_nth(&doc, "algorithm", 0)).unwrap();
    let undo = f.edit(&mut doc, &algorithm, EditorKind::Oid, "1.2.840.10045.4.3.3");
    assert!(f.rules(&doc).contains(&"x509.signature-algorithm"));
    f.editor().revert(&mut doc, &undo).unwrap();

    // A serial number must be positive.
    let serial = at(&doc, "serialNumber");
    let undo = f.edit(&mut doc, &serial, EditorKind::Number, "-5");
    assert!(f.rules(&doc).contains(&"x509.serial"));
    f.editor().revert(&mut doc, &undo).unwrap();

    // The same extension twice.
    let extension = at(&doc, "Extension");
    let (index, parent) = extension.split_last().unwrap();
    let bytes = edit::encoding(&doc, &named(&doc, "Extension"))
        .unwrap()
        .to_vec();
    let undo = f.apply(
        &mut doc,
        EditOp::Insert {
            parent: parent.to_vec(),
            index: *index,
            bytes,
        },
    );
    let problems = f.problems(&doc);
    assert!(
        problems.contains(&(
            "x509.extensions",
            "extension subjectKeyIdentifier appears more than once".to_string()
        )),
        "{problems:?}"
    );
    f.editor().revert(&mut doc, &undo).unwrap();

    // A field that is missing. What no longer fits is not taken for a
    // certificate unless somebody says it is one.
    f.registry
        .set_interpretation(&mut doc, InterpChoice::User("Certificate"));
    let (index, parent) = at(&doc, "subjectPublicKeyInfo")
        .split_last()
        .map(|(i, p)| (*i, p.to_vec()))
        .unwrap();
    f.apply(
        &mut doc,
        EditOp::Delete {
            parent,
            index,
            count: 1,
        },
    );
    let problems = f.problems(&doc);
    assert!(
        problems.contains(&("x509.schema", "subjectPublicKeyInfo is missing".to_string())),
        "{problems:?}"
    );
    // Schema problems are warnings: the bytes still decode.
    assert_eq!(doc.count(Severity::Error), 0);
}

#[test]
fn an_extension_is_read_by_its_identifier() {
    let f = Fixture::new();
    let mut doc = f.open(CERT);
    // basicConstraints, the third extension.
    let id = edit::path_of(&doc, &named_nth(&doc, "extnID", 2)).unwrap();
    assert!(f.kinds(&doc).contains(&"BasicConstraints"));
    // Called keyUsage, its value no longer fits.
    f.edit(&mut doc, &id, EditorKind::Oid, "keyUsage");
    assert!(!f.kinds(&doc).contains(&"BasicConstraints"));
    assert!(f.kinds(&doc).contains(&"KeyUsage"));
    let problems = f.problems(&doc);
    assert!(
        problems.contains(&(
            "x509.schema",
            "BIT STRING expected, found SEQUENCE".to_string()
        )),
        "{problems:?}"
    );
    // Under an identifier nobody knows, the value is only a guess again.
    f.edit(&mut doc, &id, EditorKind::Oid, "1.2.3.4");
    assert!(!f.kinds(&doc).contains(&"KeyUsage"));
    assert!(!f.rules(&doc).contains(&"x509.schema"));
}

#[test]
fn cms_is_held_to_der_only_where_it_is_signed() {
    let f = Fixture::new();
    let mut doc = f.open(BER_CMS);
    assert_eq!(f.kinds(&doc)[0], "ContentInfo");
    // Indefinite lengths all around, and no complaint.
    assert!(f.rules(&doc).iter().all(|r| !r.starts_with("der.")));
    assert!(!doc.subtree_invalid(doc.roots[0]));

    // In the signed attributes, DER is required: an attribute value
    // written with a padded length is reported.
    let digest = named(&doc, "MessageDigest");
    let bytes = edit::encoding(&doc, &digest).unwrap().to_vec();
    assert_eq!(bytes[..2], [0x04, 0x20]);
    let padded = [&[0x04, 0x81, 0x20][..], &bytes[2..]].concat();
    let path = edit::path_of(&doc, &digest).unwrap();
    let (index, parent) = path.split_last().unwrap();
    f.apply(
        &mut doc,
        EditOp::ReplaceSubtree {
            parent: parent.to_vec(),
            index: *index,
            count: 1,
            bytes: padded,
        },
    );
    assert!(f.rules(&doc).contains(&"der.length"), "{:?}", f.rules(&doc));
    assert!(doc.subtree_invalid(doc.roots[0]));
}

#[test]
fn missing_fields_are_offered_in_their_place() {
    let f = Fixture::new();
    let doc = f.open(CERT);
    let reading = f.registry.read(&doc);
    let tbs = named(&doc, "tbsCertificate").id;
    let offered: Vec<(&str, usize)> = reading
        .notes
        .missing
        .iter()
        .filter(|m| m.parent == tbs)
        .map(|m| (m.name, m.index))
        .collect();
    // Between the public key and the extensions.
    assert_eq!(offered, [("issuerUniqueID", 7), ("subjectUniqueID", 7)]);
    let unique = reading
        .notes
        .missing
        .iter()
        .find(|m| m.parent == tbs)
        .unwrap();
    assert_eq!(unique.bytes, [0x81, 0x01, 0x00]);

    // Every interpreter template decodes cleanly in its format.
    for interpreter in f.registry.interpreters() {
        let format = interpreter.applies_to();
        let empty = f.registry.new_document(format);
        for template in interpreter.templates(&empty, None) {
            let doc = f.open_as(&template.bytes, format.0);
            assert_eq!(doc.count(Severity::Error), 0, "{}", template.name);
            assert_eq!(doc.format, format, "{}", template.name);
        }
    }
    // The skeletons are read as what they are named.
    let templates = f
        .registry
        .templates(&f.registry.new_document(FormatId("cbor")), None);
    let sign1 = templates
        .iter()
        .find(|t| t.name.starts_with("COSE_Sign1"))
        .unwrap();
    assert_eq!(f.kinds(&f.open_as(&sign1.bytes, "cbor"))[0], "COSE_Sign1");
    let templates = f
        .registry
        .templates(&f.registry.new_document(FormatId("ber")), None);
    assert_eq!(templates[0].name, "SEQUENCE");
    let certificate = templates
        .iter()
        .find(|t| t.name.starts_with("Certificate"))
        .unwrap();
    let doc = f.open_as(&certificate.bytes, "ber");
    assert_eq!(f.kinds(&doc), ["Certificate"]);
    assert!(
        f.problems(&doc)
            .iter()
            .all(|(rule, _)| *rule != "x509.schema")
    );
}

// ------------------------------------------------------------------ COSE

#[test]
fn cose_headers_and_algorithms_have_names() {
    let f = Fixture::new();
    let doc = f.open(SIGN1_X5CHAIN);
    assert_eq!(
        f.kinds(&doc),
        [
            "COSE_Sign1",
            "COSE header",
            "Certificate",
            "SubjectKeyIdentifier",
            "AuthorityKeyIdentifier",
            "BasicConstraints",
            "GeneralNames",
            "ECDSA-Sig-Value",
            "CWT"
        ]
    );
    let tree = f.tree(&doc);
    for line in [
        "COSE_Sign1: tag(18)",
        "alg: entry (ES256)",
        "x5chain: entry",
        "iss: entry",
        "exp: entry (2027-03-21 02:46:24 UTC)",
    ] {
        assert!(has_line(&tree, line), "{line} in {tree:#?}");
    }
    assert!(f.problems(&doc).is_empty(), "{:?}", f.problems(&doc));

    // Header rules: a parameter in both buckets, crit outside the
    // protected one, and an empty map where no bytes belong.
    let doc = f.open_as(&hex("d2 84 43a10126 a2 0126 0281 01 40 40"), "cbor");
    let rules = f.rules(&doc);
    assert!(rules.contains(&"cose.duplicate-header"), "{rules:?}");
    assert!(rules.contains(&"cose.crit"), "{rules:?}");
    let doc = f.open_as(&hex("d2 84 41a0 a0 40 40"), "cbor");
    assert!(f.rules(&doc).contains(&"cose.protected-empty"));
    // A part of the wrong type.
    let doc = f.open_as(&hex("d2 84 40 a0 40 01"), "cbor");
    assert!(f.problems(&doc).contains(&(
        "cose.structure",
        "signature must be a byte string".to_string()
    )));
}

#[test]
fn an_untagged_cose_message_is_what_the_user_says() {
    let f = Fixture::new();
    // The algorithm says signature: Sign1 is proposed.
    let mut doc = f.open(SIGN1_UNTAGGED);
    assert_eq!(f.kinds(&doc)[0], "COSE_Sign1");
    assert!(
        has_line(&f.tree(&doc), "signature: bstr 2E7D8B1B8F3A6B0B…")
            || f.tree(&doc)
                .iter()
                .any(|l| l.trim_start().starts_with("signature: bstr"))
    );

    // Read as a MAC instead, the last part is a tag.
    f.registry
        .set_interpretation(&mut doc, InterpChoice::User("COSE_Mac0"));
    assert_eq!(f.kinds(&doc)[0], "COSE_Mac0");
    assert!(
        f.tree(&doc)
            .iter()
            .any(|l| l.trim_start().starts_with("tag: bstr"))
    );

    // Not at all: only what the shape gives away is left.
    f.registry.set_interpretation(&mut doc, InterpChoice::Off);
    assert!(doc.interp.active.is_empty());
    let tree = f.tree(&doc);
    assert!(!tree.iter().any(|l| l.contains("tag: ")), "{tree:#?}");
    assert!(
        tree.iter()
            .any(|l| l.trim_start().starts_with("protected: bstr"))
    );

    // Without an algorithm that tells, nothing is claimed.
    let doc = f.open_as(&hex("84 40 a0 40 40"), "cbor");
    assert!(doc.interp.active.is_empty());
    let detected = f.registry.detect_kind(&doc, doc.roots[0]).unwrap();
    assert_eq!((detected.0.id, detected.1), ("COSE_Sign1", Confidence::Low));
}

#[test]
fn cose_keys_and_cwt_claims_are_named() {
    let f = Fixture::new();
    let doc = f.open(COSE_KEY);
    assert_eq!(f.kinds(&doc), ["COSE_Key"]);
    let tree = f.tree(&doc);
    for line in [
        "COSE_Key: map",
        "kty: entry (EC2)",
        "kid: entry",
        "crv: entry (P-256)",
        "x: entry",
        "y: entry",
    ] {
        assert!(has_line(&tree, line), "{line} in {tree:#?}");
    }
    assert!(f.problems(&doc).is_empty());

    // An EC2 key without its coordinates.
    let doc = f.open_as(&hex("a2 0102 2001"), "cbor");
    assert_eq!(
        f.problems(&doc),
        [("cose.key", "a key of type EC2 needs x, y".to_string())]
    );
    // An RSA key names the same labels differently.
    let doc = f.open_as(&hex("a3 0103 20 4101 21 43010001"), "cbor");
    assert!(has_line(&f.tree(&doc), "n: entry"));
    assert!(has_line(&f.tree(&doc), "e: entry"));

    // CWT claims, with times.
    let doc = f.open_as(&hex("a3 01 63616263 04 1a 5612aeb0 05 1a 5610d9f0"), "cbor");
    assert_eq!(f.kinds(&doc), ["CWT"]);
    assert!(has_line(
        &f.tree(&doc),
        "exp: entry (2015-10-05 17:09:04 UTC)"
    ));
    assert!(f.problems(&doc).is_empty());
    // Expired before it starts.
    let doc = f.open_as(&hex("a2 04 01 05 02"), "cbor");
    assert_eq!(f.rules(&doc), ["cwt.claims"]);

    // A map that is neither is left alone.
    let doc = f.open_as(&hex("a2 0102 0304"), "cbor");
    assert!(doc.interp.active.is_empty());
}

// ------------------------------------------------------------------ JOSE

#[test]
fn jose_headers_keys_and_claims_are_named() {
    let f = Fixture::new();
    let doc = f.open(JWS);
    assert_eq!(f.kinds(&doc), ["JWS compact", "JOSE header", "JWT claims"]);
    let tree = f.tree(&doc);
    assert!(has_line(&tree, "alg: string HS256 (HMAC using SHA-256)"));
    assert!(has_line(
        &tree,
        "exp: number 1300819380 (2011-03-22 18:43:00 UTC)"
    ));
    let alg = doc.resolve(&named(&doc, "alg")).unwrap().1;
    assert_eq!(
        alg.label.as_ref().unwrap().description.as_deref(),
        Some("Algorithm")
    );

    let doc = f.open(JWKS);
    assert_eq!(f.kinds(&doc), ["JWKS"]);
    let tree = f.tree(&doc);
    assert!(
        has_line(&tree, "n: string (2048-bit modulus)")
            || tree.iter().any(|l| l.contains("(2048-bit modulus)")),
        "{tree:#?}"
    );
    assert!(
        tree.iter()
            .any(|l| l.trim_start().starts_with("e: string AQAB (65537)"))
    );
    assert!(f.problems(&doc).is_empty());

    // A key with parts missing, a private part, and padding.
    let doc = f.open(br#"{"kty": "EC", "crv": "P-256", "x": "AQ==", "d": "AQ"}"#);
    assert_eq!(f.kinds(&doc), ["JWK"]);
    let problems = f.problems(&doc);
    assert_eq!(
        problems,
        [
            ("jose.jwk", "a key of type EC needs y".to_string()),
            ("jose.jwk", "x is base64url without padding".to_string()),
            ("jose.private-key", "d is private key material".to_string()),
        ]
    );
    // A note is not a broken rule.
    let doc = f.open(br#"{"kty": "oct", "k": "AQ"}"#);
    assert_eq!(f.rules(&doc), ["jose.private-key"]);
    assert!(!doc.subtree_misread(doc.roots[0]));

    // Claims of the wrong type, and a header without an algorithm.
    let doc = f.open(br#"{"iss": 5, "exp": "soon", "nbf": 10}"#);
    assert_eq!(f.kinds(&doc), ["JWT claims"]);
    assert_eq!(f.rules(&doc), ["jwt.claims", "jwt.claims"]);
    let mut doc = f.open(br#"{"typ": "JWT"}"#);
    assert!(doc.interp.active.is_empty());
    f.registry
        .set_interpretation(&mut doc, InterpChoice::User("JOSE header"));
    assert_eq!(
        f.problems(&doc),
        [("jose.alg", "the header has no alg".to_string())]
    );

    // The JSON serialisation: its parts, and both headers.
    let doc = f.open(JWS_JSON);
    assert_eq!(f.kinds(&doc)[0], "JWS");
    let payload = doc.resolve(&named(&doc, "payload")).unwrap().1;
    assert_eq!(
        payload.label.as_ref().unwrap().description.as_deref(),
        Some("JWS payload, base64url")
    );
    assert!(f.kinds(&doc).contains(&"JOSE header"));
    assert!(f.kinds(&doc).contains(&"Certificate"));
}

// ------------------------------------------------- signed regions, verify

fn stale(f: &Fixture, doc: &Document) -> usize {
    f.rules(doc)
        .iter()
        .filter(|r| **r == SIGNATURE_RULE)
        .count()
}

#[test]
fn an_edit_under_a_signature_marks_the_signature() {
    let f = Fixture::new();
    let mut doc = f.open(CERT);
    assert_eq!(stale(&f, &doc), 0);
    let serial = at(&doc, "serialNumber");
    let undo = f.edit(&mut doc, &serial, EditorKind::Number, "5");
    // On the signature node, as a warning.
    let signature = doc.resolve(&named(&doc, "signatureValue")).unwrap().1;
    assert_eq!(signature.diagnostics.len(), 1);
    assert_eq!(
        signature.diagnostics[0].message,
        "content changed, signature no longer matches"
    );
    assert_eq!(signature.diagnostics[0].severity, Severity::Warning);
    // It is not a matter of validity.
    assert!(!doc.subtree_misread(doc.roots[0]));
    // Saving does not make the signature match.
    edit::mark_saved(&mut doc);
    f.registry.refresh(&mut doc);
    assert_eq!(stale(&f, &doc), 1);
    // Taking the edit back does.
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, CERT);
    assert_eq!(stale(&f, &doc), 0);

    // So does an edit of the signature itself, here from inside the
    // nested ECDSA value.
    let r = at(&doc, "r");
    f.edit(&mut doc, &r, EditorKind::Number, "5");
    assert_eq!(stale(&f, &doc), 1);

    // Outside what is signed, nothing is flagged: text around a PEM
    // block.
    let mut doc = f.open(BUNDLE);
    f.apply(
        &mut doc,
        EditOp::Delete {
            parent: vec![],
            index: 0,
            count: 1,
        },
    );
    assert_eq!(stale(&f, &doc), 0);
    // An edit in one certificate of the bundle marks that one only.
    let serial = at(&doc, "serialNumber");
    f.edit(&mut doc, &serial, EditorKind::Number, "5");
    assert_eq!(stale(&f, &doc), 1);
}

#[test]
fn signatures_in_every_format_know_what_they_cover() {
    let f = Fixture::new();
    // JWS: a claim changed in the payload, two layers down.
    let mut doc = f.open(JWS);
    let iss = at(&doc, "iss");
    f.edit(&mut doc, &iss, EditorKind::Text, "eve");
    let signature = doc.node(doc.roots[2]);
    assert_eq!(signature.diagnostics.len(), 1);
    assert_eq!(signature.diagnostics[0].rule_id, SIGNATURE_RULE);

    // COSE: the algorithm in the protected header.
    let mut doc = f.open(SIGN1);
    let alg = edit::path_of(&doc, &named(&doc, "alg")).unwrap();
    let value: TreePath = alg.iter().copied().chain([1]).collect();
    f.edit(&mut doc, &value, EditorKind::Number, "-35");
    let signature = doc.resolve(&named(&doc, "signature")).unwrap().1;
    assert_eq!(signature.diagnostics.len(), 1);
    // The unprotected header is not signed.
    let mut doc = f.open(SIGN1);
    let kid = edit::path_of(&doc, &named(&doc, "kid")).unwrap();
    let value: TreePath = kid.iter().copied().chain([1]).collect();
    f.set(&mut doc, &value, "3232");
    assert_eq!(stale(&f, &doc), 0);

    // CMS: the content is vouched for by the signed attributes.
    let mut doc = f.open(CMS);
    // The content is written in pieces: the first of them.
    let content: TreePath = edit::path_of(&doc, &named_nth(&doc, "eContent", 1))
        .unwrap()
        .into_iter()
        .chain([0])
        .collect();
    f.set(&mut doc, &content, "00");
    assert_eq!(stale(&f, &doc), 1);

    // The JSON serialisation.
    let mut doc = f.open(JWS_JSON);
    let exp = at(&doc, "exp");
    f.edit(&mut doc, &exp, EditorKind::Number, "1");
    // The JWS signature, not the one of the certificate in x5c.
    assert_eq!(stale(&f, &doc), 1);
    let signature = doc.roots[0..]
        .iter()
        .find_map(|&root| doc.child_named(root, "signature"))
        .map(|id| doc.node(id))
        .unwrap();
    assert_eq!(signature.diagnostics.len(), 1);
}

#[cfg(feature = "verify")]
mod verification {
    use super::*;
    use enctree::verify::{self, Outcome};

    fn check(f: &Fixture, bytes: &[u8], keys: &[&[u8]]) -> Vec<Outcome> {
        let doc = f.open(bytes);
        let others: Vec<Document> = keys.iter().map(|k| f.open(k)).collect();
        let named: Vec<(String, &Document)> = others
            .iter()
            .enumerate()
            .map(|(i, d)| (format!("key-{i}"), d))
            .collect();
        verify::verify(&doc, "file", &named)
    }

    fn one(f: &Fixture, bytes: &[u8], keys: &[&[u8]]) -> (Option<bool>, String) {
        let outcomes = check(f, bytes, keys);
        assert_eq!(outcomes.len(), 1, "{outcomes:#?}");
        (outcomes[0].ok, outcomes[0].message.clone())
    }

    #[test]
    fn self_signed_certificates_verify_with_their_own_key() {
        let f = Fixture::new();
        for (bytes, algorithm) in [
            (CERT, "ecdsa-with-SHA256"),
            (
                &include_bytes!("data/rsa-root.pem")[..],
                "sha256WithRSAEncryption",
            ),
            (include_bytes!("data/pss-root.pem"), "id-RSASSA-PSS"),
            (include_bytes!("data/ed25519-root.pem"), "id-Ed25519"),
            (include_bytes!("data/p384-root.pem"), "ecdsa-with-SHA384"),
        ] {
            assert_eq!(
                one(&f, bytes, &[]),
                (
                    Some(true),
                    format!(
                        "signature over tbsCertificate ({algorithm}) verifies with the \
                         certificate's own subject key (self-signed)"
                    )
                )
            );
        }
        // A request is signed with the key it carries.
        let (ok, message) = one(&f, REQUEST, &[]);
        assert_eq!(ok, Some(true));
        assert!(message.ends_with("verifies with the public key in the request"));
    }

    #[test]
    fn a_chain_verifies_link_by_link() {
        let f = Fixture::new();
        // Leaf, intermediate, root in one file: each with the next.
        let outcomes = check(&f, BUNDLE, &[]);
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes.iter().all(|o| o.ok == Some(true)), "{outcomes:#?}");
        assert!(outcomes[0].message.ends_with(
            "verifies with the subject key of certificate C=LU, O=enctree test, \
             CN=enctree test intermediate in file"
        ));
        assert!(outcomes[2].message.contains("self-signed"));

        // Alone, a leaf cannot be checked; with its issuer open, it can.
        let leaf = include_bytes!("data/rsa-leaf.pem");
        let (ok, message) = one(&f, leaf, &[]);
        assert_eq!(ok, None);
        assert!(message.contains("not checked: no key for it"), "{message}");
        let (ok, message) = one(&f, leaf, &[include_bytes!("data/rsa-root.pem")]);
        assert_eq!(ok, Some(true));
        assert!(message.ends_with("CN=rsa root in key-0"), "{message}");
        // A certificate of another name is not the issuer: not tried.
        assert_eq!(one(&f, leaf, &[CERT]).0, None);
        // The CRL of the root.
        assert_eq!(one(&f, CRL, &[]).0, None);
        let (ok, message) = one(&f, CRL, &[BUNDLE]);
        assert_eq!(ok, Some(true));
        assert!(message.starts_with("signature over tbsCertList (ecdsa-with-SHA256)"));
    }

    #[test]
    fn a_changed_certificate_fails_and_says_so() {
        let f = Fixture::new();
        let mut doc = f.open(CERT);
        let serial = at(&doc, "serialNumber");
        let undo = f.edit(&mut doc, &serial, EditorKind::Number, "5");
        let outcomes = verify::verify(&doc, "file", &[]);
        assert_eq!(outcomes[0].ok, Some(false));
        assert!(
            outcomes[0]
                .message
                .contains("does NOT verify with the certificate's own")
        );
        verify::record(&f.registry, &mut doc, &outcomes);
        assert_eq!(doc.verified.len(), 1);
        assert_eq!(doc.verified[0].node, named(&doc, "signatureValue").id);
        assert_eq!(stale(&f, &doc), 1);

        // Any edit forgets what was verified.
        f.editor().revert(&mut doc, &undo).unwrap();
        assert!(doc.verified.is_empty());
        let outcomes = verify::verify(&doc, "file", &[]);
        verify::record(&f.registry, &mut doc, &outcomes);
        assert_eq!(doc.verified[0].ok, Some(true));
    }

    #[test]
    fn a_signature_that_verifies_is_no_longer_stale() {
        let f = Fixture::new();
        // The fixture carries a placeholder signature; the real one is
        // loaded over it, as after signing again elsewhere.
        let mut doc = f.open(SIGN1);
        let good = doc.buffer.clone();
        let signature = edit::path_of(&doc, &named(&doc, "signature")).unwrap();
        f.set(&mut doc, &signature, &"00".repeat(64));
        assert_eq!(stale(&f, &doc), 1);
        let key = f.open(COSE_KEY);
        let keys = [("key.cose".to_string(), &key)];
        let outcomes = verify::verify(&doc, "file", &keys);
        assert_eq!(outcomes[0].ok, Some(false));
        verify::record(&f.registry, &mut doc, &outcomes);
        assert_eq!(stale(&f, &doc), 1);

        let real = hex(&enctree::format::hex_text(&good[good.len() - 64..]));
        f.apply(
            &mut doc,
            EditOp::SetValue {
                at: signature,
                content: real,
            },
        );
        edit::mark_saved(&mut doc);
        f.registry.refresh(&mut doc);
        // Back to the bytes that were read: as good as untouched.
        assert_eq!(stale(&f, &doc), 0);

        // A signature that was never the file's own: stale until checked.
        // (The first node of that name is a field of the certificate.)
        let mut doc = f.open(SIGN1_X5CHAIN);
        let signature = edit::path_of(&doc, &named_nth(&doc, "signature", 1)).unwrap();
        f.set(&mut doc, &signature, &"11".repeat(64));
        assert_eq!(stale(&f, &doc), 1);
    }

    #[test]
    fn cms_signers_verify_with_the_certificate_they_carry() {
        let f = Fixture::new();
        for bytes in [CMS, BER_CMS] {
            let outcomes = check(&f, bytes, &[]);
            let signer = outcomes.last().unwrap();
            assert_eq!(signer.ok, Some(true), "{outcomes:#?}");
            assert_eq!(
                signer.message,
                "CMS signature over the signed attributes verifies with the subject key of \
                 certificate C=LU, O=enctree test, CN=leaf.example carried in the message; \
                 the message-digest attribute matches the content"
            );
        }
        // The content changed: the signature over the attributes still
        // holds, the digest in them does not.
        let mut doc = f.open(CMS);
        // The content is written in pieces: the first of them.
        let content: TreePath = edit::path_of(&doc, &named_nth(&doc, "eContent", 1))
            .unwrap()
            .into_iter()
            .chain([0])
            .collect();
        f.set(&mut doc, &content, "00");
        let outcomes = verify::verify(&doc, "file", &[]);
        let signer = outcomes.last().unwrap();
        assert_eq!(signer.ok, Some(false));
        assert!(
            signer
                .message
                .ends_with("but the message-digest attribute is not the digest of the content")
        );
    }

    #[test]
    fn jose_signatures_verify_with_keys_from_headers_and_key_sets() {
        let f = Fixture::new();
        // The key in the header.
        let (ok, message) = one(&f, JWS_ES256, &[]);
        assert_eq!(ok, Some(true));
        assert!(message.ends_with("(ES256) verifies with the JWK in the header"));
        // By key identifier, from a set.
        for (bytes, algorithm, kid) in [
            (&include_bytes!("data/rs256.jws")[..], "RS256", "rsa-1"),
            (include_bytes!("data/ps256.jws"), "PS256", "rsa-1"),
            (include_bytes!("data/eddsa.jws"), "EdDSA", "ed-1"),
            (include_bytes!("data/es384.jws"), "ES384", "p384-1"),
        ] {
            assert_eq!(one(&f, bytes, &[]).0, None);
            assert_eq!(
                one(&f, bytes, &[JWKS]),
                (
                    Some(true),
                    format!(
                        "JWS signature over the protected header and the payload \
                         ({algorithm}) verifies with the JWK {kid:?} in key-0"
                    )
                )
            );
        }
        // HMAC, with the key of RFC 7515 appendix A.1.
        assert_eq!(one(&f, JWS, &[JWS_KEY]).0, Some(true));
        // A key that is not the one: nothing is claimed either way.
        let other = br#"{"kty": "oct", "k": "AAAA"}"#;
        let (ok, message) = one(&f, JWS, &[other]);
        assert_eq!(ok, None);
        assert!(
            message.contains("that may not be the signer's key"),
            "{message}"
        );

        // The JSON serialisation, with the certificate in x5c; that
        // certificate is checked as well.
        let outcomes = check(&f, JWS_JSON, &[]);
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|o| o.ok == Some(true)), "{outcomes:#?}");
        assert!(outcomes[0].message.ends_with("CN=jws signer in x5c"));
        // A placeholder signature fails against the key it names.
        let outcomes = check(&f, include_bytes!("data/jws-flattened.json"), &[]);
        assert_eq!(outcomes[0].ok, Some(false));

        // alg none is not a signature: there is nothing to check.
        assert!(check(&f, b"eyJhbGciOiJub25lIn0.e30.", &[JWKS]).is_empty());
    }

    #[test]
    fn cose_signatures_and_macs_verify() {
        let f = Fixture::new();
        assert_eq!(one(&f, SIGN1, &[]).0, None);
        assert_eq!(
            one(&f, SIGN1, &[COSE_KEY]),
            (
                Some(true),
                "COSE signature over the protected header and the payload (ES256) verifies \
                 with the COSE_Key in key-0"
                    .to_string()
            )
        );
        // Untagged, and with the key as a PEM public key.
        let (ok, message) = one(&f, SIGN1_UNTAGGED, &[include_bytes!("data/ec-pubkey.pem")]);
        assert_eq!(ok, Some(true));
        assert!(message.ends_with("the public key in key-0"));
        // The MAC, with a JWK as the key.
        let (ok, message) = one(&f, MAC0, &[JWS_KEY]);
        assert_eq!(ok, Some(true));
        assert!(message.starts_with("COSE tag over the protected header and the payload"));
        // The key named by x5chain is the one that counts.
        let outcomes = check(&f, SIGN1_X5CHAIN, &[COSE_KEY]);
        assert_eq!(outcomes[0].ok, Some(false));
        assert!(
            outcomes[0]
                .message
                .contains("does NOT verify with the subject key")
        );
        // An algorithm this program does not have.
        let doc = hex("d2 84 44a101382e a0 40 40");
        let (ok, message) = one(&f, &doc, &[COSE_KEY]);
        assert_eq!(ok, None);
        assert!(message.ends_with("not checked: the algorithm ES256K is not supported"));
        // A detached payload.
        let (_, message) = one(&f, &hex("d2 84 43a10126 a0 f6 40"), &[COSE_KEY]);
        assert!(message.contains("the payload is detached"));
    }

    #[test]
    fn keys_are_found_in_every_kind_of_file() {
        let f = Fixture::new();
        let count = |bytes: &[u8]| verify::keys(&f.open(bytes), "file").len();
        assert_eq!(count(CERT), 1);
        assert_eq!(count(BUNDLE), 3);
        assert_eq!(count(PUBKEY), 1);
        assert_eq!(count(REQUEST), 1);
        assert_eq!(count(JWKS), 3);
        assert_eq!(count(JWS_KEY), 1);
        assert_eq!(count(COSE_KEY), 1);
        // The certificate in an x5chain, nested two layers down.
        assert_eq!(count(SIGN1_X5CHAIN), 1);
        assert_eq!(count(JWS), 0);
        // Key material is not printed.
        let keys = verify::keys(&f.open(JWS_KEY), "file");
        assert_eq!(format!("{:?}", keys[0].key), "Key::Secret");
    }
}

// ------------------------------------------------------------ property

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Whatever the bytes and whatever they are read as, interpreting
    /// neither fails nor changes what is written back.
    #[test]
    fn any_bytes_can_be_read_as_anything(
        bytes in proptest::collection::vec(any::<u8>(), 0..120),
        pick in any::<prop::sample::Index>(),
    ) {
        let f = Fixture::new();
        for format in ["ber", "cbor", "json"] {
            let mut doc = f.open_as(&bytes, format);
            let kinds = f.registry.kinds(FormatId(format));
            let kind = kinds[pick.index(kinds.len())];
            f.registry.set_interpretation(&mut doc, InterpChoice::User(kind.id));
            prop_assert_eq!(f.registry.encode(&doc), bytes.clone());
            f.registry.read(&doc);
            #[cfg(feature = "verify")]
            {
                enctree::verify::verify(&doc, "file", &[]);
                enctree::verify::keys(&doc, "file");
            }
        }
    }

    /// A certificate with some bytes changed still opens, is still read
    /// as far as it goes, and can still be put through verification.
    #[test]
    fn a_damaged_certificate_is_still_read(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let f = Fixture::new();
        let mut bytes = CERT.to_vec();
        for (at, value) in changes {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        let mut doc = f.open_as(&bytes, "ber");
        f.registry.set_interpretation(&mut doc, InterpChoice::User("Certificate"));
        prop_assert_eq!(f.registry.encode(&doc), bytes.clone());
        #[cfg(feature = "verify")]
        enctree::verify::verify(&doc, "file", &[]);
    }
}
