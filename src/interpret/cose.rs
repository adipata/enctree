//! COSE (RFC 9052, RFC 9053), COSE_Key and CWT claims (RFC 8392) on CBOR
//! trees: the parts of messages, the names of header parameters, key
//! parameters, algorithms and claims, what a signature covers, and the
//! rules of the header buckets.

use super::{Interpreter, Kind, Notes, Signed, ValueNames, epoch_text};
use crate::core::{Confidence, Document, FormatId, Header, Hint, Label, NodeId, Value};
use crate::format::cbor::{self, cbor_header, cose_shaped, is_bstr, is_major};
use crate::format::{DecodeOpts, RuleSet, Template};

pub struct Cose;

const RULES: RuleSet = RuleSet {
    id: "cose",
    name: "COSE",
};
const CWT_RULES: RuleSet = RuleSet {
    id: "cwt",
    name: "CWT",
};
const RULE_SETS: [RuleSet; 2] = [RULES, CWT_RULES];

pub const HEADER: &str = "COSE header";
const KEY: &str = "COSE_Key";
const KEY_SET: &str = "COSE_KeySet";
const CWT: &str = "CWT";

/// A COSE message: its tag, its name, and its parts in order.
struct Message {
    tag: u64,
    name: &'static str,
    parts: &'static [&'static str],
}

const MESSAGES: [Message; 6] = [
    Message {
        tag: 18,
        name: "COSE_Sign1",
        parts: &["protected", "unprotected", "payload", "signature"],
    },
    Message {
        tag: 98,
        name: "COSE_Sign",
        parts: &["protected", "unprotected", "payload", "signatures"],
    },
    Message {
        tag: 17,
        name: "COSE_Mac0",
        parts: &["protected", "unprotected", "payload", "tag"],
    },
    Message {
        tag: 97,
        name: "COSE_Mac",
        parts: &["protected", "unprotected", "payload", "tag", "recipients"],
    },
    Message {
        tag: 16,
        name: "COSE_Encrypt0",
        parts: &["protected", "unprotected", "ciphertext"],
    },
    Message {
        tag: 96,
        name: "COSE_Encrypt",
        parts: &["protected", "unprotected", "ciphertext", "recipients"],
    },
];

fn message(kind: &str) -> Option<&'static Message> {
    MESSAGES.iter().find(|m| m.name == kind)
}

/// Header parameters (IANA "COSE Header Parameters").
const HEADERS: &[(i64, &str, &str)] = &[
    (1, "alg", "Cryptographic algorithm"),
    (
        2,
        "crit",
        "Critical header parameters that must be understood",
    ),
    (3, "content type", "Content type of the payload"),
    (4, "kid", "Key identifier"),
    (5, "IV", "Full initialization vector"),
    (6, "Partial IV", "Partial initialization vector"),
    (7, "counter signature", "Counter signature (deprecated)"),
    (
        9,
        "CounterSignature0",
        "Abbreviated counter signature (deprecated)",
    ),
    (
        10,
        "kid context",
        "Identifies the context for the key identifier",
    ),
    (11, "Countersignature version 2", "Countersignature"),
    (
        12,
        "Countersignature0 version 2",
        "Abbreviated countersignature",
    ),
    (13, "kcwt", "A CWT containing a COSE_Key in a cnf claim"),
    (
        14,
        "kccs",
        "A CWT Claims Set containing a COSE_Key in a cnf claim",
    ),
    (15, "CWT Claims", "Location-independent CWT claims"),
    (16, "typ", "Content type of the complete COSE object"),
    (32, "x5bag", "An unordered bag of X.509 certificates"),
    (33, "x5chain", "An ordered chain of X.509 certificates"),
    (34, "x5t", "Hash of an X.509 certificate"),
    (35, "x5u", "URI pointing to an X.509 certificate"),
];

/// Algorithms (IANA "COSE Algorithms").
pub const ALGORITHMS: &[(i64, &str)] = &[
    (-65535, "RS1"),
    (-259, "RS512"),
    (-258, "RS384"),
    (-257, "RS256"),
    (-53, "Ed448"),
    (-52, "ESP512"),
    (-51, "ESP384"),
    (-47, "ES256K"),
    (-44, "SHA-512"),
    (-43, "SHA-384"),
    (-39, "PS512"),
    (-38, "PS384"),
    (-37, "PS256"),
    (-36, "ES512"),
    (-35, "ES384"),
    (-34, "ECDH-SS + A256KW"),
    (-33, "ECDH-SS + A192KW"),
    (-32, "ECDH-SS + A128KW"),
    (-31, "ECDH-ES + A256KW"),
    (-30, "ECDH-ES + A192KW"),
    (-29, "ECDH-ES + A128KW"),
    (-28, "ECDH-SS + HKDF-512"),
    (-27, "ECDH-SS + HKDF-256"),
    (-26, "ECDH-ES + HKDF-512"),
    (-25, "ECDH-ES + HKDF-256"),
    (-19, "Ed25519"),
    (-16, "SHA-256"),
    (-11, "direct+HKDF-SHA-512"),
    (-10, "direct+HKDF-SHA-256"),
    (-9, "ESP256"),
    (-8, "EdDSA"),
    (-7, "ES256"),
    (-6, "direct"),
    (-5, "A256KW"),
    (-4, "A192KW"),
    (-3, "A128KW"),
    (1, "A128GCM"),
    (2, "A192GCM"),
    (3, "A256GCM"),
    (4, "HMAC 256/64"),
    (5, "HMAC 256/256"),
    (6, "HMAC 384/384"),
    (7, "HMAC 512/512"),
    (10, "AES-CCM-16-64-128"),
    (11, "AES-CCM-16-64-256"),
    (12, "AES-CCM-64-64-128"),
    (13, "AES-CCM-64-64-256"),
    (14, "AES-MAC 128/64"),
    (15, "AES-MAC 256/64"),
    (24, "ChaCha20/Poly1305"),
    (25, "AES-MAC 128/128"),
    (26, "AES-MAC 256/128"),
    (30, "AES-CCM-16-128-128"),
    (31, "AES-CCM-16-128-256"),
    (32, "AES-CCM-64-128-128"),
    (33, "AES-CCM-64-128-256"),
];

const KEY_TYPES: &[(i64, &str)] = &[
    (1, "OKP"),
    (2, "EC2"),
    (3, "RSA"),
    (4, "Symmetric"),
    (5, "HSS-LMS"),
    (6, "WalnutDSA"),
];

const CURVES: &[(i64, &str)] = &[
    (1, "P-256"),
    (2, "P-384"),
    (3, "P-521"),
    (4, "X25519"),
    (5, "X448"),
    (6, "Ed25519"),
    (7, "Ed448"),
    (8, "secp256k1"),
];

const KEY_OPS: &[(i64, &str)] = &[
    (1, "sign"),
    (2, "verify"),
    (3, "encrypt"),
    (4, "decrypt"),
    (5, "wrap key"),
    (6, "unwrap key"),
    (7, "derive key"),
    (8, "derive bits"),
    (9, "MAC create"),
    (10, "MAC verify"),
];

const CLAIMS: &[(i64, &str, &str)] = &[
    (1, "iss", "Issuer"),
    (2, "sub", "Subject"),
    (3, "aud", "Audience"),
    (4, "exp", "Expiration time"),
    (5, "nbf", "Not before"),
    (6, "iat", "Issued at"),
    (7, "cti", "CWT ID"),
    (8, "cnf", "Confirmation"),
    (9, "scope", "Scope"),
    (10, "nonce", "Nonce"),
];

/// The parameters of a key by its type (RFC 9053 section 7).
fn key_parameter(kty: Option<i64>, label: i64) -> Option<(&'static str, &'static str)> {
    Some(match (label, kty) {
        (1, _) => ("kty", "Key type"),
        (2, _) => ("kid", "Key identifier"),
        (3, _) => ("alg", "Algorithm the key is used with"),
        (4, _) => ("key_ops", "Permitted operations"),
        (5, _) => ("Base IV", "Base IV to be XORed with partial IVs"),
        (-1, Some(1 | 2)) => ("crv", "Curve"),
        (-2, Some(1)) => ("x", "Public key"),
        (-2, Some(2)) => ("x", "x coordinate"),
        (-3, Some(2)) => ("y", "y coordinate"),
        (-4, Some(1 | 2)) => ("d", "Private key"),
        (-1, Some(3)) => ("n", "RSA modulus"),
        (-2, Some(3)) => ("e", "RSA public exponent"),
        (-3, Some(3)) => ("d", "RSA private exponent"),
        (-4, Some(3)) => ("p", "Prime factor p"),
        (-5, Some(3)) => ("q", "Prime factor q"),
        (-6, Some(3)) => ("dP", "d mod (p - 1)"),
        (-7, Some(3)) => ("dQ", "d mod (q - 1)"),
        (-8, Some(3)) => ("qInv", "CRT coefficient"),
        (-1, Some(4)) => ("k", "Key value"),
        _ => return None,
    })
}

fn named(names: ValueNames, value: i64) -> Option<&'static str> {
    names
        .iter()
        .find(|(n, _)| *n == value)
        .map(|(_, name)| *name)
}

pub fn int(doc: &Document, id: NodeId) -> Option<i64> {
    match &doc.node(id).value {
        Value::Int(n) => i64::try_from(n.clone()).ok(),
        _ => None,
    }
}

/// The entries of a map as (entry, key, value).
pub fn entries(doc: &Document, map: NodeId) -> Vec<(NodeId, NodeId, NodeId)> {
    if !is_major(doc, map, 5) {
        return Vec::new();
    }
    doc.node(map)
        .children
        .iter()
        .filter_map(|&entry| match doc.node(entry).children.as_slice() {
            [key, value] if doc.node(entry).header == Header::CborPair => {
                Some((entry, *key, *value))
            }
            _ => None,
        })
        .collect()
}

/// The value under an integer key of a map.
pub fn get(doc: &Document, map: NodeId, label: i64) -> Option<NodeId> {
    entries(doc, map)
        .into_iter()
        .find(|&(_, key, _)| int(doc, key) == Some(label))
        .map(|(_, _, value)| value)
}

/// The map in a protected header, decoded on its own: the nested
/// document may not be attached yet.
pub fn protected_map(doc: &Document, protected: NodeId) -> Option<Document> {
    let content = doc.content(protected);
    if content.is_empty() || !is_bstr(doc, protected) {
        return None;
    }
    let opts = DecodeOpts {
        max_nodes: 10_000,
        ..DecodeOpts::default()
    };
    let inner = cbor::decode(content, &opts);
    let clean = inner.count(crate::core::Severity::Error) == 0;
    (clean && matches!(inner.roots.as_slice(), [root] if is_major(&inner, *root, 5)))
        .then_some(inner)
}

/// A header parameter with an integer value, from the protected bucket
/// or else the unprotected one.
pub fn header_int(doc: &Document, array: NodeId, label: i64) -> Option<i64> {
    let parts = &doc.node(array).children;
    let protected = parts.first().and_then(|&p| protected_map(doc, p));
    protected
        .as_ref()
        .and_then(|inner| int(inner, get(inner, inner.roots[0], label)?))
        .or_else(|| int(doc, get(doc, *parts.get(1)?, label)?))
}

/// Through the tags around a message: the innermost tag and what it
/// tags.
pub fn unwrap(doc: &Document, root: NodeId) -> (Option<u64>, NodeId) {
    let mut at = root;
    let mut tag = None;
    while let Some(h) = cbor_header(doc, at)
        && h.major == 6
        && let [inner] = doc.node(at).children.as_slice()
    {
        tag = Some(h.arg);
        at = *inner;
    }
    (tag, at)
}

fn is_signature_algorithm(alg: i64) -> bool {
    matches!(
        alg,
        -9..=-7 | -19 | -39..=-35 | -47 | -53..=-51 | -259..=-257 | -65535
    )
}

fn is_mac_algorithm(alg: i64) -> bool {
    matches!(alg, 4..=7 | 14 | 15 | 25 | 26)
}

/// What an untagged array of the COSE shape is, as far as its length and
/// algorithm tell. Sign1 and Mac0 look the same, as do Sign and Encrypt.
fn untagged(doc: &Document, array: NodeId) -> Option<(&'static str, Confidence)> {
    let parts = &doc.node(array).children;
    let alg = header_int(doc, array, 1);
    let by_alg = |signature: &'static str, other: &'static str, is_other: fn(i64) -> bool| match alg
    {
        Some(alg) if is_signature_algorithm(alg) => (signature, Confidence::Medium),
        Some(alg) if is_other(alg) => (other, Confidence::Medium),
        _ => (signature, Confidence::Low),
    };
    Some(match parts.len() {
        3 => ("COSE_Encrypt0", Confidence::Medium),
        4 if is_major(doc, parts[3], 4) => {
            by_alg("COSE_Sign", "COSE_Encrypt", |alg| !is_mac_algorithm(alg))
        }
        4 => by_alg("COSE_Sign1", "COSE_Mac0", is_mac_algorithm),
        5 => ("COSE_Mac", Confidence::Medium),
        _ => return None,
    })
}

/// A map that reads as a set of CWT claims: integer keys from the
/// registry with values of the right types.
fn looks_like_claims(doc: &Document, map: NodeId) -> bool {
    let entries = entries(doc, map);
    let fits = |key: i64, value: NodeId| {
        let major = cbor_header(doc, value).map(|h| h.major);
        match key {
            1..=3 => major == Some(3),
            4..=6 => matches!(major, Some(0 | 1 | 7)),
            7 => major == Some(2),
            _ => true,
        }
    };
    let known = entries
        .iter()
        .filter(|&&(_, key, _)| matches!(int(doc, key), Some(1..=7)))
        .count();
    known > 0
        && entries
            .iter()
            .all(|&(_, key, value)| int(doc, key).is_none_or(|k| fits(k, value)))
}

/// A map with a key type and the first parameter every key type has.
fn looks_like_key(doc: &Document, id: NodeId) -> bool {
    get(doc, id, 1).is_some_and(|kty| matches!(int(doc, kty), Some(1..=6)))
        && get(doc, id, -1).is_some()
        && !looks_like_claims(doc, id)
}

struct Reader<'a> {
    doc: &'a Document,
    notes: &'a mut Notes,
}

impl Reader<'_> {
    fn label(&mut self, id: NodeId, name: &str, description: impl Into<String>) {
        self.notes.label(id, Label::described(name, description));
    }

    /// Names the entries of a header bucket.
    fn headers(&mut self, map: NodeId) {
        let doc = self.doc;
        for (entry, key, value) in entries(doc, map) {
            let Some(number) = int(doc, key) else {
                continue;
            };
            let Some(&(_, name, about)) = HEADERS.iter().find(|(n, _, _)| *n == number) else {
                continue;
            };
            let mut label = Label::described(name, about);
            if number == 1 {
                self.notes.values.push((value, ALGORITHMS));
                label.meaning = int(doc, value)
                    .and_then(|alg| named(ALGORITHMS, alg))
                    .map(str::to_string);
            }
            self.notes.label(entry, label);
            // Certificates: one, or an array of them.
            if matches!(number, 32 | 33) {
                let holders = if is_major(doc, value, 4) {
                    doc.node(value).children.clone()
                } else {
                    vec![value]
                };
                for holder in holders {
                    if is_bstr(doc, holder) && doc.content(holder).first() == Some(&0x30) {
                        self.notes.hints.push(Hint {
                            node: holder,
                            format: FormatId("ber"),
                            kind: Some("Certificate"),
                        });
                    }
                }
            }
        }
    }

    /// The rules of the two header buckets of one structure.
    fn buckets(&mut self, protected: NodeId, unprotected: NodeId) {
        let doc = self.doc;
        if doc.content(protected) == [0xa0] {
            self.notes.warn(
                doc,
                protected,
                "cose.protected-empty",
                "an empty protected header is a zero-length byte string, not an empty map",
            );
        }
        let inner = protected_map(doc, protected);
        let sealed: Vec<i64> = inner
            .as_ref()
            .map(|inner| {
                entries(inner, inner.roots[0])
                    .into_iter()
                    .filter_map(|(_, key, _)| int(inner, key))
                    .collect()
            })
            .unwrap_or_default();
        let open: Vec<(NodeId, i64)> = entries(doc, unprotected)
            .into_iter()
            .filter_map(|(entry, key, _)| Some((entry, int(doc, key)?)))
            .collect();
        for &(entry, label) in &open {
            if sealed.contains(&label) {
                self.notes.warn(
                    doc,
                    entry,
                    "cose.duplicate-header",
                    "the same header parameter is in the protected header too",
                );
            }
            if label == 2 {
                self.notes.warn(
                    doc,
                    entry,
                    "cose.crit",
                    "crit must be in the protected header",
                );
            }
        }
        let has = |label: i64| sealed.contains(&label) || open.iter().any(|(_, l)| *l == label);
        if has(5) && has(6) {
            self.notes.warn(
                doc,
                unprotected,
                "cose.iv",
                "IV and Partial IV must not both be present",
            );
        }
    }

    /// Names the parts of one COSE structure and checks their types.
    fn structure(&mut self, array: NodeId, name: &str, parts: &[&str]) {
        let doc = self.doc;
        let children = doc.node(array).children.clone();
        if children.len() != parts.len() {
            self.notes.warn(
                doc,
                array,
                "cose.structure",
                format!(
                    "{name} has {} parts ({}), found {}",
                    parts.len(),
                    parts.join(", "),
                    children.len()
                ),
            );
        }
        for (&part, &part_name) in children.iter().zip(parts) {
            self.label(part, part_name, format!("{name} {part_name}"));
            let major = cbor_header(doc, part).map(|h| h.major);
            let nil = doc.node(part).value == Value::Null;
            let (fits, wanted) = match part_name {
                "protected" => (major == Some(2), "a byte string"),
                "unprotected" => (major == Some(5), "a map"),
                "payload" | "ciphertext" => (
                    major == Some(2) || nil,
                    "a byte string, or nil when detached",
                ),
                "signature" | "tag" => (major == Some(2), "a byte string"),
                _ => (major == Some(4), "an array"),
            };
            if !fits {
                self.notes.warn(
                    doc,
                    part,
                    "cose.structure",
                    format!("{part_name} must be {wanted}"),
                );
            }
        }
        if let [protected, unprotected, ..] = children.as_slice() {
            if is_major(doc, *unprotected, 5) {
                self.headers(*unprotected);
            }
            if is_bstr(doc, *protected) {
                self.buckets(*protected, *unprotected);
                if protected_map(doc, *protected).is_some() {
                    self.notes.hints.push(Hint {
                        node: *protected,
                        format: cbor::ID,
                        kind: Some(HEADER),
                    });
                }
            }
        }
    }

    fn message(&mut self, root: NodeId, kind: &'static Message) {
        let doc = self.doc;
        let (_, array) = unwrap(doc, root);
        if array != root {
            self.label(root, kind.name, "COSE message (RFC 9052)");
        }
        if !is_major(doc, array, 4) {
            self.notes.warn(
                doc,
                array,
                "cose.structure",
                format!("{} is an array", kind.name),
            );
            return;
        }
        self.structure(array, kind.name, kind.parts);
        let parts = doc.node(array).children.clone();
        let part = |name: &str| {
            let index = kind.parts.iter().position(|p| *p == name)?;
            parts.get(index).copied()
        };
        // What a signature or a tag was computed over.
        let body: Vec<NodeId> = part("protected")
            .into_iter()
            .chain(part("payload"))
            .collect();
        for name in ["signature", "tag"] {
            if let Some(signature) = part(name) {
                self.notes.signed.push(Signed {
                    signature,
                    covered: body.clone(),
                });
            }
        }
        let (list, item, inner): (_, _, &[&str]) = match kind.name {
            "COSE_Sign" => (
                part("signatures"),
                "COSE_Signature",
                &["protected", "unprotected", "signature"],
            ),
            _ => (
                part("recipients"),
                "COSE_recipient",
                &["protected", "unprotected", "ciphertext"],
            ),
        };
        let Some(list) = list.filter(|&l| is_major(doc, l, 4)) else {
            return;
        };
        for &entry in &doc.node(list).children {
            if !cose_shaped(doc, entry) {
                continue;
            }
            // A recipient may have recipients of its own.
            let own = &inner[..inner.len().min(doc.node(entry).children.len())];
            self.structure(entry, item, own);
            let children = &doc.node(entry).children;
            if item == "COSE_Signature"
                && let Some(&signature) = children.get(2)
            {
                let mut covered = body.clone();
                covered.push(children[0]);
                self.notes.signed.push(Signed { signature, covered });
            }
        }
    }

    fn key(&mut self, map: NodeId) {
        let doc = self.doc;
        if !is_major(doc, map, 5) {
            self.notes.warn(doc, map, "cose.key", "a COSE_Key is a map");
            return;
        }
        let kty = get(doc, map, 1).and_then(|v| int(doc, v));
        if get(doc, map, 1).is_none() {
            self.notes.warn(doc, map, "cose.key", "kty (1) is required");
        }
        for (entry, key, value) in entries(doc, map) {
            let Some(number) = int(doc, key) else {
                continue;
            };
            let Some((name, about)) = key_parameter(kty, number) else {
                continue;
            };
            let mut label = Label::described(name, about);
            let names: Option<ValueNames> = match name {
                "kty" => Some(KEY_TYPES),
                "alg" => Some(ALGORITHMS),
                "crv" => Some(CURVES),
                _ => None,
            };
            if let Some(names) = names {
                self.notes.values.push((value, names));
                label.meaning = int(doc, value)
                    .and_then(|n| named(names, n))
                    .map(str::to_string);
            }
            if name == "key_ops" {
                let ops: Vec<&str> = doc
                    .node(value)
                    .children
                    .iter()
                    .filter_map(|&op| named(KEY_OPS, int(doc, op)?))
                    .collect();
                label.meaning = Some(ops.join(", ")).filter(|text| !text.is_empty());
                if !is_major(doc, value, 4) {
                    self.notes
                        .warn(doc, value, "cose.key", "key_ops is an array");
                }
            }
            if matches!(name, "x" | "y" | "d" | "n" | "e" | "k" | "p" | "q")
                && !is_major(doc, value, 2)
                // A compressed point gives the sign of y as a boolean.
                && !(name == "y" && matches!(doc.node(value).value, Value::Bool(_)))
            {
                self.notes
                    .warn(doc, value, "cose.key", format!("{name} is a byte string"));
            }
            self.notes.label(entry, label);
        }
        let required: &[(i64, &str)] = match kty {
            Some(1) => &[(-1, "crv")],
            Some(2) => &[(-1, "crv"), (-2, "x"), (-3, "y")],
            Some(3) => &[(-1, "n"), (-2, "e")],
            Some(4) => &[(-1, "k")],
            _ => &[],
        };
        let missing: Vec<&str> = required
            .iter()
            .filter(|(label, _)| get(doc, map, *label).is_none())
            .map(|(_, name)| *name)
            .collect();
        if !missing.is_empty() {
            let kind = kty.and_then(|k| named(KEY_TYPES, k)).unwrap_or("this");
            self.notes.warn(
                doc,
                map,
                "cose.key",
                format!("a key of type {kind} needs {}", missing.join(", ")),
            );
        }
    }

    fn claims(&mut self, map: NodeId) {
        let doc = self.doc;
        if !is_major(doc, map, 5) {
            self.notes
                .warn(doc, map, "cwt.claims", "a CWT claims set is a map");
            return;
        }
        let mut times = [None; 3];
        for (entry, key, value) in entries(doc, map) {
            let Some(number) = int(doc, key) else {
                continue;
            };
            let Some(&(_, name, about)) = CLAIMS.iter().find(|(n, _, _)| *n == number) else {
                continue;
            };
            let mut label = Label::described(name, about);
            let major = cbor_header(doc, value).map(|h| h.major);
            match number {
                4..=6 => {
                    let seconds = int(doc, value);
                    times[(number - 4) as usize] = seconds;
                    label.meaning = seconds.and_then(epoch_text);
                    if !matches!(major, Some(0 | 1 | 7)) {
                        self.notes.warn(
                            doc,
                            value,
                            "cwt.claims",
                            format!("{name} is a number of seconds since 1970"),
                        );
                    }
                }
                1 | 2 if major != Some(3) => {
                    self.notes
                        .warn(doc, value, "cwt.claims", format!("{name} is a text string"));
                }
                7 if major != Some(2) => {
                    self.notes
                        .warn(doc, value, "cwt.claims", "cti is a byte string");
                }
                // The confirmation key (RFC 8747).
                8 => {
                    if let Some(key) = get(doc, value, 1) {
                        self.key(key);
                    }
                }
                _ => {}
            }
            self.notes.label(entry, label);
        }
        if let [Some(exp), Some(nbf), _] = times
            && exp < nbf
        {
            self.notes.warn(
                doc,
                map,
                "cwt.claims",
                "exp is before nbf: the token is never valid",
            );
        }
    }
}

impl Interpreter for Cose {
    fn applies_to(&self) -> FormatId {
        cbor::ID
    }

    fn kinds(&self) -> Vec<Kind> {
        let mut kinds: Vec<Kind> = MESSAGES
            .iter()
            .map(|m| Kind {
                id: m.name,
                name: m.name,
            })
            .collect();
        kinds.extend([
            Kind { id: KEY, name: KEY },
            Kind {
                id: KEY_SET,
                name: KEY_SET,
            },
            Kind {
                id: CWT,
                name: "CWT claims",
            },
            Kind {
                id: HEADER,
                name: "COSE header parameters",
            },
        ]);
        kinds
    }

    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        let (tag, body) = unwrap(doc, root);
        if cose_shaped(doc, body) {
            let tagged = tag.and_then(|t| MESSAGES.iter().find(|m| m.tag == t));
            return match tagged {
                Some(message) => Some((message.name, Confidence::High)),
                None => untagged(doc, body),
            };
        }
        if is_major(doc, body, 5) {
            if looks_like_claims(doc, body) {
                return Some((CWT, Confidence::Medium));
            }
            if looks_like_key(doc, body) {
                return Some((KEY, Confidence::Medium));
            }
        }
        let keys = &doc.node(body).children;
        if is_major(doc, body, 4)
            && !keys.is_empty()
            && keys.iter().all(|&k| looks_like_key(doc, k))
        {
            return Some((KEY_SET, Confidence::Medium));
        }
        None
    }

    fn rule_set(&self, kind: &str) -> RuleSet {
        if kind == CWT { CWT_RULES } else { RULES }
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &RULE_SETS
    }

    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes) {
        let mut reader = Reader { doc, notes };
        let (_, body) = unwrap(doc, root);
        if let Some(message) = message(kind) {
            reader.message(root, message);
            return;
        }
        match kind {
            HEADER if is_major(doc, body, 5) => reader.headers(body),
            KEY => {
                reader.label(body, KEY, "COSE key (RFC 9052 section 7)");
                reader.key(body);
            }
            KEY_SET => {
                reader.label(body, KEY_SET, "Array of COSE keys");
                for &key in &doc.node(body).children {
                    reader.label(key, KEY, "COSE key (RFC 9052 section 7)");
                    reader.key(key);
                }
            }
            CWT => {
                reader.label(body, "claims", "CWT claims set (RFC 8392)");
                reader.claims(body);
            }
            _ => {}
        }
    }

    fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        let key = [
            &[0xa4, 0x01, 0x02, 0x20, 0x01, 0x21, 0x58, 0x20][..],
            &[0; 32],
            &[0x22, 0x58, 0x20],
            &[0; 32],
        ]
        .concat();
        let items: Vec<(&'static str, Vec<u8>)> = match parent.map(|p| doc.node(p).header) {
            Some(Header::CborPair) => Vec::new(),
            Some(Header::Cbor(h)) if h.major == 5 => vec![
                ("header: alg = ES256", vec![0x01, 0x26]),
                ("header: kid", vec![0x04, 0x40]),
                ("header: content type", vec![0x03, 0x60]),
                ("header: x5chain", vec![0x18, 0x21, 0x40]),
                ("claim: iss", vec![0x01, 0x60]),
                ("claim: sub", vec![0x02, 0x60]),
                ("claim: exp", vec![0x04, 0x00]),
                ("claim: iat", vec![0x06, 0x00]),
            ],
            Some(Header::Cbor(h)) if matches!(h.major, 2 | 3 | 6) => Vec::new(),
            _ => vec![
                (
                    "COSE_Sign1: ES256, empty payload and signature",
                    vec![0xd2, 0x84, 0x43, 0xa1, 0x01, 0x26, 0xa0, 0x40, 0x40],
                ),
                (
                    "COSE_Mac0: HMAC 256/256, empty payload and tag",
                    vec![0xd1, 0x84, 0x43, 0xa1, 0x01, 0x05, 0xa0, 0x40, 0x40],
                ),
                (
                    "COSE_Encrypt0: A128GCM, empty ciphertext",
                    vec![0xd0, 0x83, 0x43, 0xa1, 0x01, 0x01, 0xa0, 0x40],
                ),
                ("COSE_Key: EC2 P-256, zero coordinates", key),
                (
                    "COSE_Key: symmetric, empty",
                    vec![0xa2, 0x01, 0x04, 0x20, 0x40],
                ),
                (
                    "CWT claims: iss, sub, exp",
                    vec![0xa3, 0x01, 0x60, 0x02, 0x60, 0x04, 0x00],
                ),
            ],
        };
        items
            .into_iter()
            .map(|(name, bytes)| Template { name, bytes })
            .collect()
    }
}
