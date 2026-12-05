//! JOSE on JSON trees: JWS and JWE in their JSON serialisations (RFC
//! 7515, RFC 7516), header parameters, JWK and JWK sets (RFC 7517, RFC
//! 7518), and JWT claims (RFC 7519). The compact serialisations are
//! documents of the `jose` format; [`Compact`] says what their signature
//! covers.

use super::{Interpreter, Kind, Notes, Signed, epoch_text};
use crate::core::{
    Confidence, Document, FormatId, Header, JsonKind, Label, NodeId, Severity, Value,
};
use crate::format::{RuleSet, Template, json};
use crate::wrap::Transform;
use crate::wrap::base64::Base64Url;

pub struct Jose;

const RULES: RuleSet = RuleSet {
    id: "jose",
    name: "JOSE",
};
const JWT_RULES: RuleSet = RuleSet {
    id: "jwt",
    name: "JWT",
};
const RULE_SETS: [RuleSet; 2] = [RULES, JWT_RULES];

const JWS: &str = "JWS";
const JWE: &str = "JWE";
pub const JWK: &str = "JWK";
pub const JWKS: &str = "JWKS";
pub const HEADER: &str = "JOSE header";
const CLAIMS: &str = "JWT claims";

/// Header parameters (IANA "JSON Web Signature and Encryption Header
/// Parameters").
const HEADERS: &[(&str, &str)] = &[
    ("alg", "Algorithm"),
    ("enc", "Content encryption algorithm"),
    ("zip", "Compression algorithm"),
    ("jku", "JWK Set URL"),
    ("jwk", "JSON Web Key of the signer"),
    ("kid", "Key ID"),
    ("x5u", "X.509 URL"),
    ("x5c", "X.509 certificate chain"),
    ("x5t", "X.509 certificate SHA-1 thumbprint"),
    ("x5t#S256", "X.509 certificate SHA-256 thumbprint"),
    ("typ", "Type of the complete object"),
    ("cty", "Content type of the payload"),
    ("crit", "Critical header parameters that must be understood"),
    ("epk", "Ephemeral public key"),
    ("apu", "Agreement PartyUInfo"),
    ("apv", "Agreement PartyVInfo"),
    ("iv", "Initialization vector"),
    ("tag", "Authentication tag"),
    ("p2s", "PBES2 salt input"),
    ("p2c", "PBES2 count"),
    ("b64", "Whether the payload is base64url-encoded"),
    ("nonce", "Nonce"),
    ("url", "URL"),
];

/// Algorithms (RFC 7518, RFC 8037).
const ALGORITHMS: &[(&str, &str)] = &[
    ("none", "no digital signature or MAC"),
    ("HS256", "HMAC using SHA-256"),
    ("HS384", "HMAC using SHA-384"),
    ("HS512", "HMAC using SHA-512"),
    ("RS256", "RSASSA-PKCS1-v1_5 using SHA-256"),
    ("RS384", "RSASSA-PKCS1-v1_5 using SHA-384"),
    ("RS512", "RSASSA-PKCS1-v1_5 using SHA-512"),
    ("ES256", "ECDSA using P-256 and SHA-256"),
    ("ES384", "ECDSA using P-384 and SHA-384"),
    ("ES512", "ECDSA using P-521 and SHA-512"),
    ("ES256K", "ECDSA using secp256k1 and SHA-256"),
    ("PS256", "RSASSA-PSS using SHA-256"),
    ("PS384", "RSASSA-PSS using SHA-384"),
    ("PS512", "RSASSA-PSS using SHA-512"),
    ("EdDSA", "EdDSA"),
    ("Ed25519", "EdDSA using Ed25519"),
    ("RSA1_5", "RSAES-PKCS1-v1_5"),
    ("RSA-OAEP", "RSAES OAEP using default parameters"),
    (
        "RSA-OAEP-256",
        "RSAES OAEP using SHA-256 and MGF1 with SHA-256",
    ),
    ("A128KW", "AES Key Wrap using a 128-bit key"),
    ("A192KW", "AES Key Wrap using a 192-bit key"),
    ("A256KW", "AES Key Wrap using a 256-bit key"),
    ("dir", "direct use of a shared symmetric key"),
    ("ECDH-ES", "ECDH Ephemeral Static key agreement"),
    ("ECDH-ES+A128KW", "ECDH-ES with A128KW"),
    ("ECDH-ES+A192KW", "ECDH-ES with A192KW"),
    ("ECDH-ES+A256KW", "ECDH-ES with A256KW"),
    ("A128GCMKW", "Key wrapping with AES GCM using a 128-bit key"),
    ("A192GCMKW", "Key wrapping with AES GCM using a 192-bit key"),
    ("A256GCMKW", "Key wrapping with AES GCM using a 256-bit key"),
    ("PBES2-HS256+A128KW", "PBES2 with HMAC SHA-256 and A128KW"),
    ("PBES2-HS384+A192KW", "PBES2 with HMAC SHA-384 and A192KW"),
    ("PBES2-HS512+A256KW", "PBES2 with HMAC SHA-512 and A256KW"),
    ("A128CBC-HS256", "AES-128-CBC with HMAC SHA-256"),
    ("A192CBC-HS384", "AES-192-CBC with HMAC SHA-384"),
    ("A256CBC-HS512", "AES-256-CBC with HMAC SHA-512"),
    ("A128GCM", "AES GCM using a 128-bit key"),
    ("A192GCM", "AES GCM using a 192-bit key"),
    ("A256GCM", "AES GCM using a 256-bit key"),
];

const CLAIM_NAMES: &[(&str, &str)] = &[
    ("iss", "Issuer"),
    ("sub", "Subject"),
    ("aud", "Audience"),
    ("exp", "Expiration time"),
    ("nbf", "Not before"),
    ("iat", "Issued at"),
    ("jti", "JWT ID"),
];

/// The members of a key: name, what it is, whether it is private, and
/// whether its value is base64url.
const KEY_MEMBERS: &[(&str, &str, bool, bool)] = &[
    ("kty", "Key type", false, false),
    ("use", "Public key use", false, false),
    ("key_ops", "Key operations", false, false),
    ("alg", "Algorithm the key is used with", false, false),
    ("kid", "Key ID", false, false),
    ("x5u", "X.509 URL", false, false),
    ("x5c", "X.509 certificate chain", false, false),
    ("x5t", "X.509 certificate SHA-1 thumbprint", false, true),
    (
        "x5t#S256",
        "X.509 certificate SHA-256 thumbprint",
        false,
        true,
    ),
    ("crv", "Curve", false, false),
    (
        "x",
        "x coordinate, or the public key of an OKP",
        false,
        true,
    ),
    ("y", "y coordinate", false, true),
    ("n", "RSA modulus", false, true),
    ("e", "RSA public exponent", false, true),
    ("d", "Private key, or the RSA private exponent", true, true),
    ("p", "First prime factor", true, true),
    ("q", "Second prime factor", true, true),
    ("dp", "First factor CRT exponent", true, true),
    ("dq", "Second factor CRT exponent", true, true),
    ("qi", "First CRT coefficient", true, true),
    ("oth", "Other primes info", true, false),
    ("k", "Symmetric key value", true, true),
];

pub fn kind_of(doc: &Document, id: NodeId) -> Option<JsonKind> {
    match doc.node(id).header {
        Header::Json(h) => Some(h.kind),
        _ => None,
    }
}

fn is(doc: &Document, id: NodeId, kind: JsonKind) -> bool {
    kind_of(doc, id) == Some(kind)
}

/// The member of an object with this key.
pub fn member(doc: &Document, object: NodeId, name: &str) -> Option<NodeId> {
    if !is(doc, object, JsonKind::Object) {
        return None;
    }
    doc.node(object)
        .children
        .iter()
        .copied()
        .find(|&m| json::key(doc, m).as_deref() == Some(name))
}

/// The text of a string.
pub fn text(doc: &Document, id: NodeId) -> Option<&str> {
    match &doc.node(id).value {
        Value::Text(text) if is(doc, id, JsonKind::String) => Some(text),
        _ => None,
    }
}

pub fn member_text<'a>(doc: &'a Document, object: NodeId, name: &str) -> Option<&'a str> {
    text(doc, member(doc, object, name)?)
}

fn seconds(doc: &Document, id: NodeId) -> Option<i64> {
    match &doc.node(id).value {
        Value::Int(n) => i64::try_from(n.clone()).ok(),
        Value::Float(text) => text.parse::<f64>().ok().map(|f| f as i64),
        _ => None,
    }
}

fn describe(names: &[(&'static str, &'static str)], key: &str) -> Option<&'static str> {
    names
        .iter()
        .find(|(n, _)| *n == key)
        .map(|(_, about)| *about)
}

struct Reader<'a> {
    doc: &'a Document,
    notes: &'a mut Notes,
}

impl Reader<'_> {
    fn members(&self, object: NodeId) -> Vec<(NodeId, String)> {
        let doc = self.doc;
        doc.node(object)
            .children
            .iter()
            .filter_map(|&m| Some((m, json::key(doc, m)?)))
            .collect()
    }

    fn warn(&mut self, id: NodeId, rule: &'static str, message: impl Into<String>) {
        self.notes.warn(self.doc, id, rule, message);
    }

    fn label(&mut self, id: NodeId, key: &str, about: &str, meaning: Option<String>) {
        let mut label = Label::described(crate::core::render::printable(key), about);
        label.meaning = meaning;
        self.notes.label(id, label);
    }

    fn header(&mut self, object: NodeId) {
        let doc = self.doc;
        for (id, key) in self.members(object) {
            let Some(about) = describe(HEADERS, &key) else {
                continue;
            };
            let meaning = match key.as_str() {
                "alg" | "enc" => text(doc, id)
                    .and_then(|alg| describe(ALGORITHMS, alg))
                    .map(str::to_string),
                _ => None,
            };
            self.label(id, &key, about, meaning);
            match key.as_str() {
                "alg" => match text(doc, id) {
                    Some("none") => self.warn(
                        id,
                        "jose.alg",
                        "alg is none: the content is not protected by a signature",
                    ),
                    Some(_) => {}
                    None => self.warn(id, "jose.alg", "alg is a string"),
                },
                "crit" => {
                    let entries = &doc.node(id).children;
                    let listed = is(doc, id, JsonKind::Array)
                        && !entries.is_empty()
                        && entries.iter().all(|&e| text(doc, e).is_some());
                    if !listed {
                        self.warn(
                            id,
                            "jose.crit",
                            "crit is a non-empty array of header parameter names",
                        );
                    }
                }
                "jwk" => self.key(id),
                _ => {}
            }
        }
    }

    /// A header that stands alone: the first segment of a compact
    /// serialisation, or a decoded `protected` member.
    fn whole_header(&mut self, object: NodeId) {
        self.header(object);
        if member(self.doc, object, "alg").is_none() {
            self.warn(object, "jose.alg", "the header has no alg");
        }
    }

    fn claims(&mut self, object: NodeId) {
        let doc = self.doc;
        let mut times = [None; 2];
        for (id, key) in self.members(object) {
            let Some(about) = describe(CLAIM_NAMES, &key) else {
                continue;
            };
            let kind = kind_of(doc, id);
            let mut meaning = None;
            match key.as_str() {
                "exp" | "nbf" | "iat" => {
                    let at = seconds(doc, id);
                    meaning = at.and_then(epoch_text);
                    match key.as_str() {
                        "exp" => times[0] = at,
                        "nbf" => times[1] = at,
                        _ => {}
                    }
                    if kind != Some(JsonKind::Number) {
                        self.warn(
                            id,
                            "jwt.claims",
                            format!("{key} is a number of seconds since 1970"),
                        );
                    }
                }
                "aud" if !matches!(kind, Some(JsonKind::String | JsonKind::Array)) => {
                    self.warn(id, "jwt.claims", "aud is a string or an array of strings");
                }
                "iss" | "sub" | "jti" if kind != Some(JsonKind::String) => {
                    self.warn(id, "jwt.claims", format!("{key} is a string"));
                }
                _ => {}
            }
            self.label(id, &key, about, meaning);
        }
        if let [Some(exp), Some(nbf)] = times
            && exp < nbf
        {
            self.warn(
                object,
                "jwt.claims",
                "exp is before nbf: the token is never valid",
            );
        }
    }

    fn key(&mut self, object: NodeId) {
        let doc = self.doc;
        if !is(doc, object, JsonKind::Object) {
            self.warn(object, "jose.jwk", "a JWK is an object");
            return;
        }
        let kty = member_text(doc, object, "kty");
        for (id, key) in self.members(object) {
            let Some(&(_, about, private, encoded)) =
                KEY_MEMBERS.iter().find(|(name, ..)| *name == key)
            else {
                continue;
            };
            // `d` and friends mean nothing in a symmetric key.
            let applies = match key.as_str() {
                "k" => kty == Some("oct"),
                "n" | "e" | "p" | "q" | "dp" | "dq" | "qi" | "oth" => kty == Some("RSA"),
                "crv" | "x" => matches!(kty, Some("EC" | "OKP")),
                "y" => kty == Some("EC"),
                "d" => matches!(kty, Some("EC" | "OKP" | "RSA")),
                _ => true,
            };
            if !applies {
                continue;
            }
            let decoded = text(doc, id).and_then(|t| Base64Url.decode(t.as_bytes()).ok());
            let meaning = match key.as_str() {
                "n" => decoded.as_ref().map(|bytes| {
                    let bits =
                        bytes.len() * 8 - bytes.first().map_or(0, |b| b.leading_zeros() as usize);
                    format!("{bits}-bit modulus")
                }),
                "e" => decoded.as_ref().filter(|b| b.len() <= 8).map(|bytes| {
                    bytes
                        .iter()
                        .fold(0u64, |acc, &b| acc << 8 | u64::from(b))
                        .to_string()
                }),
                "alg" => text(doc, id)
                    .and_then(|alg| describe(ALGORITHMS, alg))
                    .map(str::to_string),
                _ => None,
            };
            self.label(id, &key, about, meaning);
            if encoded && (decoded.is_none() || text(doc, id).is_some_and(|t| t.contains('='))) {
                self.warn(
                    id,
                    "jose.jwk",
                    format!("{key} is base64url without padding"),
                );
            }
            if private {
                self.notes.problem(
                    doc,
                    id,
                    Severity::Info,
                    "jose.private-key",
                    format!("{key} is private key material"),
                );
            }
        }
        let required: &[&str] = match kty {
            Some("EC") => &["crv", "x", "y"],
            Some("OKP") => &["crv", "x"],
            Some("RSA") => &["n", "e"],
            Some("oct") => &["k"],
            Some(_) => &[],
            None => {
                self.warn(object, "jose.jwk", "kty is required");
                &[]
            }
        };
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|name| member(doc, object, name).is_none())
            .collect();
        if !missing.is_empty() {
            self.warn(
                object,
                "jose.jwk",
                format!(
                    "a key of type {} needs {}",
                    kty.unwrap_or("?"),
                    missing.join(", ")
                ),
            );
        }
    }

    /// One signature of a JWS: the object that holds `protected`,
    /// `header` and `signature`.
    fn signature(&mut self, holder: NodeId, payload: Option<NodeId>) {
        let doc = self.doc;
        let protected = member(doc, holder, "protected");
        if let Some(header) = member(doc, holder, "header") {
            self.header(header);
        }
        if protected.is_none() && member(doc, holder, "header").is_none() {
            self.warn(
                holder,
                "jose.jws",
                "a signature needs a protected or an unprotected header",
            );
        }
        match member(doc, holder, "signature") {
            Some(signature) => self.notes.signed.push(Signed {
                signature,
                covered: protected.into_iter().chain(payload).collect(),
            }),
            None => self.warn(holder, "jose.jws", "signature is missing"),
        }
    }

    fn jws(&mut self, object: NodeId) {
        let doc = self.doc;
        let payload = member(doc, object, "payload");
        if payload.is_none() {
            self.warn(object, "jose.jws", "payload is missing");
        }
        let about: &[(&str, &str)] = &[
            ("payload", "JWS payload, base64url"),
            ("protected", "JWS protected header, base64url"),
            ("header", "JWS unprotected header"),
            ("signature", "JWS signature, base64url"),
            ("signatures", "One entry for each signature"),
        ];
        let mut holders = vec![object];
        if let Some(list) = member(doc, object, "signatures") {
            if member(doc, object, "signature").is_some() {
                self.warn(
                    object,
                    "jose.jws",
                    "signature and signatures must not both be present",
                );
            }
            holders = doc.node(list).children.clone();
        }
        for holder in holders.iter().copied().chain([object]) {
            for (id, key) in self.members(holder) {
                if let Some(text) = describe(about, &key) {
                    self.label(id, &key, text, None);
                }
            }
        }
        for holder in holders {
            self.signature(holder, payload);
        }
    }

    fn jwe(&mut self, object: NodeId) {
        let about: &[(&str, &str)] = &[
            ("protected", "JWE protected header, base64url"),
            ("unprotected", "JWE shared unprotected header"),
            ("header", "JWE per-recipient unprotected header"),
            ("encrypted_key", "JWE encrypted key, base64url"),
            ("iv", "JWE initialization vector, base64url"),
            ("ciphertext", "JWE ciphertext, base64url"),
            ("tag", "JWE authentication tag, base64url"),
            ("aad", "JWE additional authenticated data, base64url"),
            ("recipients", "One entry for each recipient"),
        ];
        let doc = self.doc;
        let mut holders = vec![object];
        if let Some(list) = member(doc, object, "recipients") {
            holders.extend(&doc.node(list).children);
        }
        for holder in holders {
            for (id, key) in self.members(holder) {
                if let Some(text) = describe(about, &key) {
                    self.label(id, &key, text, None);
                }
                if matches!(key.as_str(), "header" | "unprotected") {
                    self.header(id);
                }
            }
        }
        if member(doc, object, "ciphertext").is_none() {
            self.warn(object, "jose.jwe", "ciphertext is missing");
        }
    }
}

impl Interpreter for Jose {
    fn applies_to(&self) -> FormatId {
        json::ID
    }

    fn kinds(&self) -> Vec<Kind> {
        let kind = |id, name| Kind { id, name };
        vec![
            kind(JWS, "JWS (JSON serialisation)"),
            kind(JWE, "JWE (JSON serialisation)"),
            kind(JWK, "JWK"),
            kind(JWKS, "JWK set"),
            kind(HEADER, "JOSE header"),
            kind(CLAIMS, "JWT claims"),
        ]
    }

    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        let has = |name: &str| member(doc, root, name).is_some();
        if !is(doc, root, JsonKind::Object) {
            return None;
        }
        Some(if has("kty") {
            (JWK, Confidence::High)
        } else if member(doc, root, "keys").is_some_and(|k| is(doc, k, JsonKind::Array)) {
            (JWKS, Confidence::High)
        } else if has("payload") && (has("signature") || has("signatures")) {
            (JWS, Confidence::High)
        } else if has("ciphertext") && (has("protected") || has("recipients") || has("iv")) {
            (JWE, Confidence::High)
        } else if member_text(doc, root, "alg").is_some() {
            (HEADER, Confidence::Medium)
        } else if CLAIM_NAMES.iter().any(|(name, _)| has(name)) {
            (CLAIMS, Confidence::Medium)
        } else {
            return None;
        })
    }

    fn rule_set(&self, kind: &str) -> RuleSet {
        if kind == CLAIMS { JWT_RULES } else { RULES }
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &RULE_SETS
    }

    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes) {
        let mut reader = Reader { doc, notes };
        if !is(doc, root, JsonKind::Object) {
            reader.warn(root, "jose.structure", format!("{kind} is an object"));
            return;
        }
        match kind {
            JWS => reader.jws(root),
            JWE => reader.jwe(root),
            JWK => reader.key(root),
            JWKS => match member(doc, root, "keys") {
                Some(keys) if is(doc, keys, JsonKind::Array) => {
                    for &key in &doc.node(keys).children {
                        reader.key(key);
                    }
                }
                _ => reader.warn(root, "jose.jwk", "a JWK set has an array named keys"),
            },
            HEADER => reader.whole_header(root),
            CLAIMS => reader.claims(root),
            _ => {}
        }
    }

    fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        let in_object = parent.is_some_and(|p| is(doc, p, JsonKind::Object));
        let items: &[(&'static str, &str)] = if in_object {
            &[
                ("header: alg", r#""alg": "ES256""#),
                ("header: kid", r#""kid": """#),
                ("header: typ", r#""typ": "JWT""#),
                ("claim: iss", r#""iss": """#),
                ("claim: sub", r#""sub": """#),
                ("claim: aud", r#""aud": """#),
                ("claim: exp", r#""exp": 0"#),
                ("claim: iat", r#""iat": 0"#),
            ]
        } else {
            &[
                ("JOSE header", r#"{"alg": "ES256", "typ": "JWT"}"#),
                ("JWT claims", r#"{"iss": "", "sub": "", "exp": 0}"#),
                (
                    "JWK: EC P-256",
                    r#"{"kty": "EC", "crv": "P-256", "x": "", "y": ""}"#,
                ),
                ("JWK: RSA", r#"{"kty": "RSA", "n": "", "e": "AQAB"}"#),
                ("JWK: symmetric", r#"{"kty": "oct", "k": ""}"#),
                ("JWK set", r#"{"keys": []}"#),
                (
                    "JWS, flattened",
                    r#"{"payload": "", "protected": "", "signature": ""}"#,
                ),
            ]
        };
        items
            .iter()
            .map(|&(name, text)| Template {
                name,
                bytes: text.as_bytes().to_vec(),
            })
            .collect()
    }
}

/// The compact serialisations: what the last segment was computed over.
#[cfg(feature = "jose")]
pub struct Compact;

#[cfg(feature = "jose")]
impl Interpreter for Compact {
    fn applies_to(&self) -> FormatId {
        crate::format::jose_compact::ID
    }

    fn kinds(&self) -> Vec<Kind> {
        Vec::new()
    }

    fn kind(&self, id: &str) -> Option<Kind> {
        ["JWS compact", "JWE compact"]
            .into_iter()
            .find(|name| *name == id)
            .map(|name| Kind { id: name, name })
    }

    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        // The document as a whole is the message: it is read once, from
        // its first segment.
        if doc.roots.first() != Some(&root) {
            return None;
        }
        match doc.roots.len() {
            3 => Some(("JWS compact", Confidence::High)),
            5 => Some(("JWE compact", Confidence::High)),
            _ => None,
        }
    }

    fn rule_set(&self, _kind: &str) -> RuleSet {
        RULES
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &RULE_SETS
    }

    fn annotate(&self, doc: &Document, _root: NodeId, _kind: &'static str, notes: &mut Notes) {
        if let [covered @ .., signature] = doc.roots.as_slice() {
            notes.signed.push(Signed {
                signature: *signature,
                covered: covered.to_vec(),
            });
        }
    }
}
