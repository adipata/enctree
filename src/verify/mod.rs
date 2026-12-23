//! Verification of signatures and MACs: opt-in, with a key, and with a
//! result that says exactly what was checked.
//!
//! [`targets`] finds what can be checked in a document: the signature of
//! a certificate, request or CRL, of a CMS signer, of a COSE or JOSE
//! message. [`keys`] finds the public keys a document holds. [`verify`]
//! brings the two together: a key the structure itself names (a
//! self-signed certificate, `x5chain`, `jwk`) is tried first, then the
//! keys of the other documents. Nothing here judges whether a key is to
//! be trusted.

use crate::crypto::software::{self, Software};
pub use crate::crypto::{Alg, Curve, Hash, Key, Verifier};

use crate::core::{Document, Header, JsonKind, NodeId, Value, Verification};
use crate::format::DecodeOpts;
use crate::interpret::schema::Matcher;
use crate::interpret::{SIGNATURE_RULE, asn1, cose, jose, signed_digest};
use crate::registry::Registry;
use crate::wrap::Transform;
use crate::wrap::base64::{Base64, Base64Url};

/// A key and where it comes from.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub key: Key,
    /// For the result: `subject key of CN=root in ca.pem`.
    pub from: String,
    /// Key identifier (`kid`).
    pub id: Option<Vec<u8>>,
    /// The encoded subject name of the certificate the key is from.
    pub subject: Option<Vec<u8>>,
}

/// One signature or MAC that can be checked.
#[derive(Debug, Clone)]
pub struct Target {
    /// The node that holds the signature, and the layer it is in.
    pub hosts: Vec<NodeId>,
    pub node: NodeId,
    /// `signature over tbsCertificate (ecdsa-with-SHA256)`.
    pub what: String,
    /// The algorithm, or why it cannot be checked.
    pub alg: Result<Alg, String>,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
    /// Keys the structure itself names.
    pub own: Vec<Candidate>,
    /// The encoded name of the issuer, to find its certificate.
    pub issuer: Option<Vec<u8>>,
    pub kid: Option<Vec<u8>>,
    /// The digest a CMS signer vouches for, and what it is the digest
    /// of.
    pub digest: Option<(Hash, Vec<u8>, Vec<u8>)>,
    /// Where a new signature over `message` goes, for the structures
    /// whose signature can be made again with `message` alone.
    pub place: Option<Place>,
    /// The curve the algorithm asks of an ECDSA key, where it names one
    /// (JOSE `ES256`, COSE `ESP256`).
    pub curve: Option<Curve>,
    /// Where the structure names the algorithm, for the structures
    /// that can be signed again under another one.
    pub naming: Option<Naming>,
}

/// Where a structure names the algorithm of a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Naming {
    /// The AlgorithmIdentifiers of a certificate, a request or a CRL,
    /// in the layer of the signature: the one beside the signature and,
    /// where there is one, its copy in the signed body. They agree.
    X509(Vec<NodeId>),
    /// The `alg` of a JWS.
    Jose(AlgAt),
    /// Label 1 of a COSE structure. A MAC stays a MAC and a signature
    /// a signature: the structure around it says which it is.
    Cose { at: AlgAt, mac: bool },
}

/// Where a header names the algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgAt {
    /// In the protected header: the node that holds that header,
    /// encoded.
    Sealed(NodeId),
    /// In a header that is part of the layer: the value itself.
    Open(NodeId),
}

/// How a signature is held by the node it is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A BIT STRING: a certificate, a request, a CRL.
    BitString,
    /// The content of the node as it is: a COSE byte string.
    Bytes,
    /// Base64url text: JWS.
    Base64Url,
}

impl Place {
    /// The content of the node for a signature.
    pub fn content(self, signature: &[u8]) -> Vec<u8> {
        match self {
            Place::BitString => [&[0][..], signature].concat(),
            Place::Bytes => signature.to_vec(),
            Place::Base64Url => {
                use base64::Engine;
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(signature)
                    .into_bytes()
            }
        }
    }
}

/// The result for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub hosts: Vec<NodeId>,
    pub node: NodeId,
    pub ok: Option<bool>,
    pub message: String,
}

fn opts() -> DecodeOpts {
    DecodeOpts {
        max_nodes: 100_000,
        ..DecodeOpts::default()
    }
}

pub(crate) fn span_bytes(doc: &Document, id: NodeId) -> &[u8] {
    &doc.buffer[doc.node(id).span.range()]
}

fn oid_of(doc: &Document, id: NodeId) -> Option<&str> {
    match &doc.node(id).value {
        Value::Oid(oid) => Some(oid),
        _ => None,
    }
}

/// Magnitude of an INTEGER, without the sign octet.
fn magnitude(doc: &Document, id: NodeId) -> Option<Vec<u8>> {
    match &doc.node(id).value {
        Value::Int(n) => Some(n.to_bytes_be().1),
        _ => None,
    }
}

fn hash_of(oid: &str) -> Option<Hash> {
    Some(match oid {
        "1.3.14.3.2.26" => Hash::Sha1,
        "2.16.840.1.101.3.4.2.4" => Hash::Sha224,
        "2.16.840.1.101.3.4.2.1" => Hash::Sha256,
        "2.16.840.1.101.3.4.2.2" => Hash::Sha384,
        "2.16.840.1.101.3.4.2.3" => Hash::Sha512,
        _ => return None,
    })
}

/// A BER tree with the names of a schema type on it.
struct Typed<'a> {
    doc: &'a Document,
    matcher: Matcher<'a>,
}

impl<'a> Typed<'a> {
    fn new(doc: &'a Document, root: NodeId, kind: &str) -> Self {
        let mut matcher = Matcher::new(asn1::schema(), doc);
        matcher.run(root, kind);
        Typed { doc, matcher }
    }

    fn child(&self, id: NodeId, name: &str) -> Option<NodeId> {
        self.doc
            .node(id)
            .children
            .iter()
            .copied()
            .find(|c| self.matcher.labels.get(c).is_some_and(|l| l.name == name))
    }

    fn path(&self, id: NodeId, names: &[&str]) -> Option<NodeId> {
        names.iter().try_fold(id, |at, name| self.child(at, name))
    }

    fn of_type(&self, name: &'a str) -> impl Iterator<Item = NodeId> + '_ {
        self.matcher
            .typed
            .iter()
            .filter(move |(_, t)| *t == name)
            .map(|(id, _)| *id)
    }

    /// The algorithm an AlgorithmIdentifier names for a signature.
    /// `digest` is the digest algorithm given beside it, as in CMS.
    fn signature_alg(&self, id: NodeId, digest: Option<Hash>) -> Result<Alg, String> {
        let doc = self.doc;
        let oid = self
            .child(id, "algorithm")
            .and_then(|a| oid_of(doc, a))
            .ok_or("the signature algorithm cannot be read")?;
        let ecdsa = |hash| Alg::Ecdsa { hash, der: true };
        Ok(match oid {
            "1.2.840.113549.1.1.5" => Alg::RsaPkcs1(Hash::Sha1),
            "1.2.840.113549.1.1.14" => Alg::RsaPkcs1(Hash::Sha224),
            "1.2.840.113549.1.1.11" => Alg::RsaPkcs1(Hash::Sha256),
            "1.2.840.113549.1.1.12" => Alg::RsaPkcs1(Hash::Sha384),
            "1.2.840.113549.1.1.13" => Alg::RsaPkcs1(Hash::Sha512),
            "1.2.840.10045.4.1" => ecdsa(Hash::Sha1),
            "1.2.840.10045.4.3.1" => ecdsa(Hash::Sha224),
            "1.2.840.10045.4.3.2" => ecdsa(Hash::Sha256),
            "1.2.840.10045.4.3.3" => ecdsa(Hash::Sha384),
            "1.2.840.10045.4.3.4" => ecdsa(Hash::Sha512),
            "1.3.101.112" => Alg::Ed25519,
            "1.3.101.113" => Alg::Ed448,
            // CMS names the key algorithm and gives the digest apart.
            "1.2.840.113549.1.1.1" if digest.is_some() => Alg::RsaPkcs1(digest.unwrap()),
            "1.2.840.10045.2.1" if digest.is_some() => ecdsa(digest.unwrap()),
            "1.2.840.113549.1.1.10" => {
                let parameters = self.child(id, "parameters");
                let hash = parameters
                    .and_then(|p| self.path(p, &["hashAlgorithm", "hashAlgorithm", "algorithm"]))
                    .and_then(|a| oid_of(doc, a))
                    .map_or(Some(Hash::Sha1), hash_of)
                    .ok_or("the hash algorithm of RSASSA-PSS is not supported")?;
                let salt = parameters
                    .and_then(|p| self.path(p, &["saltLength", "saltLength"]))
                    .and_then(|s| match &doc.node(s).value {
                        Value::Int(n) => usize::try_from(n.clone()).ok(),
                        _ => None,
                    })
                    .unwrap_or(20);
                Alg::RsaPss { hash, salt }
            }
            other => {
                return Err(format!(
                    "the algorithm {} is not supported",
                    asn1::oid_name(other)
                ));
            }
        })
    }

    /// The key in a SubjectPublicKeyInfo.
    fn public_key(&self, spki: NodeId) -> Option<Key> {
        let doc = self.doc;
        let algorithm = self.child(spki, "algorithm")?;
        let oid = oid_of(doc, self.child(algorithm, "algorithm")?)?;
        let bits = doc
            .content(self.child(spki, "subjectPublicKey")?)
            .get(1..)?;
        match oid {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => rsa_public_key(bits),
            "1.2.840.10045.2.1" => {
                let curve = match oid_of(doc, self.child(algorithm, "parameters")?)? {
                    "1.2.840.10045.3.1.7" => Curve::P256,
                    "1.3.132.0.34" => Curve::P384,
                    "1.3.132.0.35" => Curve::P521,
                    _ => return None,
                };
                Some(Key::Ec {
                    curve,
                    point: bits.to_vec(),
                })
            }
            "1.3.101.112" => Some(Key::Ed25519(bits.to_vec())),
            "1.3.101.113" => Some(Key::Ed448(bits.to_vec())),
            _ => None,
        }
    }

    /// The key of a certificate, with its subject.
    fn certificate_key(&self, certificate: NodeId, source: &str) -> Option<Candidate> {
        let tbs = self.child(certificate, "tbsCertificate")?;
        let subject = self.child(tbs, "subject")?;
        let key = self.public_key(self.child(tbs, "subjectPublicKeyInfo")?)?;
        let name = asn1::name_text(self.doc, subject);
        Some(Candidate {
            key,
            from: format!("the subject key of certificate {name}{source}"),
            id: None,
            subject: Some(span_bytes(self.doc, subject).to_vec()),
        })
    }

    /// Certificates, requests and CRLs: a body, an algorithm, a BIT
    /// STRING.
    fn signed_body(
        &self,
        hosts: &[NodeId],
        id: NodeId,
        body: &str,
        signature: &str,
    ) -> Option<Target> {
        let doc = self.doc;
        let body_node = self.child(id, body)?;
        let signature = self.child(id, signature)?;
        let algorithm = self.child(id, "signatureAlgorithm")?;
        let alg = self.signature_alg(algorithm, None);
        let name = self
            .child(algorithm, "algorithm")
            .and_then(|a| oid_of(doc, a))
            .map_or(String::new(), |oid| format!(" ({})", asn1::oid_name(oid)));
        let mut target = Target {
            hosts: hosts.to_vec(),
            node: signature,
            what: format!("signature over {body}{name}"),
            alg,
            message: span_bytes(doc, body_node).to_vec(),
            signature: doc.content(signature).get(1..).unwrap_or(&[]).to_vec(),
            own: Vec::new(),
            issuer: self
                .child(body_node, "issuer")
                .map(|i| span_bytes(doc, i).to_vec()),
            kid: None,
            digest: None,
            place: Some(Place::BitString),
            curve: None,
            naming: Some(Naming::X509(
                std::iter::once(algorithm)
                    .chain(self.child(body_node, "signature"))
                    .collect(),
            )),
        };
        match body {
            // A self-signed certificate names its own key.
            "tbsCertificate" => {
                let subject = self.child(body_node, "subject").map(|s| span_bytes(doc, s));
                if subject == target.issuer.as_deref()
                    && let Some(mut own) = self.certificate_key(id, "")
                {
                    own.from = "the certificate's own subject key (self-signed)".to_string();
                    target.own.push(own);
                }
            }
            // A request is signed with the key it asks a certificate for.
            "certificationRequestInfo" => {
                if let Some(key) = self
                    .child(body_node, "subjectPKInfo")
                    .and_then(|spki| self.public_key(spki))
                {
                    target.own.push(Candidate {
                        key,
                        from: "the public key in the request".to_string(),
                        id: None,
                        subject: None,
                    });
                }
            }
            _ => {}
        }
        Some(target)
    }

    /// The octets of an OCTET STRING, joined if it is constructed.
    fn octets(&self, id: NodeId, out: &mut Vec<u8>) {
        let node = self.doc.node(id);
        if node.children.is_empty() {
            out.extend_from_slice(self.doc.content(id));
        }
        for &child in &node.children {
            self.octets(child, out);
        }
    }

    fn signer(&self, hosts: &[NodeId], data: NodeId, signer: NodeId) -> Option<Target> {
        let doc = self.doc;
        let signature = self.child(signer, "signature")?;
        let hash = self
            .path(signer, &["digestAlgorithm", "algorithm"])
            .and_then(|a| oid_of(doc, a))
            .and_then(hash_of);
        let alg = match self.child(signer, "signatureAlgorithm") {
            Some(algorithm) => self.signature_alg(algorithm, hash),
            None => Err("the signature algorithm cannot be read".to_string()),
        };
        let mut content = Vec::new();
        let has_content = match self.path(data, &["encapContentInfo", "eContent"]) {
            Some(holder) => {
                self.octets(holder, &mut content);
                true
            }
            None => false,
        };
        let attributes = self.child(signer, "signedAttrs");
        let mut target = Target {
            hosts: hosts.to_vec(),
            node: signature,
            what: String::new(),
            alg,
            message: Vec::new(),
            signature: doc.content(signature).to_vec(),
            own: Vec::new(),
            issuer: None,
            kid: None,
            digest: None,
            place: None,
            curve: None,
            naming: None,
        };
        match attributes {
            // The attributes are signed as the SET they are, not under
            // the [0] they are sent with.
            Some(attributes) => {
                target.what = "CMS signature over the signed attributes".to_string();
                target.message = span_bytes(doc, attributes).to_vec();
                if let Some(first) = target.message.first_mut() {
                    *first = 0x31;
                }
                let vouched = doc.node(attributes).children.iter().find_map(|&a| {
                    let [kind, values] = doc.node(a).children.as_slice() else {
                        return None;
                    };
                    (oid_of(doc, *kind) == Some("1.2.840.113549.1.9.4"))
                        .then(|| doc.node(*values).children.first().copied())
                        .flatten()
                });
                if let (Some(hash), Some(vouched), true) = (hash, vouched, has_content) {
                    target.digest = Some((hash, doc.content(vouched).to_vec(), content));
                }
            }
            None if has_content => {
                target.what = "CMS signature over the content".to_string();
                target.message = content;
            }
            None => {
                target.what = "CMS signature".to_string();
                target.alg = Err("the content is detached: it is not in the file".to_string());
            }
        }
        // The signer's certificate, if the message carries it.
        let sid = self.child(signer, "sid")?;
        let wanted = (
            self.child(sid, "issuer").map(|i| span_bytes(doc, i)),
            self.child(sid, "serialNumber").map(|s| doc.content(s)),
        );
        target.issuer = None;
        for certificate in self.of_type("Certificate") {
            let Some(tbs) = self.child(certificate, "tbsCertificate") else {
                continue;
            };
            let found = (
                self.child(tbs, "issuer").map(|i| span_bytes(doc, i)),
                self.child(tbs, "serialNumber").map(|s| doc.content(s)),
            );
            if wanted.0.is_some()
                && found == wanted
                && let Some(mut own) = self.certificate_key(certificate, "")
            {
                own.from.push_str(" carried in the message");
                target.own.push(own);
            }
        }
        Some(target)
    }
}

/// `SEQUENCE { modulus, publicExponent }` as a key.
fn rsa_public_key(der: &[u8]) -> Option<Key> {
    let doc = crate::format::ber::decode(der, &opts());
    let [n, e] = doc.node(*doc.roots.first()?).children.as_slice() else {
        return None;
    };
    Some(Key::Rsa {
        n: magnitude(&doc, *n)?,
        e: magnitude(&doc, *e)?,
    })
}

/// The key in an encoded SubjectPublicKeyInfo.
pub fn key_of_spki(der: &[u8]) -> Option<Key> {
    let doc = crate::format::ber::decode(der, &opts());
    let root = *doc.roots.first()?;
    Typed::new(&doc, root, "SubjectPublicKeyInfo").public_key(root)
}

/// The subject key of an encoded certificate.
fn key_of_certificate(der: &[u8], source: &str) -> Option<Candidate> {
    let doc = crate::format::ber::decode(der, &opts());
    let root = *doc.roots.first()?;
    Typed::new(&doc, root, "Certificate").certificate_key(root, source)
}

fn base64url(text: &str) -> Option<Vec<u8>> {
    Base64Url.decode(text.as_bytes()).ok()
}

/// A JSON Web Key as a key.
fn jwk(doc: &Document, object: NodeId, source: &str) -> Option<Candidate> {
    let text = |name: &str| jose::member_text(doc, object, name);
    let bytes = |name: &str| base64url(text(name)?);
    let key = match text("kty")? {
        "RSA" => Key::Rsa {
            n: bytes("n")?,
            e: bytes("e")?,
        },
        "EC" => {
            let curve = match text("crv")? {
                "P-256" => Curve::P256,
                "P-384" => Curve::P384,
                "P-521" => Curve::P521,
                _ => return None,
            };
            Key::Ec {
                curve,
                point: [&[4][..], &bytes("x")?, &bytes("y")?].concat(),
            }
        }
        "OKP" if text("crv") == Some("Ed25519") => Key::Ed25519(bytes("x")?),
        "OKP" if text("crv") == Some("Ed448") => Key::Ed448(bytes("x")?),
        "oct" => Key::Secret(bytes("k")?),
        _ => return None,
    };
    let kid = text("kid");
    Some(Candidate {
        key,
        from: match kid {
            Some(kid) => format!("the JWK {kid:?}{source}"),
            None => format!("the JWK{source}"),
        },
        id: kid.map(|k| k.as_bytes().to_vec()),
        subject: None,
    })
}

/// A COSE_Key as a key.
fn cose_key(doc: &Document, map: NodeId, source: &str) -> Option<Candidate> {
    let number = |label: i64| cose::int(doc, cose::get(doc, map, label)?);
    let bytes = |label: i64| {
        let value = cose::get(doc, map, label)?;
        matches!(doc.node(value).header, Header::Cbor(h) if h.major == 2)
            .then(|| doc.content(value).to_vec())
    };
    let key = match number(1)? {
        1 if number(-1) == Some(6) => Key::Ed25519(bytes(-2)?),
        1 if number(-1) == Some(7) => Key::Ed448(bytes(-2)?),
        2 => {
            let curve = match number(-1)? {
                1 => Curve::P256,
                2 => Curve::P384,
                3 => Curve::P521,
                _ => return None,
            };
            Key::Ec {
                curve,
                point: [&[4][..], &bytes(-2)?, &bytes(-3)?].concat(),
            }
        }
        3 => Key::Rsa {
            n: bytes(-1)?,
            e: bytes(-2)?,
        },
        4 => Key::Secret(bytes(-1)?),
        _ => return None,
    };
    Some(Candidate {
        key,
        from: format!("the COSE_Key{source}"),
        id: bytes(2),
        subject: None,
    })
}

/// Every key in a document and in the documents nested in it. `source`
/// names the file, for the result.
pub fn keys(doc: &Document, source: &str) -> Vec<Candidate> {
    let mut found = Vec::new();
    let source = format!(" in {source}");
    each_layer(doc, &mut Vec::new(), &mut |layer, _| {
        for &(root, kind) in &layer.interp.active {
            match (layer.format.0, kind) {
                ("ber", "RSAPublicKey") => {
                    found.extend(
                        rsa_public_key(span_bytes(layer, root)).map(|key| Candidate {
                            key,
                            from: format!("the RSA public key{source}"),
                            id: None,
                            subject: None,
                        }),
                    );
                }
                ("ber", _) => {
                    let typed = Typed::new(layer, root, kind);
                    let certificates: Vec<NodeId> = typed.of_type("Certificate").collect();
                    found.extend(
                        certificates
                            .iter()
                            .filter_map(|&c| typed.certificate_key(c, &source)),
                    );
                    // A bare key, or the key a request is for.
                    if matches!(kind, "SubjectPublicKeyInfo" | "CertificationRequest") {
                        found.extend(
                            typed
                                .of_type("SubjectPublicKeyInfo")
                                .filter_map(|spki| typed.public_key(spki))
                                .map(|key| Candidate {
                                    key,
                                    from: format!("the public key{source}"),
                                    id: None,
                                    subject: None,
                                }),
                        );
                    }
                }
                ("json", jose::JWK) => found.extend(jwk(layer, root, &source)),
                ("json", jose::JWKS) => {
                    if let Some(list) = jose::member(layer, root, "keys") {
                        found.extend(
                            layer
                                .node(list)
                                .children
                                .iter()
                                .filter_map(|&key| jwk(layer, key, &source)),
                        );
                    }
                }
                ("cbor", "COSE_Key") => {
                    found.extend(cose_key(layer, cose::unwrap(layer, root).1, &source));
                }
                ("cbor", "COSE_KeySet") => {
                    let list = cose::unwrap(layer, root).1;
                    found.extend(
                        layer
                            .node(list)
                            .children
                            .iter()
                            .filter_map(|&key| cose_key(layer, key, &source)),
                    );
                }
                _ => {}
            }
        }
    });
    // A key met twice, as the RSA key inside a certificate is, counts
    // once, under the name it was first met with.
    let mut seen: Vec<Key> = Vec::new();
    found.retain(|candidate| {
        let new = !seen.contains(&candidate.key);
        if new {
            seen.push(candidate.key.clone());
        }
        new
    });
    found
}

/// Calls `visit` for a document and every document nested in it, with
/// the hosts that lead there.
pub(crate) fn each_layer<'a>(
    doc: &'a Document,
    hosts: &mut Vec<NodeId>,
    visit: &mut impl FnMut(&'a Document, &[NodeId]),
) {
    visit(doc, hosts);
    for (id, node) in doc.live() {
        if let Some(embedded) = &node.embedded {
            hosts.push(id);
            each_layer(&embedded.doc, hosts, visit);
            hosts.pop();
        }
    }
}

/// A CBOR byte string.
fn bstr(bytes: &[u8], out: &mut Vec<u8>) {
    crate::format::cbor::write_head(2, 0, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// `Sig_structure` and `MAC_structure` (RFC 9052 sections 4.4 and 6.3):
/// an array of the context, the protected headers and the payload, with
/// no external data.
fn cose_structure(context: &str, protected: &[&[u8]], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    crate::format::cbor::write_head(4, 0, protected.len() as u64 + 3, &mut out);
    crate::format::cbor::write_head(3, 0, context.len() as u64, &mut out);
    out.extend_from_slice(context.as_bytes());
    for bucket in protected {
        bstr(bucket, &mut out);
    }
    bstr(&[], &mut out);
    bstr(payload, &mut out);
    out
}

fn cose_alg(alg: Option<i64>) -> Result<Alg, String> {
    let ecdsa = |hash| Alg::Ecdsa { hash, der: false };
    let pss = |hash: Hash| Alg::RsaPss {
        hash,
        salt: hash.len(),
    };
    let hmac = |hash, tag_len| Alg::Hmac { hash, tag_len };
    Ok(match alg.ok_or("the headers name no algorithm")? {
        -7 | -9 => ecdsa(Hash::Sha256),
        -35 | -51 => ecdsa(Hash::Sha384),
        -36 | -52 => ecdsa(Hash::Sha512),
        -8 | -19 => Alg::Ed25519,
        -53 => Alg::Ed448,
        -37 => pss(Hash::Sha256),
        -38 => pss(Hash::Sha384),
        -39 => pss(Hash::Sha512),
        -257 => Alg::RsaPkcs1(Hash::Sha256),
        -258 => Alg::RsaPkcs1(Hash::Sha384),
        -259 => Alg::RsaPkcs1(Hash::Sha512),
        4 => hmac(Hash::Sha256, 8),
        5 => hmac(Hash::Sha256, 32),
        6 => hmac(Hash::Sha384, 48),
        7 => hmac(Hash::Sha512, 64),
        other => {
            let name = cose::ALGORITHMS
                .iter()
                .find(|(n, _)| *n == other)
                .map_or_else(|| other.to_string(), |(_, name)| name.to_string());
            return Err(format!("the algorithm {name} is not supported"));
        }
    })
}

/// One COSE structure with a signature or tag at `index`. `body` is the
/// protected header of the message around a COSE_Signature.
fn cose_target(
    doc: &Document,
    hosts: &[NodeId],
    array: NodeId,
    context: &str,
    index: usize,
    body: Option<(NodeId, NodeId)>,
) -> Option<Target> {
    let parts = &doc.node(array).children;
    let signature = *parts.get(index)?;
    let (protected, unprotected) = (*parts.first()?, *parts.get(1)?);
    let payload = body.map_or(parts.get(2).copied(), |(_, payload)| Some(payload))?;
    let alg_number = cose::header_int(doc, array, 1);
    let name = alg_number
        .and_then(|n| cose::ALGORITHMS.iter().find(|(a, _)| *a == n))
        .map_or(String::new(), |(_, name)| format!(" ({name})"));
    let kind = if context.starts_with("MAC") {
        "tag"
    } else {
        "signature"
    };
    let mut alg = cose_alg(alg_number);
    if doc.node(payload).value == Value::Null {
        alg = Err("the payload is detached: it is not in the file".to_string());
    }
    let mut buckets: Vec<&[u8]> = Vec::new();
    if let Some((body_protected, _)) = body {
        buckets.push(doc.content(body_protected));
    }
    buckets.push(doc.content(protected));
    // Keys the headers carry: the first certificate of x5chain.
    let inner = cose::protected_map(doc, protected);
    let header = |label: i64| -> Option<Vec<u8>> {
        let from = |d: &Document, map: NodeId| {
            let value = cose::get(d, map, label)?;
            let holder = match d.node(value).children.first() {
                Some(&first) if matches!(d.node(value).header, Header::Cbor(h) if h.major == 4) => {
                    first
                }
                _ => value,
            };
            Some(d.content(holder).to_vec())
        };
        inner
            .as_ref()
            .and_then(|d| from(d, d.roots[0]))
            .or_else(|| from(doc, unprotected))
    };
    let own = header(33)
        .and_then(|der| key_of_certificate(&der, " in x5chain"))
        .into_iter()
        .collect();
    let at = match &inner {
        Some(d) if cose::get(d, d.roots[0], 1).is_some() => Some(AlgAt::Sealed(protected)),
        _ => cose::get(doc, unprotected, 1).map(AlgAt::Open),
    };
    Some(Target {
        hosts: hosts.to_vec(),
        node: signature,
        what: format!("COSE {kind} over the protected header and the payload{name}"),
        alg,
        message: cose_structure(context, &buckets, doc.content(payload)),
        signature: doc.content(signature).to_vec(),
        own,
        issuer: None,
        kid: header(4),
        digest: None,
        // A detached payload is not here to be signed.
        place: (doc.node(payload).value != Value::Null).then_some(Place::Bytes),
        curve: match alg_number {
            Some(-9) => Some(Curve::P256),
            Some(-51) => Some(Curve::P384),
            Some(-52) => Some(Curve::P521),
            _ => None,
        },
        naming: at.map(|at| Naming::Cose {
            at,
            mac: context.starts_with("MAC"),
        }),
    })
}

fn jose_alg(alg: Option<&str>) -> Result<Alg, String> {
    let ecdsa = |hash| Alg::Ecdsa { hash, der: false };
    let pss = |hash: Hash| Alg::RsaPss {
        hash,
        salt: hash.len(),
    };
    let hmac = |hash: Hash| Alg::Hmac {
        hash,
        tag_len: hash.len(),
    };
    Ok(match alg.ok_or("the header names no algorithm")? {
        "HS256" => hmac(Hash::Sha256),
        "HS384" => hmac(Hash::Sha384),
        "HS512" => hmac(Hash::Sha512),
        "RS256" => Alg::RsaPkcs1(Hash::Sha256),
        "RS384" => Alg::RsaPkcs1(Hash::Sha384),
        "RS512" => Alg::RsaPkcs1(Hash::Sha512),
        "PS256" => pss(Hash::Sha256),
        "PS384" => pss(Hash::Sha384),
        "PS512" => pss(Hash::Sha512),
        "ES256" => ecdsa(Hash::Sha256),
        "ES384" => ecdsa(Hash::Sha384),
        "ES512" => ecdsa(Hash::Sha512),
        "EdDSA" | "Ed25519" => Alg::Ed25519,
        "Ed448" => Alg::Ed448,
        "none" => return Err("alg is none: there is no signature".to_string()),
        other => return Err(format!("the algorithm {other} is not supported")),
    })
}

/// A JWS signature: `protected` and `payload` are the base64url text as
/// it is in the file, `unprotected` an object in `doc`.
fn jws_target(
    doc: &Document,
    hosts: &[NodeId],
    signature: NodeId,
    protected: &[u8],
    payload: &[u8],
    unprotected: Option<NodeId>,
    holder: Option<NodeId>,
) -> Target {
    // The protected header, decoded on its own.
    let sealed = Base64Url
        .decode(protected)
        .ok()
        .map(|bytes| crate::format::json::decode(&bytes, &opts()))
        .filter(|d| d.roots.len() == 1);
    let headers: Vec<(&Document, NodeId)> = sealed
        .iter()
        .map(|d| (d, d.roots[0]))
        .chain(unprotected.map(|u| (doc, u)))
        .collect();
    let find = |name: &str| {
        headers
            .iter()
            .find_map(|&(d, object)| Some((d, jose::member(d, object, name)?)))
    };
    let text = |name: &str| find(name).and_then(|(d, id)| jose::text(d, id));
    let alg = text("alg");
    // Where the algorithm is named: the protected header comes first.
    let named = |d: &Document, object: NodeId| {
        jose::member(d, object, "alg").filter(|&m| jose::text(d, m).is_some())
    };
    let naming = match (&sealed, holder) {
        (Some(d), Some(holder)) if named(d, d.roots[0]).is_some() => Some(AlgAt::Sealed(holder)),
        _ => unprotected.and_then(|u| named(doc, u)).map(AlgAt::Open),
    }
    .map(Naming::Jose);
    let mut own = Vec::new();
    if let Some((d, key)) = find("jwk") {
        own.extend(jwk(d, key, " in the header"));
    }
    if let Some((d, chain)) = find("x5c")
        && let Some(&first) = d.node(chain).children.first()
        && let Some(der) = jose::text(d, first).and_then(|t| Base64.decode(t.as_bytes()).ok())
    {
        own.extend(key_of_certificate(&der, " in x5c"));
    }
    Target {
        hosts: hosts.to_vec(),
        node: signature,
        what: format!(
            "JWS signature over the protected header and the payload{}",
            alg.map_or(String::new(), |a| format!(" ({a})"))
        ),
        alg: jose_alg(alg),
        message: [protected, b".", payload].concat(),
        signature: Base64Url.decode(doc.content(signature)).unwrap_or_default(),
        own,
        issuer: None,
        kid: text("kid").map(|k| k.as_bytes().to_vec()),
        digest: None,
        place: Some(Place::Base64Url),
        curve: match alg {
            Some("ES256") => Some(Curve::P256),
            Some("ES384") => Some(Curve::P384),
            Some("ES512") => Some(Curve::P521),
            _ => None,
        },
        naming,
    }
}

/// Everything in a document that can be verified.
pub fn targets(doc: &Document) -> Vec<Target> {
    let mut found = Vec::new();
    each_layer(doc, &mut Vec::new(), &mut |layer, hosts| {
        for &(root, kind) in &layer.interp.active {
            match layer.format.0 {
                "ber" => {
                    let typed = Typed::new(layer, root, kind);
                    let mut data = None;
                    for &(id, type_name) in &typed.matcher.typed {
                        let target = match type_name {
                            "Certificate" => {
                                typed.signed_body(hosts, id, "tbsCertificate", "signatureValue")
                            }
                            "CertificateList" => {
                                typed.signed_body(hosts, id, "tbsCertList", "signatureValue")
                            }
                            "CertificationRequest" => typed.signed_body(
                                hosts,
                                id,
                                "certificationRequestInfo",
                                "signature",
                            ),
                            "SignedData" => {
                                data = Some(id);
                                None
                            }
                            "SignerInfo" => data.and_then(|data| typed.signer(hosts, data, id)),
                            _ => None,
                        };
                        found.extend(target);
                    }
                }
                "cbor" => {
                    let (_, array) = cose::unwrap(layer, root);
                    let parts = &layer.node(array).children;
                    match kind {
                        "COSE_Sign1" => {
                            found.extend(cose_target(layer, hosts, array, "Signature1", 3, None));
                        }
                        "COSE_Mac0" => {
                            found.extend(cose_target(layer, hosts, array, "MAC0", 3, None));
                        }
                        "COSE_Sign" => {
                            if let [protected, _, payload, signers, ..] = parts.as_slice() {
                                for &signer in &layer.node(*signers).children {
                                    found.extend(cose_target(
                                        layer,
                                        hosts,
                                        signer,
                                        "Signature",
                                        2,
                                        Some((*protected, *payload)),
                                    ));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                "jose" if kind == "JWS compact" => {
                    if let [header, payload, signature] = layer.roots.as_slice() {
                        found.push(jws_target(
                            layer,
                            hosts,
                            *signature,
                            layer.content(*header),
                            layer.content(*payload),
                            None,
                            Some(*header),
                        ));
                    }
                }
                "json" if kind == "JWS" => {
                    let content = |object: NodeId, name: &str| {
                        jose::member(layer, object, name)
                            .filter(|&m| {
                                matches!(layer.node(m).header,
                                    Header::Json(h) if h.kind == JsonKind::String)
                            })
                            .map_or(&[][..], |m| layer.content(m))
                    };
                    let payload = content(root, "payload");
                    let holders = match jose::member(layer, root, "signatures") {
                        Some(list) => layer.node(list).children.clone(),
                        None => vec![root],
                    };
                    for holder in holders {
                        if let Some(signature) = jose::member(layer, holder, "signature") {
                            found.push(jws_target(
                                layer,
                                hosts,
                                signature,
                                content(holder, "protected"),
                                payload,
                                jose::member(layer, holder, "header"),
                                jose::member(layer, holder, "protected"),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    });
    found
}

/// Whether the digest a CMS signer vouches for is that of the content.
fn digest_matches(digest: &(Hash, Vec<u8>, Vec<u8>)) -> bool {
    software::digest(digest.0, &digest.2) == digest.1
}

/// Checks one target against the keys it names and then `others`,
/// with a verifier.
pub fn check_target(verifier: &dyn Verifier, target: &Target, others: &[Candidate]) -> Outcome {
    let outcome = |ok, message: String| Outcome {
        hosts: target.hosts.clone(),
        node: target.node,
        ok,
        message,
    };
    let what = &target.what;
    let alg = match &target.alg {
        Ok(alg) => alg,
        Err(reason) => return outcome(None, format!("{what} not checked: {reason}")),
    };
    // Keys the structure points at: by name, or by key identifier.
    let pointed = |c: &Candidate| {
        (target.issuer.is_some() && c.subject == target.issuer)
            || (target.kid.is_some() && c.id == target.kid)
    };
    let expected = target
        .own
        .iter()
        .chain(others.iter().filter(|c| pointed(c)));
    // A certificate is signed by the one named as its issuer: the key of
    // a certificate with another name is not worth a try.
    let rest = others
        .iter()
        .filter(|c| !pointed(c) && !(target.issuer.is_some() && c.subject.is_some()));
    let mut tried: Vec<&str> = Vec::new();
    let mut unusable = None;
    let mut expected_tried = 0;
    // A key fits, but the verifier does not have the algorithm.
    let mut unsupported = false;
    for (candidate, is_expected) in expected.map(|c| (c, true)).chain(rest.map(|c| (c, false))) {
        if !candidate.key.fits(alg) {
            continue;
        }
        if !verifier.supports(alg, &candidate.key) {
            unsupported = true;
            continue;
        }
        match verifier.verify(alg, &candidate.key, &target.message, &target.signature) {
            Ok(true) => {
                let from = &candidate.from;
                return match &target.digest {
                    Some(digest) if !digest_matches(digest) => outcome(
                        Some(false),
                        format!(
                            "{what} verifies with {from}, but the message-digest attribute is \
                             not the digest of the content"
                        ),
                    ),
                    Some(_) => outcome(
                        Some(true),
                        format!(
                            "{what} verifies with {from}; the message-digest attribute matches \
                             the content"
                        ),
                    ),
                    None => outcome(Some(true), format!("{what} verifies with {from}")),
                };
            }
            Ok(false) => {
                tried.push(&candidate.from);
                expected_tried += usize::from(is_expected);
            }
            Err(reason) => unusable = Some(reason),
        }
    }
    match tried.as_slice() {
        [] => outcome(
            None,
            match unusable {
                Some(reason) => format!("{what} not checked: {reason}"),
                None if unsupported => format!(
                    "{what} not checked: {} does not have this algorithm",
                    verifier.name()
                ),
                None => format!(
                    "{what} not checked: no key for it; open the signer's certificate or key \
                     in another tab, or give a key file"
                ),
            },
        ),
        [first, ..] if expected_tried > 0 => {
            outcome(Some(false), format!("{what} does NOT verify with {first}"))
        }
        [only] => outcome(
            None,
            format!("{what} does not verify with {only}; that may not be the signer's key"),
        ),
        many => outcome(
            None,
            format!(
                "{what} does not verify with any of the {} keys at hand",
                many.len()
            ),
        ),
    }
}

/// Verifies everything in `doc` that can be verified, with the keys in
/// the document itself and in `others` (each with the name of its file),
/// in process.
pub fn verify(doc: &Document, name: &str, others: &[(String, &Document)]) -> Vec<Outcome> {
    verify_with(&Software, doc, name, others)
}

/// [`verify`] with the checks made by `verifier`.
pub fn verify_with(
    verifier: &dyn Verifier,
    doc: &Document,
    name: &str,
    others: &[(String, &Document)],
) -> Vec<Outcome> {
    let mut candidates = keys(doc, name);
    for (other_name, other) in others {
        candidates.extend(keys(other, other_name));
    }
    targets(doc)
        .iter()
        .map(|target| check_target(verifier, target, &candidates))
        .collect()
}

/// Records outcomes on the layers they belong to. A signature that
/// verifies is as good as unchanged: it is no longer reported as stale.
pub fn record(registry: &Registry, doc: &mut Document, outcomes: &[Outcome]) {
    for outcome in outcomes {
        let Some(layer) = doc.layer_mut(&outcome.hosts) else {
            continue;
        };
        if outcome.ok == Some(true) {
            let reading = registry.read(layer);
            let signed = reading
                .notes
                .signed
                .iter()
                .find(|s| s.signature == outcome.node);
            if let Some(signed) = signed {
                let digest = signed_digest(layer, signed);
                layer.interp.signed_stale.remove(&digest);
                layer.interp.signed_ok.insert(digest);
            }
            layer.nodes[outcome.node]
                .diagnostics
                .retain(|d| d.rule_id != SIGNATURE_RULE);
        }
        layer.verified.retain(|v| v.node != outcome.node);
        layer.verified.push(Verification {
            node: outcome.node,
            ok: outcome.ok,
            message: outcome.message.clone(),
        });
        doc.refinish(&outcome.hosts);
    }
}
