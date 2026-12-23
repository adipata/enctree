//! Signing under another algorithm than the one a structure names: with
//! a key of another type than the one that signed it, or with the same
//! key and another hash. The structure is made to name the new
//! algorithm first, since the name is part of what is signed (the
//! `signature` field of a certificate, the protected header of a JWS or
//! a COSE message); the signature is then made over the result.

use super::Signer;
use crate::core::{Document, NodeId, NodePath};
use crate::crypto::{Alg, Curve, Hash, Key};
use crate::edit::{self, EditOp};
use crate::format::cbor;
use crate::interpret::{asn1, cose, jose};
use crate::verify::{AlgAt, Naming, Place, Target};
use crate::wrap::Transform;
use crate::wrap::base64::Base64Url;

/// An algorithm a structure can name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// As the structure's format calls it: `sha256WithRSAEncryption`,
    /// `RS256`, `RS256 (-257)`.
    pub name: String,
    pub alg: Alg,
    /// The curve the name asks of an ECDSA key, where it names one.
    pub curve: Option<Curve>,
    /// The structure names this one now.
    pub current: bool,
    code: Code,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Code {
    /// An AlgorithmIdentifier, encoded.
    X509(Vec<u8>),
    Jose(&'static str),
    Cose(i64),
}

const HASHES: [Hash; 5] = [
    Hash::Sha256,
    Hash::Sha384,
    Hash::Sha512,
    Hash::Sha224,
    Hash::Sha1,
];

fn hash_name(hash: Hash) -> &'static str {
    match hash {
        Hash::Sha1 => "SHA-1",
        Hash::Sha224 => "SHA-224",
        Hash::Sha256 => "SHA-256",
        Hash::Sha384 => "SHA-384",
        Hash::Sha512 => "SHA-512",
    }
}

fn hash_oid(hash: Hash) -> &'static str {
    match hash {
        Hash::Sha1 => "1.3.14.3.2.26",
        Hash::Sha224 => "2.16.840.1.101.3.4.2.4",
        Hash::Sha256 => "2.16.840.1.101.3.4.2.1",
        Hash::Sha384 => "2.16.840.1.101.3.4.2.2",
        Hash::Sha512 => "2.16.840.1.101.3.4.2.3",
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// An OBJECT IDENTIFIER from its dotted form; the ones here are
/// constants of this file.
fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|a| a.parse().ok()).collect();
    let mut content = Vec::new();
    let packed = std::iter::once(arcs[0] * 40 + arcs[1]).chain(arcs[2..].iter().copied());
    for arc in packed {
        let mut groups = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            groups.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        content.extend(groups.into_iter().rev());
    }
    tlv(0x06, &content)
}

const NULL: [u8; 2] = [0x05, 0x00];

/// An AlgorithmIdentifier: with NULL parameters, with others, or with
/// none.
fn identifier(algorithm: &str, parameters: Option<&[u8]>) -> Vec<u8> {
    tlv(
        0x30,
        &[oid(algorithm), parameters.unwrap_or(&[]).to_vec()].concat(),
    )
}

/// RSASSA-PSS-params (RFC 4055): the hash, MGF1 with the same hash, and
/// a salt as long as the hash.
fn pss_parameters(hash: Hash) -> Vec<u8> {
    let digest = identifier(hash_oid(hash), Some(&NULL));
    let mgf = identifier("1.2.840.113549.1.1.8", Some(&digest));
    let salt = tlv(0x02, &[hash.len() as u8]);
    tlv(
        0x30,
        &[tlv(0xa0, &digest), tlv(0xa1, &mgf), tlv(0xa2, &salt)].concat(),
    )
}

fn x509() -> Vec<(String, Alg, Option<Curve>, Code)> {
    let mut all = Vec::new();
    let mut add =
        |name: String, alg: Alg, der: Vec<u8>| all.push((name, alg, None, Code::X509(der)));
    for hash in HASHES {
        let dotted = match hash {
            Hash::Sha1 => "1.2.840.113549.1.1.5",
            Hash::Sha224 => "1.2.840.113549.1.1.14",
            Hash::Sha256 => "1.2.840.113549.1.1.11",
            Hash::Sha384 => "1.2.840.113549.1.1.12",
            Hash::Sha512 => "1.2.840.113549.1.1.13",
        };
        add(
            asn1::oid_name(dotted),
            Alg::RsaPkcs1(hash),
            identifier(dotted, Some(&NULL)),
        );
    }
    for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        add(
            format!("RSASSA-PSS with {}", hash_name(hash)),
            Alg::RsaPss {
                hash,
                salt: hash.len(),
            },
            identifier("1.2.840.113549.1.1.10", Some(&pss_parameters(hash))),
        );
    }
    for hash in HASHES {
        let dotted = match hash {
            Hash::Sha1 => "1.2.840.10045.4.1",
            Hash::Sha224 => "1.2.840.10045.4.3.1",
            Hash::Sha256 => "1.2.840.10045.4.3.2",
            Hash::Sha384 => "1.2.840.10045.4.3.3",
            Hash::Sha512 => "1.2.840.10045.4.3.4",
        };
        add(
            asn1::oid_name(dotted),
            Alg::Ecdsa { hash, der: true },
            identifier(dotted, None),
        );
    }
    add(
        asn1::oid_name("1.3.101.112"),
        Alg::Ed25519,
        identifier("1.3.101.112", None),
    );
    add(
        asn1::oid_name("1.3.101.113"),
        Alg::Ed448,
        identifier("1.3.101.113", None),
    );
    all
}

fn pss(hash: Hash) -> Alg {
    Alg::RsaPss {
        hash,
        salt: hash.len(),
    }
}

fn ecdsa(hash: Hash) -> Alg {
    Alg::Ecdsa { hash, der: false }
}

fn hmac(hash: Hash, tag_len: usize) -> Alg {
    Alg::Hmac { hash, tag_len }
}

fn jose_table() -> Vec<(String, Alg, Option<Curve>, Code)> {
    use Hash::{Sha256, Sha384, Sha512};
    let rows: [(&'static str, Alg, Option<Curve>); 15] = [
        ("RS256", Alg::RsaPkcs1(Sha256), None),
        ("RS384", Alg::RsaPkcs1(Sha384), None),
        ("RS512", Alg::RsaPkcs1(Sha512), None),
        ("PS256", pss(Sha256), None),
        ("PS384", pss(Sha384), None),
        ("PS512", pss(Sha512), None),
        ("ES256", ecdsa(Sha256), Some(Curve::P256)),
        ("ES384", ecdsa(Sha384), Some(Curve::P384)),
        ("ES512", ecdsa(Sha512), Some(Curve::P521)),
        ("EdDSA", Alg::Ed25519, None),
        ("Ed25519", Alg::Ed25519, None),
        ("Ed448", Alg::Ed448, None),
        ("HS256", hmac(Sha256, 32), None),
        ("HS384", hmac(Sha384, 48), None),
        ("HS512", hmac(Sha512, 64), None),
    ];
    rows.into_iter()
        .map(|(name, alg, curve)| (name.to_string(), alg, curve, Code::Jose(name)))
        .collect()
}

fn cose_table(mac: bool) -> Vec<(String, Alg, Option<Curve>, Code)> {
    use Hash::{Sha256, Sha384, Sha512};
    let rows: [(i64, Alg, Option<Curve>); 19] = [
        (-257, Alg::RsaPkcs1(Sha256), None),
        (-258, Alg::RsaPkcs1(Sha384), None),
        (-259, Alg::RsaPkcs1(Sha512), None),
        (-37, pss(Sha256), None),
        (-38, pss(Sha384), None),
        (-39, pss(Sha512), None),
        (-7, ecdsa(Sha256), None),
        (-35, ecdsa(Sha384), None),
        (-36, ecdsa(Sha512), None),
        (-9, ecdsa(Sha256), Some(Curve::P256)),
        (-51, ecdsa(Sha384), Some(Curve::P384)),
        (-52, ecdsa(Sha512), Some(Curve::P521)),
        (-8, Alg::Ed25519, None),
        (-19, Alg::Ed25519, None),
        (-53, Alg::Ed448, None),
        (5, hmac(Sha256, 32), None),
        (6, hmac(Sha384, 48), None),
        (7, hmac(Sha512, 64), None),
        (4, hmac(Sha256, 8), None),
    ];
    rows.into_iter()
        .filter(|(_, alg, _)| matches!(alg, Alg::Hmac { .. }) == mac)
        .map(|(number, alg, curve)| {
            let name = cose::ALGORITHMS
                .iter()
                .find(|(n, _)| *n == number)
                .map_or_else(
                    || number.to_string(),
                    |(_, name)| format!("{name} ({number})"),
                );
            (name, alg, curve, Code::Cose(number))
        })
        .collect()
}

/// The header a target names its algorithm in, decoded on its own when
/// it is a protected one, with the node of the value.
fn named(layer: &Document, naming: &Naming) -> Option<(Option<Document>, NodeId)> {
    match *naming {
        Naming::X509(_) => None,
        Naming::Jose(AlgAt::Open(value))
        | Naming::Cose {
            at: AlgAt::Open(value),
            ..
        } => Some((None, value)),
        Naming::Jose(AlgAt::Sealed(holder)) => {
            let bytes = Base64Url.decode(layer.content(holder)).ok()?;
            let inner = crate::format::json::decode(&bytes, &Default::default());
            let value = jose::member(&inner, *inner.roots.first()?, "alg")?;
            Some((Some(inner), value))
        }
        Naming::Cose {
            at: AlgAt::Sealed(holder),
            ..
        } => {
            let inner = cose::protected_map(layer, holder)?;
            let value = cose::get(&inner, inner.roots[0], 1)?;
            Some((Some(inner), value))
        }
    }
}

/// Whether a target names the algorithm of a code now.
fn is_current(layer: &Document, naming: &Naming, code: &Code) -> bool {
    match (naming, code) {
        (Naming::X509(nodes), Code::X509(der)) => nodes
            .iter()
            .all(|&node| crate::verify::span_bytes(layer, node) == der.as_slice()),
        (_, Code::Jose(name)) => named(layer, naming).is_some_and(|(inner, value)| {
            jose::text(inner.as_ref().unwrap_or(layer), value) == Some(name)
        }),
        (_, Code::Cose(number)) => named(layer, naming).is_some_and(|(inner, value)| {
            cose::int(inner.as_ref().unwrap_or(layer), value) == Some(*number)
        }),
        _ => false,
    }
}

/// The hash an algorithm uses, where it names one.
fn hash_of(alg: &Alg) -> Option<Hash> {
    match alg {
        Alg::RsaPkcs1(hash)
        | Alg::RsaPss { hash, .. }
        | Alg::Ecdsa { hash, .. }
        | Alg::Hmac { hash, .. } => Some(*hash),
        Alg::Ed25519 | Alg::Ed448 => None,
    }
}

/// The algorithms a target can name that a signer can make, the one
/// proposed first: RSA with PKCS #1 v1.5 padding and the hash the
/// structure uses now (SHA-256 if that one is weaker), ECDSA with the
/// hash that goes with the curve of the key. Empty when the structure
/// cannot name another algorithm.
pub fn choices(doc: &Document, target: &Target, signer: &dyn Signer) -> Vec<Choice> {
    let (Some(naming), Some(layer)) = (&target.naming, doc.layer(&target.hosts)) else {
        return Vec::new();
    };
    let table = match naming {
        Naming::X509(_) => x509(),
        Naming::Jose(_) => jose_table(),
        Naming::Cose { mac, .. } => cose_table(*mac),
    };
    let key = signer.public_key();
    let on_curve = match key {
        Some(Key::Ec { curve, .. }) => Some(curve),
        _ => None,
    };
    let now = target.alg.as_ref().ok().and_then(hash_of);
    let strong = |hash: &Hash| matches!(hash, Hash::Sha256 | Hash::Sha384 | Hash::Sha512);
    let wanted = match on_curve {
        Some(Curve::P256) => Hash::Sha256,
        Some(Curve::P384) => Hash::Sha384,
        Some(Curve::P521) => Hash::Sha512,
        None => now.filter(strong).unwrap_or(Hash::Sha256),
    };
    let mut found: Vec<Choice> = table
        .into_iter()
        .filter(|(_, alg, curve, _)| {
            let curve_fits = match (curve, on_curve) {
                (Some(wanted), Some(curve)) => *wanted == curve,
                _ => true,
            };
            curve_fits && signer.supports(alg)
        })
        .map(|(name, alg, curve, code)| Choice {
            current: is_current(layer, naming, &code),
            name,
            alg,
            curve,
            code,
        })
        .collect();
    // The tables are in the order of preference but for the hash.
    found.sort_by_key(|choice| hash_of(&choice.alg).is_some_and(|hash| hash != wanted));
    found
}

/// The edits that make a target name the algorithm of a choice, to be
/// applied in order. None when it names it already.
pub fn switch(doc: &Document, target: &Target, choice: &Choice) -> Result<Vec<EditOp>, String> {
    let cannot = || format!("{} cannot name another algorithm", target.what);
    let naming = target.naming.as_ref().ok_or_else(cannot)?;
    let layer = doc.layer(&target.hosts).ok_or_else(cannot)?;
    if is_current(layer, naming, &choice.code) {
        return Ok(Vec::new());
    }
    let path = |id: NodeId| {
        edit::path_of(
            doc,
            &NodePath {
                hosts: target.hosts.as_slice().into(),
                id,
            },
        )
        .ok_or_else(cannot)
    };
    // One element in place of another, under the same parent.
    let replace = |id: NodeId, bytes: Vec<u8>| -> Result<EditOp, String> {
        let mut parent = path(id)?;
        let index = parent.pop().ok_or_else(cannot)?;
        Ok(EditOp::ReplaceSubtree {
            parent,
            index,
            count: 1,
            bytes,
        })
    };
    let number = |n: i64| {
        let mut out = Vec::new();
        if n < 0 {
            cbor::write_head(1, 0, (-1 - n) as u64, &mut out);
        } else {
            cbor::write_head(0, 0, n as u64, &mut out);
        }
        out
    };
    match (naming, &choice.code) {
        (Naming::X509(nodes), Code::X509(der)) => nodes
            .iter()
            .filter(|&&node| crate::verify::span_bytes(layer, node) != der.as_slice())
            .map(|&node| replace(node, der.clone()))
            .collect(),
        (Naming::Jose(at), Code::Jose(name)) => {
            let (inner, value) = named(layer, naming).ok_or_else(cannot)?;
            Ok(vec![match (at, inner) {
                (AlgAt::Sealed(holder), Some(inner)) => {
                    let mut header = inner.buffer.to_vec();
                    header.splice(inner.node(value).span.content(), name.bytes());
                    EditOp::SetValue {
                        at: path(*holder)?,
                        content: Place::Base64Url.content(&header),
                    }
                }
                _ => EditOp::SetValue {
                    at: path(value)?,
                    content: name.as_bytes().to_vec(),
                },
            }])
        }
        (Naming::Cose { at, .. }, Code::Cose(n)) => {
            let (inner, value) = named(layer, naming).ok_or_else(cannot)?;
            Ok(vec![match (at, inner) {
                (AlgAt::Sealed(holder), Some(inner)) => {
                    let mut header = inner.buffer.to_vec();
                    header.splice(inner.node(value).span.range(), number(*n));
                    EditOp::SetValue {
                        at: path(*holder)?,
                        content: header,
                    }
                }
                _ => replace(value, number(*n))?,
            }])
        }
        _ => Err(cannot()),
    }
}
