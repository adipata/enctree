//! Keys that are byte strings with no encoding of their own: the parts
//! lie side by side at fixed offsets, and only the length says which
//! parameter set a key belongs to. ML-KEM (FIPS 203), ML-DSA (FIPS 204)
//! and SLH-DSA (FIPS 205) keys are of this kind, bare in a file or in
//! the BIT STRING of a SubjectPublicKeyInfo and the OCTET STRING of a
//! PKCS#8 structure. So are elliptic curve points, the keys of Ed25519
//! and X25519 and their larger relatives, and the public keys of the
//! hash-based signatures HSS/LMS and XMSS.
//!
//! There is one format for the public keys and one for the private keys
//! of each family. Within a format the length decides the layout (for a
//! curve point, with its first byte), so a document can be decoded again
//! from its bytes alone. Editing relies on that: the format is rigid,
//! and a key is read again as a whole after every change.
//! What carries a key may also name its parameter set: that arrives as
//! the kind the host gives the document, and is checked against the
//! length.

use std::sync::LazyLock;

use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, InterpChoice, Label, Node, NodeId,
    Severity, Span, Value,
};
use crate::format::curve;
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, hex_text,
    parse_hex,
};

/// Keys this short are not told apart by their length: 32 bytes are an
/// ML-DSA seed, an SLH-DSA public key, and much else.
const AMBIGUOUS: usize = 128;

/// A limit on the numbers packed into a part, `bits` each, low bits
/// first: every one is below `limit`.
#[derive(Debug, Clone, Copy)]
struct Packed {
    bits: u32,
    limit: u32,
}

impl Packed {
    /// The first number that is not below the limit.
    fn excess(self, bytes: &[u8]) -> Option<u32> {
        let (mut acc, mut held) = (0u32, 0u32);
        for &byte in bytes {
            acc |= u32::from(byte) << held;
            held += 8;
            while held >= self.bits {
                let value = acc & ((1 << self.bits) - 1);
                if value >= self.limit {
                    return Some(value);
                }
                acc >>= self.bits;
                held -= self.bits;
            }
        }
        None
    }
}

/// One part of a key.
#[derive(Debug)]
struct Part {
    name: &'static str,
    len: usize,
    /// In a few words, for the table of parts.
    what: &'static str,
    /// What more there is to say, shown on the part itself.
    detail: Option<String>,
    /// The parts of a part: the public key inside an ML-KEM private key.
    parts: Vec<Part>,
    packed: Option<Packed>,
    /// What the value says, where it is a number with a name.
    meaning: Option<fn(&[u8]) -> String>,
}

impl Part {
    fn new(name: &'static str, len: usize, what: &'static str) -> Self {
        Part {
            name,
            len,
            what,
            detail: None,
            parts: Vec::new(),
            packed: None,
            meaning: None,
        }
    }

    fn means(mut self, meaning: fn(&[u8]) -> String) -> Self {
        self.meaning = Some(meaning);
        self
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// `secret vector s1: 5 polynomials …`.
    fn description(&self) -> String {
        match &self.detail {
            Some(detail) => format!("{}: {detail}", self.what),
            None => self.what.to_string(),
        }
    }

    fn packed(mut self, bits: u32, limit: u32) -> Self {
        self.packed = Some(Packed { bits, limit });
        self
    }

    fn group(name: &'static str, what: &'static str, parts: Vec<Part>) -> Self {
        Part {
            name,
            len: parts.iter().map(|p| p.len).sum(),
            what,
            detail: None,
            parts,
            packed: None,
            meaning: None,
        }
    }
}

/// The parts of one size of key.
#[derive(Debug)]
struct Layout {
    /// `public key`, `private key`, `private key seed`.
    what: &'static str,
    /// Where the layout is defined.
    spec: &'static str,
    /// The parameter sets whose keys have this layout.
    sets: Vec<&'static str>,
    /// The values the first byte can have, where it says which layout
    /// of several of one size this is; empty where any will do.
    lead: &'static [u8],
    parts: Vec<Part>,
}

impl Layout {
    fn total(&self) -> usize {
        self.parts.iter().map(|p| p.len).sum()
    }

    /// Whether every packed number is in range.
    fn plausible(&self, bytes: &[u8]) -> bool {
        fn check(parts: &[Part], bytes: &[u8]) -> bool {
            let mut at = 0;
            parts.iter().all(|part| {
                let slice = &bytes[at..at + part.len];
                at += part.len;
                part.packed.is_none_or(|p| p.excess(slice).is_none()) && check(&part.parts, slice)
            })
        }
        bytes.len() == self.total() && check(&self.parts, bytes)
    }

    fn fits(&self, bytes: &[u8]) -> bool {
        bytes.len() == self.total()
            && (self.lead.is_empty() || bytes.first().is_some_and(|b| self.lead.contains(b)))
    }
}

/// The public or the private keys of a family of algorithms.
#[derive(Debug)]
pub struct Family {
    id: FormatId,
    name: &'static str,
    /// `ML-DSA`.
    short: &'static str,
    /// Whether a file of the size of a key is taken for one. Not where
    /// the keys are short, or have nothing that tells them from noise.
    detected: bool,
    layouts: Vec<Layout>,
}

impl Family {
    fn layout(&self, bytes: &[u8]) -> Option<&Layout> {
        self.layouts.iter().find(|l| l.fits(bytes))
    }

    /// Whether some key of the family has this size.
    fn has_size(&self, len: usize) -> bool {
        self.layouts.iter().any(|l| l.total() == len)
    }

    /// The sizes of the keys of a parameter set, or of all of them.
    fn sizes(&self, set: Option<&str>) -> String {
        let mut sizes: Vec<usize> = self
            .layouts
            .iter()
            .filter(|l| set.is_none_or(|set| l.sets.contains(&set)))
            .map(Layout::total)
            .collect();
        sizes.sort_unstable();
        sizes.dedup();
        let sizes: Vec<String> = sizes.iter().map(usize::to_string).collect();
        match sizes.as_slice() {
            [] => "?".to_string(),
            [one] => one.clone(),
            [first @ .., last] => format!("{} or {last}", first.join(", ")),
        }
    }

    fn knows(&self, set: &str) -> bool {
        self.layouts.iter().any(|l| l.sets.contains(&set))
    }
}

/// A parameter set, and the names its keys go by in ASN.1.
#[derive(Debug)]
pub struct Set {
    pub name: &'static str,
    pub oid: &'static str,
    /// `ML-DSA-65-PublicKey`: the content of a subjectPublicKey.
    pub public_kind: &'static str,
    public: FormatId,
    pub private: Private,
    /// `ML-DSA-65-Signature`, and the format of signatures, where they
    /// have parts to show.
    signature: Option<(&'static str, FormatId)>,
}

/// How the private key of a parameter set lies in the privateKey of a
/// PKCS#8 structure.
#[derive(Debug)]
pub enum Private {
    /// Not at all: no encoding is defined (HSS/LMS, XMSS).
    Undefined,
    /// The privateKey is the key (SLH-DSA, RFC 9909).
    Bare {
        kind: &'static str,
        format: FormatId,
    },
    /// The privateKey holds an OCTET STRING that is the key (Ed25519
    /// and its relatives, RFC 8410).
    Wrapped {
        kind: &'static str,
        key_kind: &'static str,
        format: FormatId,
    },
    /// The privateKey holds a CHOICE of a seed, an expanded key, or
    /// both (ML-DSA, RFC 9881; ML-KEM, RFC 9935).
    Choice {
        kind: &'static str,
        seed_kind: &'static str,
        expanded_kind: &'static str,
        format: FormatId,
    },
}

impl Private {
    /// `ML-DSA-65-PrivateKey`: the content of a PKCS#8 privateKey.
    pub fn kind(&self) -> Option<&'static str> {
        match self {
            Private::Undefined => None,
            Private::Bare { kind, .. }
            | Private::Wrapped { kind, .. }
            | Private::Choice { kind, .. } => Some(kind),
        }
    }
}

struct Tables {
    families: Vec<Family>,
    sets: Vec<Set>,
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

const NIST: &str = "2.16.840.1.101.3.4";

fn ml_dsa(sets: &mut Vec<Set>) -> [Family; 3] {
    let (public, private) = (FormatId("mldsa-pub"), FormatId("mldsa-priv"));
    let signature = FormatId("mldsa-sig");
    // Name, arc under sigAlgs, k, l, eta, then for signatures the size
    // of c̃ (λ/4), the bits of a coefficient of z (1 + bitlen(γ1 − 1))
    // and ω (FIPS 204, table 1).
    let params = [
        (
            "ML-DSA-44",
            17,
            4usize,
            4usize,
            2u32,
            32usize,
            18usize,
            80usize,
        ),
        ("ML-DSA-65", 18, 6, 5, 4, 48, 20, 55),
        ("ML-DSA-87", 19, 8, 7, 2, 64, 20, 75),
    ];
    let mut signature_layouts = Vec::new();
    let rho = || {
        Part::new("rho", 32, "ρ, public seed of the matrix A")
            .detail("the matrix is expanded from it, not stored")
    };
    let mut public_layouts = Vec::new();
    let mut private_layouts = vec![Layout {
        what: "private key seed",
        spec: "FIPS 204: the seed ξ of ML-DSA.KeyGen_internal",
        sets: params.iter().map(|p| p.0).collect(),
        lead: &[],
        parts: vec![
            Part::new("seed", 32, "ξ, seed of the whole key pair")
                .detail("the public and the expanded private key are derived from it"),
        ],
    }];
    for (name, arc, k, l, eta, c_tilde, z_bits, omega) in params {
        // A coefficient of s1 or s2 is in [-eta, eta], written as eta
        // minus it in as many bits as 2·eta takes.
        let bits = if eta == 2 { 3 } else { 4 };
        let secret = |name, count: usize, of| {
            let detail = format!(
                "{count} polynomials of 256 coefficients in [−{eta}, {eta}], {bits} bits each"
            );
            Part::new(name, count * 32 * bits as usize, of)
                .detail(detail)
                .packed(bits, 2 * eta + 1)
        };
        let polynomials =
            |bits: u32| format!("{k} polynomials of 256 coefficients, {bits} bits each");
        public_layouts.push(Layout {
            what: "public key",
            spec: "FIPS 204: pkEncode",
            sets: vec![name],
            lead: &[],
            parts: vec![
                rho(),
                Part::new("t1", k * 320, "high bits of t = A·s1 + s2").detail(polynomials(10)),
            ],
        });
        private_layouts.push(Layout {
            what: "private key",
            spec: "FIPS 204: skEncode",
            sets: vec![name],
            lead: &[],
            parts: vec![
                rho(),
                Part::new("K", 32, "secret seed for signing randomness")
                    .detail("mixed into the mask of each signature"),
                Part::new("tr", 64, "hash of the public key (SHAKE256)")
                    .detail("kept so that signing need not hash the key again"),
                secret("s1", l, "secret vector s1"),
                secret("s2", k, "secret vector s2"),
                Part::new("t0", k * 416, "low bits of t = A·s1 + s2").detail(polynomials(13)),
            ],
        });
        sets.push(Set {
            name,
            oid: leak(format!("{NIST}.3.{arc}")),
            public_kind: leak(format!("{name}-PublicKey")),
            public,
            private: Private::Choice {
                kind: leak(format!("{name}-PrivateKey")),
                seed_kind: leak(format!("{name}-Seed")),
                expanded_kind: leak(format!("{name}-ExpandedKey")),
                format: private,
            },
            signature: Some((leak(format!("{name}-Signature")), signature)),
        });
        signature_layouts.push(Layout {
            what: "signature",
            spec: "FIPS 204: sigEncode",
            sets: vec![name],
            lead: &[],
            parts: vec![
                Part::new("c_tilde", c_tilde, "c̃, commitment hash")
                    .detail("the challenge polynomial c is expanded from it"),
                Part::new("z", l * 32 * z_bits, "response vector z = y + c·s1").detail(format!(
                    "{l} polynomials of 256 coefficients, {z_bits} bits each"
                )),
                Part::new("h", omega + k, "hint h")
                    .detail(format!(
                        "where the 1s of the {k} hint polynomials are: up to {omega} positions, \
                         then for each polynomial how many there are up to its end"
                    ))
                    .means(hints),
            ],
        });
    }
    [
        Family {
            id: public,
            name: "ML-DSA public key",
            short: "ML-DSA",
            detected: true,
            layouts: public_layouts,
        },
        Family {
            id: private,
            name: "ML-DSA private key",
            short: "ML-DSA",
            detected: true,
            layouts: private_layouts,
        },
        Family {
            id: signature,
            name: "ML-DSA signature",
            short: "ML-DSA",
            detected: false,
            layouts: signature_layouts,
        },
    ]
}

/// How many 1s the hint of an ML-DSA signature has: the last byte, which
/// counts those of every polynomial.
fn hints(bytes: &[u8]) -> String {
    match bytes.last() {
        Some(1) => "1 hint".to_string(),
        Some(n) => format!("{n} hints"),
        None => String::new(),
    }
}

fn ml_kem(sets: &mut Vec<Set>) -> [Family; 2] {
    let (public, private) = (FormatId("mlkem-pub"), FormatId("mlkem-priv"));
    // Name, arc under kems, k (FIPS 203, table 2).
    let params = [
        ("ML-KEM-512", 1, 2usize),
        ("ML-KEM-768", 2, 3),
        ("ML-KEM-1024", 3, 4),
    ];
    const Q: u32 = 3329;
    let z = || {
        Part::new("z", 32, "implicit-rejection seed")
            .detail("what an invalid ciphertext is answered from")
    };
    let polynomials =
        |k: usize| format!("{k} polynomials of 256 coefficients below {Q}, 12 bits each");
    let encapsulation = |k: usize| {
        vec![
            Part::new("t", k * 384, "public vector t̂")
                .detail(polynomials(k))
                .packed(12, Q),
            Part::new("rho", 32, "ρ, public seed of the matrix Â")
                .detail("the matrix is expanded from it, not stored"),
        ]
    };
    let mut public_layouts = Vec::new();
    let mut private_layouts = vec![Layout {
        what: "private key seed",
        spec: "FIPS 203: the seeds d and z of ML-KEM.KeyGen_internal",
        sets: params.iter().map(|p| p.0).collect(),
        lead: &[],
        parts: vec![Part::new("d", 32, "seed of the K-PKE key pair"), z()],
    }];
    for (name, arc, k) in params {
        public_layouts.push(Layout {
            what: "public key",
            spec: "FIPS 203: the encapsulation key ek",
            sets: vec![name],
            lead: &[],
            parts: encapsulation(k),
        });
        private_layouts.push(Layout {
            what: "private key",
            spec: "FIPS 203: the decapsulation key dk",
            sets: vec![name],
            lead: &[],
            parts: vec![
                Part::new("s", k * 384, "secret vector ŝ")
                    .detail(format!("the K-PKE decryption key, {}", polynomials(k)))
                    .packed(12, Q),
                Part::group("ek", "encapsulation (public) key", encapsulation(k)),
                Part::new("h", 32, "hash of the encapsulation key (SHA3-256)"),
                z(),
            ],
        });
        sets.push(Set {
            name,
            oid: leak(format!("{NIST}.4.{arc}")),
            public_kind: leak(format!("{name}-PublicKey")),
            public,
            private: Private::Choice {
                kind: leak(format!("{name}-PrivateKey")),
                seed_kind: leak(format!("{name}-Seed")),
                expanded_kind: leak(format!("{name}-ExpandedKey")),
                format: private,
            },
            signature: None,
        });
    }
    [
        Family {
            id: public,
            name: "ML-KEM public key",
            short: "ML-KEM",
            detected: true,
            layouts: public_layouts,
        },
        Family {
            id: private,
            name: "ML-KEM private key",
            short: "ML-KEM",
            detected: true,
            layouts: private_layouts,
        },
    ]
}

fn slh_dsa(sets: &mut Vec<Set>) -> [Family; 3] {
    let (public, private) = (FormatId("slhdsa-pub"), FormatId("slhdsa-priv"));
    let signature = FormatId("slhdsa-sig");
    let mut signature_layouts = Vec::new();
    let pk = |n: usize| {
        vec![
            Part::new("PK.seed", n, "public seed")
                .detail("sets the hashes of this key pair apart from those of others"),
            Part::new("PK.root", n, "root of the top tree of the hypertree"),
        ]
    };
    let mut public_layouts = Vec::new();
    let mut private_layouts = Vec::new();
    // Arcs 20 to 31 under sigAlgs: SHA2 then SHAKE, each 128s, 128f,
    // 192s, 192f, 256s, 256f (RFC 9909).
    for (i, n) in [16usize, 24, 32].into_iter().enumerate() {
        let level = [128, 192, 256][i];
        let mut names = Vec::new();
        let mut by_variant: [Vec<&'static str>; 2] = Default::default();
        for (h, hash) in ["SHA2", "SHAKE"].into_iter().enumerate() {
            for (v, variant) in ["s", "f"].into_iter().enumerate() {
                let name = leak(format!("SLH-DSA-{hash}-{level}{variant}"));
                names.push(name);
                by_variant[v].push(name);
                sets.push(Set {
                    name,
                    oid: leak(format!("{NIST}.3.{}", 20 + h * 6 + i * 2 + v)),
                    public_kind: leak(format!("{name}-PublicKey")),
                    public,
                    private: Private::Bare {
                        kind: leak(format!("{name}-PrivateKey")),
                        format: private,
                    },
                    signature: Some((leak(format!("{name}-Signature")), signature)),
                });
            }
        }
        for (v, sets) in by_variant.into_iter().enumerate() {
            signature_layouts.push(slh_dsa_signature(n, SLH_DSA_TREES[i][v], sets));
        }
        public_layouts.push(Layout {
            what: "public key",
            spec: "FIPS 205: PK.seed ‖ PK.root",
            sets: names.clone(),
            lead: &[],
            parts: pk(n),
        });
        let mut parts = vec![
            Part::new("SK.seed", n, "secret seed")
                .detail("every WOTS+ and FORS secret is derived from it"),
            Part::new("SK.prf", n, "secret key for signature randomizers"),
        ];
        parts.extend(pk(n));
        private_layouts.push(Layout {
            what: "private key",
            spec: "FIPS 205: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root",
            sets: names,
            lead: &[],
            parts,
        });
    }
    [
        Family {
            id: public,
            name: "SLH-DSA public key",
            short: "SLH-DSA",
            detected: false,
            layouts: public_layouts,
        },
        Family {
            id: private,
            name: "SLH-DSA private key",
            short: "SLH-DSA",
            detected: false,
            layouts: private_layouts,
        },
        Family {
            id: signature,
            name: "SLH-DSA signature",
            short: "SLH-DSA",
            detected: false,
            layouts: signature_layouts,
        },
    ]
}

/// The trees of an SLH-DSA parameter set: layers of the hypertree d,
/// height of each h′, height of a FORS tree a, FORS trees k (FIPS 205,
/// table 2), for 128, 192 and 256 bits, small then fast.
const SLH_DSA_TREES: [[(usize, usize, usize, usize); 2]; 3] = [
    [(7, 9, 12, 14), (22, 3, 6, 33)],
    [(7, 9, 14, 17), (22, 3, 8, 33)],
    [(8, 8, 14, 22), (17, 4, 9, 35)],
];

/// R, then a FORS signature of the message, then the hypertree
/// signature of the FORS public key: an XMSS signature for each layer,
/// from the bottom up (FIPS 205, figures 13, 14 and 17).
fn slh_dsa_signature(
    n: usize,
    (d, height, a, k): (usize, usize, usize, usize),
    sets: Vec<&'static str>,
) -> Layout {
    // WOTS+ with w = 16: two chains per byte of the hash, and three for
    // the checksum.
    let chains = 2 * n + 3;
    let fors = (0..k)
        .map(|i| {
            Part::group(
                leak(format!("tree {i}")),
                "FORS tree",
                vec![
                    Part::new("sk", n, "revealed secret leaf")
                        .detail("chosen by a few bits of the message digest"),
                    Part::new("auth", a * n, "authentication path")
                        .detail(format!("{a} sibling hashes from the leaf up to the root")),
                ],
            )
        })
        .collect();
    let layers = (0..d)
        .map(|i| {
            let signs = if i == 0 {
                "the FORS public key"
            } else {
                "the root of the layer below"
            };
            let wots = Part::new("WOTS+", chains * n, "WOTS+ signature").detail(format!(
                "{chains} hash chain values of {n} bytes, signing {signs}"
            ));
            Part::group(
                leak(format!("layer {i}")),
                "XMSS signature",
                vec![
                    wots,
                    Part::new("auth", height * n, "authentication path").detail(format!(
                        "{height} sibling hashes from the leaf up to the root of the tree"
                    )),
                ],
            )
        })
        .collect();
    Layout {
        what: "signature",
        spec: "FIPS 205: R ‖ SIG_FORS ‖ SIG_HT",
        sets,
        lead: &[],
        parts: vec![
            Part::new("R", n, "randomizer")
                .detail("mixed into the hash of the message; derived from SK.prf"),
            Part::group("SIG_FORS", "FORS signature of the message digest", fors)
                .detail(format!("{k} trees of height {a}")),
            Part::group(
                "SIG_HT",
                "hypertree signature of the FORS public key",
                layers,
            )
            .detail(format!("{d} layers of trees of height {height}")),
        ],
    }
}

/// The format of elliptic curve points.
const EC: FormatId = FormatId("ec-point");

/// Name, object identifier and the size of a coordinate in bytes.
const CURVES: [(&str, &str, usize); 9] = [
    ("P-192", "1.2.840.10045.3.1.1", 24),
    ("P-224", "1.3.132.0.33", 28),
    ("P-256", "1.2.840.10045.3.1.7", 32),
    ("secp256k1", "1.3.132.0.10", 32),
    ("brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7", 32),
    ("P-384", "1.3.132.0.34", 48),
    ("brainpoolP384r1", "1.3.36.3.3.2.8.1.1.11", 48),
    ("brainpoolP512r1", "1.3.36.3.3.2.8.1.1.13", 64),
    ("P-521", "1.3.132.0.35", 66),
];

/// A point of a curve over a prime field as SEC 1 writes it: a byte
/// that says how, then one or both coordinates.
fn ec_point() -> Family {
    fn form(bytes: &[u8]) -> String {
        match bytes {
            [2] => "compressed, Y is even",
            [3] => "compressed, Y is odd",
            [4] => "uncompressed",
            [6] => "hybrid, Y is even",
            [7] => "hybrid, Y is odd",
            _ => "not a form of point",
        }
        .to_string()
    }
    let mut sizes: Vec<usize> = CURVES.iter().map(|c| c.2).collect();
    sizes.dedup();
    let mut layouts = Vec::new();
    for n in sizes {
        let sets: Vec<&'static str> = CURVES.iter().filter(|c| c.2 == n).map(|c| c.0).collect();
        let lead = || {
            Part::new("form", 1, "how the point is written")
                .detail("04 both coordinates, 02 or 03 X and the parity of Y, 06 or 07 both and the parity")
                .means(form)
        };
        let x = || Part::new("X", n, "X coordinate").detail("big-endian, as long as the field");
        let y = || Part::new("Y", n, "Y coordinate").detail("big-endian, as long as the field");
        let spec = "SEC 1, 2.3.3: Elliptic-Curve-Point-to-Octet-String";
        layouts.push(Layout {
            what: "public point",
            spec,
            sets: sets.clone(),
            lead: &[4],
            parts: vec![lead(), x(), y()],
        });
        layouts.push(Layout {
            what: "public point, compressed",
            spec,
            sets: sets.clone(),
            lead: &[2, 3],
            parts: vec![lead(), x()],
        });
        layouts.push(Layout {
            what: "public point, hybrid",
            spec,
            sets,
            lead: &[6, 7],
            parts: vec![lead(), x(), y()],
        });
    }
    Family {
        id: EC,
        name: "EC public point",
        short: "EC",
        detected: false,
        layouts,
    }
}

/// Ed25519, Ed448, X25519 and X448 (RFC 8032, RFC 7748; in ASN.1 by
/// RFC 8410). Each key is one value, so there is one part: what is
/// gained is its name and how to read it.
fn edwards(sets: &mut Vec<Set>) -> [Family; 4] {
    let ids = [
        FormatId("eddsa-pub"),
        FormatId("eddsa-priv"),
        FormatId("xdh-pub"),
        FormatId("xdh-priv"),
    ];
    // Name, arc under 1.3.101, size, signature (not key agreement).
    let params = [
        ("X25519", 110, 32usize, false),
        ("X448", 111, 56, false),
        ("Ed25519", 112, 32, true),
        ("Ed448", 113, 57, true),
    ];
    let mut layouts: [Vec<Layout>; 4] = Default::default();
    for (name, arc, len, signs) in params {
        let (public, private) = if signs { (0, 1) } else { (2, 3) };
        let (public_part, private_part) = if signs {
            (
                Part::new("A", len, "public point, compressed").detail(
                    "the Y coordinate, little-endian, with the sign of X in the top bit of the last byte",
                ),
                Part::new("seed", len, "private key seed")
                    .detail("hashed to give the secret scalar and the prefix for nonces"),
            )
        } else {
            (
                Part::new("u", len, "public u coordinate").detail("little-endian"),
                Part::new("k", len, "secret scalar")
                    .detail("little-endian; some of its bits are fixed when it is used"),
            )
        };
        let spec = if signs { "RFC 8032" } else { "RFC 7748" };
        layouts[public].push(Layout {
            what: "public key",
            spec,
            sets: vec![name],
            lead: &[],
            parts: vec![public_part],
        });
        layouts[private].push(Layout {
            what: "private key",
            spec,
            sets: vec![name],
            lead: &[],
            parts: vec![private_part],
        });
        sets.push(Set {
            name,
            oid: leak(format!("1.3.101.{arc}")),
            public_kind: leak(format!("{name}-PublicKey")),
            public: ids[public],
            private: Private::Wrapped {
                kind: leak(format!("{name}-PrivateKey")),
                key_kind: leak(format!("{name}-Key")),
                format: ids[private],
            },
            signature: None,
        });
    }
    let names = [
        ("EdDSA public key", "EdDSA"),
        ("EdDSA private key", "EdDSA"),
        ("X25519 or X448 public key", "XDH"),
        ("X25519 or X448 private key", "XDH"),
    ];
    let mut layouts = layouts.into_iter();
    std::array::from_fn(|i| Family {
        id: ids[i],
        name: names[i].0,
        short: names[i].1,
        detected: false,
        layouts: layouts.next().unwrap_or_default(),
    })
}

/// A number of four bytes, most significant first.
fn be32(bytes: &[u8]) -> Option<usize> {
    let bytes: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(bytes) as usize)
}

/// The name of the `number`th entry of a registry whose names are made
/// of groups of `variants.len()`: `number` counts from `first`.
fn registered(
    bytes: &[u8],
    first: usize,
    groups: usize,
    variants: usize,
    name: impl Fn(usize, usize) -> String,
) -> String {
    match be32(bytes).and_then(|number| number.checked_sub(first)) {
        Some(index) if index < groups * variants => name(index / variants, index % variants),
        _ => "not an assigned type".to_string(),
    }
}

/// The hash functions and output sizes of the XMSS registries, in the
/// order RFC 8391 and SP 800-208 registered them.
const XMSS_GROUPS: [(&str, usize); 7] = [
    ("SHA2", 256),
    ("SHA2", 512),
    ("SHAKE", 256),
    ("SHAKE", 512),
    ("SHA2", 192),
    ("SHAKE256", 256),
    ("SHAKE256", 192),
];

fn lms_type(bytes: &[u8]) -> String {
    const GROUPS: [&str; 4] = ["SHA256_M32", "SHA256_M24", "SHAKE_M32", "SHAKE_M24"];
    registered(bytes, 5, 4, 5, |group, h| {
        format!("LMS_{}_H{}", GROUPS[group], [5, 10, 15, 20, 25][h])
    })
}

fn lmots_type(bytes: &[u8]) -> String {
    const GROUPS: [&str; 4] = ["SHA256_N32", "SHA256_N24", "SHAKE_N32", "SHAKE_N24"];
    registered(bytes, 1, 4, 4, |group, w| {
        format!("LMOTS_{}_W{}", GROUPS[group], [1, 2, 4, 8][w])
    })
}

fn xmss_type(bytes: &[u8]) -> String {
    registered(bytes, 1, 7, 3, |group, h| {
        let (hash, n) = XMSS_GROUPS[group];
        format!("XMSS-{hash}_{}_{n}", [10, 16, 20][h])
    })
}

fn xmssmt_type(bytes: &[u8]) -> String {
    const TREES: [&str; 8] = [
        "20/2", "20/4", "40/2", "40/4", "40/8", "60/3", "60/6", "60/12",
    ];
    registered(bytes, 1, 7, 8, |group, trees| {
        let (hash, n) = XMSS_GROUPS[group];
        format!("XMSSMT-{hash}_{}_{n}", TREES[trees])
    })
}

fn levels(bytes: &[u8]) -> String {
    match be32(bytes) {
        Some(1) => "1 level of trees".to_string(),
        Some(n) => format!("{n} levels of trees"),
        None => String::new(),
    }
}

/// The public keys of the stateful hash-based signatures: HSS/LMS
/// (RFC 8554) and XMSS and XMSS^MT (RFC 8391), in certificates by
/// RFC 9802. Their private keys have no encoding to exchange them in.
fn hash_based(sets: &mut Vec<Set>) -> [Family; 3] {
    let hss = FormatId("hss-pub");
    let xmss = FormatId("xmss-pub");
    let xmssmt = FormatId("xmssmt-pub");
    let mut public_only = |name: &'static str, oid: &'static str, format| {
        sets.push(Set {
            name,
            oid,
            public_kind: leak(format!("{name}-PublicKey")),
            public: format,
            private: Private::Undefined,
            signature: None,
        });
    };
    public_only("HSS/LMS", "1.2.840.113549.1.9.16.3.17", hss);
    public_only("XMSS", "1.3.6.1.5.5.7.6.34", xmss);
    public_only("XMSS^MT", "1.3.6.1.5.5.7.6.35", xmssmt);

    // The hash output is 32 bytes, or 24 in the 192-bit parameter sets.
    let hss_layouts = [32usize, 24]
        .into_iter()
        .map(|m| Layout {
            what: "public key",
            spec: "RFC 8554, 6.1: L, then the LMS public key of the top tree",
            sets: vec!["HSS/LMS"],
            lead: &[],
            parts: vec![
                Part::new("L", 4, "number of levels of trees").means(levels),
                Part::new("lms", 4, "LMS type: hash and tree height")
                    .detail("of the top tree")
                    .means(lms_type),
                Part::new("lmots", 4, "LM-OTS type: hash and Winternitz width")
                    .detail("of the one-time signatures under the top tree")
                    .means(lmots_type),
                Part::new("I", 16, "identifier of the key pair")
                    .detail("sets its hashes apart from those of other key pairs"),
                Part::new("T[1]", m, "root of the top Merkle tree"),
            ],
        })
        .collect();
    let xmss_layouts = |name: &'static str, meaning: fn(&[u8]) -> String| -> Vec<Layout> {
        [32usize, 64, 24]
            .into_iter()
            .map(|n| Layout {
                what: "public key",
                spec: "RFC 8391, 4.1.7 and 4.2.3: OID, root, SEED",
                sets: vec![name],
                lead: &[],
                parts: vec![
                    Part::new("OID", 4, "parameter set")
                        .detail("a number from the registry, not an ASN.1 object identifier")
                        .means(meaning),
                    Part::new("root", n, "root of the Merkle tree")
                        .detail("of the top tree, where there are several"),
                    Part::new("SEED", n, "public seed")
                        .detail("sets the hashes of this key pair apart from those of others"),
                ],
            })
            .collect()
    };
    [
        Family {
            id: hss,
            name: "HSS/LMS public key",
            short: "HSS/LMS",
            detected: false,
            layouts: hss_layouts,
        },
        Family {
            id: xmss,
            name: "XMSS public key",
            short: "XMSS",
            detected: false,
            layouts: xmss_layouts("XMSS", xmss_type),
        },
        Family {
            id: xmssmt,
            name: "XMSS^MT public key",
            short: "XMSS^MT",
            detected: false,
            layouts: xmss_layouts("XMSS^MT", xmssmt_type),
        },
    ]
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let mut sets = Vec::new();
    let mut families = Vec::new();
    families.extend(ml_dsa(&mut sets));
    families.extend(ml_kem(&mut sets));
    families.extend(slh_dsa(&mut sets));
    families.push(ec_point());
    families.extend(edwards(&mut sets));
    families.extend(hash_based(&mut sets));
    Tables { families, sets }
});

/// The parameter sets whose keys are understood.
pub fn sets() -> &'static [Set] {
    &TABLES.sets
}

fn set_of(oid: &str) -> Option<&'static Set> {
    sets().iter().find(|set| set.oid == oid)
}

/// What a subjectPublicKey holds, by the algorithm of the key.
pub fn public_kind(oid: &str) -> Option<&'static str> {
    set_of(oid).map(|set| set.public_kind)
}

/// What the privateKey of a PKCS#8 structure holds, by the algorithm.
pub fn private_kind(oid: &str) -> Option<&'static str> {
    set_of(oid).and_then(|set| set.private.kind())
}

/// The kind of an elliptic curve point: the public key of a
/// SubjectPublicKeyInfo for id-ecPublicKey, and of a SEC 1 private key.
pub const EC_POINT: &str = "ECPoint";

/// The name of a curve whose points are understood.
pub fn curve(oid: &str) -> Option<&'static str> {
    CURVES
        .iter()
        .find(|(_, curve, _)| *curve == oid)
        .map(|(name, ..)| *name)
}

/// What a named curve's points and SEC 1 private keys are called where
/// the curve is not named beside them.
#[derive(Debug)]
pub struct CurveKinds {
    pub curve: &'static str,
    /// `P-256-ECPoint`.
    pub point: &'static str,
    /// `P-256-ECPrivateKey`: an ECPrivateKey inside PKCS#8, whose curve
    /// is named in the AlgorithmIdentifier outside it.
    pub private: &'static str,
    /// `SEC1 EC private key on P-256`.
    pub private_name: &'static str,
}

static CURVE_KINDS: LazyLock<Vec<CurveKinds>> = LazyLock::new(|| {
    CURVES
        .iter()
        .map(|&(curve, ..)| CurveKinds {
            curve,
            point: leak(format!("{curve}-{EC_POINT}")),
            private: leak(format!("{curve}-ECPrivateKey")),
            private_name: leak(format!("SEC1 EC private key on {curve}")),
        })
        .collect()
});

/// The kinds of each curve whose points are understood.
pub fn curve_kinds() -> &'static [CurveKinds] {
    &CURVE_KINDS
}

/// What a signature value holds, by the signature algorithm: also for
/// the pre-hash variants, whose signatures are the same (their arcs
/// are those of the pure ones plus 15).
pub fn signature_kind(oid: &str) -> Option<&'static str> {
    let pure = || {
        let arc: u32 = oid.strip_prefix(NIST)?.strip_prefix(".3.")?.parse().ok()?;
        set_of(&format!("{NIST}.3.{}", arc.checked_sub(15)?)).filter(|_| (32..=46).contains(&arc))
    };
    set_of(oid)
        .or_else(pure)
        .and_then(|set| set.signature.map(|(kind, _)| kind))
}

/// Where a kind named in an ASN.1 schema is a key of this module: the
/// format to read `len` bytes of it with, and its parameter set where
/// the kind says which.
///
/// A private key that should be a CHOICE is also taken as the bare seed
/// or expanded key when it has exactly that length: the form in use
/// before the CHOICE was settled, which no encoding of the CHOICE can
/// be mistaken for.
pub fn site(kind: &str, len: usize) -> Option<(FormatId, Option<&'static str>)> {
    if kind == EC_POINT {
        return Some((EC, None));
    }
    if let Some(kinds) = curve_kinds().iter().find(|k| k.point == kind) {
        return Some((EC, Some(kinds.curve)));
    }
    sets().iter().find_map(|set| {
        let found = |format: &FormatId| Some((*format, Some(set.name)));
        if kind == set.public_kind {
            return found(&set.public);
        }
        if let Some((signature, format)) = &set.signature
            && kind == *signature
        {
            return found(format);
        }
        match &set.private {
            Private::Bare { kind: bare, format } if kind == *bare => found(format),
            Private::Wrapped {
                key_kind, format, ..
            } if kind == *key_kind => found(format),
            Private::Choice {
                kind: choice,
                seed_kind,
                expanded_kind,
                format,
            } => {
                if kind == *seed_kind || kind == *expanded_kind {
                    return found(format);
                }
                let family = TABLES.families.iter().find(|f| f.id == *format)?;
                let bare = family
                    .layouts
                    .iter()
                    .any(|l| l.total() == len && l.sets.contains(&set.name));
                (kind == *choice && bare).then(|| found(format)).flatten()
            }
            _ => None,
        }
    })
}

/// One of the formats of this module.
pub struct Key(&'static Family);

/// A format for each family, public and private.
pub fn formats() -> Vec<Key> {
    TABLES.families.iter().map(Key).collect()
}

const LAYOUT_RULE: &str = "key.layout";
const SET_RULE: &str = "key.set";
const RANGE_RULE: &str = "key.range";
const CURVE_RULE: &str = "key.curve";

impl Key {
    /// The layout a document has: that of its length, while its parts
    /// still have the sizes of that layout.
    fn layout(&self, doc: &Document) -> Option<&'static Layout> {
        fn fits(doc: &Document, id: NodeId, parts: &[Part]) -> bool {
            let children = &doc.node(id).children;
            children.len() == parts.len()
                && children.iter().zip(parts).all(|(&child, part)| {
                    let node = doc.node(child);
                    node.span.content_len == part.len
                        && if part.parts.is_empty() {
                            node.value != Value::Container
                        } else {
                            node.value == Value::Container && fits(doc, child, &part.parts)
                        }
                })
        }
        let [root] = doc.roots.as_slice() else {
            return None;
        };
        let node = doc.node(*root);
        let layout = self.0.layout(doc.content(*root))?;
        (node.value == Value::Container && fits(doc, *root, &layout.parts)).then_some(layout)
    }

    /// The part of the layout a node is.
    fn part(&self, doc: &Document, id: NodeId) -> Option<&'static Part> {
        let parent = doc.node(id).parent?;
        let index = doc.node(parent).children.iter().position(|&c| c == id)?;
        self.parts(doc, parent)?.get(index)
    }

    /// The parts a node is made of.
    fn parts(&self, doc: &Document, id: NodeId) -> Option<&'static [Part]> {
        match doc.node(id).parent {
            None => self.layout(doc).map(|l| l.parts.as_slice()),
            Some(_) => self.part(doc, id).map(|p| p.parts.as_slice()),
        }
    }

    /// The parameter set named by what carries the key, where it is one
    /// of this family.
    fn named(&self, doc: &Document) -> Option<&'static str> {
        match doc.interp.choice {
            InterpChoice::Host(set) | InterpChoice::User(set) if self.0.knows(set) => Some(set),
            _ => None,
        }
    }

    /// The curve a public point is checked against: the one named by
    /// what carries it, or the only one of its size.
    fn curve(&self, doc: &Document, layout: &Layout) -> Option<&'static str> {
        if !matches!(self.0.id, EC | FormatId("eddsa-pub")) {
            return None;
        }
        let curve = match (self.named(doc), layout.sets.as_slice()) {
            (Some(set), sets) if sets.contains(&set) => set,
            (None, [only]) => only,
            _ => return None,
        };
        curve::checked(curve).then_some(curve)
    }

    /// `ML-DSA-65 public key`.
    fn title(&self, doc: &Document, layout: &Layout) -> String {
        let named = self.named(doc).filter(|set| layout.sets.contains(set));
        let set = match (named, layout.sets.as_slice()) {
            (Some(set), _) => set,
            (None, [only]) => only,
            _ => self.0.short,
        };
        format!("{set} {}", layout.what)
    }
}

/// Whether no byte value is much more frequent than the others, as in
/// a key, whose parts are seeds, hashes and packed numbers that are
/// spread evenly. Text and encodings with tags and lengths are not
/// like that: an ML-DSA public key has nothing else to tell it from a
/// damaged file of another format that happens to have its size.
fn even(bytes: &[u8]) -> bool {
    let mut counts = [0usize; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    // A value is expected in one byte of 256; one in 64 is far out of
    // reach of chance at these sizes, and common in anything structured.
    counts.iter().all(|&count| count <= bytes.len() / 64)
}

fn leaf(doc: &mut Document, parent: Option<NodeId>, offset: usize, len: usize) -> NodeId {
    let span = Span {
        offset,
        header_len: 0,
        content_len: len,
        trailer_len: 0,
    };
    let id = doc
        .nodes
        .alloc(Node::new(parent, span, Header::Raw, Value::Bytes));
    match parent {
        Some(parent) => doc.nodes[parent].children.push(id),
        None => doc.roots.push(id),
    }
    id
}

fn build(doc: &mut Document, parent: NodeId, parts: &[Part], mut offset: usize) {
    for part in parts {
        let id = leaf(doc, Some(parent), offset, part.len);
        if !part.parts.is_empty() {
            doc.nodes[id].value = Value::Container;
            build(doc, id, &part.parts, offset);
        }
        offset += part.len;
    }
}

fn write(doc: &Document, id: NodeId, overrides: &ContentOverrides, out: &mut Vec<u8>) {
    let node = doc.node(id);
    if let Some(content) = overrides.get(&id) {
        out.extend_from_slice(content);
    } else if node.value == Value::Container {
        for &child in &node.children {
            write(doc, child, overrides, out);
        }
    } else {
        out.extend_from_slice(&doc.buffer[node.span.range()]);
    }
}

impl Format for Key {
    fn id(&self) -> FormatId {
        self.0.id
    }

    fn name(&self) -> &'static str {
        self.0.name
    }

    /// Offered for bytes that have the size of one of the keys.
    fn offered_for(&self, bytes: &[u8]) -> bool {
        self.0.layout(bytes).is_some()
    }

    fn exacting(&self) -> bool {
        true
    }

    fn rigid(&self) -> bool {
        true
    }

    /// A file is taken for a key when it has exactly the size of one,
    /// looks like the output of a hash function throughout, and every
    /// number packed into it is in range. Short keys are left alone: too
    /// much else has their sizes.
    fn detect(&self, bytes: &[u8]) -> Confidence {
        let long = self.0.detected && bytes.len() > AMBIGUOUS;
        match self.0.layout(bytes) {
            Some(layout) if long && even(bytes) && layout.plausible(bytes) => Confidence::Medium,
            _ => Confidence::None,
        }
    }

    /// One node for the key, with its parts under it. Bytes that are not
    /// the size of a key are a key with one part of no name.
    fn decode(&self, bytes: &[u8], _opts: &DecodeOpts) -> Document {
        let mut doc = Document::new(self.0.id, bytes.to_vec());
        if !bytes.is_empty() {
            let root = leaf(&mut doc, None, 0, bytes.len());
            doc.nodes[root].value = Value::Container;
            match self.0.layout(bytes) {
                Some(layout) => build(&mut doc, root, &layout.parts, 0),
                None => {
                    leaf(&mut doc, Some(root), 0, bytes.len());
                }
            }
        }
        doc.finish();
        doc
    }

    /// What replaces a part is a part: bytes, whatever their length.
    fn decode_under(
        &self,
        _doc: &Document,
        parent: Option<NodeId>,
        bytes: &[u8],
        opts: &DecodeOpts,
    ) -> Document {
        if parent.is_none() {
            return self.decode(bytes, opts);
        }
        let mut doc = Document::new(self.0.id, bytes.to_vec());
        if !bytes.is_empty() {
            leaf(&mut doc, None, 0, bytes.len());
        }
        doc.finish();
        doc
    }

    fn encode(
        &self,
        doc: &Document,
        overrides: &ContentOverrides,
        _fresh: bool,
        out: &mut Vec<u8>,
    ) {
        for &root in &doc.roots {
            write(doc, root, overrides, out);
        }
    }

    fn embed_sites(&self, _doc: &Document) -> Vec<EmbedSite> {
        Vec::new()
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        let node = doc.node(id);
        if node.value != Value::Container {
            return "bytes".to_string();
        }
        match (node.parent, self.layout(doc)) {
            (None, Some(layout)) => self.title(doc, layout),
            (None, None) => self.0.name.to_string(),
            _ => "parts".to_string(),
        }
    }

    /// The parts of a key or of a group of parts, as a table: where
    /// each starts in the key, its size, and what it is.
    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        let node = doc.node(id);
        let mut lines = Vec::new();
        if node.parent.is_none()
            && let Some(layout) = self.layout(doc)
        {
            lines.push(("layout", layout.spec.to_string()));
            if layout.sets.len() > 1 && self.named(doc).is_none() {
                lines.push(("fits", layout.sets.join(", ")));
            }
            let bytes = doc.content(id);
            if let Some(curve) = self.curve(doc, layout) {
                let on = curve::check(curve, bytes).is_some_and(|r| r.is_ok());
                lines.push(("on curve", if on { "yes" } else { "no" }.to_string()));
            } else if self.0.id == EC && layout.sets.len() > 1 {
                // No curve named: those of this size the point lies on.
                let on: Vec<&str> = layout
                    .sets
                    .iter()
                    .copied()
                    .filter(|c| curve::check(c, bytes).is_some_and(|r| r.is_ok()))
                    .collect();
                let text = if on.is_empty() {
                    "none of them".to_string()
                } else {
                    on.join(", ")
                };
                lines.push(("on curve", text));
            }
        }
        if let Some(parts) = self.parts(doc, id) {
            let width = parts
                .iter()
                .map(|p| p.len)
                .max()
                .unwrap_or(0)
                .to_string()
                .len();
            for (part, &child) in parts.iter().zip(&node.children) {
                let offset = doc.node(child).span.offset;
                lines.push((
                    part.name,
                    format!(
                        "at {offset:<width$}  {:>width$} bytes  {}",
                        part.len, part.what
                    ),
                ));
            }
        }
        lines
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        match doc.node(id).value {
            Value::Container => Vec::new(),
            _ => vec![EditorKind::Hex],
        }
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        match kind {
            EditorKind::Hex => hex_text(doc.content(id)),
            _ => String::new(),
        }
    }

    fn parse_edit(
        &self,
        doc: &Document,
        id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        if kind != EditorKind::Hex {
            return Err(EditError::new(format!(
                "no {} editor for this node",
                kind.label()
            )));
        }
        let bytes = parse_hex(text).map_err(EditError::new)?;
        match self.part(doc, id) {
            Some(part) if part.len != bytes.len() => Err(EditError::forcible(
                format!("{} is {} bytes, not {}", part.name, part.len, bytes.len()),
                Edit::Content(bytes),
            )),
            _ => Ok(Edit::Content(bytes)),
        }
    }

    fn owns_rule(&self, rule_id: &str) -> bool {
        rule_id.starts_with("key.")
    }

    fn validate(&self, doc: &Document) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        let [root] = doc.roots.as_slice() else {
            return found;
        };
        let node = doc.node(*root);
        // A part on its own, on its way into a key.
        if node.value != Value::Container {
            return found;
        }
        let len = node.span.content_len;
        let named = self.named(doc);
        let mut warn = |id: NodeId, rule_id, message: String| {
            found.push(Diagnostic {
                severity: Severity::Warning,
                rule_id,
                message,
                node: Some(id),
                byte_range: doc.node(id).span.range(),
            });
        };
        let Some(layout) = self.layout(doc) else {
            let family = self.0;
            warn(
                *root,
                LAYOUT_RULE,
                match (family.layout(doc.content(*root)), doc.content(*root)) {
                    (Some(_), _) => format!(
                        "the parts no longer have the sizes of those of {}",
                        article(family.name)
                    ),
                    (None, [first, ..]) if family.has_size(len) => format!(
                        "starts with {first:02X}, which is not how {} of {len} bytes starts",
                        article(family.name)
                    ),
                    (None, _) => format!(
                        "{len} bytes is not the size of {}: that is {}",
                        article(family.name),
                        family.sizes(None)
                    ),
                },
            );
            return found;
        };
        if let Some(set) = named
            && !layout.sets.contains(&set)
        {
            warn(
                *root,
                SET_RULE,
                format!(
                    "named {set} by what carries it, whose {} is {} bytes; {len} bytes is the size of {}",
                    layout.what,
                    self.0.sizes(Some(set)),
                    article(&self.title(doc, layout)),
                ),
            );
        }
        if let Some(curve) = self.curve(doc, layout)
            && let Some(Err(problem)) = curve::check(curve, doc.content(*root))
        {
            warn(*root, CURVE_RULE, problem);
        }
        let mut stack: Vec<(NodeId, &[Part])> = vec![(*root, &layout.parts)];
        while let Some((id, parts)) = stack.pop() {
            for (part, &child) in parts.iter().zip(&doc.node(id).children) {
                if let Some(packed) = part.packed
                    && let Some(value) = packed.excess(doc.content(child))
                {
                    warn(
                        child,
                        RANGE_RULE,
                        format!(
                            "holds the number {value}; the largest a valid key has here is {}",
                            packed.limit - 1
                        ),
                    );
                }
                stack.push((child, &part.parts));
            }
        }
        found
    }

    fn annotate(&self, doc: &Document) -> Vec<(NodeId, Label)> {
        let mut labels = Vec::new();
        let Some(layout) = self.layout(doc) else {
            return labels;
        };
        let mut stack: Vec<(NodeId, &[Part])> = vec![(doc.roots[0], &layout.parts)];
        while let Some((id, parts)) = stack.pop() {
            for (part, &child) in parts.iter().zip(&doc.node(id).children) {
                let mut label = Label::described(part.name, part.description());
                label.meaning = part.meaning.map(|meaning| meaning(doc.content(child)));
                labels.push((child, label));
                stack.push((child, &part.parts));
            }
        }
        labels
    }
}

/// `an ML-DSA public key`, `a SLH-DSA public key`.
fn article(name: &str) -> String {
    let an = ["ML", "SLH", "EC", "Ed", "X", "HSS"]
        .iter()
        .any(|start| name.starts_with(start));
    format!("{} {name}", if an { "an" } else { "a" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family(id: &str) -> &'static Family {
        TABLES.families.iter().find(|f| f.id.0 == id).unwrap()
    }

    /// The sizes FIPS 203, 204 and 205 give for each parameter set.
    #[test]
    fn sizes() {
        let sizes =
            |id: &str| -> Vec<usize> { family(id).layouts.iter().map(Layout::total).collect() };
        assert_eq!(sizes("mldsa-pub"), [1312, 1952, 2592]);
        assert_eq!(sizes("mldsa-priv"), [32, 2560, 4032, 4896]);
        assert_eq!(sizes("mlkem-pub"), [800, 1184, 1568]);
        assert_eq!(sizes("mlkem-priv"), [64, 1632, 2400, 3168]);
        assert_eq!(sizes("slhdsa-pub"), [32, 48, 64]);
        assert_eq!(sizes("slhdsa-priv"), [64, 96, 128]);
        assert_eq!(sizes("mldsa-sig"), [2420, 3309, 4627]);
        assert_eq!(
            sizes("slhdsa-sig"),
            [7856, 17088, 16224, 35664, 29792, 49856]
        );
    }

    /// Keys that are told by their length have a length of their own.
    #[test]
    fn long_keys_are_unambiguous() {
        let mut seen = std::collections::HashSet::new();
        let detected = TABLES.families.iter().filter(|f| f.detected);
        for layout in detected.flat_map(|f| &f.layouts) {
            let total = layout.total();
            assert!(total <= AMBIGUOUS || seen.insert(total), "{total} twice");
        }
    }

    #[test]
    fn object_identifiers() {
        let oid = |name: &str| sets().iter().find(|s| s.name == name).unwrap().oid;
        assert_eq!(oid("ML-DSA-44"), "2.16.840.1.101.3.4.3.17");
        assert_eq!(oid("ML-DSA-87"), "2.16.840.1.101.3.4.3.19");
        assert_eq!(oid("ML-KEM-768"), "2.16.840.1.101.3.4.4.2");
        assert_eq!(oid("SLH-DSA-SHA2-128s"), "2.16.840.1.101.3.4.3.20");
        assert_eq!(oid("SLH-DSA-SHA2-128f"), "2.16.840.1.101.3.4.3.21");
        assert_eq!(oid("SLH-DSA-SHA2-256f"), "2.16.840.1.101.3.4.3.25");
        assert_eq!(oid("SLH-DSA-SHAKE-128s"), "2.16.840.1.101.3.4.3.26");
        assert_eq!(oid("SLH-DSA-SHAKE-192f"), "2.16.840.1.101.3.4.3.29");
        assert_eq!(oid("SLH-DSA-SHAKE-256f"), "2.16.840.1.101.3.4.3.31");
        assert_eq!(sets().len(), 25);
        assert_eq!(
            signature_kind("2.16.840.1.101.3.4.3.17"),
            Some("ML-DSA-44-Signature")
        );
        // The pre-hash variants: HashML-DSA-87, HashSLH-DSA-SHAKE-256f.
        assert_eq!(
            signature_kind("2.16.840.1.101.3.4.3.34"),
            Some("ML-DSA-87-Signature")
        );
        assert_eq!(
            signature_kind("2.16.840.1.101.3.4.3.46"),
            Some("SLH-DSA-SHAKE-256f-Signature")
        );
        assert_eq!(signature_kind("2.16.840.1.101.3.4.3.47"), None);
        assert_eq!(signature_kind("2.16.840.1.101.3.4.3.2"), None);
        assert_eq!(signature_kind("2.16.840.1.101.3.4.4.2"), None);
    }

    #[test]
    fn packed_numbers() {
        let twelve = Packed {
            bits: 12,
            limit: 3329,
        };
        // 3328 and 0, low bits first: 0x00, 0x0D, 0x00.
        assert_eq!(twelve.excess(&[0x00, 0x0d, 0x00]), None);
        // 3329 and 0.
        assert_eq!(twelve.excess(&[0x01, 0x0d, 0x00]), Some(3329));
        // 0 and 4095.
        assert_eq!(twelve.excess(&[0x00, 0xf0, 0xff]), Some(4095));
        let three = Packed { bits: 3, limit: 5 };
        assert_eq!(three.excess(&[0b00_100_100]), None);
        assert_eq!(three.excess(&[0b00_101_100]), Some(5));
    }

    #[test]
    fn keys_are_even_and_encodings_are_not() {
        for key in [
            &include_bytes!("../../tests/data/mldsa65.pk")[..],
            include_bytes!("../../tests/data/mldsa65.sk"),
            include_bytes!("../../tests/data/mlkem768.ek"),
            include_bytes!("../../tests/data/mlkem768.dk"),
        ] {
            assert!(even(key));
        }
        assert!(!even(include_bytes!("../../tests/data/cert.der")));
        assert!(!even(include_bytes!("../../tests/data/signed-ber.p7m")));
        assert!(!even(include_bytes!("../../tests/data/mldsa65-pub.pem")));
    }

    #[test]
    fn sites() {
        let id = |site: Option<(FormatId, Option<&'static str>)>| {
            site.map(|(format, set)| (format.0, set.unwrap_or("")))
        };
        assert_eq!(
            id(site("ML-DSA-65-PublicKey", 1952)),
            Some(("mldsa-pub", "ML-DSA-65"))
        );
        assert_eq!(
            id(site("ML-DSA-65-ExpandedKey", 4032)),
            Some(("mldsa-priv", "ML-DSA-65"))
        );
        // The CHOICE is ASN.1, unless the bytes are the bare key.
        assert_eq!(id(site("ML-DSA-65-PrivateKey", 34)), None);
        assert_eq!(
            id(site("ML-DSA-65-PrivateKey", 32)),
            Some(("mldsa-priv", "ML-DSA-65"))
        );
        assert_eq!(id(site("ML-DSA-65-PrivateKey", 2560)), None);
        assert_eq!(
            id(site("SLH-DSA-SHAKE-192f-PrivateKey", 96)),
            Some(("slhdsa-priv", "SLH-DSA-SHAKE-192f"))
        );
        assert_eq!(id(site("RSAPublicKey", 270)), None);
    }
}
