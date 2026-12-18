//! Keys that are plain byte strings (ML-DSA, ML-KEM, SLH-DSA): their
//! parts as nodes, in a file of their own and inside ASN.1.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::{Confidence, Document, FormatId, Severity, Source};
use enctree::edit::{self, EditOp, Editor, History, TreePath};
use enctree::format::{DecodeOpts, Edit, EditorKind};
use enctree::registry::{Candidate, Registry};

const MLDSA_PUB: &[u8] = include_bytes!("data/mldsa65-pub.pem");
const MLDSA_SEED: &[u8] = include_bytes!("data/mldsa65-seed.pem");
const MLDSA_EXPANDED: &[u8] = include_bytes!("data/mldsa65-expanded.der");
const MLDSA_BOTH: &[u8] = include_bytes!("data/mldsa65-both.pem");
const MLDSA_PK: &[u8] = include_bytes!("data/mldsa65.pk");
const MLDSA_SK: &[u8] = include_bytes!("data/mldsa65.sk");
const MLKEM_PUB: &[u8] = include_bytes!("data/mlkem768-pub.pem");
const MLKEM_SEED: &[u8] = include_bytes!("data/mlkem768-seed.pem");
const MLKEM_EXPANDED: &[u8] = include_bytes!("data/mlkem768-expanded.der");
const MLKEM_EK: &[u8] = include_bytes!("data/mlkem768.ek");
const MLKEM_DK: &[u8] = include_bytes!("data/mlkem768.dk");
const SLHDSA_PUB: &[u8] = include_bytes!("data/slhdsa-sha2-128s-pub.pem");
const SLHDSA_PRIV: &[u8] = include_bytes!("data/slhdsa-sha2-128s-priv.pem");

const EC_PUB: &[u8] = include_bytes!("data/ec-pubkey.pem");
const EC_COMPRESSED: &[u8] = include_bytes!("data/ec-p256-compressed.pem");
const EC_SEC1: &[u8] = include_bytes!("data/ec-p256-sec1.pem");
const EC_PKCS8: &[u8] = include_bytes!("data/ec-p256-pkcs8.pem");
const P384_CERT: &[u8] = include_bytes!("data/p384-root.pem");
const ED25519_CERT: &[u8] = include_bytes!("data/ed25519-root.pem");
const ED25519_PKCS8: &[u8] = include_bytes!("data/ed25519-pkcs8.pem");
const ED448_PUB: &[u8] = include_bytes!("data/ed448-pub.pem");
const X25519_PUB: &[u8] = include_bytes!("data/x25519-pub.pem");
const X25519_PKCS8: &[u8] = include_bytes!("data/x25519-pkcs8.pem");
const HSS_PUB: &[u8] = include_bytes!("data/hss-lms-pub.pem");
const XMSS_PUB: &[u8] = include_bytes!("data/xmss-pub.pem");
const XMSSMT_PUB: &[u8] = include_bytes!("data/xmssmt-pub.pem");
const MLDSA_CERT: &[u8] = include_bytes!("data/mldsa44-root.pem");

struct Fixture {
    registry: Registry,
    opts: DecodeOpts,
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

    /// The nodes of the keys in a document, one line each: name, type
    /// and size. The ASN.1 around them is left out.
    fn keys(&self, doc: &Document) -> Vec<String> {
        let mut out = Vec::new();
        doc.walk(|path, layer, node| {
            if self.registry.format(layer.format).unwrap().exacting() {
                let name = node.label.as_ref().map_or("", |l| l.name.as_str());
                let kind = self.registry.type_name(layer, path.id);
                out.push(format!("{name} {kind} {}", node.span.content_len));
            }
        });
        out
    }

    /// What the parts of the keys in a document are said to mean, for
    /// those that are numbers with names.
    fn meanings(&self, doc: &Document) -> Vec<(String, String)> {
        let mut out = Vec::new();
        doc.walk(|_, layer, node| {
            if self.registry.format(layer.format).unwrap().exacting()
                && let Some(label) = &node.label
                && let Some(meaning) = &label.meaning
            {
                out.push((label.name.clone(), meaning.clone()));
            }
        });
        out
    }

    /// What Details shows about the first key in a document.
    fn details(&self, doc: &Document) -> Vec<(&'static str, String)> {
        let mut out = None;
        doc.walk(|path, layer, node| {
            let format = self.registry.format(layer.format).unwrap();
            if out.is_none() && format.exacting() && node.parent.is_none() {
                out = Some(format.header_details(layer, path.id));
            }
        });
        out.unwrap_or_default()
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

    /// Types hex digits into the editor of the node at `at`; `force`
    /// commits what the editor objects to.
    fn edit(
        &self,
        doc: &mut Document,
        at: &TreePath,
        text: &str,
        force: bool,
    ) -> Result<(), String> {
        let node = edit::node_at(doc, at).unwrap();
        let (layer, _) = doc.resolve(&node).unwrap();
        let format = self.registry.format(layer.format).unwrap();
        assert_eq!(format.editors(layer, node.id), [EditorKind::Hex]);
        let edit = match format.parse_edit(layer, node.id, EditorKind::Hex, text) {
            Ok(edit) => edit,
            Err(error) if force => error.forced.expect("can be forced"),
            Err(error) => return Err(error.message),
        };
        let Edit::Content(content) = edit else {
            panic!("a hex editor gives content");
        };
        let editor = Editor {
            registry: &self.registry,
            opts: &self.opts,
        };
        editor
            .apply(
                doc,
                &EditOp::SetValue {
                    at: at.clone(),
                    content,
                },
            )
            .map(|_| ())
    }
}

fn lines(text: &[&str]) -> Vec<String> {
    text.iter().map(|line| line.to_string()).collect()
}

/// A SubjectPublicKeyInfo for an algorithm under 2.16.840.1.101.3.4,
/// holding these bytes as the key.
fn spki(arcs: [u8; 2], key: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..128 => out.push(n as u8),
            n @ 128..256 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }
    let oid = [&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04][..], &arcs].concat();
    let algorithm = tlv(0x30, &tlv(0x06, &oid));
    let bits = tlv(0x03, &[&[0][..], key].concat());
    tlv(0x30, &[algorithm, bits].concat())
}

/// Bytes that are no key and no text.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8 | 0x80
        })
        .collect()
}

#[test]
fn a_public_key_in_a_subject_public_key_info_shows_its_parts() {
    let f = Fixture::new();
    assert_eq!(
        f.keys(&f.open(MLDSA_PUB)),
        lines(&[
            " ML-DSA-65 public key 1952",
            "rho bytes 32",
            "t1 bytes 1920"
        ])
    );
    assert_eq!(
        f.keys(&f.open(MLKEM_PUB)),
        lines(&[
            " ML-KEM-768 public key 1184",
            "t bytes 1152",
            "rho bytes 32"
        ])
    );
    // The size does not say which of four parameter sets: the
    // algorithm identifier does.
    assert_eq!(
        f.keys(&f.open(SLHDSA_PUB)),
        lines(&[
            " SLH-DSA-SHA2-128s public key 32",
            "PK.seed bytes 16",
            "PK.root bytes 16"
        ])
    );
    for sample in [MLDSA_PUB, MLKEM_PUB, SLHDSA_PUB] {
        assert_eq!(f.problems(&f.open(sample)), []);
    }
}

#[test]
fn a_private_key_is_a_seed_an_expanded_key_or_both() {
    let f = Fixture::new();
    let seed = [" ML-DSA-65 private key seed 32", "seed bytes 32"];
    let expanded = [
        " ML-DSA-65 private key 4032",
        "rho bytes 32",
        "K bytes 32",
        "tr bytes 64",
        "s1 bytes 640",
        "s2 bytes 768",
        "t0 bytes 2496",
    ];
    assert_eq!(f.keys(&f.open(MLDSA_SEED)), lines(&seed));
    assert_eq!(f.keys(&f.open(MLDSA_EXPANDED)), lines(&expanded));
    assert_eq!(
        f.keys(&f.open(MLDSA_BOTH)),
        lines(&[&seed[..], &expanded[..]].concat())
    );
    // The alternative taken has its name.
    let mut names = Vec::new();
    f.open(MLDSA_BOTH).walk(|_, _, node| {
        names.extend(node.label.as_ref().map(|l| l.name.clone()));
    });
    for name in ["privateKey", "both", "seed", "expandedKey"] {
        assert!(names.iter().any(|n| n == name), "{name} in {names:?}");
    }

    assert_eq!(
        f.keys(&f.open(MLKEM_SEED)),
        lines(&[
            " ML-KEM-768 private key seed 64",
            "d bytes 32",
            "z bytes 32"
        ])
    );
    // The private key holds the public key, which has parts itself.
    assert_eq!(
        f.keys(&f.open(MLKEM_EXPANDED)),
        lines(&[
            " ML-KEM-768 private key 2400",
            "s bytes 1152",
            "ek parts 1184",
            "t bytes 1152",
            "rho bytes 32",
            "h bytes 32",
            "z bytes 32",
        ])
    );
    // SLH-DSA has no CHOICE: the OCTET STRING is the key.
    assert_eq!(
        f.keys(&f.open(SLHDSA_PRIV)),
        lines(&[
            " SLH-DSA-SHA2-128s private key 64",
            "SK.seed bytes 16",
            "SK.prf bytes 16",
            "PK.seed bytes 16",
            "PK.root bytes 16",
        ])
    );
    for sample in [
        MLDSA_SEED,
        MLDSA_EXPANDED,
        MLDSA_BOTH,
        MLKEM_SEED,
        MLKEM_EXPANDED,
        SLHDSA_PRIV,
    ] {
        assert_eq!(f.problems(&f.open(sample)), []);
    }
}

/// Before the CHOICE was settled, the privateKey held the seed or the
/// expanded key with nothing around it.
#[test]
fn a_bare_key_in_pkcs8_is_read_too() {
    let f = Fixture::new();
    // The seed without its `80 20` header, the lengths above adjusted.
    let pem = f.open(MLDSA_SEED);
    let block = pem.node(pem.roots[0]);
    let mut der = block.embedded.as_ref().unwrap().doc.buffer.clone();
    let at = der.windows(2).position(|w| w == [0x80, 0x20]).unwrap();
    der.drain(at..at + 2);
    der[1] -= 2;
    der[at - 1] -= 2;
    assert_eq!(
        f.keys(&f.open(&der)),
        lines(&[" ML-DSA-65 private key seed 32", "seed bytes 32"])
    );
}

#[test]
fn a_file_that_is_nothing_but_a_key_is_recognised_by_its_size() {
    let f = Fixture::new();
    for (sample, format, first) in [
        (MLDSA_PK, "mldsa-pub", " ML-DSA-65 public key 1952"),
        (MLDSA_SK, "mldsa-priv", " ML-DSA-65 private key 4032"),
        (MLKEM_EK, "mlkem-pub", " ML-KEM-768 public key 1184"),
        (MLKEM_DK, "mlkem-priv", " ML-KEM-768 private key 2400"),
    ] {
        let doc = f.open(sample);
        assert_eq!(doc.format.0, format);
        assert_eq!(f.keys(&doc)[0], first);
        assert_eq!(f.problems(&doc), []);
    }
    // Also as hex text.
    let hex: String = MLDSA_PK.iter().map(|b| format!("{b:02x}")).collect();
    let doc = f.open(hex.as_bytes());
    assert_eq!(f.keys(&doc)[0], " ML-DSA-65 public key 1952");
    assert!(f.registry.encode(&doc) == hex.as_bytes());
}

#[test]
fn size_alone_is_not_enough_for_everything() {
    let f = Fixture::new();
    let key = |bytes: &[u8]| f.registry.format(f.open(bytes).format).unwrap().exacting();
    // Short keys share their sizes with too much else.
    for len in [32, 48, 64, 96, 128] {
        assert!(!key(&noise(len)), "{len} bytes");
    }
    // Text is not a key, whatever its length, and neither is a file of
    // another format that happens to have the size.
    assert!(!key(&[b'a'; 1952]));
    let hex: String = noise(976).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex.len(), 1952);
    assert!(!key(hex.as_bytes()));
    let der = include_bytes!("data/signed-ber.p7m");
    assert!(!key(&der[..1952]));
    // Numbers out of range: not an ML-KEM key, nor the secret parts of
    // an ML-DSA key.
    for len in [1184, 2400, 4032] {
        assert!(!key(&noise(len)), "{len} bytes");
    }
    // A size no key has.
    assert!(!key(&MLDSA_PK[1..]));
    // An ML-DSA public key has nothing to check: any bytes will do.
    assert!(key(&noise(1952)));
}

#[test]
fn what_does_not_fit_is_reported() {
    let f = Fixture::new();
    // The identifier of ML-DSA-65 on a key of the size of ML-DSA-44.
    let doc = f.open(&spki([3, 18], &noise(1312)));
    assert_eq!(f.keys(&doc)[0], " ML-DSA-44 public key 1312");
    assert_eq!(
        f.problems(&doc),
        [(
            "key.set",
            "named ML-DSA-65 by what carries it, whose public key is 1952 bytes; \
             1312 bytes is the size of an ML-DSA-44 public key"
                .to_string()
        )]
    );
    // A size of no parameter set: one part without a name.
    let doc = f.open(&spki([3, 18], &noise(1000)));
    assert_eq!(
        f.keys(&doc),
        lines(&[" ML-DSA public key 1000", " bytes 1000"])
    );
    assert_eq!(
        f.problems(&doc),
        [(
            "key.layout",
            "1000 bytes is not the size of an ML-DSA public key: that is 1312, 1952 or 2592"
                .to_string()
        )]
    );
    // A coefficient that is not below 3329.
    let doc = f.open_as(&noise(1184), "mlkem-pub");
    let problems = f.problems(&doc);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].0, "key.range");
    assert!(
        problems[0]
            .1
            .ends_with("the largest a valid key has here is 3328")
    );
    // None of this is an error: the bytes are all there.
    assert_eq!(doc.count(Severity::Error), 0);
}

#[test]
fn a_part_is_edited_as_hex() {
    let f = Fixture::new();
    let mut doc = f.open(MLDSA_EXPANDED);
    // PrivateKeyInfo, privateKey, expandedKey, the key, K.
    let k: TreePath = vec![0, 2, 0, 0, 1];
    let node = edit::node_at(&doc, &k).unwrap();
    assert_eq!(
        doc.resolve(&node).unwrap().1.label.as_ref().unwrap().name,
        "K"
    );

    f.edit(&mut doc, &k, &"AB".repeat(32), false).unwrap();
    let bytes = f.registry.encode(&doc);
    assert_eq!(bytes.len(), MLDSA_EXPANDED.len());
    let at = MLDSA_EXPANDED.len() - 4032 + 32;
    assert_eq!(bytes[at..at + 32], [0xab; 32]);
    assert_eq!(bytes[..at], MLDSA_EXPANDED[..at]);
    assert_eq!(bytes[at + 32..], MLDSA_EXPANDED[at + 32..]);
    assert_eq!(f.keys(&doc).len(), 7);
    assert_eq!(f.problems(&doc), []);
    // What was written reads the same.
    assert_eq!(f.keys(&f.open(&bytes)), f.keys(&doc));

    // Another size is not K, but can be had.
    let refused = f.edit(&mut doc, &k, "ABCD", false).unwrap_err();
    assert_eq!(refused, "K is 32 bytes, not 2");
    f.edit(&mut doc, &k, "ABCD", true).unwrap();
    let bytes = f.registry.encode(&doc);
    assert_eq!(bytes.len(), MLDSA_EXPANDED.len() - 30);
    let problems = f.problems(&doc);
    assert!(
        problems.iter().any(|(rule, message)| *rule == "key.layout"
            && message
                == "4002 bytes is not the size of an ML-DSA private key: \
                           that is 32, 2560, 4032 or 4896"),
        "{problems:?}"
    );
    // The ASN.1 around it has the new lengths.
    let reread = f.open(&bytes);
    assert_eq!(reread.count(Severity::Error), 0);
    assert_eq!(
        f.keys(&reread),
        lines(&[" ML-DSA private key 4002", " bytes 4002"])
    );
}

#[test]
fn key_formats_are_offered_for_bytes_of_their_sizes_only() {
    let f = Fixture::new();
    let offered = |bytes: &[u8]| -> Vec<&'static str> {
        f.registry
            .readings(bytes)
            .into_iter()
            .filter(|c| c.wrapper.is_none() && f.registry.format(c.format).unwrap().exacting())
            .map(|c| c.format.0)
            .collect()
    };
    assert_eq!(offered(&noise(1952)), ["mldsa-pub"]);
    assert_eq!(offered(&noise(1000)), [] as [&str; 0]);
    // Not proposed, but there to be chosen.
    assert_eq!(
        offered(&noise(32)),
        [
            "mldsa-priv",
            "slhdsa-pub",
            "eddsa-pub",
            "eddsa-priv",
            "xdh-pub",
            "xdh-priv"
        ]
    );
    assert_eq!(
        offered(&noise(64)),
        ["mlkem-priv", "slhdsa-pub", "slhdsa-priv"]
    );
    // A point says in its first byte how it is written.
    let point = |lead: u8| [&[lead][..], &noise(64)].concat();
    assert_eq!(offered(&point(4)), ["ec-point"]);
    assert_eq!(offered(&point(5)), [] as [&str; 0]);
    let doc = f.open_as(&noise(64), "slhdsa-priv");
    assert_eq!(f.keys(&doc)[0], " SLH-DSA private key 64");
}

#[test]
fn an_elliptic_curve_point_is_a_form_and_coordinates() {
    let f = Fixture::new();
    let doc = f.open(EC_PUB);
    assert_eq!(
        f.keys(&doc),
        lines(&[
            " P-256 public point 65",
            "form bytes 1",
            "X bytes 32",
            "Y bytes 32"
        ])
    );
    assert_eq!(
        f.meanings(&doc),
        [("form".to_string(), "uncompressed".to_string())]
    );
    // Compressed: X and the parity of Y.
    let doc = f.open(EC_COMPRESSED);
    assert_eq!(
        f.keys(&doc),
        lines(&[
            " P-256 public point, compressed 33",
            "form bytes 1",
            "X bytes 32"
        ])
    );
    let form = &f.meanings(&doc)[0].1;
    assert!(form.starts_with("compressed, Y is "), "{form}");
    // In a certificate, on another curve.
    assert_eq!(f.keys(&f.open(P384_CERT))[0], " P-384 public point 97");
    // The public key a SEC 1 private key carries. Inside PKCS#8 the
    // curve is named outside the ECPrivateKey that holds the point,
    // which is read as that of the curve.
    assert_eq!(f.keys(&f.open(EC_SEC1))[0], " P-256 public point 65");
    assert_eq!(f.keys(&f.open(EC_PKCS8))[0], " P-256 public point 65");
    let mut kinds = Vec::new();
    f.open(EC_PKCS8).walk(|_, layer, node| {
        if node.parent.is_none() {
            for (_, kind) in &layer.interp.active {
                kinds.push(f.registry.kind_name(layer.format, kind).unwrap_or(kind));
            }
        }
    });
    assert_eq!(
        kinds,
        ["PKCS#8 private key", "SEC1 EC private key on P-256"]
    );
    for sample in [EC_PUB, EC_COMPRESSED, P384_CERT, EC_SEC1, EC_PKCS8] {
        assert_eq!(f.problems(&f.open(sample)), []);
    }
}

#[test]
fn a_point_that_does_not_fit_its_curve_is_reported() {
    let f = Fixture::new();
    let ec = |curve: &[u8], point: &[u8]| {
        // id-ecPublicKey, then the curve.
        let algorithm = [
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
            curve,
        ]
        .concat();
        let algorithm = [&[0x30, algorithm.len() as u8][..], &algorithm].concat();
        let bits = [&[0x03, point.len() as u8 + 1, 0][..], point].concat();
        let body = [algorithm, bits].concat();
        [&[0x30, body.len() as u8][..], &body].concat()
    };
    let p256 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let p384 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let point = |lead: u8, len: usize| [&[lead][..], &noise(len)].concat();
    // A point of P-256 under the name of P-384.
    let doc = f.open(&ec(&p384, &point(4, 64)));
    assert_eq!(f.keys(&doc)[0], " EC public point 65");
    assert_eq!(
        f.problems(&doc),
        [(
            "key.set",
            "named P-384 by what carries it, whose public point is 49 or 97 bytes; \
             65 bytes is the size of an EC public point"
                .to_string()
        )]
    );
    // A first byte that is no form of point.
    let doc = f.open(&ec(&p256, &point(5, 64)));
    assert_eq!(
        f.problems(&doc),
        [(
            "key.layout",
            "starts with 05, which is not how an EC public point of 65 bytes starts".to_string()
        )]
    );
}

#[test]
fn edwards_and_montgomery_keys_are_one_part_with_a_name() {
    let f = Fixture::new();
    assert_eq!(
        f.keys(&f.open(ED25519_CERT)),
        lines(&[" Ed25519 public key 32", "A bytes 32"])
    );
    assert_eq!(
        f.keys(&f.open(ED448_PUB)),
        lines(&[" Ed448 public key 57", "A bytes 57"])
    );
    assert_eq!(
        f.keys(&f.open(X25519_PUB)),
        lines(&[" X25519 public key 32", "u bytes 32"])
    );
    // RFC 8410: the privateKey holds an OCTET STRING that holds the key.
    assert_eq!(
        f.keys(&f.open(ED25519_PKCS8)),
        lines(&[" Ed25519 private key 32", "seed bytes 32"])
    );
    assert_eq!(
        f.keys(&f.open(X25519_PKCS8)),
        lines(&[" X25519 private key 32", "k bytes 32"])
    );
    for sample in [
        ED25519_CERT,
        ED448_PUB,
        X25519_PUB,
        ED25519_PKCS8,
        X25519_PKCS8,
    ] {
        assert_eq!(f.problems(&f.open(sample)), []);
    }
}

#[test]
fn hash_based_public_keys_name_their_parameters() {
    let f = Fixture::new();
    let doc = f.open(HSS_PUB);
    assert_eq!(
        f.keys(&doc),
        lines(&[
            " HSS/LMS public key 60",
            "L bytes 4",
            "lms bytes 4",
            "lmots bytes 4",
            "I bytes 16",
            "T[1] bytes 32",
        ])
    );
    let pair = |name: &str, meaning: &str| (name.to_string(), meaning.to_string());
    assert_eq!(
        f.meanings(&doc),
        [
            pair("L", "1 level of trees"),
            pair("lms", "LMS_SHA256_M32_H5"),
            pair("lmots", "LMOTS_SHA256_N32_W8"),
        ]
    );
    let doc = f.open(XMSS_PUB);
    assert_eq!(
        f.keys(&doc),
        lines(&[
            " XMSS public key 68",
            "OID bytes 4",
            "root bytes 32",
            "SEED bytes 32"
        ])
    );
    assert_eq!(f.meanings(&doc), [pair("OID", "XMSS-SHA2_10_256")]);
    let doc = f.open(XMSSMT_PUB);
    assert_eq!(f.keys(&doc)[0], " XMSS^MT public key 68");
    assert_eq!(f.meanings(&doc), [pair("OID", "XMSSMT-SHA2_20/2_256")]);
    for sample in [HSS_PUB, XMSS_PUB, XMSSMT_PUB] {
        assert_eq!(f.problems(&f.open(sample)), []);
    }
}

/// The tree after an edit is the tree of the bytes after the edit,
/// also where a part changes its size or the first byte its meaning.
#[test]
fn a_key_is_read_again_as_a_whole_after_an_edit() {
    let f = Fixture::new();
    let same_as_reopened = |doc: &Document| {
        let fresh = f.open(&doc.buffer);
        assert_eq!(f.keys(doc), f.keys(&fresh));
        assert_eq!(f.problems(doc), f.problems(&fresh));
    };
    let original = f.registry.encode(&f.open(EC_PUB));
    let mut doc = f.open(EC_PUB);
    // The PEM block, SubjectPublicKeyInfo, subjectPublicKey, the point,
    // its form.
    let form: TreePath = vec![0, 0, 1, 0, 0];
    f.edit(&mut doc, &form, "05", false).unwrap();
    assert_eq!(f.keys(&doc), lines(&[" EC public point 65", " bytes 65"]));
    same_as_reopened(&doc);
    // And back: the parts are there again.
    let back = hex_of(&doc, &[0, 0, 1, 0, 0]).replacen("05", "04", 1);
    f.edit(&mut doc, &vec![0, 0, 1, 0, 0], &back, false)
        .unwrap();
    assert_eq!(f.keys(&doc).len(), 4);
    assert!(f.registry.encode(&doc) == original);

    // A part of another size: the key is no longer one of P-256.
    f.edit(&mut doc, &vec![0, 0, 1, 0, 1], "ABCD", true)
        .unwrap();
    assert_eq!(f.keys(&doc), lines(&[" EC public point 35", " bytes 35"]));
    same_as_reopened(&doc);
}

/// The content of the node at a path, as hex digits.
fn hex_of(doc: &Document, at: &[usize]) -> String {
    let node = edit::node_at(doc, at).unwrap();
    let (layer, _) = doc.resolve(&node).unwrap();
    layer
        .content(node.id)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// What an interpretation no longer points at is no longer read as a
/// key, and is again when the edit is undone.
#[test]
fn a_key_follows_the_algorithm_named_for_it() {
    let f = Fixture::new();
    let editor = Editor {
        registry: &f.registry,
        opts: &f.opts,
    };
    let mut doc = f.open(HSS_PUB);
    let mut history = History::default();
    assert_eq!(f.keys(&doc).len(), 6);
    // The algorithm: the PEM block, SubjectPublicKeyInfo, algorithm,
    // its identifier. Made that of XMSS, of which 60 bytes are no key.
    let algorithm: TreePath = vec![0, 0, 0, 0];
    let mut set = |doc: &mut Document, content: Vec<u8>| {
        let op = EditOp::SetValue {
            at: algorithm.clone(),
            content,
        };
        history.record(editor.apply(doc, &op).unwrap().inverse);
    };
    set(
        &mut doc,
        vec![0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x22],
    );
    assert_eq!(f.keys(&doc), lines(&[" XMSS public key 60", " bytes 60"]));
    assert_eq!(f.keys(&doc), f.keys(&f.open(&doc.buffer)));
    // An algorithm with no key format at all.
    set(&mut doc, vec![0x2a, 0x03]);
    assert_eq!(f.keys(&doc), [] as [String; 0]);
    assert_eq!(f.keys(&doc), f.keys(&f.open(&doc.buffer)));
    // Undone, step by step.
    history.undo(&editor, &mut doc).unwrap();
    assert_eq!(f.keys(&doc)[0], " XMSS public key 60");
    history.undo(&editor, &mut doc).unwrap();
    assert_eq!(f.keys(&doc).len(), 6);
    assert_eq!(f.keys(&doc)[0], " HSS/LMS public key 60");
    assert!(doc.buffer == HSS_PUB);
}

/// A SubjectPublicKeyInfo for id-ecPublicKey on a curve.
fn ec_spki(curve: &[u8], point: &[u8]) -> Vec<u8> {
    let algorithm = [
        &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
        curve,
    ]
    .concat();
    let algorithm = [&[0x30, algorithm.len() as u8][..], &algorithm].concat();
    let bits = [&[0x03, point.len() as u8 + 1, 0][..], point].concat();
    let body = [algorithm, bits].concat();
    [&[0x30, body.len() as u8][..], &body].concat()
}

const P256: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The uncompressed point of EC_PUB.
fn ec_pub_point(f: &Fixture) -> Vec<u8> {
    let doc = f.open(EC_PUB);
    let mut point = None;
    doc.walk(|path, layer, node| {
        if layer.format == FormatId("ec-point") && node.parent.is_none() {
            point = Some(layer.content(path.id).to_vec());
        }
    });
    point.unwrap()
}

#[test]
fn a_point_is_checked_against_its_curve() {
    let f = Fixture::new();
    let on = |doc: &Document| {
        f.details(doc)
            .into_iter()
            .find(|(name, _)| *name == "on curve")
            .map(|(_, value)| value)
    };
    for sample in [
        EC_PUB,
        EC_COMPRESSED,
        P384_CERT,
        EC_SEC1,
        EC_PKCS8,
        ED25519_CERT,
        ED448_PUB,
    ] {
        assert_eq!(on(&f.open(sample)).as_deref(), Some("yes"));
    }
    // X25519 accepts every u: there is nothing to check.
    assert_eq!(on(&f.open(X25519_PUB)), None);

    // Y changed: the point is off the curve.
    let mut point = ec_pub_point(&f);
    point[64] ^= 1;
    let doc = f.open(&ec_spki(&P256, &point));
    assert_eq!(on(&doc).as_deref(), Some("no"));
    assert_eq!(
        f.problems(&doc),
        [(
            "key.curve",
            "the point is not on P-256: Y² ≠ X³ − 3X + b modulo p".to_string()
        )]
    );
    // An X with no Y: compressed, half of all X are not on the curve.
    let off = (0u8..)
        .map(|last| {
            let mut point = ec_pub_point(&f)[..33].to_vec();
            point[0] = 2;
            point[32] = last;
            point
        })
        .find(|point| !f.problems(&f.open(&ec_spki(&P256, point))).is_empty())
        .unwrap();
    assert_eq!(
        f.problems(&f.open(&ec_spki(&P256, &off))),
        [(
            "key.curve",
            "no point of P-256 has this X: X³ − 3X + b is not a square modulo p".to_string()
        )]
    );
    // Hybrid, with the wrong parity of Y.
    let mut hybrid = ec_pub_point(&f);
    hybrid[0] = if hybrid[64] & 1 == 0 { 7 } else { 6 };
    let problems = f.problems(&f.open(&ec_spki(&P256, &hybrid)));
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0].1.starts_with("the form says Y is "),
        "{problems:?}"
    );

    // Ed25519: Y = 2 has no X.
    let spki = [
        &[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ][..],
        &[[2u8].as_slice(), &[0u8; 31]].concat(),
    ]
    .concat();
    let doc = f.open(&spki);
    assert_eq!(on(&doc).as_deref(), Some("no"));
    assert_eq!(
        f.problems(&doc),
        [("key.curve", "no point of Ed25519 has this Y".to_string())]
    );
}

/// Where no curve is named, Details says which of those of its size
/// the point lies on.
#[test]
fn an_unnamed_point_shows_the_curves_it_lies_on() {
    let f = Fixture::new();
    let doc = f.open_as(&ec_pub_point(&f), "ec-point");
    assert_eq!(f.keys(&doc)[0], " EC public point 65");
    let details = f.details(&doc);
    let get = |name: &str| details.iter().find(|(n, _)| *n == name).unwrap().1.clone();
    assert_eq!(get("fits"), "P-256, secp256k1, brainpoolP256r1");
    assert_eq!(get("on curve"), "P-256");
    assert_eq!(f.problems(&doc), []);
}

#[test]
fn an_ml_dsa_signature_shows_its_parts() {
    let f = Fixture::new();
    let doc = f.open(MLDSA_CERT);
    let keys = f.keys(&doc);
    // The public key, then the signature.
    assert_eq!(keys[0], " ML-DSA-44 public key 1312");
    assert_eq!(
        keys[3..],
        lines(&[
            " ML-DSA-44 signature 2420",
            "c_tilde bytes 32",
            "z bytes 2304",
            "h bytes 84",
        ])
    );
    let (name, hints) = f.meanings(&doc).pop().unwrap();
    assert_eq!(name, "h");
    let count: usize = hints.split(' ').next().unwrap().parse().unwrap();
    assert!(count <= 80, "{hints}");
    assert_eq!(f.problems(&doc), []);
    // The sizes of the other parameter sets.
    for (arc, len, parts) in [
        (
            18u8,
            3309,
            ["c_tilde bytes 48", "z bytes 3200", "h bytes 61"],
        ),
        (19, 4627, ["c_tilde bytes 64", "z bytes 4480", "h bytes 83"]),
        // HashML-DSA-65 with SHA-512: as ML-DSA-65.
        (33, 3309, ["c_tilde bytes 48", "z bytes 3200", "h bytes 61"]),
    ] {
        let doc = f.open(&signed(arc, &noise(len)));
        assert_eq!(f.keys(&doc)[1..], parts, "{arc}");
    }
}

#[test]
fn an_slh_dsa_signature_is_r_fors_and_the_hypertree() {
    let f = Fixture::new();
    // SLH-DSA-SHA2-128s: 14 FORS trees of height 12, 7 layers of
    // height 9.
    let doc = f.open(&signed(20, &noise(7856)));
    let keys = f.keys(&doc);
    assert_eq!(keys[0], " SLH-DSA-SHA2-128s signature 7856");
    assert_eq!(
        keys[1..6],
        lines(&[
            "R bytes 16",
            "SIG_FORS parts 2912",
            "tree 0 parts 208",
            "sk bytes 16",
            "auth bytes 192",
        ])
    );
    let at = keys.iter().position(|k| k == "SIG_HT parts 4928").unwrap();
    assert_eq!(
        keys[at + 1..at + 4],
        lines(&["layer 0 parts 704", "WOTS+ bytes 560", "auth bytes 144"])
    );
    assert_eq!(keys.len(), 1 + 1 + 1 + 14 * 3 + 1 + 7 * 3);
    // The other sizes, by OID arc: SHAKE-256f, and a pre-hash variant
    // of SHA2-192f.
    for (arc, len, name) in [
        (31u8, 49856, " SLH-DSA-SHAKE-256f signature 49856"),
        (38, 35664, " SLH-DSA-SHA2-192f signature 35664"),
        (21, 17088, " SLH-DSA-SHA2-128f signature 17088"),
        (22, 16224, " SLH-DSA-SHA2-192s signature 16224"),
        (24, 29792, " SLH-DSA-SHA2-256s signature 29792"),
    ] {
        let doc = f.open(&signed(arc, &noise(len)));
        assert_eq!(f.keys(&doc)[0], name);
        assert_eq!(f.problems(&doc), []);
    }
    // A signature of the size of another parameter set.
    let doc = f.open(&signed(20, &noise(17088)));
    assert_eq!(f.keys(&doc)[0], " SLH-DSA signature 17088");
    assert_eq!(
        f.problems(&doc),
        [(
            "key.set",
            "named SLH-DSA-SHA2-128s by what carries it, whose signature is 7856 bytes; \
             17088 bytes is the size of an SLH-DSA signature"
                .to_string()
        )]
    );
}

/// CMS SignedData with one SignerInfo, whose algorithm is under
/// 2.16.840.1.101.3.4.3 and whose signature is these bytes.
fn signed(arc: u8, signature: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..128 => out.push(n as u8),
            n @ 128..256 => out.extend([0x81, n as u8]),
            n @ 256..65536 => out.extend([0x82, (n >> 8) as u8, n as u8]),
            n => out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }
    let algorithm = tlv(
        0x30,
        &tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, arc]),
    );
    let sha512 = tlv(
        0x30,
        &tlv(
            0x06,
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        ),
    );
    // version 3, a subjectKeyIdentifier, the digest, the algorithm.
    let signer = [
        tlv(0x02, &[3]),
        tlv(0x80, &[1; 20]),
        sha512.clone(),
        algorithm,
        tlv(0x04, signature),
    ]
    .concat();
    let id_data = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    let signed_data = [
        tlv(0x02, &[3]),
        tlv(0x31, &sha512),
        tlv(0x30, &id_data),
        tlv(0x31, &tlv(0x30, &signer)),
    ]
    .concat();
    let id_signed_data = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    tlv(
        0x30,
        &[id_signed_data, tlv(0xa0, &tlv(0x30, &signed_data))].concat(),
    )
}
