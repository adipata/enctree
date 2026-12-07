//! Keys that are plain byte strings (ML-DSA, ML-KEM, SLH-DSA): their
//! parts as nodes, in a file of their own and inside ASN.1.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::{Confidence, Document, FormatId, Severity, Source};
use enctree::edit::{self, EditOp, Editor, TreePath};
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
    assert_eq!(offered(&noise(32)), ["mldsa-priv", "slhdsa-pub"]);
    assert_eq!(
        offered(&noise(64)),
        ["mlkem-priv", "slhdsa-pub", "slhdsa-priv"]
    );
    let doc = f.open_as(&noise(64), "slhdsa-priv");
    assert_eq!(f.keys(&doc)[0], " SLH-DSA private key 64");
}
