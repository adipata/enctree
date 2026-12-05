//! Detection and opening through the registry.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::{Confidence, Origin, Severity, Source, Value};
use enctree::format::DecodeOpts;
use enctree::registry::{Candidate, Registry};

const CERT_DER: &[u8] = include_bytes!("data/cert.der");
const CERT_HEX: &[u8] = include_bytes!("data/cert.hex");
const LEAF_B64: &[u8] = include_bytes!("data/leaf.b64");
const LEAF_B64URL: &[u8] = include_bytes!("data/leaf.b64url");
const LEAF_HEXDUMP: &[u8] = include_bytes!("data/leaf.hexdump");
const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");

fn open(bytes: &[u8]) -> enctree::core::Document {
    Registry::builtin().open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

fn best(bytes: &[u8]) -> (Option<&'static str>, &'static str, Confidence) {
    let c = Registry::builtin().detect(bytes)[0];
    (c.wrapper.map(|w| w.0), c.format.0, c.confidence)
}

#[test]
fn der_opens_unwrapped() {
    assert_eq!(best(CERT_DER), (None, "ber", Confidence::High));
    let doc = open(CERT_DER);
    assert_eq!(doc.format.0, "ber");
    assert_eq!(doc.buffer, CERT_DER);
    assert_eq!(doc.source.bytes, CERT_DER);
}

#[test]
fn detection_ranks_the_right_wrapper_first() {
    assert_eq!(best(CERT_HEX), (Some("hex"), "ber", Confidence::High));
    assert_eq!(best(LEAF_HEXDUMP), (Some("hex"), "ber", Confidence::High));
    assert_eq!(best(LEAF_B64), (Some("base64"), "ber", Confidence::High));
    assert_eq!(
        best(LEAF_B64URL),
        (Some("base64url"), "ber", Confidence::High)
    );
    assert_eq!(best(BUNDLE), (None, "pem", Confidence::High));

    // Hex digits are also Base64 characters; that reading ranks lower.
    let candidates = Registry::builtin().detect(CERT_HEX);
    let position = |wrapper| {
        candidates
            .iter()
            .position(|c| c.wrapper.map(|w| w.0) == wrapper)
    };
    assert!(position(Some("hex")) < position(Some("base64")));
    assert!(position(Some("hex")) < position(None));
    // Ranked best first.
    assert!(candidates.is_sorted_by_key(|c| std::cmp::Reverse(c.confidence)));
}

#[test]
fn wrapped_text_is_a_raw_document_carrying_the_decoded_one() {
    for (text, wrapper) in [
        (CERT_HEX, "hex"),
        (LEAF_B64, "base64"),
        (LEAF_B64URL, "base64url"),
        (LEAF_HEXDUMP, "hex"),
    ] {
        let doc = open(text);
        // The outer layer is the file as read.
        assert_eq!(doc.format.0, "raw");
        assert_eq!(doc.buffer, text);
        assert_eq!(doc.source.bytes, text);
        assert_eq!(doc.roots.len(), 1);
        let root = doc.node(doc.roots[0]);
        assert_eq!(root.value, Value::Wrapped);
        let embedded = root.embedded.as_ref().unwrap();
        assert_eq!(embedded.origin, Origin::Wrapper);
        assert_eq!(embedded.steps.len(), 1);
        assert_eq!(embedded.steps[0].wrapper.0, wrapper);
        assert_eq!(embedded.doc.format.0, "ber");
        assert_eq!(embedded.doc.roots.len(), 1);
        assert_eq!(doc.count(Severity::Error), 0);
    }
    let hex = open(CERT_HEX);
    let inner = &hex.node(hex.roots[0]).embedded.as_ref().unwrap().doc;
    assert_eq!(inner.buffer, CERT_DER);
}

#[test]
fn readings_list_detected_first_then_everything_else() {
    let registry = Registry::builtin();
    let readings = registry.readings(CERT_DER);
    assert_eq!(registry.describe(&readings[0]), "BER");
    assert_eq!(readings[0].confidence, Confidence::High);
    let labels: Vec<String> = readings.iter().map(|c| registry.describe(c)).collect();
    for expected in ["PEM", "hex → BER", "Base64 → BER", "Base64url → PEM"] {
        assert!(labels.iter().any(|l| l == expected), "{expected}");
    }
    // The carrier format is not something to choose.
    assert!(!labels.iter().any(|l| l.contains("raw")));
    let mut unique = labels.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), labels.len());
}

#[test]
fn a_forced_reading_that_does_not_apply_still_opens() {
    let registry = Registry::builtin();
    let hex = registry
        .readings(CERT_DER)
        .into_iter()
        .find(|c| c.wrapper.map(|w| w.0) == Some("hex") && c.format.0 == "ber")
        .unwrap();
    let doc = registry.open_as(
        Source::from_bytes(CERT_DER.to_vec()),
        &hex,
        &DecodeOpts::default(),
    );
    assert_eq!(doc.buffer, CERT_DER);
    assert_eq!(doc.count(Severity::Error), 1);
    assert_eq!(doc.node(doc.roots[0]).diagnostics[0].rule_id, "wrap.decode");
    assert_eq!(registry.encode(&doc), CERT_DER);

    // PEM forced onto DER: one text node, nothing lost.
    let pem = Candidate {
        wrapper: None,
        format: enctree::format::pem::ID,
        confidence: Confidence::None,
    };
    let doc = registry.open_as(
        Source::from_bytes(CERT_DER.to_vec()),
        &pem,
        &DecodeOpts::default(),
    );
    assert_eq!(registry.encode(&doc), CERT_DER);
}

#[test]
fn anything_opens() {
    for bytes in [
        &b""[..],
        b"hello world",
        &[0xff; 40],
        b"-----BEGIN X-----\n",
        b"-----BEGIN X-----\n!!!\n-----END X-----\n",
        b"=",
        b"zz",
    ] {
        let doc = open(bytes);
        assert_eq!(doc.buffer, bytes);
        assert_eq!(doc.roots.is_empty(), bytes.is_empty());
        assert_eq!(Registry::builtin().encode(&doc), bytes);
    }
}
