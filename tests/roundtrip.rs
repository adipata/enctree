//! Losslessness: `encode(decode(x)) == x`, over the corpus and over
//! generated input.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::{Severity, Source};
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use proptest::prelude::*;

/// Every sample file, with whether it is well-formed.
fn corpus() -> Vec<(String, Vec<u8>)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&path).unwrap())
        })
        // Samples of a format that is not in this build are not read.
        .filter(|(name, _)| match name.rsplit('.').next() {
            Some("cose") => cfg!(feature = "cbor"),
            Some("json") => cfg!(feature = "json"),
            Some("jws") => cfg!(feature = "jose"),
            Some("ttlv") => cfg!(feature = "ttlv"),
            _ => true,
        })
        .collect();
    files.sort();
    assert!(files.len() >= 10, "corpus is missing files");
    files
}

fn open(registry: &Registry, bytes: &[u8]) -> enctree::core::Document {
    registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

#[test]
fn corpus_round_trips() {
    let registry = Registry::builtin();
    for (name, bytes) in corpus() {
        let doc = open(&registry, &bytes);
        assert_eq!(doc.count(Severity::Error), 0, "{name} decodes cleanly");
        assert!(registry.encode(&doc) == bytes, "{name}");
    }
}

/// The stronger form: nothing is copied that can be rebuilt. Every BER
/// header is written from its decoded fields, and every nested document is
/// re-encoded and wrapped again in the recorded layout, hex dumps
/// included.
#[test]
fn corpus_round_trips_when_rebuilt_from_the_tree() {
    let registry = Registry::builtin();
    for (name, bytes) in corpus() {
        let doc = open(&registry, &bytes);
        assert!(registry.encode_with(&doc, true) == bytes, "{name}");
    }
}

#[test]
fn corpus_variants_round_trip_when_rebuilt() {
    let registry = Registry::builtin();
    let bundle = include_str!("data/bundle.pem");
    let leaf = include_str!("data/leaf.b64");
    let der = include_bytes!("data/cert.der");
    let hex = |sep: &str, upper: bool, per_line: usize| {
        der.chunks(per_line)
            .map(|line| {
                line.iter()
                    .map(|b| {
                        if upper {
                            format!("{b:02X}")
                        } else {
                            format!("{b:02x}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(sep)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let wrap = |width: usize| {
        leaf.as_bytes()
            .chunks(width)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let variants = [
        bundle.replace('\n', "\r\n"),
        bundle.trim_end().to_string(),
        format!("\n\n{bundle}\ntrailing text"),
        leaf.to_string() + "\n",
        leaf.trim_end_matches('=').to_string(),
        wrap(76) + "\n",
        wrap(64).replace('\n', "\r\n"),
        hex("", false, 489),
        hex("", true, 16) + "\n",
        hex(" ", true, 16),
        hex(":", false, 20) + "\n",
    ];
    for (i, text) in variants.iter().enumerate() {
        let doc = open(&registry, text.as_bytes());
        assert_eq!(doc.count(Severity::Error), 0, "variant {i}");
        assert_ne!(doc.format.0, "ber", "variant {i} is text");
        assert!(registry.encode(&doc) == text.as_bytes(), "variant {i}");
        assert!(
            registry.encode_with(&doc, true) == text.as_bytes(),
            "variant {i} rebuilt"
        );
    }
}

/// Bytes that look like BER often enough to exercise the decoder.
fn berish() -> impl Strategy<Value = Vec<u8>> {
    let leaf = prop_oneof![
        (any::<u8>(), prop::collection::vec(any::<u8>(), 0..12)).prop_map(|(tag, content)| {
            let mut v = vec![tag, content.len() as u8];
            v.extend(content);
            v
        }),
        prop::collection::vec(any::<u8>(), 0..6),
    ];
    leaf.prop_recursive(6, 64, 4, |inner| {
        (
            prop_oneof![
                Just(0x30u8),
                Just(0x31),
                Just(0xa0),
                Just(0x04),
                Just(0x03),
                Just(0x24)
            ],
            prop::collection::vec(inner, 0..4),
            0..4u8,
        )
            .prop_map(|(tag, parts, form)| {
                let mut content: Vec<u8> = parts.concat();
                if tag == 0x03 {
                    content.insert(0, 0);
                }
                let mut v = vec![tag];
                match form {
                    0 if content.len() < 0x80 => v.push(content.len() as u8),
                    1 => v.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]),
                    2 => {
                        v.push(0x80);
                        content.extend([0, 0]);
                    }
                    _ => v.extend([0x81, content.len() as u8]),
                }
                v.extend(content);
                v
            })
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn any_bytes_round_trip(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let registry = Registry::builtin();
        let doc = open(&registry, &bytes);
        prop_assert_eq!(registry.encode(&doc), bytes);
    }

    #[test]
    fn berish_bytes_round_trip(bytes in berish()) {
        let registry = Registry::builtin();
        let doc = open(&registry, &bytes);
        prop_assert_eq!(&registry.encode(&doc), &bytes);
        // Wrapped as PEM, Base64 and hex, the same bytes come back and the
        // text is reproduced, also when rebuilt from the tree.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
        let pem = format!("-----BEGIN X-----\n{}\n-----END X-----\n", lines.join("\n"));
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        for (text, wrapper) in [(pem, "base64"), (b64.clone(), "base64"), (hex, "hex")] {
            let doc = open(&registry, text.as_bytes());
            prop_assert_eq!(registry.encode(&doc), text.as_bytes());
            // Detection may prefer another reading of the text (hex digits
            // are Base64 characters too); rebuilding is checked for the
            // reading the text was written in.
            let read_as = doc
                .roots
                .first()
                .and_then(|&r| doc.node(r).embedded.as_ref())
                .and_then(|e| e.steps.first())
                .map(|s| s.wrapper.0);
            let clean = doc.count(Severity::Error) + doc.count(Severity::Warning) == 0;
            if read_as == Some(wrapper) && clean {
                prop_assert_eq!(registry.encode_with(&doc, true), text.as_bytes());
            }
        }
    }

    #[test]
    fn any_text_round_trips(text in "[-A-Za-z0-9+/=_: \r\n]{0,120}", begin in any::<bool>()) {
        let text = if begin { format!("-----BEGIN A-----\n{text}\n-----END A-----") } else { text };
        let registry = Registry::builtin();
        let doc = open(&registry, text.as_bytes());
        prop_assert_eq!(registry.encode(&doc), text.as_bytes());
    }
}
