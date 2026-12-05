//! Detection and opening through the registry.

use enctree::core::{Confidence, Severity, Source};
use enctree::format::DecodeOpts;
use enctree::registry::Registry;

const CERT_DER: &[u8] = include_bytes!("data/cert.der");
const CERT_HEX: &[u8] = include_bytes!("data/cert.hex");

#[test]
fn der_opens_unwrapped() {
    let registry = Registry::builtin();
    let best = registry.detect(CERT_DER)[0];
    assert_eq!(best.wrapper, None);
    assert_eq!(best.format.0, "ber");
    assert_eq!(best.confidence, Confidence::High);

    let doc = registry.open(
        Source::from_bytes(CERT_DER.to_vec()),
        &DecodeOpts::default(),
    );
    assert_eq!(doc.wrapper, None);
    assert_eq!(doc.buffer, CERT_DER);
    assert_eq!(doc.source.bytes, CERT_DER);
}

#[test]
fn hex_text_opens_through_the_hex_wrapper() {
    let registry = Registry::builtin();
    let best = registry.detect(CERT_HEX)[0];
    assert_eq!(best.wrapper.map(|w| w.0), Some("hex"));
    assert_eq!(best.confidence, Confidence::High);

    let doc = registry.open(
        Source::from_bytes(CERT_HEX.to_vec()),
        &DecodeOpts::default(),
    );
    assert_eq!(doc.wrapper.map(|w| w.0), Some("hex"));
    assert_eq!(doc.buffer, CERT_DER);
    // The file bytes are kept as read.
    assert_eq!(doc.source.bytes, CERT_HEX);
    assert_eq!(doc.count(Severity::Error), 0);
}

#[test]
fn anything_opens() {
    let registry = Registry::builtin();
    for bytes in [
        &b""[..],
        b"hello world",
        &[0xff; 40],
        b"-----BEGIN X-----\n",
    ] {
        let doc = registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default());
        assert_eq!(doc.format.0, "ber");
        assert_eq!(doc.buffer, bytes);
        assert_eq!(doc.roots.is_empty(), bytes.is_empty());
    }
}
