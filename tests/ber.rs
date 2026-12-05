//! BER decoder: a real certificate, hand-made edge cases, and properties
//! that must hold on any input.
#![cfg(feature = "ber")]

use enctree::core::{Document, Header, LengthForm, NodeId, Severity, TagClass, Value};
use enctree::format::ber::{self, Ber};
use enctree::format::{DecodeOpts, Format};
use proptest::prelude::*;

const CERT: &[u8] = include_bytes!("data/cert.der");

fn decode(bytes: &[u8]) -> Document {
    ber::decode(bytes, &DecodeOpts::default())
}

fn name(doc: &Document, id: NodeId) -> String {
    Ber.type_name(doc, id)
}

fn child(doc: &Document, id: NodeId, path: &[usize]) -> NodeId {
    path.iter().fold(id, |n, &i| doc.node(n).children[i])
}

fn rules(doc: &Document, id: NodeId) -> Vec<&'static str> {
    doc.node(id).diagnostics.iter().map(|d| d.rule_id).collect()
}

/// Structural invariants of every decoded document: siblings tile their
/// parent's content without gaps, so every byte belongs to some node.
fn check_invariants(doc: &Document) {
    let tiles = |ids: &[NodeId], start: usize, end: usize| {
        let mut pos = start;
        for &id in ids {
            let span = doc.node(id).span;
            assert_eq!(span.offset, pos, "gap or overlap before node at {pos}");
            assert!(span.total_len() > 0, "empty node at {pos}");
            pos = span.end();
        }
        assert_eq!(pos, end, "nodes do not reach the end of their range");
    };
    tiles(&doc.roots, 0, doc.buffer.len());
    for (id, node) in doc.nodes.iter() {
        assert!(node.span.end() <= doc.buffer.len());
        if node.value == Value::Container {
            let content = node.span.content();
            tiles(&node.children, content.start, content.end);
        } else {
            assert!(node.children.is_empty());
        }
        for &c in &node.children {
            assert_eq!(doc.node(c).parent, Some(id));
        }
    }
}

#[test]
fn certificate_structure() {
    let doc = decode(CERT);
    check_invariants(&doc);
    assert_eq!(doc.count(Severity::Error), 0);
    assert_eq!(doc.count(Severity::Warning), 0);
    assert_eq!(doc.roots.len(), 1);

    // Offsets below are those printed by `openssl asn1parse`.
    let cert = doc.roots[0];
    let span = doc.node(cert).span;
    assert_eq!(
        (span.offset, span.header_len, span.content_len),
        (0, 4, 485)
    );
    assert_eq!(name(&doc, cert), "SEQUENCE");
    assert_eq!(doc.node(cert).children.len(), 3);
    let Header::Ber(h) = doc.node(cert).header else {
        panic!("no BER header")
    };
    assert_eq!(h.length_form, LengthForm::Long(2));

    let tbs = child(&doc, cert, &[0]);
    let span = doc.node(tbs).span;
    assert_eq!(
        (span.offset, span.header_len, span.content_len),
        (4, 4, 394)
    );

    let version = child(&doc, tbs, &[0]);
    assert_eq!(name(&doc, version), "[0]");
    assert_eq!(doc.node(version).span.offset, 8);
    let Header::Ber(h) = doc.node(version).header else {
        panic!("no BER header")
    };
    assert_eq!(h.class, TagClass::ContextSpecific);
    assert!(h.constructed);
    assert_eq!(
        doc.node(child(&doc, version, &[0])).value,
        Value::Int(2.into())
    );

    let serial = child(&doc, tbs, &[1]);
    let span = doc.node(serial).span;
    assert_eq!(
        (span.offset, span.header_len, span.content_len),
        (13, 2, 20)
    );
    assert_eq!(name(&doc, serial), "INTEGER");
    assert_eq!(doc.value_summary(serial), "0x69339663FF4C391392098B96…");

    let sig_alg = child(&doc, tbs, &[2, 0]);
    assert_eq!(doc.node(sig_alg).span.offset, 37);
    assert_eq!(
        doc.node(sig_alg).value,
        Value::Oid("1.2.840.10045.4.3.2".to_string())
    );

    let country = child(&doc, tbs, &[3, 0, 0, 1]);
    assert_eq!(name(&doc, country), "PrintableString");
    assert_eq!(doc.node(country).value, Value::Text("LU".to_string()));
    let org = child(&doc, tbs, &[3, 1, 0, 1]);
    assert_eq!(name(&doc, org), "UTF8String");
    assert_eq!(doc.node(org).value, Value::Text("enctree test".to_string()));

    let not_before = child(&doc, tbs, &[4, 0]);
    assert_eq!(doc.node(not_before).span.offset, 110);
    assert_eq!(
        doc.node(not_before).value,
        Value::Time("261205141327Z".to_string())
    );
    assert_eq!(doc.value_summary(not_before), "2026-12-05 14:13:27 UTC");

    let ca = child(&doc, tbs, &[7, 0, 2, 1]);
    assert_eq!(doc.node(ca).span.offset, 367);
    assert_eq!(doc.node(ca).value, Value::Bool(true));

    let signature = child(&doc, cert, &[2]);
    let span = doc.node(signature).span;
    assert_eq!((span.offset, span.content_len), (414, 73));
    assert_eq!(
        doc.node(signature).value,
        Value::BitString { unused_bits: 0 }
    );
    assert_eq!(span.end(), CERT.len());
}

#[test]
fn deepest_node_lookup() {
    let doc = decode(CERT);
    let cert = doc.roots[0];
    let serial = child(&doc, cert, &[0, 1]);
    assert_eq!(doc.deepest_node_at(0), Some(cert));
    assert_eq!(doc.deepest_node_at(13), Some(serial));
    assert_eq!(doc.deepest_node_at(34), Some(serial));
    assert_ne!(doc.deepest_node_at(35), Some(serial));
    assert_eq!(
        doc.deepest_node_at(CERT.len() - 1),
        Some(child(&doc, cert, &[2]))
    );
    assert_eq!(doc.deepest_node_at(CERT.len()), None);
}

#[test]
fn concatenated_encodings_give_several_roots() {
    let doc = decode(&[0x02, 0x01, 0x05, 0x05, 0x00, 0x01, 0x01, 0xff]);
    check_invariants(&doc);
    assert_eq!(doc.roots.len(), 3);
    assert_eq!(doc.node(doc.roots[0]).value, Value::Int(5.into()));
    assert_eq!(doc.node(doc.roots[1]).value, Value::Null);
    assert_eq!(doc.node(doc.roots[2]).value, Value::Bool(true));
    assert_eq!(doc.count(Severity::Error), 0);
}

#[test]
fn indefinite_length_and_constructed_string() {
    // SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { 2 parts }, INTEGER -1 }
    let bytes = [
        0x30, 0x80, 0x24, 0x80, 0x04, 0x02, 0xaa, 0xbb, 0x04, 0x01, 0xcc, 0x00, 0x00, 0x02, 0x01,
        0xff, 0x00, 0x00,
    ];
    let doc = decode(&bytes);
    check_invariants(&doc);
    assert_eq!(doc.count(Severity::Error), 0);
    let seq = doc.roots[0];
    let span = doc.node(seq).span;
    assert_eq!(
        (span.header_len, span.content_len, span.trailer_len),
        (2, 14, 2)
    );
    let Header::Ber(h) = doc.node(seq).header else {
        panic!("no BER header")
    };
    assert_eq!(h.length_form, LengthForm::Indefinite);

    let string = child(&doc, seq, &[0]);
    assert_eq!(name(&doc, string), "OCTET STRING");
    assert_eq!(doc.node(string).children.len(), 2);
    assert_eq!(doc.node(string).span.trailer(), 11..13);
    assert_eq!(
        doc.node(child(&doc, seq, &[1])).value,
        Value::Int((-1).into())
    );
}

#[test]
fn high_tag_numbers_and_classes() {
    // [APPLICATION 31] primitive, [PRIVATE 200] constructed with a NULL.
    let doc = decode(&[0x5f, 0x1f, 0x01, 0x00, 0xff, 0x81, 0x48, 0x02, 0x05, 0x00]);
    check_invariants(&doc);
    assert_eq!(doc.count(Severity::Error), 0);
    assert_eq!(name(&doc, doc.roots[0]), "[APPLICATION 31]");
    assert_eq!(doc.node(doc.roots[0]).span.header_len, 3);
    assert_eq!(name(&doc, doc.roots[1]), "[PRIVATE 200]");
    assert_eq!(doc.node(doc.roots[1]).children.len(), 1);

    // Tag 5 written in the high-tag form, and a tag number that overflows.
    let doc = decode(&[0x1f, 0x05, 0x00]);
    assert_eq!(rules(&doc, doc.roots[0]), ["ber.tag"]);
    let mut huge = vec![0x9f];
    huge.extend([0xff; 12]);
    huge.extend([0x7f, 0x00]);
    let doc = decode(&huge);
    check_invariants(&doc);
    assert_eq!(doc.node(doc.roots[0]).max_severity(), Some(Severity::Error));
}

#[test]
fn malformed_input_still_gives_a_tree() {
    // Length runs past the end: content is clamped, children still decoded.
    let doc = decode(&[0x30, 0x10, 0x02, 0x01, 0x07]);
    check_invariants(&doc);
    assert_eq!(rules(&doc, doc.roots[0]), ["ber.length"]);
    assert_eq!(doc.node(doc.roots[0]).span.content_len, 3);
    assert_eq!(
        doc.node(child(&doc, doc.roots[0], &[0])).value,
        Value::Int(7.into())
    );

    // Header cut short inside a SEQUENCE: the rest becomes an error node.
    let doc = decode(&[0x30, 0x03, 0x02, 0x01, 0x07, 0x02]);
    check_invariants(&doc);
    assert_eq!(doc.roots.len(), 2);
    assert_eq!(doc.node(doc.roots[1]).header, Header::None);
    assert_eq!(rules(&doc, doc.roots[1]), ["ber.truncated"]);

    // Missing end-of-contents.
    let doc = decode(&[0x30, 0x80, 0x05, 0x00]);
    check_invariants(&doc);
    assert_eq!(rules(&doc, doc.roots[0]), ["ber.eoc"]);
    assert_eq!(doc.node(doc.roots[0]).children.len(), 1);

    // Value-level problems.
    for (bytes, rule) in [
        (&[0x01, 0x02, 0x00, 0x00][..], "ber.boolean"),
        (&[0x02, 0x00], "ber.integer"),
        (&[0x02, 0x02, 0x00, 0x01], "ber.integer"),
        (&[0x03, 0x00], "ber.bitstring"),
        (&[0x03, 0x02, 0x08, 0x00], "ber.bitstring"),
        (&[0x05, 0x01, 0x00], "ber.null"),
        (&[0x06, 0x02, 0x2a, 0x86], "ber.oid"),
        (&[0x0c, 0x01, 0xff], "ber.string"),
        (&[0x17, 0x03, b'a', b'b', b'c'], "ber.time"),
        (&[0x10, 0x00], "ber.form"),
        (&[0x22, 0x00], "ber.form"),
        (&[0x02, 0x80], "ber.length"),
        (&[0x00, 0x00], "ber.eoc"),
    ] {
        let doc = decode(bytes);
        check_invariants(&doc);
        assert_eq!(rules(&doc, doc.roots[0]), [rule], "{bytes:02x?}");
    }
}

#[test]
fn limits_bound_the_work() {
    // 1000 nested indefinite SEQUENCEs: decoding stops at the depth limit.
    let bytes: Vec<u8> = [0x30, 0x80].repeat(1000);
    let doc = decode(&bytes);
    check_invariants(&doc);
    assert!(doc.nodes.len() <= DecodeOpts::default().max_depth + 1);
    assert!(doc.count(Severity::Error) > 0);

    let opts = DecodeOpts {
        max_nodes: 10,
        ..DecodeOpts::default()
    };
    let doc = ber::decode(&[0x05, 0x00].repeat(100), &opts);
    check_invariants(&doc);
    assert_eq!(doc.nodes.len(), 11);
    assert_eq!(doc.diagnostics.len(), 1);
    assert_eq!(doc.diagnostics[0].rule_id, "limit.nodes");
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let doc = decode(&bytes);
        check_invariants(&doc);
        for offset in 0..bytes.len() {
            prop_assert!(doc.deepest_node_at(offset).is_some());
        }
        for id in doc.nodes.ids() {
            doc.value_summary(id);
            doc.value_details(id);
        }
    }

    /// Damaged certificates exercise the nested paths that random bytes
    /// rarely reach.
    #[test]
    fn damaged_certificates_never_panic(
        edits in proptest::collection::vec((0..CERT.len(), any::<u8>()), 1..8),
        cut in 0..=CERT.len(),
    ) {
        let mut bytes = CERT.to_vec();
        for (at, value) in edits {
            bytes[at] = value;
        }
        bytes.truncate(cut);
        let doc = decode(&bytes);
        check_invariants(&doc);
        for id in doc.nodes.ids() {
            doc.value_summary(id);
            doc.value_details(id);
        }
    }
}

#[test]
fn headers_are_written_in_their_recorded_form() {
    use enctree::core::{BerHeader, LengthForm, TagClass};
    use enctree::format::ber::write_header;
    let header = |class, constructed, number, length_form| BerHeader {
        class,
        constructed,
        number,
        length_form,
    };
    let write = |h: BerHeader, len: usize| {
        let mut out = Vec::new();
        write_header(&h, len, &mut out);
        out
    };
    use LengthForm::*;
    use TagClass::*;
    assert_eq!(write(header(Universal, true, 16, Short), 3), [0x30, 0x03]);
    assert_eq!(write(header(Universal, false, 4, Short), 127), [0x04, 0x7f]);
    // A short form that no longer fits becomes the shortest long form.
    assert_eq!(
        write(header(Universal, false, 4, Short), 128),
        [0x04, 0x81, 0x80]
    );
    assert_eq!(
        write(header(Universal, false, 4, Short), 256),
        [0x04, 0x82, 0x01, 0x00]
    );
    // A long form is kept, leading zero octets included.
    assert_eq!(
        write(header(Universal, false, 4, Long(1)), 5),
        [0x04, 0x81, 0x05]
    );
    assert_eq!(
        write(header(Universal, false, 4, Long(3)), 5),
        [0x04, 0x83, 0x00, 0x00, 0x05]
    );
    assert_eq!(
        write(header(Universal, false, 4, Long(1)), 300),
        [0x04, 0x82, 0x01, 0x2c]
    );
    assert_eq!(
        write(header(Universal, false, 4, Long(10)), 1),
        [0x04, 0x8a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    );
    // Indefinite stays indefinite on constructed encodings only.
    assert_eq!(
        write(header(Universal, true, 16, Indefinite), 999),
        [0x30, 0x80]
    );
    assert_eq!(
        write(header(Universal, false, 4, Indefinite), 2),
        [0x04, 0x02]
    );
    // Classes and high tag numbers.
    assert_eq!(
        write(header(ContextSpecific, true, 0, Short), 0),
        [0xa0, 0x00]
    );
    assert_eq!(
        write(header(Application, false, 30, Short), 0),
        [0x5e, 0x00]
    );
    assert_eq!(
        write(header(Private, false, 31, Short), 0),
        [0xdf, 0x1f, 0x00]
    );
    assert_eq!(
        write(header(ContextSpecific, false, 300, Short), 0),
        [0x9f, 0x82, 0x2c, 0x00]
    );
    assert_eq!(
        write(header(Universal, false, u64::MAX, Short), 0),
        [
            0x1f, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00
        ]
    );

    // What is written reads back as the same header.
    for (h, len) in [
        (header(Private, true, 12345678, Long(4)), 70000),
        (header(Application, false, 31, Short), 5),
        (header(Universal, true, 17, Indefinite), 0),
    ] {
        let mut bytes = write(h, len);
        bytes.resize(bytes.len() + len + 2, 0);
        let doc = decode(&bytes);
        assert_eq!(doc.node(doc.roots[0]).header, enctree::core::Header::Ber(h));
    }
}
