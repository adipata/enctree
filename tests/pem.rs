//! PEM files: blocks, the documents nested in them, and odd input.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::{Document, Header, NodeId, Origin, Severity, Source, Value};
use enctree::format::DecodeOpts;
use enctree::registry::Registry;

const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");

fn open(bytes: &[u8]) -> Document {
    Registry::builtin().open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

fn type_name(doc: &Document, id: NodeId) -> String {
    Registry::builtin().type_name(doc, id)
}

fn rules(doc: &Document, id: NodeId) -> Vec<&'static str> {
    doc.node(id).diagnostics.iter().map(|d| d.rule_id).collect()
}

#[test]
fn bundle_opens_as_several_certificates() {
    let doc = open(BUNDLE);
    assert_eq!(doc.format.0, "pem");
    assert_eq!(doc.buffer, BUNDLE);
    assert_eq!(doc.count(Severity::Error), 0);

    let names: Vec<String> = doc.roots.iter().map(|&r| type_name(&doc, r)).collect();
    assert_eq!(
        names,
        [
            "text",
            "PEM CERTIFICATE",
            "text",
            "PEM CERTIFICATE",
            "PEM CERTIFICATE"
        ]
    );

    // Text between blocks is kept as text.
    let Value::Text(intro) = &doc.node(doc.roots[0]).value else {
        panic!("text expected");
    };
    assert!(intro.starts_with("Certificate chain\n 0 s:C=LU"));

    let blocks: Vec<NodeId> = doc
        .roots
        .iter()
        .copied()
        .filter(|&r| doc.node(r).header == Header::PemBlock)
        .collect();
    let mut subjects = Vec::new();
    for &block in &blocks {
        let node = doc.node(block);
        // Header and trailer are the boundary lines.
        let text = |range| std::str::from_utf8(&doc.buffer[range]).unwrap();
        assert_eq!(text(node.span.header()), "-----BEGIN CERTIFICATE-----\n");
        assert_eq!(text(node.span.trailer()), "-----END CERTIFICATE-----\n");
        assert!(text(node.span.content()).starts_with("MII"));

        // Each block carries one certificate: SEQUENCE of three.
        let embedded = node.embedded.as_ref().unwrap();
        assert_eq!(embedded.origin, Origin::Wrapper);
        assert_eq!(embedded.steps[0].wrapper.0, "base64");
        assert_eq!(embedded.steps[0].style.line_width, 64);
        let cert = &embedded.doc;
        assert_eq!(cert.format.0, "ber");
        assert_eq!(cert.roots.len(), 1);
        assert_eq!(cert.buffer[0], 0x30);
        let root = cert.node(cert.roots[0]);
        assert_eq!(root.span.total_len(), cert.buffer.len());
        assert_eq!(root.children.len(), 3);

        // The common name is the last text in the subject, the sixth
        // element of tbsCertificate.
        let subject = cert.node(root.children[0]).children[5];
        let mut last_text = None;
        let mut stack = vec![subject];
        while let Some(id) = stack.pop() {
            if let Value::Text(s) = &cert.node(id).value {
                last_text = Some(s.clone());
            }
            stack.extend(cert.node(id).children.iter().rev());
        }
        subjects.push(last_text.unwrap());
    }
    assert_eq!(
        subjects,
        [
            "leaf.example",
            "enctree test intermediate",
            "enctree test root"
        ]
    );
}

#[test]
fn offsets_in_a_nested_document_are_its_own() {
    let doc = open(BUNDLE);
    let second = doc.roots[3];
    assert!(doc.node(second).span.offset > 900);
    let cert = &doc.node(second).embedded.as_ref().unwrap().doc;
    assert_eq!(cert.node(cert.roots[0]).span.offset, 0);
    // The path API reaches it through the host.
    let host = doc.root_paths()[3].clone();
    let inside = doc.children_of(&host);
    assert_eq!(inside.len(), 1);
    assert_eq!(&*inside[0].hosts, [second]);
    assert_eq!(doc.parent_of(&inside[0]), Some(host));
    assert!(std::ptr::eq(doc.layer(&inside[0].hosts).unwrap(), &**cert));
}

#[test]
fn extensions_are_suggested_as_nested_encodings() {
    let doc = open(BUNDLE);
    let mut suggested = 0;
    let mut clean = true;
    doc.walk(|_, _, node| {
        // Read as certificates, the nested encodings are known from the
        // schema; a guess is left only where it says nothing.
        if let Some(e) = &node.embedded
            && matches!(e.origin, Origin::Suggested | Origin::Interpreter)
        {
            suggested += 1;
            clean &= e.doc.count(Severity::Error) == 0 && e.steps.is_empty();
        }
    });
    // Every extnValue, the RSA public key and the ECDSA signatures.
    assert!(suggested >= 14, "{suggested}");
    assert!(clean);

    // An EC public key is a point, not an encoding: no encoding is
    // suggested for it. The schema says it is a point, which is read
    // into its form and coordinates.
    let leaf = &doc.node(doc.roots[1]).embedded.as_ref().unwrap().doc;
    let tbs = leaf.node(leaf.roots[0]).children[0];
    let spki = leaf.node(tbs).children[6];
    let key = leaf.node(spki).children[1];
    assert_eq!(leaf.node(key).value, Value::BitString { unused_bits: 0 });
    let point = leaf.node(key).embedded.as_ref().unwrap();
    assert_eq!(point.doc.format.0, "ec-point");
    assert_eq!(point.origin, Origin::Interpreter);
    assert_eq!(point.skip, 1);

    // Its RSA signature is a number, not an encoding either.
    let signature = leaf.node(leaf.roots[0]).children[2];
    assert!(leaf.node(signature).embedded.is_none());

    // The intermediate is signed with ECDSA: a SEQUENCE of two INTEGERs.
    // A BIT STRING payload starts after the unused-bits octet.
    let ca = &doc.node(doc.roots[3]).embedded.as_ref().unwrap().doc;
    let signature = ca.node(ca.roots[0]).children[2];
    let embedded = ca.node(signature).embedded.as_ref().unwrap();
    assert_eq!(embedded.skip, 1);
    assert_eq!(embedded.doc.buffer, &ca.content(signature)[1..]);
    let pair = embedded.doc.node(embedded.doc.roots[0]);
    assert_eq!(pair.children.len(), 2);
}

#[test]
fn layer_limit_stops_automatic_nesting() {
    // OCTET STRINGs nested twenty deep.
    let mut bytes = vec![0x05, 0x00];
    for _ in 0..20 {
        let mut outer = vec![0x04, bytes.len() as u8];
        outer.append(&mut bytes);
        bytes = outer;
    }
    let doc = open(&bytes);
    let mut layers = 1;
    let mut layer = &doc;
    while let Some(e) = &layer.node(layer.roots[0]).embedded {
        layers += 1;
        layer = &e.doc;
    }
    assert_eq!(layers, DecodeOpts::default().max_layers);
}

#[test]
fn malformed_pem_still_gives_a_tree() {
    // No END line: the block stops in front of the next one.
    let doc = open(b"-----BEGIN A-----\nMAA=\n-----BEGIN B-----\nMAA=\n-----END B-----\n");
    assert_eq!(doc.roots.len(), 2);
    assert_eq!(rules(&doc, doc.roots[0]), ["pem.end"]);
    assert!(doc.node(doc.roots[0]).embedded.is_some());
    assert!(rules(&doc, doc.roots[1]).is_empty());

    // Labels that differ, a body that is not Base64, an empty block.
    let doc = open(
        b"-----BEGIN A-----\nMAA=\n-----END B-----\n\
          -----BEGIN C-----\n!!!!\n-----END C-----\n\
          -----BEGIN D-----\n-----END D-----",
    );
    assert_eq!(doc.roots.len(), 3);
    assert_eq!(rules(&doc, doc.roots[0]), ["pem.label"]);
    assert_eq!(rules(&doc, doc.roots[1]), ["wrap.decode"]);
    assert!(doc.node(doc.roots[1]).embedded.is_none());
    assert_eq!(rules(&doc, doc.roots[2]), ["pem.empty"]);
    assert_eq!(type_name(&doc, doc.roots[2]), "PEM D");
    assert_eq!(doc.node(doc.roots[2]).span.end(), doc.buffer.len());

    // Content that is Base64 but not BER shows the decoder's diagnostics.
    let doc = open(b"-----BEGIN X-----\n/////w==\n-----END X-----\n");
    let inner = &doc.node(doc.roots[0]).embedded.as_ref().unwrap().doc;
    assert_eq!(inner.buffer, [0xff; 4]);
    assert!(inner.count(Severity::Error) > 0);
    // Errors inside show on the block.
    assert_eq!(doc.subtree_severity(doc.roots[0]), Some(Severity::Error));
}

#[test]
fn encapsulated_headers_and_crlf() {
    let text = b"-----BEGIN RSA PRIVATE KEY-----\r\n\
                 Proc-Type: 4,ENCRYPTED\r\n\
                 DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\r\n\
                 \r\n\
                 MAMCAQU=\r\n\
                 -----END RSA PRIVATE KEY-----\r\n";
    let doc = open(text);
    assert_eq!(doc.roots.len(), 1);
    let block = doc.roots[0];
    assert_eq!(type_name(&doc, block), "PEM RSA PRIVATE KEY");
    assert_eq!(rules(&doc, block), ["pem.headers"]);
    assert_eq!(doc.node(block).diagnostics[0].severity, Severity::Info);
    assert_eq!(doc.content(block), b"MAMCAQU=\r\n");
    let embedded = doc.node(block).embedded.as_ref().unwrap();
    assert_eq!(embedded.doc.buffer, [0x30, 0x03, 0x02, 0x01, 0x05]);
    assert_eq!(Registry::builtin().encode_with(&doc, true), text);
}
