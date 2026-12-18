//! Edit operations: what they write, what they leave alone, and undo.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::Header;
use enctree::core::{Document, LengthForm, NodePath, Severity, Source, Value};
use enctree::edit::{self, EditOp, Editor, History, TreePath, Undo};
use enctree::format::DecodeOpts;
use enctree::format::ber;
use enctree::registry::Registry;
use proptest::prelude::*;

const CERT: &[u8] = include_bytes!("data/cert.der");
const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");
const BER_CMS: &[u8] = include_bytes!("data/signed-ber.p7m");
const HEXDUMP: &[u8] = include_bytes!("data/leaf.hexdump");
const CERT_HEX: &[u8] = include_bytes!("data/cert.hex");
const LEAF_B64URL: &[u8] = include_bytes!("data/leaf.b64url");
/// The curve of the point inside is named two documents up.
const EC_PKCS8: &[u8] = include_bytes!("data/ec-p256-pkcs8.pem");
/// A key and a signature with parts.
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

    fn editor(&self) -> Editor<'_> {
        Editor {
            registry: &self.registry,
            opts: &self.opts,
        }
    }

    fn apply(&self, doc: &mut Document, op: EditOp) -> Undo {
        self.editor().apply(doc, &op).expect("edit applies").inverse
    }

    fn revert(&self, doc: &mut Document, undo: Undo) {
        self.editor().revert(doc, &undo).expect("undo applies");
    }

    fn type_name(&self, doc: &Document, path: &NodePath) -> String {
        let (layer, _) = doc.resolve(path).unwrap();
        self.registry.type_name(layer, path.id)
    }

    /// Positions of every node, in tree order.
    fn paths(&self, doc: &Document) -> Vec<TreePath> {
        let mut out = Vec::new();
        doc.walk(|path, _, _| out.push(edit::path_of(doc, path).unwrap()));
        out
    }

    /// The first node of a type, in tree order.
    fn find(&self, doc: &Document, type_name: &str) -> TreePath {
        self.find_all(doc, type_name)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("no {type_name}"))
    }

    fn find_all(&self, doc: &Document, type_name: &str) -> Vec<TreePath> {
        self.paths(doc)
            .into_iter()
            .filter(|p| self.type_name(doc, &edit::node_at(doc, p).unwrap()) == type_name)
            .collect()
    }

    /// Checks that the document is what decoding its bytes gives: the
    /// same nodes at the same places with the same values.
    fn assert_consistent(&self, doc: &Document) {
        let fresh = self.open(&doc.buffer);
        let describe = |d: &Document| {
            let mut out = Vec::new();
            d.walk(|path, layer, node| {
                out.push((
                    path.depth(),
                    self.registry.type_name(layer, path.id),
                    // Not the whole span: after an edit, text nodes also
                    // cover the blank lines around them.
                    node.span.content(),
                    node.value.clone(),
                    node.children.len(),
                ));
            });
            out
        };
        let (ours, theirs) = (describe(doc), describe(&fresh));
        for (i, (a, b)) in ours.iter().zip(&theirs).enumerate() {
            assert_eq!(a, b, "node {i}");
        }
        assert_eq!(ours.len(), theirs.len());
        // Every layer's spans tile its parent's content.
        doc.walk(|_, layer, node| {
            let mut at = node.span.content().start;
            for &child in &node.children {
                assert_eq!(layer.node(child).span.offset, at);
                at = layer.node(child).span.end();
            }
            if !node.children.is_empty() {
                assert_eq!(at, node.span.content().end);
            }
        });
    }
}

fn content(doc: &Document, path: &[usize]) -> Vec<u8> {
    let node = edit::node_at(doc, path).unwrap();
    let (layer, _) = doc.resolve(&node).unwrap();
    layer.content(node.id).to_vec()
}

#[test]
fn setting_a_value_rewrites_lengths_and_nothing_else() {
    let f = Fixture::new();
    let mut doc = f.open(CERT);
    // The first INTEGER is the version; the second the serial number.
    let serial = f.find_all(&doc, "INTEGER")[1].clone();
    let id = edit::node_at(&doc, &serial).unwrap();
    let before = doc.resolve(&id).unwrap().1.span;
    assert!(before.content_len > 1);

    let inverse = f.apply(
        &mut doc,
        EditOp::SetValue {
            at: serial.clone(),
            content: vec![0x2a],
        },
    );
    assert!(doc.dirty);
    f.assert_consistent(&doc);
    // The node kept its id, and holds the new value.
    let (_, node) = doc.resolve(&id).unwrap();
    assert_eq!(node.value, Value::Int(42.into()));
    assert!(node.modified);
    let shrunk = before.content_len - 1;
    assert_eq!(doc.buffer.len(), CERT.len() - shrunk);
    // Everything after the node is as it was.
    assert_eq!(doc.buffer[node.span.end()..], CERT[before.end()..]);
    assert_eq!(doc.count(Severity::Error), 0);

    // Undo gives the file back, byte for byte, and it is clean again.
    f.revert(&mut doc, inverse);
    assert_eq!(doc.buffer, CERT);
    assert!(!doc.dirty);
    assert!(!doc.resolve(&id).unwrap().1.modified);
}

#[test]
fn ancestors_keep_their_length_forms() {
    let f = Fixture::new();
    // SEQUENCE in long form with a padded length, holding an
    // indefinite-length [0] with an INTEGER and a string.
    let bytes = [
        0x30, 0x83, 0x00, 0x00, 0x0b, 0xa0, 0x80, 0x02, 0x01, 0x05, 0x0c, 0x02, b'h', b'i', 0x00,
        0x00,
    ];
    let mut doc = f.open(&bytes);
    assert_eq!(doc.count(Severity::Error), 0);
    let integer = f.find(&doc, "INTEGER");
    f.apply(
        &mut doc,
        EditOp::SetValue {
            at: integer,
            content: vec![0x01, 0x00, 0x00],
        },
    );
    assert_eq!(
        doc.buffer,
        [
            0x30, 0x83, 0x00, 0x00, 0x0d, 0xa0, 0x80, 0x02, 0x03, 0x01, 0x00, 0x00, 0x0c, 0x02,
            b'h', b'i', 0x00, 0x00,
        ]
    );
    f.assert_consistent(&doc);

    // A short-form length that no longer fits takes the shortest form
    // that does.
    let mut doc = f.open(&[0x30, 0x03, 0x04, 0x01, 0xaa]);
    f.apply(
        &mut doc,
        EditOp::SetValue {
            at: vec![0, 0],
            content: vec![0x55; 200],
        },
    );
    assert_eq!(doc.buffer[..6], [0x30, 0x81, 0xcb, 0x04, 0x81, 0xc8]);
    let Header::Ber(h) = doc.node(doc.roots[0]).header else {
        panic!()
    };
    assert_eq!(h.length_form, LengthForm::Long(1));
    f.assert_consistent(&doc);
}

#[test]
fn indefinite_lengths_in_real_cms_survive_an_edit() {
    let f = Fixture::new();
    let mut doc = f.open(BER_CMS);
    let indefinite = |doc: &Document| {
        let mut n = 0;
        doc.walk(|_, _, node| {
            if let Header::Ber(h) = node.header {
                n += usize::from(h.length_form == LengthForm::Indefinite);
            }
        });
        n
    };
    let before = indefinite(&doc);
    assert!(before > 0);
    let oid = f.find(&doc, "OBJECT IDENTIFIER");
    let inverse = f.apply(
        &mut doc,
        EditOp::SetValue {
            at: oid,
            content: vec![0x2a, 0x03],
        },
    );
    assert_eq!(indefinite(&doc), before);
    assert_eq!(doc.count(Severity::Error), 0);
    f.assert_consistent(&doc);
    f.revert(&mut doc, inverse);
    assert_eq!(doc.buffer, BER_CMS);
}

#[test]
fn an_edit_inside_pem_rewraps_only_that_block() {
    let f = Fixture::new();
    let mut doc = f.open(BUNDLE);
    let count = |text: &[u8], line: &str| String::from_utf8_lossy(text).matches(line).count();
    let blocks = count(BUNDLE, "-----BEGIN CERTIFICATE-----");
    assert!(blocks >= 2);
    // The serial number of the second certificate.
    let serials = f.find_all(&doc, "INTEGER");
    let target = serials.iter().find(|p| p[0] == 1).unwrap().clone();
    let first_block = doc.node(doc.roots[0]).span;
    let inverse = f.apply(
        &mut doc,
        EditOp::SetValue {
            at: target.clone(),
            content: vec![0x01],
        },
    );
    assert!(doc.dirty);
    // The first block is untouched.
    assert_eq!(doc.buffer[first_block.range()], BUNDLE[first_block.range()]);
    assert_eq!(count(&doc.buffer, "-----BEGIN CERTIFICATE-----"), blocks);
    assert_eq!(count(&doc.buffer, "-----END CERTIFICATE-----"), blocks);
    // The Base64 of the edited block keeps its line width.
    let block = doc.node(doc.roots[1]).span;
    let body = String::from_utf8(doc.buffer[block.content()].to_vec()).unwrap();
    let lines: Vec<&str> = body.lines().collect();
    assert!(lines[..lines.len() - 1].iter().all(|l| l.len() == 64));
    // Reading the result gives the edited certificate.
    let again = f.open(&doc.buffer);
    assert_eq!(again.count(Severity::Error), 0);
    assert_eq!(content(&again, &target), [0x01]);
    f.assert_consistent(&doc);

    f.revert(&mut doc, inverse);
    assert_eq!(doc.buffer, BUNDLE);
    assert!(!doc.dirty);
}

#[test]
fn hex_text_keeps_its_layout() {
    let f = Fixture::new();
    for (name, source) in [("hexdump -C", HEXDUMP), ("plain hex", CERT_HEX)] {
        let mut doc = f.open(source);
        let serial = f.find(&doc, "INTEGER");
        let inverse = f.apply(
            &mut doc,
            EditOp::SetValue {
                at: serial.clone(),
                content: vec![0x07],
            },
        );
        let text = String::from_utf8(doc.buffer.clone()).unwrap();
        let old = String::from_utf8(source.to_vec()).unwrap();
        // Same shape of line: the first line differs only where the
        // bytes do.
        assert_eq!(
            text.lines().next().unwrap().len(),
            old.lines().next().unwrap().len(),
            "{name}"
        );
        if name == "hexdump -C" {
            assert!(text.starts_with("00000000  30 82 "), "{text}");
            assert!(text.lines().next().unwrap().ends_with('|'));
        }
        let again = f.open(&doc.buffer);
        assert_eq!(again.count(Severity::Error), 0, "{name}");
        assert_eq!(content(&again, &serial), [0x07], "{name}");
        f.revert(&mut doc, inverse);
        assert_eq!(doc.buffer, source, "{name}");
    }
    // Base64url on one line without padding stays that way.
    let mut doc = f.open(LEAF_B64URL);
    let serial = f.find(&doc, "INTEGER");
    f.apply(
        &mut doc,
        EditOp::SetValue {
            at: serial,
            content: vec![0x07],
        },
    );
    assert!(!doc.buffer.contains(&b'='));
    assert_eq!(
        doc.buffer.iter().filter(|&&b| b == b'\n').count(),
        LEAF_B64URL.iter().filter(|&&b| b == b'\n').count()
    );
}

#[test]
fn an_edit_in_a_nested_encoding_reaches_the_file() {
    let f = Fixture::new();
    let mut doc = f.open(CERT);
    // A node of a document found inside an OCTET STRING or BIT STRING.
    let mut nested = None;
    doc.walk(|path, layer, node| {
        // Not a part of a key: those have fixed sizes, and a key of
        // another size is read differently.
        let ber = layer.format == ber::ID;
        if nested.is_none() && path.depth() > 0 && node.children.is_empty() && ber {
            nested = Some(path.clone());
        }
    });
    let nested = nested.expect("the certificate has nested encodings");
    let at = edit::path_of(&doc, &nested).unwrap();
    let host = edit::node_at(&doc, &at[..at.len() - nested_levels(&doc, &nested)]).unwrap();
    assert_eq!(host.depth(), 0);
    let host_len = doc.resolve(&host).unwrap().1.span.content_len;
    let old = content(&doc, &at);

    let mut longer = old.clone();
    longer.extend_from_slice(&[0x01; 5]);
    let inverse = f.apply(
        &mut doc,
        EditOp::SetValue {
            at: at.clone(),
            content: longer.clone(),
        },
    );
    assert_eq!(doc.resolve(&host).unwrap().1.span.content_len, host_len + 5);
    assert_eq!(doc.buffer.len(), CERT.len() + 5);
    assert_eq!(content(&f.open(&doc.buffer), &at), longer);
    assert_eq!(doc.count(Severity::Error), 0);
    f.assert_consistent(&doc);
    f.revert(&mut doc, inverse);
    assert_eq!(doc.buffer, CERT);
}

/// Steps of a position that lie inside the innermost nested document.
fn nested_levels(doc: &Document, path: &NodePath) -> usize {
    let (layer, _) = doc.resolve(path).unwrap();
    1 + layer.ancestors(path.id).count()
}

#[test]
fn insert_delete_and_move() {
    let f = Fixture::new();
    let mut doc = f.open(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
    let mut history = History::default();
    let mut run = |doc: &mut Document, op: EditOp| {
        let applied = f.editor().apply(doc, &op).unwrap();
        history.record(applied.inverse);
        applied.select
    };

    // Two elements at once, between the integers.
    let select = run(
        &mut doc,
        EditOp::Insert {
            parent: vec![0],
            index: 1,
            bytes: vec![0x05, 0x00, 0x01, 0x01, 0xff],
        },
    );
    assert_eq!(select, Some(vec![0, 1]));
    assert_eq!(
        doc.buffer,
        [
            0x30, 0x0b, 0x02, 0x01, 0x01, 0x05, 0x00, 0x01, 0x01, 0xff, 0x02, 0x01, 0x02
        ]
    );
    // The last integer to the front.
    run(
        &mut doc,
        EditOp::Move {
            from: vec![0, 3],
            parent: vec![0],
            index: 0,
        },
    );
    assert_eq!(
        doc.buffer,
        [
            0x30, 0x0b, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x05, 0x00, 0x01, 0x01, 0xff
        ]
    );
    // Deleting the last child selects the one before it.
    let select = run(
        &mut doc,
        EditOp::Delete {
            parent: vec![0],
            index: 3,
            count: 1,
        },
    );
    assert_eq!(select, Some(vec![0, 2]));
    // A second root, then the first root goes into it.
    run(
        &mut doc,
        EditOp::Insert {
            parent: vec![],
            index: 1,
            bytes: vec![0x31, 0x00],
        },
    );
    run(
        &mut doc,
        EditOp::Move {
            from: vec![0],
            parent: vec![0],
            index: 0,
        },
    );
    let last = doc.buffer.clone();
    assert_eq!(
        last,
        [
            0x31, 0x0a, 0x30, 0x08, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x05, 0x00
        ]
    );
    f.assert_consistent(&doc);

    // All the way back, and forward again.
    let editor = f.editor();
    let mut steps = 0;
    while history.undo(&editor, &mut doc).unwrap().is_some() {
        steps += 1;
        f.assert_consistent(&doc);
    }
    assert_eq!(steps, 5);
    assert_eq!(doc.buffer, [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
    assert!(!doc.dirty);
    while history.redo(&editor, &mut doc).unwrap().is_some() {}
    assert_eq!(doc.buffer, last);
    assert!(history.can_undo() && !history.can_redo());
}

#[test]
fn retagging_keeps_the_content() {
    let f = Fixture::new();
    let mut doc = f.open(&[0x30, 0x03, 0x02, 0x01, 0x05]);
    let Header::Ber(mut h) = doc.node(doc.roots[0]).header else {
        panic!()
    };
    h.number = 17;
    let inverse = f.apply(
        &mut doc,
        EditOp::SetHeader {
            at: vec![0],
            header: Header::Ber(h),
        },
    );
    assert_eq!(doc.buffer, [0x31, 0x03, 0x02, 0x01, 0x05]);
    assert_eq!(
        f.type_name(&doc, &edit::node_at(&doc, &[0]).unwrap()),
        "SET"
    );
    // Primitive: the children become opaque content.
    h.constructed = false;
    h.number = 4;
    f.apply(
        &mut doc,
        EditOp::SetHeader {
            at: vec![0],
            header: Header::Ber(h),
        },
    );
    assert_eq!(doc.buffer, [0x04, 0x03, 0x02, 0x01, 0x05]);
    f.assert_consistent(&doc);
    let _ = inverse;
}

#[test]
fn refused_edits_change_nothing() {
    let f = Fixture::new();
    let mut doc = f.open(CERT);
    let editor = f.editor();
    let integer = f.find(&doc, "INTEGER");
    let bad = [
        // A primitive cannot hold elements.
        EditOp::Insert {
            parent: integer.clone(),
            index: 0,
            bytes: vec![0x05, 0x00],
        },
        EditOp::Insert {
            parent: vec![0],
            index: 99,
            bytes: vec![0x05, 0x00],
        },
        EditOp::Delete {
            parent: vec![0],
            index: 2,
            count: 5,
        },
        EditOp::SetValue {
            at: vec![0],
            content: vec![1],
        },
        EditOp::SetValue {
            at: vec![7, 7, 7],
            content: vec![1],
        },
        EditOp::Move {
            from: vec![0, 0],
            parent: vec![0],
            index: 99,
        },
        EditOp::Move {
            from: vec![0, 0],
            parent: integer.clone(),
            index: 0,
        },
    ];
    for op in bad {
        assert!(editor.apply(&mut doc, &op).is_err(), "{op:?}");
        assert_eq!(doc.buffer, CERT);
        assert!(!doc.dirty);
        f.assert_consistent(&doc);
    }
    // Hex text itself has no structure to edit.
    let mut doc = f.open(CERT_HEX);
    let error = editor
        .apply(
            &mut doc,
            &EditOp::Delete {
                parent: vec![],
                index: 0,
                count: 1,
            },
        )
        .unwrap_err();
    assert!(error.contains("edit the document inside it"), "{error}");
    assert_eq!(doc.buffer, CERT_HEX);
}

#[test]
fn pem_blocks_can_be_removed_reordered_and_added() {
    let f = Fixture::new();
    let mut doc = f.open(BUNDLE);
    let blocks = doc.roots.len();
    let second = edit::encoding(&doc, &edit::node_at(&doc, &[1]).unwrap())
        .unwrap()
        .to_vec();
    let delete = f.apply(
        &mut doc,
        EditOp::Delete {
            parent: vec![],
            index: 0,
            count: 1,
        },
    );
    let again = f.open(&doc.buffer);
    assert_eq!(again.roots.len(), blocks - 1);
    assert_eq!(again.count(Severity::Error), 0);
    assert!(doc.buffer.starts_with(&second));
    f.revert(&mut doc, delete);
    assert_eq!(doc.buffer, BUNDLE);

    let moved = f.apply(
        &mut doc,
        EditOp::Move {
            from: vec![0],
            parent: vec![],
            index: 1,
        },
    );
    assert!(doc.buffer.starts_with(&second));
    assert_eq!(doc.buffer.len(), BUNDLE.len());
    assert_eq!(f.open(&doc.buffer).count(Severity::Error), 0);
    f.revert(&mut doc, moved);
    assert_eq!(doc.buffer, BUNDLE);

    // A block built from bytes becomes a node with its document.
    let block = enctree::format::pem::encode_block("CERTIFICATE", CERT);
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![],
            index: blocks,
            bytes: block,
        },
    );
    assert_eq!(doc.roots.len(), blocks + 1);
    let last = edit::node_at(&doc, &[blocks]).unwrap();
    let nested = &doc.resolve(&last).unwrap().1.embedded.as_ref().unwrap().doc;
    assert_eq!(nested.buffer, CERT);
    assert_eq!(nested.format, ber::ID);
}

#[test]
fn a_structure_is_built_from_nothing() {
    let f = Fixture::new();
    let mut doc = f.registry.new_document(ber::ID);
    assert!(!doc.dirty);
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![],
            index: 0,
            bytes: vec![0x30, 0x00],
        },
    );
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![0],
            index: 0,
            bytes: vec![0x02, 0x01, 0x00],
        },
    );
    assert_eq!(doc.buffer, [0x30, 0x03, 0x02, 0x01, 0x00]);
    assert!(doc.dirty);
    f.assert_consistent(&doc);
    f.apply(
        &mut doc,
        EditOp::Delete {
            parent: vec![],
            index: 0,
            count: 1,
        },
    );
    assert!(doc.buffer.is_empty() && doc.roots.is_empty());
    assert!(!doc.dirty);
}

/// One random operation on whatever the document holds.
fn random_op(f: &Fixture, doc: &Document, pick: usize, kind: u8, bytes: &[u8]) -> Option<EditOp> {
    let paths = f.paths(doc);
    if paths.is_empty() {
        return Some(EditOp::Insert {
            parent: vec![],
            index: 0,
            bytes: vec![0x30, 0x00],
        });
    }
    let at = paths[pick % paths.len()].clone();
    let (index, parent) = at.split_last().unwrap();
    let node = edit::node_at(doc, &at).unwrap();
    let (_, found) = doc.resolve(&node).unwrap();
    let leaf = found.children.is_empty() && found.embedded.is_none();
    let fragment = match kind % 3 {
        0 => vec![0x02, 0x01, 0x07],
        1 => vec![0x30, 0x03, 0x0c, 0x01, b'x'],
        _ => vec![0x05, 0x00, 0x04, 0x02, 0x05, 0x00],
    };
    Some(match kind % 5 {
        0 if leaf => EditOp::SetValue {
            at,
            content: bytes.to_vec(),
        },
        0 | 1 => EditOp::Insert {
            parent: parent.to_vec(),
            index: *index,
            bytes: fragment,
        },
        2 => EditOp::Delete {
            parent: parent.to_vec(),
            index: *index,
            count: 1,
        },
        3 => EditOp::Move {
            from: at.clone(),
            parent: parent.to_vec(),
            index: pick % (edit::child_count(doc, parent)),
        },
        _ => EditOp::ReplaceSubtree {
            parent: parent.to_vec(),
            index: *index,
            count: 1,
            bytes: fragment,
        },
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Decode, edit, encode, decode gives the edited tree; undoing
    /// everything gives the original bytes; redoing gives the edits back.
    #[test]
    fn edits_stay_consistent_and_undo_is_exact(
        source in 0usize..5,
        ops in prop::collection::vec(
            (any::<usize>(), any::<u8>(), prop::collection::vec(any::<u8>(), 0..140)),
            1..12,
        ),
    ) {
        let f = Fixture::new();
        let original = [CERT, BUNDLE, BER_CMS, EC_PKCS8, MLDSA_CERT][source];
        // Text, whose nodes are compared after reading it again.
        let pem = matches!(source, 1 | 3 | 4);
        let mut doc = f.open(original);
        let editor = f.editor();
        let mut history = History::default();
        for (pick, kind, bytes) in ops {
            let Some(op) = random_op(&f, &doc, pick, kind, &bytes) else { continue };
            // Edits in a PEM layer change text; the nodes there are
            // compared after reading the text again.
            if let Ok(applied) = editor.apply(&mut doc, &op) {
                history.record(applied.inverse);
                if let Some(select) = &applied.select {
                    prop_assert!(edit::node_at(&doc, select).is_some());
                }
                let fresh = f.open(&doc.buffer);
                prop_assert_eq!(f.registry.encode(&fresh), doc.buffer.clone());
                // The tree and the buffer agree: encoding the tree gives the buffer.
                prop_assert_eq!(f.registry.encode(&doc), doc.buffer.clone());
                if !pem {
                    let top = |d: &Document| -> Vec<_> {
                        d.tree_order()
                            .into_iter()
                            .map(|id| (d.node(id).span, d.node(id).value.clone(), d.node(id).header))
                            .collect()
                    };
                    let (ours, theirs) = (top(&doc), top(&fresh));
                    for (i, (a, b)) in ours.iter().zip(&theirs).enumerate() {
                        prop_assert_eq!(a, b, "node {} after {:?}", i, &op);
                    }
                    prop_assert_eq!(ours.len(), theirs.len());
                }
            }
        }
        let edited = doc.buffer.clone();
        while history.undo(&editor, &mut doc).unwrap().is_some() {}
        prop_assert_eq!(&doc.buffer, original);
        prop_assert!(!doc.dirty);
        while history.redo(&editor, &mut doc).unwrap().is_some() {}
        prop_assert_eq!(doc.buffer, edited);
    }
}

/// Applies the operations, then undoes them all: the bytes are back.
fn undo_all(f: &Fixture, original: &[u8], ops: &[EditOp]) {
    let mut doc = f.open(original);
    let editor = f.editor();
    let mut history = History::default();
    for op in ops {
        history.record(editor.apply(&mut doc, op).unwrap().inverse);
    }
    while history.undo(&editor, &mut doc).unwrap().is_some() {}
    assert_eq!(doc.buffer, original);
}

/// A document nested in an OCTET STRING that an edit emptied is gone
/// once the bytes around it are read again; undoing the edit puts it
/// back before adding to it.
#[test]
fn undo_puts_back_an_emptied_nested_document() {
    let f = Fixture::new();
    undo_all(
        &f,
        CERT,
        &[
            // In the value of the subjectAltName extension: a NULL, and
            // an OCTET STRING that holds a NULL, read as a document.
            EditOp::Insert {
                parent: vec![0, 0, 7, 0, 3, 1],
                index: 0,
                bytes: vec![0x05, 0x00, 0x04, 0x02, 0x05, 0x00],
            },
            // The NULL inside: the OCTET STRING is left empty.
            EditOp::Delete {
                parent: vec![0, 0, 7, 0, 3, 1, 1],
                index: 0,
                count: 1,
            },
            // A change that has the certificate read again.
            EditOp::Insert {
                parent: vec![0],
                index: 0,
                bytes: vec![0x02, 0x01, 0x07],
            },
        ],
    );
}

/// A damaged certificate put back by an undo is read as one once its
/// PEM block names it, and the keys in it are documents again.
#[test]
fn undo_reads_nested_keys_again_where_the_host_names_the_layer() {
    let f = Fixture::new();
    undo_all(
        &f,
        MLDSA_CERT,
        &[
            // An INTEGER in the issuer: the certificate no longer looks
            // like one, but the PEM label says it is.
            EditOp::Insert {
                parent: vec![0, 0, 0, 3],
                index: 0,
                bytes: vec![0x02, 0x01, 0x07],
            },
            // Inside the public key.
            EditOp::Insert {
                parent: vec![0, 0, 0, 6, 1],
                index: 0,
                bytes: vec![0x05, 0x00],
            },
            // The whole certificate, out and back by undo.
            EditOp::Delete {
                parent: vec![0],
                index: 0,
                count: 1,
            },
        ],
    );
}
