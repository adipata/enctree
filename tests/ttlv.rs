//! KMIP TTLV: the format, its editing, and the reading of messages.
#![cfg(feature = "ttlv")]

use enctree::core::{Confidence, Document, FormatId, Header, Severity, Source, Value};
use enctree::edit::{self, EditOp, Editor, TreePath, Undo};
use enctree::format::ttlv::{self, kind};
use enctree::format::{DecodeOpts, Edit, EditorKind};
use enctree::interpret::kmip::{self, tag};
use enctree::registry::{Candidate, Registry};
use proptest::prelude::*;

const CREATE: &[u8] = include_bytes!("data/kmip-create-request.ttlv");
const CREATED: &[u8] = include_bytes!("data/kmip-create-response.ttlv");
const KEY: &[u8] = include_bytes!("data/kmip-get-key-response.ttlv");
const BATCH: &[u8] = include_bytes!("data/kmip-get-batch-response.ttlv");
#[cfg(feature = "ber")]
const REGISTER: &[u8] = include_bytes!("data/kmip-register-public-key.ttlv");
const QUERY_HEX: &[u8] = include_bytes!("data/kmip-query-request.hex");

fn hex(text: &str) -> Vec<u8> {
    enctree::format::parse_hex(text).unwrap()
}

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

    /// Without the KMIP interpreter: the format alone.
    fn generic() -> Self {
        Fixture {
            registry: Registry::generic(),
            opts: DecodeOpts::default(),
        }
    }

    fn open(&self, bytes: &[u8]) -> Document {
        self.registry
            .open(Source::from_bytes(bytes.to_vec()), &self.opts)
    }

    fn ttlv(&self, bytes: &[u8]) -> Document {
        let candidate = Candidate {
            wrapper: None,
            format: ttlv::ID,
            confidence: Confidence::None,
        };
        self.registry
            .open_as(Source::from_bytes(bytes.to_vec()), &candidate, &self.opts)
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

    /// Types `text` into an editor of a kind on the node at `at`.
    fn edit(&self, doc: &mut Document, at: &TreePath, editor: EditorKind, text: &str) -> Undo {
        let node = edit::node_at(doc, at).unwrap();
        let (layer, _) = doc.resolve(&node).unwrap();
        let format = self.registry.format(layer.format).unwrap();
        let (index, parent) = at.split_last().unwrap();
        let op = match format.parse_edit(layer, node.id, editor, text).unwrap() {
            Edit::Content(content) => EditOp::SetValue {
                at: at.clone(),
                content,
            },
            Edit::Header(header) => EditOp::SetHeader {
                at: at.clone(),
                header,
            },
            Edit::Node(bytes) => EditOp::ReplaceSubtree {
                parent: parent.to_vec(),
                index: *index,
                count: 1,
                bytes,
            },
        };
        self.apply(doc, op)
    }

    /// One line for each node: its name, type, value and meaning.
    fn tree(&self, doc: &Document) -> Vec<String> {
        let mut out = Vec::new();
        doc.walk(|path, layer, node| {
            let mut line = "  ".repeat(edit::path_of(doc, path).unwrap().len() - 1);
            if let Some(label) = &node.label {
                line.push_str(&format!("{}: ", label.name));
            }
            line.push_str(&self.registry.type_name(layer, path.id));
            let format = self.registry.format(layer.format).unwrap();
            let summary = format
                .summary(layer, path.id)
                .unwrap_or_else(|| layer.value_summary(path.id));
            if !summary.is_empty() {
                line.push_str(&format!(" {summary}"));
            }
            if let Some(meaning) = node.label.as_ref().and_then(|l| l.meaning.as_ref()) {
                line.push_str(&format!(" ({meaning})"));
            }
            out.push(line);
        });
        out
    }

    /// The position of the first node whose tree line contains `text`.
    fn find(&self, doc: &Document, text: &str) -> TreePath {
        let lines = self.tree(doc);
        let index = lines
            .iter()
            .position(|line| line.contains(text))
            .unwrap_or_else(|| panic!("no {text} in {lines:#?}"));
        let mut paths = Vec::new();
        doc.walk(|path, _, _| paths.push(edit::path_of(doc, path).unwrap()));
        paths[index].clone()
    }

    /// Every diagnostic as `rule: message`, nested documents included.
    fn problems(&self, doc: &Document) -> Vec<String> {
        let mut out: Vec<String> = doc
            .diagnostics
            .iter()
            .map(|d| format!("{}: {}", d.rule_id, d.message))
            .collect();
        doc.walk(|_, _, node| {
            out.extend(
                node.diagnostics
                    .iter()
                    .map(|d| format!("{}: {}", d.rule_id, d.message)),
            );
        });
        out
    }
}

/// The examples of section 9.1.2 of the KMIP specification.
const SPEC_EXAMPLES: [(&str, &str); 10] = [
    ("42002002000000040000000800000000", "Integer 8"),
    (
        "420020030000000801B69B4BA5749200",
        "Long Integer 123456789000000000",
    ),
    (
        "42002004000000100000000003FD35EB6BC2DF4618080000",
        "Big Integer 0x0000000003FD35EB6BC2DF46…",
    ),
    ("4200200500000004000000FF00000000", "Enumeration 255"),
    ("42002006000000080000000000000001", "Boolean TRUE"),
    (
        "420020070000000B48656C6C6F20576F726C640000000000",
        "Text String Hello World",
    ),
    ("42002008000000030102030000000000", "Byte String 010203"),
    (
        "42002009000000080000000047DA67F8",
        "Date-Time 2008-03-14 11:56:40 UTC",
    ),
    ("4200200A00000004000D2F0000000000", "Interval 864000  (10d)"),
    (
        "42002001000000204200040500000004000000FE000000004200050200000004000000FF00000000",
        "Structure",
    ),
];

#[test]
fn the_examples_of_the_specification_decode() {
    let f = Fixture::generic();
    for (bytes, expected) in SPEC_EXAMPLES {
        let bytes = hex(bytes);
        let doc = f.ttlv(&bytes);
        assert_eq!(doc.count(Severity::Error), 0, "{expected}");
        assert_eq!(doc.count(Severity::Warning), 0, "{expected}");
        assert_eq!(doc.roots.len(), 1);
        let tree = f.tree(&doc);
        assert_eq!(tree[0], format!("Compromise Date: {expected}"));
        assert_eq!(f.registry.encode(&doc), bytes);
        assert_eq!(f.registry.encode_with(&doc, true), bytes);
        assert_eq!(f.registry.detect(&bytes)[0].format, ttlv::ID, "{expected}");
    }
    let doc = f.ttlv(&hex(SPEC_EXAMPLES[9].0));
    assert_eq!(
        f.tree(&doc)[1..],
        [
            "  Application Specific Information: Enumeration 254",
            "  Archive Date: Integer 255"
        ]
    );
    // Value, then padding: the hex pane colours them apart.
    let span = doc.node(doc.roots[0]).span;
    assert_eq!(
        (span.header_len, span.content_len, span.trailer_len),
        (8, 32, 0)
    );
    let text = f.ttlv(&hex(SPEC_EXAMPLES[5].0));
    let span = text.node(text.roots[0]).span;
    assert_eq!(
        (span.header_len, span.content_len, span.trailer_len),
        (8, 11, 5)
    );
}

#[test]
fn the_format_alone_names_tags_and_values() {
    let f = Fixture::generic();
    let doc = f.open(CREATE);
    assert_eq!(doc.format, ttlv::ID);
    assert!(doc.interp.active.is_empty());
    let tree = f.tree(&doc);
    assert_eq!(tree[0], "Request Message: Structure");
    assert!(
        tree.contains(&"    Operation: Enumeration 1 (Create)".to_string()),
        "{tree:#?}"
    );
    // What an attribute value means depends on its name: that is
    // interpretation.
    assert!(
        tree.contains(&"          Attribute Value: Enumeration 3".to_string()),
        "{tree:#?}"
    );
}

#[test]
fn a_request_reads_as_a_message() {
    let f = Fixture::new();
    let doc = f.open(CREATE);
    assert_eq!(doc.interp.active, [(doc.roots[0], kmip::REQUEST)]);
    assert_eq!(f.problems(&doc), Vec::<String>::new());
    let tree = f.tree(&doc);
    let expected = [
        "Request Message: Structure (KMIP 1.2: Create)",
        "  Request Header: Structure",
        "    Protocol Version: Structure (1.2)",
        "      Protocol Version Major: Integer 1",
        "      Protocol Version Minor: Integer 2",
        "    Batch Count: Integer 1",
        "  Batch Item: Structure (Create)",
        "    Operation: Enumeration 1 (Create)",
        "    Request Payload: Structure",
        "      Object Type: Enumeration 2 (Symmetric Key)",
        "      Template-Attribute: Structure",
        "        Attribute: Structure (Cryptographic Algorithm = AES)",
        "          Attribute Name: Text String Cryptographic Algorithm",
        "          Attribute Value: Enumeration 3 (AES)",
        "        Attribute: Structure (Cryptographic Length = 128)",
        "          Attribute Name: Text String Cryptographic Length",
        "          Attribute Value: Integer 128",
        "        Attribute: Structure (Cryptographic Usage Mask = Encrypt | Decrypt)",
        "          Attribute Name: Text String Cryptographic Usage Mask",
        "          Attribute Value: Integer 12 (Encrypt | Decrypt)",
        "        Attribute: Structure (Name = …)",
        "          Attribute Name: Text String Name",
        "          Attribute Value: Structure",
        "            Name Value: Text String Key1",
        "            Name Type: Enumeration 1 (Uninterpreted Text String)",
    ];
    assert_eq!(tree, expected, "{tree:#?}");
}

#[test]
fn responses_say_how_each_operation_ended() {
    let f = Fixture::new();
    let doc = f.open(CREATED);
    assert_eq!(doc.interp.active, [(doc.roots[0], kmip::RESPONSE)]);
    let tree = f.tree(&doc);
    assert_eq!(
        tree[0],
        "Response Message: Structure (KMIP 1.2: Create: Success)"
    );
    assert!(tree.contains(&"    Time Stamp: Date-Time 2009-11-12 10:47:30 UTC".to_string()));

    let doc = f.open(BATCH);
    assert_eq!(f.problems(&doc), Vec::<String>::new());
    let tree = f.tree(&doc);
    assert_eq!(
        tree[0],
        "Response Message: Structure (KMIP 1.4: Get: Success, Get: Operation Failed, Item Not Found)"
    );
    assert!(
        tree.contains(
            &"  Batch Item: Structure (Get: Operation Failed, Item Not Found)".to_string()
        )
    );
}

#[cfg(feature = "ber")]
#[test]
fn certificates_and_keys_in_der_open_as_what_they_are() {
    let f = Fixture::new();
    let doc = f.open(BATCH);
    let tree = f.tree(&doc);
    let value = tree
        .iter()
        .position(|l| l.contains("Certificate Value"))
        .unwrap();
    assert_eq!(tree[value + 1].trim(), "Certificate: SEQUENCE");
    assert!(tree.iter().any(|l| l.contains("commonName")), "{tree:#?}");
    let at = f.find(&doc, "Certificate Value");
    let host = edit::node_at(&doc, &at).unwrap();
    let embedded = doc.resolve(&host).unwrap().1.embedded.as_ref().unwrap();
    assert_eq!(embedded.origin, enctree::core::Origin::Interpreter);
    assert_eq!(embedded.doc.interp.active[0].1, "Certificate");

    // Key Format Type X.509: the material is a SubjectPublicKeyInfo.
    let doc = f.open(REGISTER);
    assert_eq!(f.problems(&doc), Vec::<String>::new());
    let tree = f.tree(&doc);
    assert!(
        tree.iter()
            .any(|l| l.contains("Key Block: Structure (X.509)"))
    );
    let at = f.find(&doc, "Key Material");
    let host = edit::node_at(&doc, &at).unwrap();
    let embedded = doc.resolve(&host).unwrap().1.embedded.as_ref().unwrap();
    assert_eq!(embedded.doc.interp.active[0].1, "SubjectPublicKeyInfo");

    // A raw key is not taken for anything else.
    let doc = f.open(KEY);
    let tree = f.tree(&doc);
    assert!(
        tree.iter()
            .any(|l| l.contains("Key Block: Structure (Raw, AES 128)"))
    );
    assert_eq!(
        tree.last().unwrap().trim(),
        "Cryptographic Length: Integer 128"
    );
}

#[test]
fn hex_text_of_a_message_opens_as_the_message() {
    let f = Fixture::new();
    let doc = f.open(QUERY_HEX);
    assert_eq!(doc.format.0, "raw");
    let inner = &doc.node(doc.roots[0]).embedded.as_ref().unwrap().doc;
    assert_eq!(inner.format, ttlv::ID);
    assert_eq!(inner.interp.active[0].1, kmip::REQUEST);
    assert_eq!(
        f.tree(&doc)[1],
        "  Request Message: Structure (KMIP 1.0: Query)"
    );
    assert_eq!(f.registry.encode_with(&doc, true), QUERY_HEX);
}

// Without BER in the build, TTLV is the format tried when nothing fits.
#[cfg(feature = "ber")]
#[test]
fn other_encodings_are_not_taken_for_ttlv() {
    let f = Fixture::new();
    for bytes in [
        &include_bytes!("data/cert.der")[..],
        include_bytes!("data/sign1.cose"),
        include_bytes!("data/jwks.json"),
        include_bytes!("data/bundle.pem"),
        b"Text that starts with a T",
        b"B\x00\x00\x01\x00\x00\x00\xff",
    ] {
        assert_ne!(f.open(bytes).format, ttlv::ID);
    }
    // And a message is not taken for BER or CBOR.
    for bytes in [CREATE, CREATED, KEY, BATCH, REGISTER] {
        let ranked = f.registry.detect(bytes);
        assert_eq!(ranked[0].format, ttlv::ID);
        assert_eq!(ranked[0].confidence, Confidence::High);
        assert!(ranked[1..].iter().all(|c| c.confidence < Confidence::High));
    }
}

#[test]
fn malformed_input_opens_with_diagnostics() {
    let f = Fixture::generic();
    let cases: [(&str, &str, &str); 9] = [
        ("420020", "ttlv.truncated", "3 bytes where the 8"),
        (
            "4200200200000004000000",
            "ttlv.truncated",
            "says 4 bytes, but only 3",
        ),
        (
            "420020020000000400000008",
            "ttlv.truncated",
            "4 padding bytes are expected",
        ),
        (
            "42002002000000080000000000000008",
            "ttlv.length",
            "Integer has a length of 4, not 8",
        ),
        (
            "4200200C0000000000",
            "ttlv.type",
            "0x0C is not an item type",
        ),
        (
            "4200200700000002C3280000000000 00",
            "ttlv.utf8",
            "not valid UTF-8",
        ),
        (
            "42002002000000040000000800000001",
            "ttlv.padding",
            "padding bytes are not zero",
        ),
        ("42002006000000080000000000000002", "ttlv.boolean", "0 or 1"),
        (
            "99002002000000040000000800000000",
            "ttlv.tag",
            "tags start with 42",
        ),
    ];
    for (bytes, rule, message) in cases {
        let bytes = hex(bytes);
        let doc = f.ttlv(&bytes);
        let problems = f.problems(&doc);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with(rule) && p.contains(message)),
            "{rule}: {problems:#?}"
        );
        assert_eq!(f.registry.encode(&doc), bytes, "{rule}");
        assert_eq!(f.registry.encode_with(&doc, true), bytes, "{rule}");
    }
    // A structure that says more than is there keeps what there is.
    let mut cut = CREATE.to_vec();
    cut.truncate(100);
    let doc = f.ttlv(&cut);
    assert!(doc.count(Severity::Error) > 0);
    assert_eq!(f.tree(&doc)[0], "Request Message: Structure");
    assert_eq!(f.registry.encode(&doc), cut);
    // A Big Integer of a length that is not a multiple of eight.
    let doc = f.ttlv(&hex("4200200400000004000000FF00000000"));
    assert!(f.problems(&doc)[0].starts_with("ttlv.big-integer"));
    assert_eq!(doc.node(doc.roots[0]).value, Value::Int(255.into()));
}

#[test]
fn nesting_and_size_are_bounded() {
    let f = Fixture::generic();
    let mut deep = ttlv::integer(ttlv::UNUSED, 1);
    for _ in 0..200 {
        deep = ttlv::structure(ttlv::UNUSED, &[deep]);
    }
    let doc = f.ttlv(&deep);
    assert!(
        f.problems(&doc)
            .iter()
            .any(|p| p.starts_with("limit.depth"))
    );
    assert_eq!(f.registry.encode(&doc), deep);
    let opts = DecodeOpts {
        max_nodes: 10,
        ..DecodeOpts::default()
    };
    let doc = ttlv::decode(CREATE, &opts);
    assert!(doc.nodes.len() <= 11);
    assert!(doc.diagnostics.iter().any(|d| d.rule_id == "limit.nodes"));
}

#[test]
fn values_are_edited_by_type_and_padding_follows() {
    let f = Fixture::new();
    let mut doc = f.open(CREATE);

    // An enumeration by name.
    let at = f.find(&doc, "Operation: ");
    let undo = f.edit(&mut doc, &at, EditorKind::Number, "get");
    assert_eq!(
        f.tree(&doc)[0],
        "Request Message: Structure (KMIP 1.2: Get)"
    );
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, CREATE);
    assert!(!doc.dirty);

    // A text that grows: padding and every length above follow.
    let at = f.find(&doc, "Name Value");
    let undo = f.edit(&mut doc, &at, EditorKind::Text, "A longer name");
    assert_eq!(doc.buffer.len(), CREATE.len() + 8);
    assert_eq!(doc.count(Severity::Error), 0);
    assert_eq!(f.registry.encode_with(&doc, true), doc.buffer);
    let reopened = f.open(&doc.buffer);
    assert_eq!(f.tree(&reopened), f.tree(&doc));
    assert!(
        f.tree(&doc)
            .iter()
            .any(|l| l.ends_with("Name Value: Text String A longer name"))
    );
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, CREATE);

    // Hex of any length is taken as it is: the type decides whether it
    // is right.
    let at = f.find(&doc, "Batch Count");
    let undo = f.apply(
        &mut doc,
        EditOp::SetValue {
            at: at.clone(),
            content: vec![0, 0, 1],
        },
    );
    assert!(
        f.problems(&doc)
            .iter()
            .any(|p| p.starts_with("ttlv.length"))
    );
    assert_eq!(doc.buffer.len(), CREATE.len());
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, CREATE);

    // A mask by the names of its bits, a time as a date.
    let at = f.find(&doc, "Attribute Value: Integer 12 (");
    f.edit(&mut doc, &at, EditorKind::Number, "Sign | Verify");
    assert!(
        f.tree(&doc)
            .iter()
            .any(|l| l.ends_with("(Cryptographic Usage Mask = Sign | Verify)"))
    );
    let mut doc = f.open(CREATED);
    let at = f.find(&doc, "Time Stamp");
    f.edit(&mut doc, &at, EditorKind::Time, "2026-12-05 17:00:00");
    assert!(
        f.tree(&doc)
            .iter()
            .any(|l| l.ends_with("Date-Time 2026-12-05 17:00:00 UTC"))
    );
    assert_eq!(doc.buffer.len(), CREATED.len());
}

#[test]
fn editors_start_with_what_they_would_read_back() {
    let f = Fixture::new();
    let doc = f.open(KEY);
    let start = |text: &str, editor| {
        let at = f.find(&doc, text);
        let node = edit::node_at(&doc, &at).unwrap();
        let format = f.registry.format(ttlv::ID).unwrap();
        let text = format.edit_text(&doc, node.id, editor);
        // Typing nothing changes nothing.
        let Ok(Edit::Content(content)) = format.parse_edit(&doc, node.id, editor, &text) else {
            panic!("{text} is not read back");
        };
        assert_eq!(content, doc.content(node.id), "{text}");
        text
    };
    assert_eq!(start("Operation", EditorKind::Number), "Get");
    assert_eq!(start("Cryptographic Length", EditorKind::Number), "128");
    assert_eq!(start("Time Stamp", EditorKind::Time), "2009-11-12 10:47:31");
    assert_eq!(start("Unique Identifier", EditorKind::Text).len(), 36);
    let at = f.find(&doc, "Key Format Type");
    let node = edit::node_at(&doc, &at).unwrap();
    let format = f.registry.format(ttlv::ID).unwrap();
    assert_eq!(
        format.edit_text(&doc, node.id, EditorKind::Tag),
        "Key Format Type Enumeration"
    );
    assert_eq!(
        format.editors(&doc, node.id),
        [EditorKind::Number, EditorKind::Hex]
    );
    assert!(format.editors(&doc, doc.roots[0]).is_empty());
}

#[test]
fn tags_and_types_change_and_structures_are_built() {
    let f = Fixture::new();
    let mut doc = f.registry.new_document(ttlv::ID);
    let templates = f.registry.templates(&doc, None);
    let named = |name: &str| {
        let found = templates.iter().find(|t| t.name.starts_with(name));
        found
            .unwrap_or_else(|| panic!("no template {name}"))
            .bytes
            .clone()
    };
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![],
            index: 0,
            bytes: named("Structure"),
        },
    );
    f.edit(&mut doc, &vec![0], EditorKind::Tag, "Request Message");
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![0],
            index: 0,
            bytes: named("Integer"),
        },
    );
    f.edit(
        &mut doc,
        &vec![0, 0],
        EditorKind::Tag,
        "operation enumeration",
    );
    f.edit(&mut doc, &vec![0, 0], EditorKind::Number, "Locate");
    assert_eq!(
        f.tree(&doc),
        [
            "Request Message: Structure",
            "  Operation: Enumeration 8 (Locate)"
        ]
    );
    assert_eq!(
        doc.buffer,
        hex("42007801000000 10 42005C05000000 04 00000008 00000000")
    );
    // The interpretation says what a request still needs, and offers it.
    let problems = f.problems(&doc);
    assert!(
        problems.contains(&"kmip.required: Request Message needs Request Header".to_string()),
        "{problems:#?}"
    );
    let reading = f.registry.read(&doc);
    let header = reading
        .notes
        .missing
        .iter()
        .find(|m| m.name == "Request Header")
        .unwrap();
    assert_eq!(header.index, 0);
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![0],
            index: 0,
            bytes: header.bytes.clone(),
        },
    );
    assert!(
        !f.problems(&doc)
            .iter()
            .any(|p| p.contains("Request Header"))
    );

    // The ready-made messages are complete.
    let top = f
        .registry
        .templates(&f.registry.new_document(ttlv::ID), None);
    let messages: Vec<_> = top.iter().filter(|t| t.name.contains("Message:")).collect();
    assert_eq!(messages.len(), 4);
    for template in messages {
        let doc = f.ttlv(&template.bytes);
        assert_eq!(f.problems(&doc), Vec::<String>::new(), "{}", template.name);
        assert_eq!(doc.interp.active.len(), 1, "{}", template.name);
    }
    // So is everything offered inside a message.
    let request = f.open(CREATE);
    for template in f.registry.templates(&request, Some(request.roots[0])) {
        let doc = f.ttlv(&template.bytes);
        assert_eq!(doc.count(Severity::Error), 0, "{}", template.name);
        assert_eq!(doc.roots.len(), 1, "{}", template.name);
    }
    // Nothing goes under a value.
    let count = f.find(&request, "Batch Count");
    let node = edit::node_at(&request, &count).unwrap();
    assert!(f.registry.templates(&request, Some(node.id)).is_empty());
}

#[test]
fn nodes_are_added_removed_and_moved() {
    let f = Fixture::new();
    let mut doc = f.open(BATCH);
    // Removing the failed item leaves a count that is one too many.
    let undo = f.apply(
        &mut doc,
        EditOp::Delete {
            parent: vec![0],
            index: 2,
            count: 1,
        },
    );
    assert_eq!(doc.count(Severity::Error), 0);
    let problems = f.problems(&doc);
    assert!(
        problems.contains(
            &"kmip.batch-count: Batch Count is 2, but the message has 1 batch item".to_string()
        ),
        "{problems:#?}"
    );
    let length = u32::from_be_bytes(doc.buffer[4..8].try_into().unwrap()) as usize;
    assert_eq!(length + 8, doc.buffer.len());
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, BATCH);

    let undo = f.apply(
        &mut doc,
        EditOp::Move {
            from: vec![0, 2],
            parent: vec![0],
            index: 1,
        },
    );
    assert!(f.tree(&doc)[7].contains("Operation Failed"));
    assert_eq!(doc.buffer.len(), BATCH.len());
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, BATCH);
}

#[cfg(feature = "ber")]
#[test]
fn an_edit_inside_a_certificate_reaches_the_message() {
    let f = Fixture::new();
    let mut doc = f.open(BATCH);
    let at = f.find(&doc, "value: UTF8String enctree test");
    let undo = f.edit(&mut doc, &at, EditorKind::Text, "enctree");
    // Five bytes shorter: the DER lengths, the padding of the byte
    // string and the lengths of every structure above it follow.
    assert_eq!(doc.count(Severity::Error), 0);
    let reopened = f.open(&doc.buffer);
    assert_eq!(reopened.count(Severity::Error), 0);
    assert_eq!(f.tree(&reopened), f.tree(&doc));
    assert!(f.tree(&doc).iter().any(|l| l.contains("O=enctree,")));
    assert_eq!(doc.buffer.len() % 8, 0);
    f.editor().revert(&mut doc, &undo).unwrap();
    assert_eq!(doc.buffer, BATCH);
}

#[cfg(feature = "ber")]
#[test]
fn other_formats_are_carried_in_a_byte_string() {
    let f = Fixture::new();
    let format = f.registry.format(ttlv::ID).unwrap();
    let carried = format.carrier(&[0x30, 0x03, 0x02, 0x01, 0x05]).unwrap();
    let mut doc = f.open(CREATE);
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: vec![0, 1, 1],
            index: 2,
            bytes: carried,
        },
    );
    let tree = f.tree(&doc);
    let data = tree
        .iter()
        .position(|l| l.contains("Data: Byte String"))
        .unwrap();
    assert_eq!(tree[data + 1].trim(), "SEQUENCE");
    assert_eq!(doc.count(Severity::Error), 0);
}

#[test]
fn the_rules_of_messages() {
    let f = Fixture::new();
    let message = |parts: &[Vec<u8>]| ttlv::structure(tag::RESPONSE_MESSAGE, parts);
    let version = ttlv::structure(
        tag::PROTOCOL_VERSION,
        &[
            ttlv::integer(tag::PROTOCOL_VERSION_MAJOR, 2),
            ttlv::integer(tag::PROTOCOL_VERSION_MINOR, 1),
        ],
    );
    let header = ttlv::structure(
        tag::RESPONSE_HEADER,
        &[version.clone(), ttlv::integer(tag::BATCH_COUNT, 2)],
    );
    let failed = ttlv::structure(
        tag::BATCH_ITEM,
        &[
            ttlv::enumeration(tag::OPERATION, 0xA),
            ttlv::enumeration(tag::RESULT_STATUS, 1),
        ],
    );
    let pending = ttlv::structure(
        tag::BATCH_ITEM,
        &[
            ttlv::integer(tag::OPERATION, 0xA),
            ttlv::enumeration(tag::RESULT_STATUS, 2),
            ttlv::structure(tag::REQUEST_PAYLOAD, &[]),
        ],
    );
    let stray = ttlv::text_string(tag::UNIQUE_IDENTIFIER, "1");
    let doc = f.ttlv(&message(&[failed, header, pending, stray]));
    let problems = f.problems(&doc);
    for expected in [
        "kmip.message: the header comes first in a message",
        "kmip.required: Response Header needs Time Stamp",
        "kmip.required: an operation that failed needs a Result Reason",
        "kmip.required: a pending operation needs an Asynchronous Correlation Value",
        "kmip.message: a response carries a Response Payload",
        "kmip.type: Operation is an Enumeration",
        "kmip.message: Unique Identifier does not belong in a response message: a header, then batch items",
    ] {
        assert!(
            problems.contains(&expected.to_string()),
            "{expected}: {problems:#?}"
        );
    }
    assert!(!problems.iter().any(|p| p.starts_with("kmip.batch-count")));
    assert!(doc.subtree_misread(doc.roots[0]));
    assert_eq!(
        f.tree(&doc)[0],
        "Response Message: Structure (KMIP 2.1: Get: Operation Failed, Operation Pending)"
    );

    // A request of several items, a value nobody defined, an unknown
    // attribute, a key that is not as long as it says.
    let item = |operation| {
        ttlv::structure(
            tag::BATCH_ITEM,
            &[
                ttlv::enumeration(tag::OPERATION, operation),
                ttlv::structure(tag::REQUEST_PAYLOAD, &[]),
            ],
        )
    };
    let key = ttlv::structure(
        tag::KEY_BLOCK,
        &[
            ttlv::enumeration(tag::KEY_FORMAT_TYPE, 1),
            ttlv::structure(
                tag::KEY_VALUE,
                &[ttlv::byte_string(tag::KEY_MATERIAL, &[7; 16])],
            ),
            ttlv::integer(tag::CRYPTOGRAPHIC_LENGTH, 256),
        ],
    );
    let attribute = ttlv::structure(
        tag::ATTRIBUTE,
        &[ttlv::text_string(tag::ATTRIBUTE_NAME, "Colour")],
    );
    let payload = ttlv::structure(
        tag::BATCH_ITEM,
        &[
            ttlv::enumeration(tag::OPERATION, 0x7777),
            ttlv::byte_string(tag::UNIQUE_BATCH_ITEM_ID, &[1]),
            ttlv::structure(tag::REQUEST_PAYLOAD, &[key, attribute]),
        ],
    );
    let header = ttlv::structure(
        tag::REQUEST_HEADER,
        &[version, ttlv::integer(tag::BATCH_COUNT, 3)],
    );
    let doc = f.ttlv(&ttlv::structure(
        tag::REQUEST_MESSAGE,
        &[header, item(0x80000001), payload],
    ));
    let problems = f.problems(&doc);
    for expected in [
        "kmip.batch-count: Batch Count is 3, but the message has 2 batch items",
        "kmip.required: each item of a batch of several needs a Unique Batch Item ID",
        "kmip.value: 30583 is not a value of Operation this program knows",
        "kmip.key: Cryptographic Length is 256, but the key material has 128 bits",
        "kmip.attribute: \"Colour\" is not an attribute this program knows; custom attributes start with x- or y-",
    ] {
        assert!(
            problems.contains(&expected.to_string()),
            "{expected}: {problems:#?}"
        );
    }
    // Values of extensions are nobody's business.
    assert!(!problems.iter().any(|p| p.contains("2147483649")));
}

#[test]
fn the_interpretation_is_a_choice() {
    let f = Fixture::new();
    let mut doc = f.open(CREATED);
    f.registry
        .set_interpretation(&mut doc, enctree::core::InterpChoice::Off);
    assert!(doc.interp.active.is_empty());
    assert_eq!(f.tree(&doc)[0], "Response Message: Structure");
    // A response read as a request does not fit.
    f.registry
        .set_interpretation(&mut doc, enctree::core::InterpChoice::User(kmip::REQUEST));
    assert!(
        f.problems(&doc)
            .iter()
            .any(|p| p.contains("needs Request Header"))
    );
    // A part of a message on its own is an object.
    let part = f.open(&ttlv::enumeration(tag::OPERATION, 1));
    assert_eq!(part.interp.active, [(part.roots[0], kmip::OBJECT)]);
    let names: Vec<_> = f.registry.kinds(ttlv::ID).iter().map(|k| k.name).collect();
    assert_eq!(names, ["KMIP request", "KMIP response", "KMIP object"]);
    // A tag of an extension is nothing the interpretation knows.
    let extension = f.ttlv(&ttlv::integer(0x54_0001, 1));
    assert!(extension.interp.active.is_empty());
    assert_eq!(f.tree(&extension), ["Extension 540001: Integer 1"]);
    assert!(matches!(
        extension.node(extension.roots[0]).header,
        Header::Ttlv(h) if h.tag == 0x54_0001 && h.kind == kind::INTEGER
    ));
    assert_eq!(FormatId("ttlv"), ttlv::ID);
}

/// A tree of items, well-formed.
fn item() -> impl Strategy<Value = Vec<u8>> {
    let tag = prop_oneof![
        (0x42_0000u32..0x42_0166),
        (0x54_0000u32..0x54_0010),
        Just(tag::OPERATION),
        Just(tag::BATCH_ITEM)
    ];
    let leaf = (
        tag.clone(),
        2u8..=11,
        proptest::collection::vec(any::<u8>(), 0..20),
    )
        .prop_map(|(tag, item, bytes)| {
            let len = match item {
                kind::INTEGER | kind::ENUMERATION | kind::INTERVAL => 4,
                kind::TEXT_STRING | kind::BYTE_STRING => bytes.len(),
                kind::BIG_INTEGER => 16,
                _ => 8,
            };
            let mut value: Vec<u8> = bytes.iter().copied().cycle().take(len).collect();
            value.resize(len, 0);
            if item == kind::TEXT_STRING {
                value.iter_mut().for_each(|b| *b = b'a' + *b % 26);
            }
            if item == kind::BOOLEAN {
                value = vec![0, 0, 0, 0, 0, 0, 0, value[7] & 1];
            }
            ttlv::item(tag, item, &value)
        });
    leaf.prop_recursive(4, 40, 5, move |inner| {
        (tag.clone(), proptest::collection::vec(inner, 0..5))
            .prop_map(|(tag, parts)| ttlv::structure(tag, &parts))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Whatever the bytes, they open and are written back.
    #[test]
    fn any_bytes_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let f = Fixture::new();
        let doc = f.ttlv(&bytes);
        prop_assert_eq!(f.registry.encode(&doc), bytes.clone());
        prop_assert_eq!(f.registry.encode_with(&doc, true), bytes.clone());
        // Also as the start of something that looks like a message.
        let framed = [&[0x42, 0x00, 0x78, 0x01, 0x00, 0x00, 0x00][..], &bytes].concat();
        let doc = f.open(&framed);
        prop_assert_eq!(f.registry.encode(&doc), framed);
    }

    /// Well-formed items decode without a complaint, and every node can
    /// be removed and put back.
    #[test]
    fn items_round_trip_and_survive_edits(bytes in item(), pick in any::<prop::sample::Index>()) {
        // A byte string under a tag that promises a certificate would be
        // read as one: the format is tested alone.
        let f = Fixture::generic();
        let mut doc = f.ttlv(&bytes);
        prop_assert_eq!(doc.count(Severity::Error), 0);
        prop_assert!(!f.problems(&doc).iter().any(|p| p.starts_with("ttlv.")));
        prop_assert_eq!(f.registry.encode_with(&doc, true), bytes.clone());
        let mut paths = Vec::new();
        doc.walk(|path, _, _| paths.push(edit::path_of(&doc, path).unwrap()));
        let path = pick.get(&paths).clone();
        let before = f.tree(&doc);
        let (index, parent) = path.split_last().unwrap();
        let op = EditOp::Delete { parent: parent.to_vec(), index: *index, count: 1 };
        let applied = f.editor().apply(&mut doc, &op).unwrap();
        prop_assert_eq!(doc.count(Severity::Error), 0);
        // What is written is what a fresh reading gives.
        let reread = f.ttlv(&doc.buffer);
        prop_assert_eq!(f.tree(&reread), f.tree(&doc));
        f.editor().revert(&mut doc, &applied.inverse).unwrap();
        prop_assert_eq!(&doc.buffer, &bytes);
        prop_assert_eq!(f.tree(&doc), before);
    }
}
