//! CBOR, JSON and JOSE: decoding, round trips, editing, nested documents,
//! and the rule sets (DER, deterministic CBOR).
#![cfg(all(
    feature = "ber",
    feature = "pem",
    feature = "cbor",
    feature = "json",
    feature = "jose"
))]

use enctree::core::{Document, FormatId, Origin, Severity, Source, Value};
use enctree::edit::{self, EditOp, Editor, TreePath, Undo};
use enctree::format::{DecodeOpts, Format, cbor, json};
use enctree::registry::{Candidate, Registry};
use proptest::prelude::*;

const CERT: &[u8] = include_bytes!("data/cert.der");
const BER_CMS: &[u8] = include_bytes!("data/signed-ber.p7m");
const SIGN1: &[u8] = include_bytes!("data/sign1.cose");
const SIGN1_X5CHAIN: &[u8] = include_bytes!("data/sign1-x5chain.cose");
const JWS: &[u8] = include_bytes!("data/rfc7515-a1.jws");
const JWS_JSON: &[u8] = include_bytes!("data/jws-flattened.json");

struct Fixture {
    registry: Registry,
    opts: DecodeOpts,
}

fn hex(text: &str) -> Vec<u8> {
    enctree::format::parse_hex(text).unwrap()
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

    fn open_as(&self, bytes: &[u8], format: FormatId) -> Document {
        let candidate = Candidate {
            wrapper: None,
            format,
            confidence: enctree::core::Confidence::None,
        };
        self.registry
            .open_as(Source::from_bytes(bytes.to_vec()), &candidate, &self.opts)
    }

    fn cbor(&self, hex_text: &str) -> Document {
        self.open_as(&hex(hex_text), cbor::ID)
    }

    fn json(&self, text: &str) -> Document {
        self.open_as(text.as_bytes(), json::ID)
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

    fn refused(&self, doc: &mut Document, op: EditOp) -> String {
        let before = doc.buffer.clone();
        let message = self.editor().apply(doc, &op).expect_err("edit is refused");
        assert_eq!(doc.buffer, before, "a refused edit changes nothing");
        message
    }

    fn revert(&self, doc: &mut Document, undo: Undo) {
        self.editor().revert(doc, &undo).expect("undo applies");
    }

    /// The tree as lines: indentation, name, type, value.
    fn tree(&self, doc: &Document) -> Vec<String> {
        let mut out = Vec::new();
        doc.walk(|path, layer, node| {
            let depth = edit::path_of(doc, path).unwrap().len() - 1;
            let format = self.registry.format(layer.format).unwrap();
            let mut line = "  ".repeat(depth);
            if let Some(label) = &node.label {
                line.push_str(&format!("{}: ", label.name));
            }
            line.push_str(&format.type_name(layer, path.id));
            let summary = format
                .summary(layer, path.id)
                .unwrap_or_else(|| layer.value_summary(path.id));
            if !summary.is_empty() {
                line.push_str(&format!(" {summary}"));
            }
            if let Some(embedded) = &node.embedded {
                line.push_str(&format!(
                    " -> {}",
                    self.registry.describe_embedded(embedded)
                ));
            }
            out.push(line);
        });
        out
    }

    /// Position of the first node whose line in [`tree`](Self::tree)
    /// starts with `text` after its indentation.
    fn find(&self, doc: &Document, text: &str) -> TreePath {
        let lines = self.tree(doc);
        let index = lines
            .iter()
            .position(|l| l.trim_start().starts_with(text))
            .unwrap_or_else(|| panic!("no line starts with {text:?} in {lines:#?}"));
        let mut paths = Vec::new();
        doc.walk(|path, _, _| paths.push(edit::path_of(doc, path).unwrap()));
        paths[index].clone()
    }

    /// The editor's result for text typed into an editor of a kind, as an
    /// operation.
    fn typed(
        &self,
        doc: &Document,
        at: &TreePath,
        kind: enctree::format::EditorKind,
        text: &str,
    ) -> EditOp {
        let node = edit::node_at(doc, at).unwrap();
        let (layer, _) = doc.resolve(&node).unwrap();
        let format = self.registry.format(layer.format).unwrap();
        let (index, parent) = at.split_last().unwrap();
        match format
            .parse_edit(layer, node.id, kind, text)
            .expect("input is accepted")
        {
            enctree::format::Edit::Content(content) => EditOp::SetValue {
                at: at.clone(),
                content,
            },
            enctree::format::Edit::Header(header) => EditOp::SetHeader {
                at: at.clone(),
                header,
            },
            enctree::format::Edit::Node(bytes) => EditOp::ReplaceSubtree {
                parent: parent.to_vec(),
                index: *index,
                count: 1,
                bytes,
            },
        }
    }

    fn rules(&self, doc: &Document) -> Vec<&'static str> {
        let mut out = Vec::new();
        doc.walk(|_, _, node| out.extend(node.diagnostics.iter().map(|d| d.rule_id)));
        out
    }

    /// Reading the bytes again gives the tree the edits left.
    fn assert_in_sync(&self, doc: &Document) {
        let again = self.open_as(&doc.buffer, doc.format);
        assert_eq!(self.tree(&again), self.tree(doc));
        assert_eq!(self.registry.encode(doc), doc.buffer);
    }
}

use enctree::format::EditorKind;

// ---------------------------------------------------------------- CBOR

/// RFC 8949, appendix A: encoded item and diagnostic notation.
const APPENDIX_A: &[(&str, &str)] = &[
    ("00", "0"),
    ("01", "1"),
    ("0a", "10"),
    ("17", "23"),
    ("1818", "24"),
    ("1819", "25"),
    ("1864", "100"),
    ("1903e8", "1000"),
    ("1a000f4240", "1000000"),
    ("1b000000e8d4a51000", "1000000000000"),
    ("1bffffffffffffffff", "18446744073709551615"),
    ("c249010000000000000000", "2(h'010000000000000000')"),
    ("3bffffffffffffffff", "-18446744073709551616"),
    ("c349010000000000000000", "3(h'010000000000000000')"),
    ("20", "-1"),
    ("29", "-10"),
    ("3863", "-100"),
    ("3903e7", "-1000"),
    ("f90000", "0.0"),
    ("f98000", "-0.0"),
    ("f93c00", "1.0"),
    ("fb3ff199999999999a", "1.1"),
    ("f93e00", "1.5"),
    ("f97bff", "65504.0"),
    ("fa47c35000", "100000.0"),
    ("fa7f7fffff", "3.4028234663852886e38"),
    ("fb7e37e43c8800759c", "1e300"),
    ("f90001", "5.960464477539063e-8"),
    ("f90400", "6.103515625e-5"),
    ("f9c400", "-4.0"),
    ("fbc010666666666666", "-4.1"),
    ("f97c00", "Infinity"),
    ("f97e00", "NaN"),
    ("f9fc00", "-Infinity"),
    ("fa7f800000", "Infinity"),
    ("fa7fc00000", "NaN"),
    ("faff800000", "-Infinity"),
    ("fb7ff0000000000000", "Infinity"),
    ("fb7ff8000000000000", "NaN"),
    ("fbfff0000000000000", "-Infinity"),
    ("f4", "false"),
    ("f5", "true"),
    ("f6", "null"),
    ("f7", "undefined"),
    ("f0", "simple(16)"),
    ("f8ff", "simple(255)"),
    (
        "c074323031332d30332d32315432303a30343a30305a",
        "0(\"2013-03-21T20:04:00Z\")",
    ),
    ("c11a514b67b0", "1(1363896240)"),
    ("c1fb41d452d9ec200000", "1(1363896240.5)"),
    ("d74401020304", "23(h'01020304')"),
    ("d818456449455446", "24(h'6449455446')"),
    (
        "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
        "32(\"http://www.example.com\")",
    ),
    ("40", "h''"),
    ("4401020304", "h'01020304'"),
    ("60", "\"\""),
    ("6161", "\"a\""),
    ("6449455446", "\"IETF\""),
    ("62225c", "\"\\\"\\\\\""),
    ("62c3bc", "\"ü\""),
    ("63e6b0b4", "\"水\""),
    ("64f0908591", "\"𐅑\""),
    ("80", "[]"),
    ("83010203", "[1, 2, 3]"),
    ("8301820203820405", "[1, [2, 3], [4, 5]]"),
    (
        "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]",
    ),
    ("a0", "{}"),
    ("a201020304", "{1: 2, 3: 4}"),
    ("a26161016162820203", "{\"a\": 1, \"b\": [2, 3]}"),
    ("826161a161626163", "[\"a\", {\"b\": \"c\"}]"),
    (
        "a56161614161626142616361436164614461656145",
        "{\"a\": \"A\", \"b\": \"B\", \"c\": \"C\", \"d\": \"D\", \"e\": \"E\"}",
    ),
    ("5f42010243030405ff", "(_ h'0102', h'030405')"),
    ("7f657374726561646d696e67ff", "(_ \"strea\", \"ming\")"),
    ("9fff", "[_ ]"),
    ("9f018202039f0405ffff", "[_ 1, [2, 3], [_ 4, 5]]"),
    ("9f01820203820405ff", "[_ 1, [2, 3], [4, 5]]"),
    ("83018202039f0405ff", "[1, [2, 3], [_ 4, 5]]"),
    ("83019f0203ff820405", "[1, [_ 2, 3], [4, 5]]"),
    (
        "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff",
        "[_ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]",
    ),
    ("bf61610161629f0203ffff", "{_ \"a\": 1, \"b\": [_ 2, 3]}"),
    ("826161bf61626163ff", "[\"a\", {_ \"b\": \"c\"}]"),
    ("bf6346756ef563416d7421ff", "{_ \"Fun\": true, \"Amt\": -2}"),
];

#[test]
fn rfc_8949_appendix_a_decodes_prints_and_round_trips() {
    let f = Fixture::new();
    for (encoded, notation) in APPENDIX_A {
        let doc = f.cbor(encoded);
        assert_eq!(doc.count(Severity::Error), 0, "{encoded}");
        assert_eq!(doc.roots.len(), 1, "{encoded}");
        assert_eq!(cbor::diag::print(&doc, doc.roots[0], usize::MAX), *notation);
        assert_eq!(f.registry.encode(&doc), hex(encoded), "{encoded}");
        assert_eq!(
            f.registry.encode_with(&doc, true),
            hex(encoded),
            "{encoded}"
        );
        // Notation reads back to an item with the same notation.
        let again = cbor::diag::parse(notation, false).unwrap();
        let reread = cbor::decode(&again, &f.opts);
        assert_eq!(
            cbor::diag::print(&reread, reread.roots[0], usize::MAX),
            *notation
        );
    }
}

#[test]
fn cbor_keeps_what_is_not_canonical_and_reports_it() {
    let f = Fixture::new();
    // {2: 1, 1: h'' in chunks}: a two-byte count, keys out of order, the
    // number 1 in two bytes, an indefinite-length string.
    let doc = f.cbor("b90002 02 1801 01 5f4101ff");
    assert_eq!(f.registry.encode(&doc), hex("b90002 02 1801 01 5f4101ff"));
    assert_eq!(doc.count(Severity::Error), 0);
    let mut rules = f.rules(&doc);
    rules.sort();
    assert_eq!(
        rules,
        [
            "det.argument",
            "det.argument",
            "det.indefinite",
            "det.map-order"
        ]
    );
    assert!(doc.subtree_invalid(doc.roots[0]));
    let canonical = cbor::Cbor.canonical(&doc, doc.roots[0]).unwrap();
    assert_eq!(canonical, hex("a2 01 4101 02 01"));
    let doc = f.cbor("a2 01 4101 02 01");
    assert!(f.rules(&doc).is_empty());
    assert!(!doc.subtree_invalid(doc.roots[0]));

    // The same key twice is a warning, not a matter of form.
    let doc = f.cbor("a2 6161 01 6161 02");
    assert_eq!(f.rules(&doc), ["cbor.duplicate-key"]);
    assert_eq!(doc.count(Severity::Warning), 1);
    // Floats: a double that a half holds.
    let doc = f.cbor("fb3ff8000000000000");
    assert_eq!(f.rules(&doc), ["det.float"]);
    assert_eq!(
        cbor::Cbor.canonical(&doc, doc.roots[0]).unwrap(),
        hex("f93e00")
    );
}

#[test]
fn malformed_cbor_still_opens() {
    let f = Fixture::new();
    for (bytes, rule) in [
        ("19 01", "cbor.truncated"),
        ("44 0102", "cbor.length"),
        ("83 01 02", "cbor.truncated"),
        ("a1 01", "cbor.map"),
        ("9f 01 02", "cbor.break"),
        ("ff", "cbor.head"),
        ("1c", "cbor.head"),
        ("3f", "cbor.head"),
        ("62 c328", "cbor.utf8"),
        ("5f 01 ff", "cbor.chunk"),
        ("c1", "cbor.truncated"),
        ("f8 10", "cbor.simple"),
    ] {
        let doc = f.cbor(bytes);
        assert!(
            f.rules(&doc).contains(&rule),
            "{bytes}: {:?}",
            f.rules(&doc)
        );
        assert!(doc.count(Severity::Error) > 0, "{bytes}");
        assert_eq!(f.registry.encode(&doc), hex(bytes), "{bytes}");
    }
    // Deep nesting stops at the limit instead of overflowing the stack.
    let deep = vec![0x81u8; 100_000];
    let doc = f.open_as(&deep, cbor::ID);
    assert!(f.rules(&doc).contains(&"limit.depth"));
    assert_eq!(f.registry.encode(&doc), deep);
}

#[test]
fn cbor_edits_keep_counts_lengths_and_forms() {
    let f = Fixture::new();
    // [1, {1: 2}, h'aabb'] with the array count in two bytes.
    let original = hex("9803 01 a10102 42aabb");
    let mut doc = f.open_as(&original, cbor::ID);
    assert_eq!(
        f.tree(&doc),
        [
            "array",
            "  uint 1",
            "  map",
            "    entry 1: 2",
            "      uint 1",
            "      uint 2",
            "  bstr AABB"
        ]
    );

    // An entry goes into the map: its count follows, the array's stays.
    let map = f.find(&doc, "map");
    let add = f.apply(
        &mut doc,
        EditOp::Insert {
            parent: map.clone(),
            index: 1,
            bytes: cbor::diag::parse("\"kid\": h'3131'", true).unwrap(),
        },
    );
    assert_eq!(doc.buffer, hex("9803 01 a2 0102 636b6964 423131 42aabb"));
    f.assert_in_sync(&doc);

    // A longer byte string: its length moves to a wider argument.
    let bstr = f.find(&doc, "bstr AABB");
    let grow = f.apply(
        &mut doc,
        EditOp::SetValue {
            at: bstr.clone(),
            content: vec![0x55; 24],
        },
    );
    assert!(
        doc.buffer
            .ends_with(&[&[0x58, 24][..], &[0x55; 24]].concat())
    );
    f.assert_in_sync(&doc);

    // An element replaced by one of the same length: the count is what
    // changes, 3 to 4.
    let one = f.find(&doc, "uint 1");
    let (index, parent) = one.split_last().unwrap();
    let swap = f.apply(
        &mut doc,
        EditOp::ReplaceSubtree {
            parent: parent.to_vec(),
            index: *index,
            count: 1,
            bytes: hex("0506"),
        },
    );
    assert!(doc.buffer.starts_with(&hex("9804 05 06 a2")));
    f.assert_in_sync(&doc);
    assert!(doc.dirty);

    // Undo gives the bytes back exactly, the wide count included.
    for undo in [swap, grow, add] {
        f.revert(&mut doc, undo);
    }
    assert_eq!(doc.buffer, original);
    assert!(!doc.dirty);

    // Typed values keep the width of their argument where they fit.
    let mut doc = f.cbor("82 190005 f5");
    let five = f.find(&doc, "uint 5");
    let op = f.typed(&doc, &five, EditorKind::Number, "-300");
    f.apply(&mut doc, op);
    assert_eq!(doc.buffer, hex("82 39012b f5"));
    let flag = f.find(&doc, "bool TRUE");
    let op = f.typed(&doc, &flag, EditorKind::Toggle, "");
    f.apply(&mut doc, op);
    assert_eq!(doc.buffer, hex("82 39012b f4"));
    // In notation, anything can be typed over anything.
    let op = f.typed(
        &doc,
        &flag,
        EditorKind::Notation,
        "18([h'', {}, null, 1.5])",
    );
    f.apply(&mut doc, op);
    assert_eq!(doc.buffer, hex("82 39012b d2 84 40 a0 f6 f93e00"));
    f.assert_in_sync(&doc);
}

#[test]
fn cbor_structure_is_guarded() {
    let f = Fixture::new();
    // {1: 2}, 6(7), and an indefinite array.
    let mut doc = f.cbor("a10102 c607 9f01ff");
    let entry = f.find(&doc, "entry");
    let key = [entry.clone(), vec![0]].concat();

    // An entry is a key and a value; a tag has one item.
    let message = f.refused(
        &mut doc,
        EditOp::Delete {
            parent: entry.clone(),
            index: 0,
            count: 1,
        },
    );
    assert!(
        message.contains("entry holds exactly 2 elements"),
        "{message}"
    );
    let tag = f.find(&doc, "tag(6)");
    let message = f.refused(
        &mut doc,
        EditOp::Insert {
            parent: tag.clone(),
            index: 1,
            bytes: vec![0x00],
        },
    );
    assert!(
        message.contains("tag(6) holds exactly 1 element"),
        "{message}"
    );
    // A map takes entries, not single items.
    let map = f.find(&doc, "map");
    let message = f.refused(
        &mut doc,
        EditOp::Insert {
            parent: map,
            index: 0,
            bytes: vec![0x05],
        },
    );
    assert!(message.contains("a map holds entries"), "{message}");

    // The key itself can be anything.
    let op = f.typed(&doc, &key, EditorKind::Notation, "[\"a\", 1]");
    f.apply(&mut doc, op);
    // The tag number is the tag's "tag".
    let op = f.typed(&doc, &tag, EditorKind::Tag, "1000");
    f.apply(&mut doc, op);
    // An indefinite array stays indefinite, with its break.
    let array = f.find(&doc, "array (indefinite)");
    f.apply(
        &mut doc,
        EditOp::Insert {
            parent: array.clone(),
            index: 1,
            bytes: vec![0x02],
        },
    );
    assert_eq!(doc.buffer, hex("a1 82616101 02 d903e8 07 9f0102ff"));
    f.assert_in_sync(&doc);

    // With canonical form asked for, a changed array is counted.
    doc.canonical = true;
    f.apply(
        &mut doc,
        EditOp::Delete {
            parent: array,
            index: 0,
            count: 1,
        },
    );
    assert_eq!(doc.buffer, hex("a1 82616101 02 d903e8 07 8102"));
    f.assert_in_sync(&doc);
}

#[test]
fn cose_sign1_is_recognised() {
    let f = Fixture::new();
    let doc = f.open(SIGN1);
    assert_eq!(doc.format, cbor::ID);
    assert_eq!(
        f.tree(&doc),
        [
            "COSE_Sign1: tag(18)",
            "  array",
            "    protected: bstr A10126 -> CBOR",
            "      map",
            "        alg: entry 1: -7",
            "          uint 1",
            "          nint -7",
            "    unprotected: map",
            "      kid: entry 4: h'3131'",
            "        uint 4",
            "        bstr 3131",
            "    payload: bstr 546869732069732074686520636F6E74…",
            "    signature: bstr 8EB33E4CA31D1C465AB05AAC34CC6B23…",
        ]
    );
    let protected = edit::node_at(&doc, &f.find(&doc, "protected")).unwrap();
    let embedded = doc
        .resolve(&protected)
        .unwrap()
        .1
        .embedded
        .as_ref()
        .unwrap();
    assert_eq!(embedded.origin, Origin::Interpreter);
    assert_eq!(doc.count(Severity::Error), 0);

    // Changing the algorithm inside the protected header rewrites the
    // byte string that carries it.
    let mut doc = doc;
    let alg = f.find(&doc, "nint -7");
    let op = f.typed(&doc, &alg, EditorKind::Number, "-257");
    let undo = f.apply(&mut doc, op);
    assert!(
        doc.buffer
            .starts_with(&hex("d284 45 a1013901 00 a104423131"))
    );
    assert!(
        f.tree(&doc)
            .contains(&"    protected: bstr A101390100 -> CBOR".to_string())
    );
    f.revert(&mut doc, undo);
    assert_eq!(doc.buffer, SIGN1);
}

#[test]
fn x5chain_opens_as_a_certificate() {
    let f = Fixture::new();
    let doc = f.open(SIGN1_X5CHAIN);
    let tree = f.tree(&doc);
    let at = tree
        .iter()
        .position(|l| l.trim_start().starts_with("x5chain: entry 33: h'308201e5"))
        .expect("the x5chain entry");
    assert!(tree[at + 2].contains("-> BER"), "{}", tree[at + 2]);
    assert_eq!(tree[at + 3].trim_start(), "Certificate: SEQUENCE");
    assert!(tree.iter().any(|l| l.contains("2.5.4.3  commonName")));
    // The certificate is there on the format's word, not as a guess.
    let holder = edit::node_at(&doc, &f.find(&doc, "bstr 308201E5")).unwrap();
    let embedded = doc.resolve(&holder).unwrap().1.embedded.as_ref().unwrap();
    assert_eq!(embedded.origin, Origin::Interpreter);
    assert_eq!(embedded.doc.buffer, CERT);
    // The payload is CBOR too, but only by its looks.
    assert!(
        tree.iter()
            .any(|l| l.contains("payload: bstr") && l.ends_with("-> CBOR"))
    );
    assert_eq!(f.registry.encode_with(&doc, true), SIGN1_X5CHAIN);
}

// ---------------------------------------------------------------- JSON

#[test]
fn json_round_trips_as_written() {
    let f = Fixture::new();
    for text in [
        "{}",
        " [ ] \n",
        "{\"a\":1,\"a\":2}",
        "{\r\n\t\"k\" : [ 1 , 2.50 , -0e0 , \"\\u00e9\\n\" ] ,\r\n\t\"z\":null\r\n}\r\n",
        "[1,]",
        "{\"a\" 1}",
        "[\"open",
        "tru",
        "1 2 3",
        "\u{feff}{}",
    ] {
        let doc = f.json(text);
        assert_eq!(f.registry.encode(&doc), text.as_bytes(), "{text:?}");
        assert_eq!(
            f.registry.encode_with(&doc, true),
            text.as_bytes(),
            "{text:?}"
        );
    }
    let doc = f.json("{\"n\": 12345678901234567890123, \"f\": 1.50, \"i\": -7, \"s\": \"a\\tb\"}");
    assert_eq!(
        f.tree(&doc),
        [
            "object",
            "  n: number 12345678901234567890123",
            "  f: number 1.50",
            "  i: number -7",
            "  s: string a\\tb",
        ]
    );
    assert_eq!(
        doc.node(doc.node(doc.roots[0]).children[2]).value,
        Value::Int((-7).into())
    );
    // Duplicate keys and a second value are kept, and flagged.
    assert_eq!(
        f.rules(&f.json("{\"a\":1,\"a\":2}")),
        ["json.duplicate-key"]
    );
    assert_eq!(f.rules(&f.json("1 2")), ["json.multiple-values"]);
    assert!(f.json("[1,]").count(Severity::Error) > 0);
}

const PRETTY: &str = "{\n  \"alg\": \"ES256\",\n  \"crit\": [\n    \"exp\"\n  ],\n  \"n\": 1\n}\n";

#[test]
fn json_edits_touch_only_what_they_change() {
    let f = Fixture::new();
    let mut doc = f.json(PRETTY);

    // A value: everything around it stays.
    let alg = f.find(&doc, "alg");
    let op = f.typed(&doc, &alg, EditorKind::Text, "say \"hi\"\n");
    let value = f.apply(&mut doc, op);
    assert_eq!(
        String::from_utf8_lossy(&doc.buffer),
        PRETTY.replace("ES256", "say \\\"hi\\\"\\n")
    );
    f.assert_in_sync(&doc);

    // A member at the end: the one before it gets the comma, in the
    // layout the others have.
    let root = vec![0];
    let add = f.apply(
        &mut doc,
        EditOp::Insert {
            parent: root.clone(),
            index: 3,
            bytes: b"\"new\": true".to_vec(),
        },
    );
    assert!(String::from_utf8_lossy(&doc.buffer).ends_with("  \"n\": 1,\n  \"new\": true\n}\n"));
    f.assert_in_sync(&doc);

    // The last element of the array removed, then the only one left.
    let crit = f.find(&doc, "crit");
    let first = f.apply(
        &mut doc,
        EditOp::Insert {
            parent: crit.clone(),
            index: 0,
            bytes: b"\"b64\"".to_vec(),
        },
    );
    assert!(String::from_utf8_lossy(&doc.buffer).contains("[\n    \"b64\",\n    \"exp\"\n  ]"));
    let last = f.apply(
        &mut doc,
        EditOp::Delete {
            parent: crit.clone(),
            index: 1,
            count: 1,
        },
    );
    assert!(String::from_utf8_lossy(&doc.buffer).contains("[\n    \"b64\"\n  ]"));
    f.assert_in_sync(&doc);

    // Moving a member up keeps the commas where they belong.
    let moved = f.apply(
        &mut doc,
        EditOp::Move {
            from: vec![0, 3],
            parent: root.clone(),
            index: 0,
        },
    );
    assert!(String::from_utf8_lossy(&doc.buffer).starts_with("{\n  \"new\": true,\n  \"alg\""));
    assert!(String::from_utf8_lossy(&doc.buffer).ends_with("\"n\": 1\n}\n"));
    f.assert_in_sync(&doc);
    assert_eq!(doc.count(Severity::Error), 0);

    // All of it undone: the text as it was.
    for undo in [moved, last, first, add, value] {
        f.revert(&mut doc, undo);
    }
    assert_eq!(String::from_utf8_lossy(&doc.buffer), PRETTY);
    assert!(!doc.dirty);
}

#[test]
fn json_keys_types_and_structure() {
    let f = Fixture::new();
    let mut doc = f.json("{\"a\": 1, \"b\": false}");
    // The key is the member's "tag".
    let a = f.find(&doc, "a:");
    let op = f.typed(&doc, &a, EditorKind::Tag, "the \"key\"");
    f.apply(&mut doc, op);
    assert!(doc.buffer.starts_with(b"{\"the \\\"key\\\"\": 1, "));
    let b = f.find(&doc, "b:");
    let op = f.typed(&doc, &b, EditorKind::Toggle, "");
    f.apply(&mut doc, op);
    let op = f.typed(&doc, &a, EditorKind::Number, "-1.5e3");
    f.apply(&mut doc, op);
    assert_eq!(doc.buffer, b"{\"the \\\"key\\\"\": -1.5e3, \"b\": true}");
    // As text, a member becomes anything.
    let op = f.typed(
        &doc,
        &b,
        EditorKind::Notation,
        "\"list\": [1, {\"x\": null}]",
    );
    f.apply(&mut doc, op);
    assert_eq!(
        f.tree(&doc),
        [
            "object",
            "  the \"key\": number -1.5e3",
            "  list: array",
            "    number 1",
            "    object",
            "      x: null",
        ]
    );
    f.assert_in_sync(&doc);

    // An object takes members; an array takes values.
    let message = f.refused(
        &mut doc,
        EditOp::Insert {
            parent: vec![0],
            index: 0,
            bytes: b"5".to_vec(),
        },
    );
    assert!(message.contains("an object holds members"), "{message}");
    let node = edit::node_at(&doc, &b).unwrap();
    let layer = doc.resolve(&node).unwrap().0;
    let not_a_number = json::Json.parse_edit(layer, node.id, EditorKind::Notation, "{\"a\" 1}");
    assert!(not_a_number.unwrap_err().forced.is_some());

    // A duplicate key appears and goes with the edits.
    let op = f.typed(&doc, &b, EditorKind::Tag, "the \"key\"");
    let undo = f.apply(&mut doc, op);
    assert_eq!(f.rules(&doc), ["json.duplicate-key"]);
    f.revert(&mut doc, undo);
    assert!(f.rules(&doc).is_empty());

    // From nothing: a new file.
    let mut doc = f.registry.new_document(json::ID);
    for (parent, index, text) in [
        (vec![], 0, "{}"),
        (vec![0], 0, "\"key\": []"),
        (vec![0, 0], 0, "1"),
        (vec![0, 0], 1, "2"),
        (vec![0], 1, "\"other\": null"),
    ] {
        f.apply(
            &mut doc,
            EditOp::Insert {
                parent,
                index,
                bytes: text.as_bytes().to_vec(),
            },
        );
    }
    assert_eq!(doc.buffer, b"{\"key\": [1,2],\"other\": null}");
    f.assert_in_sync(&doc);
}

#[test]
fn jws_json_serialisation_is_recognised() {
    let f = Fixture::new();
    let mut doc = f.open(JWS_JSON);
    assert_eq!(doc.format, json::ID);
    let tree = f.tree(&doc);
    assert_eq!(
        tree[..6],
        [
            "object",
            "  payload: string eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9 -> JSON via Base64url",
            "    object",
            "      iss: string joe",
            "      exp: number 1300819380",
            "  protected: string eyJhbGciOiJFUzI1NiJ9 -> JSON via Base64url",
        ]
    );
    // x5c is Base64, not base64url, and holds the certificate.
    let x5c = tree
        .iter()
        .position(|l| l.starts_with("    x5c: array"))
        .unwrap();
    assert!(tree[x5c + 1].ends_with("-> BER via Base64"));
    assert_eq!(tree[x5c + 2].trim_start(), "Certificate: SEQUENCE");

    // An edit in the protected header is written back as base64url
    // without padding.
    let alg = f.find(&doc, "alg");
    let op = f.typed(&doc, &alg, EditorKind::Text, "ES384");
    let undo = f.apply(&mut doc, op);
    assert!(
        String::from_utf8_lossy(&doc.buffer).contains("\"protected\": \"eyJhbGciOiJFUzM4NCJ9\",")
    );
    f.revert(&mut doc, undo);
    assert_eq!(doc.buffer, JWS_JSON);

    // A string that becomes an x5c entry is read as one.
    let mut doc = f.json("{\"x5d\": [\"MAMCAQU=\"]}");
    assert_eq!(f.tree(&doc).len(), 3);
    let op = f.typed(&doc, &vec![0, 0], EditorKind::Tag, "x5c");
    let undo = f.apply(&mut doc, op);
    assert_eq!(
        f.tree(&doc)[2..],
        [
            "    string MAMCAQU= -> BER via Base64",
            "      Certificate: SEQUENCE",
            "        INTEGER 5"
        ]
    );
    f.revert(&mut doc, undo);
    assert_eq!(f.tree(&doc).len(), 3);
}

// ---------------------------------------------------------------- JOSE

#[test]
fn compact_jws_opens_segment_by_segment() {
    let f = Fixture::new();
    let mut doc = f.open(JWS);
    assert_eq!(doc.format, FormatId("jose"));
    let tree = f.tree(&doc);
    assert_eq!(
        tree,
        [
            "header: segment -> JSON via Base64url",
            "  object",
            "    typ: string JWT",
            "    alg: string HS256",
            "payload: segment -> JSON via Base64url",
            "  object",
            "    iss: string joe",
            "    exp: number 1300819380",
            "    http://example.com/is_root: boolean TRUE",
            "signature: segment",
        ]
    );
    assert_eq!(doc.count(Severity::Error), 0);
    assert_eq!(f.registry.encode_with(&doc, true), JWS);

    // A claim changed: the payload segment is encoded again, the others
    // are as they were.
    let exp = f.find(&doc, "exp");
    let op = f.typed(&doc, &exp, EditorKind::Number, "1900000000");
    let undo = f.apply(&mut doc, op);
    let text = String::from_utf8(doc.buffer.clone()).unwrap();
    let before = String::from_utf8_lossy(JWS).into_owned();
    let (old, new): (Vec<&str>, Vec<&str>) =
        (before.split('.').collect(), text.split('.').collect());
    assert_eq!((new[0], new[2]), (old[0], old[2]));
    assert_ne!(new[1], old[1]);
    let again = f.open(text.as_bytes());
    assert!(
        f.tree(&again)
            .contains(&"    exp: number 1900000000".to_string())
    );
    f.revert(&mut doc, undo);
    assert_eq!(doc.buffer, JWS);

    // Five segments are a JWE; only its header is JSON.
    let jwe = f.open(b"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..AAAA.BBBB.CCCC");
    let lines = f.tree(&jwe);
    assert_eq!(lines[0], "header: segment -> JSON via Base64url");
    assert_eq!(
        lines[4..],
        [
            "encrypted key: segment",
            "initialization vector: segment",
            "ciphertext: segment",
            "authentication tag: segment",
        ]
    );
    // A removed segment takes its dot along.
    let mut jwe = jwe;
    f.apply(
        &mut jwe,
        EditOp::Delete {
            parent: vec![],
            index: 4,
            count: 1,
        },
    );
    assert!(jwe.buffer.ends_with(b"..AAAA.BBBB."));
}

// ----------------------------------------------------------------- DER

#[test]
fn der_rules_are_checked_and_kept_current() {
    let f = Fixture::new();
    // A certificate is DER.
    let doc = f.open(CERT);
    assert!(f.rules(&doc).iter().all(|r| !r.starts_with("der.")));
    assert!(!doc.subtree_invalid(doc.roots[0]));
    assert_eq!(doc.rule_set, Some("der"));

    // Each rule, on the smallest encoding that breaks it.
    for (bytes, rule) in [
        ("30 80 0000", "der.length"),
        ("04 8101 aa", "der.length"),
        ("04 820001 aa", "der.length"),
        ("24 03 0401aa", "der.constructed"),
        ("01 01 01", "der.boolean"),
        ("03 02 04 0f", "der.bitstring"),
        ("17 0b 323630313331313230305a", "der.time"),
        ("18 11 32303236303133313132303030302e30 5a", "der.time"),
        ("31 06 020102 020101", "der.set-order"),
    ] {
        let doc = f.open_as(&hex(bytes), FormatId("ber"));
        assert_eq!(doc.count(Severity::Error), 0, "{bytes}");
        assert_eq!(f.rules(&doc), [rule], "{bytes}");
        assert!(doc.subtree_invalid(doc.roots[0]), "{bytes}");
    }

    // Edits move a document in and out of DER.
    let mut doc = f.open_as(&hex("31 06 020101 020102"), FormatId("ber"));
    assert!(f.rules(&doc).is_empty());
    let undo = f.apply(
        &mut doc,
        EditOp::Move {
            from: vec![0, 0],
            parent: vec![0],
            index: 1,
        },
    );
    assert_eq!(f.rules(&doc), ["der.set-order"]);
    f.revert(&mut doc, undo);
    assert!(f.rules(&doc).is_empty());
}

#[test]
fn canonical_form_makes_ber_der() {
    let f = Fixture::new();
    let ber = enctree::format::ber::Ber;
    // SET { INTEGER 2, BOOLEAN 01 } in the indefinite form, a constructed
    // OCTET STRING in two segments, a BIT STRING in two with unused bits,
    // and a padded length.
    let doc = f.open_as(
        &hex("30 80  31 80 020102 010101 0000  24 80 0401aa 0402bbcc 0000  23 09 03020001 030304f0ff  02 8101 05  0000"),
        FormatId("ber"),
    );
    assert_eq!(doc.count(Severity::Error), 0);
    let der = ber.canonical(&doc, doc.roots[0]).unwrap();
    assert_eq!(
        der,
        hex("30 16  31 06 0101ff 020102  04 03 aabbcc  03 04 04 01f0f0  02 01 05")
    );
    assert!(f.rules(&f.open_as(&der, FormatId("ber"))).is_empty());

    // A real BER file: the CMS with indefinite lengths.
    // Read as CMS, only its signed parts and certificates are held to
    // DER; as plain BER, all of it is.
    let mut cms = f.open(BER_CMS);
    assert!(!f.rules(&cms).contains(&"der.length"));
    f.registry
        .set_interpretation(&mut cms, enctree::core::InterpChoice::Off);
    assert!(f.rules(&cms).contains(&"der.length"));
    let der = ber.canonical(&cms, cms.roots[0]).unwrap();
    let again = f.open(&der);
    assert_eq!(again.count(Severity::Error), 0);
    assert!(f.rules(&again).iter().all(|r| !r.starts_with("der.")));
    // DER of DER is itself.
    assert_eq!(ber.canonical(&again, again.roots[0]).unwrap(), der);
    let cert = f.open(CERT);
    assert_eq!(ber.canonical(&cert, cert.roots[0]).unwrap(), CERT);
}

#[test]
fn canonical_setting_decides_how_changed_nodes_are_written() {
    let f = Fixture::new();
    // SEQUENCE (indefinite) { OCTET STRING with a padded length }.
    let original = hex("30 80 04 820001 aa 0000");
    let edit = |canonical: bool| {
        let mut doc = f.open_as(&original, FormatId("ber"));
        doc.canonical = canonical;
        f.apply(
            &mut doc,
            EditOp::SetValue {
                at: vec![0, 0],
                content: vec![0xbb, 0xcc],
            },
        );
        f.assert_in_sync(&doc);
        doc.buffer
    };
    // The style of the file is kept ...
    assert_eq!(edit(false), hex("30 80 04 820002 bbcc 0000"));
    // ... or what the edit touches becomes DER.
    assert_eq!(edit(true), hex("30 04 04 02 bbcc"));
}

// ----------------------------------------------------------- detection

#[test]
fn detection_tells_the_formats_apart() {
    let f = Fixture::new();
    let name = |bytes: &[u8]| f.registry.describe(&f.registry.detect(bytes)[0]);
    assert_eq!(name(CERT), "BER");
    assert_eq!(name(SIGN1), "CBOR");
    assert_eq!(name(JWS), "JOSE compact");
    assert_eq!(name(JWS_JSON), "JSON");
    assert_eq!(name(b"a2 01 02 03 04"), "hex → CBOR");
    assert_eq!(name(b"eyJhIjpbMSwyXX0"), "Base64 → JSON");
    // A byte string that only happens to be a few CBOR items is not
    // taken for a document.
    let doc = f.cbor("44 01020304");
    assert!(doc.node(doc.roots[0]).embedded.is_none());
}

// ------------------------------------------------------------ property

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Whatever the bytes, every format opens them and writes them back.
    #[test]
    fn any_bytes_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let f = Fixture::new();
        for format in [cbor::ID, json::ID, FormatId("jose")] {
            let doc = f.open_as(&bytes, format);
            prop_assert_eq!(f.registry.encode(&doc), bytes.clone());
            prop_assert_eq!(f.registry.encode_with(&doc, true), bytes.clone());
        }
    }

    /// Text made of JSON's own characters, well-formed or not.
    #[test]
    fn json_like_text_round_trips(text in "[\\[\\]{}:,\" \\n0-9a-z\\\\.-]{0,80}") {
        let f = Fixture::new();
        let doc = f.json(&text);
        prop_assert_eq!(f.registry.encode(&doc), text.as_bytes());
        // Every node can be removed and put back.
        let mut doc = doc;
        let mut paths = Vec::new();
        doc.walk(|path, _, _| paths.push(edit::path_of(&doc, path).unwrap()));
        for path in paths.into_iter().rev().take(6) {
            let (index, parent) = path.split_last().unwrap();
            let op = EditOp::Delete { parent: parent.to_vec(), index: *index, count: 1 };
            if let Ok(applied) = f.editor().apply(&mut doc, &op) {
                prop_assert_eq!(f.registry.encode(&doc), doc.buffer.clone());
                f.editor().revert(&mut doc, &applied.inverse).unwrap();
            }
        }
    }

    /// Canonical CBOR is a fixed point and breaks none of its own rules,
    /// whatever forms the item was written in.
    #[test]
    fn canonical_cbor_is_stable(bytes in cbor_item()) {
        let f = Fixture::new();
        let doc = f.open_as(&bytes, cbor::ID);
        prop_assert_eq!(doc.count(Severity::Error), 0);
        prop_assert_eq!(f.registry.encode_with(&doc, true), bytes.clone());
        let canonical = cbor::Cbor.canonical(&doc, doc.roots[0]).unwrap();
        let again = f.open_as(&canonical, cbor::ID);
        prop_assert_eq!(again.count(Severity::Error), 0);
        prop_assert!(f.rules(&again).iter().all(|r| !r.starts_with("det.")), "{:?}", f.rules(&again));
        prop_assert_eq!(cbor::Cbor.canonical(&again, again.roots[0]).unwrap(), canonical);
        // The same value either way, as far as notation tells.
        let plain = |d: &Document| cbor::diag::print(d, d.roots[0], usize::MAX).replace("_ ", "");
        // Keys that are rewritten can sort differently afterwards: maps
        // are compared only when nothing in the document was rewritten.
        let rewritten = f.rules(&doc).iter().any(|r| r.starts_with("det."));
        let reordered = f.rules(&doc).contains(&"det.map-order")
            || (rewritten && plain(&doc).contains('{'));
        if !reordered && !plain(&doc).contains("(") {
            prop_assert_eq!(plain(&again), plain(&doc));
        }

        // Every node can be removed and put back, to the byte.
        let mut doc = doc;
        let mut paths = Vec::new();
        doc.walk(|path, _, _| paths.push(edit::path_of(&doc, path).unwrap()));
        for path in paths.into_iter().rev().take(8) {
            let (index, parent) = path.split_last().unwrap();
            let op = EditOp::Delete { parent: parent.to_vec(), index: *index, count: 1 };
            if let Ok(applied) = f.editor().apply(&mut doc, &op) {
                prop_assert_eq!(f.open_as(&doc.buffer, cbor::ID).count(Severity::Error), 0);
                f.editor().revert(&mut doc, &applied.inverse).unwrap();
                prop_assert_eq!(&doc.buffer, &bytes);
            }
        }
    }
}

/// A head whose argument is written in up to `widen` sizes more than it
/// needs.
fn head(major: u8, arg: u64, widen: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let style = (cbor::minimal_info(arg).max(23) + widen).min(27);
    cbor::write_head(major, style, arg, &mut out);
    out
}

/// One well-formed CBOR item in any of the forms the encoding allows.
fn cbor_item() -> impl Strategy<Value = Vec<u8>> {
    let leaf = prop_oneof![
        (0u8..2, any::<u64>(), 0u8..3).prop_map(|(major, arg, widen)| head(
            major,
            arg >> (arg % 64),
            widen
        )),
        (proptest::collection::vec(any::<u8>(), 0..6), 0u8..2).prop_map(|(bytes, widen)| [
            head(2, bytes.len() as u64, widen),
            bytes
        ]
        .concat()),
        ("[a-z]{0,6}", 0u8..2).prop_map(|(text, widen)| [
            head(3, text.len() as u64, widen),
            text.into_bytes()
        ]
        .concat()),
        prop_oneof![Just(0xf4u8), Just(0xf5), Just(0xf6), Just(0xf7), Just(0xe0)]
            .prop_map(|b| vec![b]),
        any::<u16>().prop_map(|bits| [&[0xf9][..], &bits.to_be_bytes()].concat()),
        any::<f32>().prop_map(|v| [&[0xfa][..], &v.to_bits().to_be_bytes()].concat()),
        any::<f64>().prop_map(|v| [&[0xfb][..], &v.to_bits().to_be_bytes()].concat()),
    ];
    leaf.prop_recursive(4, 24, 4, |inner| {
        let items = proptest::collection::vec(inner.clone(), 0..4);
        prop_oneof![
            (items.clone(), 0u8..3, any::<bool>()).prop_map(|(items, widen, indefinite)| {
                if indefinite {
                    [vec![0x9f], items.concat(), vec![0xff]].concat()
                } else {
                    [head(4, items.len() as u64, widen), items.concat()].concat()
                }
            }),
            (
                proptest::collection::vec((inner.clone(), inner.clone()), 0..3),
                any::<bool>()
            )
                .prop_map(|(entries, indefinite)| {
                    let count = entries.len() as u64;
                    let body: Vec<u8> = entries
                        .into_iter()
                        .flat_map(|(k, v)| [k, v].concat())
                        .collect();
                    if indefinite {
                        [vec![0xbf], body, vec![0xff]].concat()
                    } else {
                        [head(5, count, 0), body].concat()
                    }
                }),
            (inner.clone(), any::<u32>(), 0u8..2).prop_map(|(item, tag, widen)| [
                head(6, u64::from(tag), widen),
                item
            ]
            .concat()),
            proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..4), 0..3).prop_map(
                |chunks| {
                    let body: Vec<u8> = chunks
                        .into_iter()
                        .flat_map(|c| [head(2, c.len() as u64, 0), c].concat())
                        .collect();
                    [vec![0x5f], body, vec![0xff]].concat()
                }
            ),
        ]
    })
}
