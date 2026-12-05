//! User schemas: ASN.1 modules compiled to the schema tables, and CDDL
//! for CBOR.
#![cfg(all(feature = "ber", feature = "pem", feature = "cbor"))]

use enctree::core::{Confidence, Document, FormatId, InterpChoice, NodeId, Source};
use enctree::format::DecodeOpts;
use enctree::interpret::schema::{oid, tlv};
use enctree::interpret::user;
use enctree::registry::{Candidate, Registry};

const CERT: &[u8] = include_bytes!("data/cert.der");
const PKIX: &str = include_str!("schemas/pkix-excerpt.asn");

struct Fixture {
    registry: Registry,
    opts: DecodeOpts,
    warnings: Vec<String>,
}

fn sources(texts: &[&str]) -> Vec<(String, String)> {
    texts
        .iter()
        .enumerate()
        .map(|(i, text)| (format!("schema{i}"), text.to_string()))
        .collect()
}

impl Fixture {
    fn new(asn1: &[&str], cddl: &[&str]) -> Self {
        let schemas = user::compile(&sources(asn1), &sources(cddl)).unwrap();
        let mut registry = Registry::builtin();
        registry.add_interpreters(schemas.interpreters);
        Fixture {
            registry,
            opts: DecodeOpts::default(),
            warnings: schemas.warnings,
        }
    }

    fn open(&self, bytes: &[u8], format: &'static str) -> Document {
        let candidate = Candidate {
            wrapper: None,
            format: FormatId(format),
            confidence: Confidence::None,
        };
        self.registry
            .open_as(Source::from_bytes(bytes.to_vec()), &candidate, &self.opts)
    }

    /// Opens bytes and reads them as a kind.
    fn read(&self, bytes: &[u8], format: &'static str, kind: &'static str) -> Document {
        let mut doc = self.open(bytes, format);
        self.registry
            .set_interpretation(&mut doc, InterpChoice::User(kind));
        self.registry.expand_missing(&mut doc, &self.opts, 0);
        doc
    }
}

/// The nodes of a layer in tree order with their labels: `name` or
/// `name:description`, and `=meaning` where there is one.
fn labels(doc: &Document) -> Vec<String> {
    doc.tree_order()
        .into_iter()
        .filter_map(|id| doc.node(id).label.as_ref())
        .map(|label| {
            let mut text = label.name.clone();
            if let Some(description) = &label.description {
                text.push_str(&format!(":{description}"));
            }
            if let Some(meaning) = &label.meaning {
                text.push_str(&format!("={meaning}"));
            }
            text
        })
        .collect()
}

fn problems(doc: &Document, set: &str) -> Vec<String> {
    let mut found = Vec::new();
    for id in doc.tree_order() {
        for d in &doc.node(id).diagnostics {
            if d.rule_id.starts_with(set) {
                found.push(d.message.clone());
            }
        }
    }
    found
}

fn find(doc: &Document, name: &str) -> NodeId {
    doc.tree_order()
        .into_iter()
        .find(|id| doc.node(*id).label.as_ref().is_some_and(|l| l.name == name))
        .unwrap_or_else(|| panic!("no node named {name}: {:?}", labels(doc)))
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn int(n: u8) -> Vec<u8> {
    tlv(0x02, &[n])
}

#[test]
fn a_module_from_an_rfc_reads_a_certificate() {
    let f = Fixture::new(&[PKIX], &[]);
    assert_eq!(f.warnings, Vec::<String>::new());
    let doc = f.read(CERT, "ber", "PKIXExcerpt.Certificate");
    assert_eq!(doc.interp.active.len(), 1);
    assert_eq!(problems(&doc, "asn1"), Vec::<String>::new());
    let got = labels(&doc);
    eprintln!("{got:#?}");
    for name in [
        "Certificate",
        "tbsCertificate:TBSCertificate",
        "serialNumber:CertificateSerialNumber",
        "signatureAlgorithm:AlgorithmIdentifier",
        "extensions:Extensions",
        "extnID",
    ] {
        assert!(got.iter().any(|l| l == name), "{name} in {got:#?}");
    }
    assert!(got.iter().any(|l| l.starts_with("version:Version=v3")));
    // The same names as the built-in tables give.
    let builtin = f.read(CERT, "ber", "Certificate");
    let own: Vec<String> = labels(&builtin);
    let names = |all: &[String]| -> Vec<String> {
        all.iter()
            .map(|l| l.split([':', '=']).next().unwrap().to_string())
            .collect()
    };
    let (user_names, builtin_names) = (names(&got), names(&own));
    for name in [
        "tbsCertificate",
        "issuer",
        "validity",
        "subjectPublicKeyInfo",
    ] {
        assert!(user_names.contains(&name.to_string()));
        assert!(builtin_names.contains(&name.to_string()));
    }
}

fn cbor(diagnostic: &str) -> Vec<u8> {
    enctree::format::cbor::diag::parse(diagnostic, false).unwrap()
}

const CLAIMS: &str = r#"
claims = {
  iss => tstr,
  ? exp => uint,
  alg-entry,
  nested: [* point],
  ? data: bstr .cbor inner,
  * tstr => any,
}
iss = 1
exp = 4
alg-entry = ( alg => es256 / eddsa )
alg = 3
es256 = -7
eddsa = -8
point = [x: int, y: int, ? label: tstr]
inner = { "v": uint .size 1 }
"#;

#[test]
fn cddl_names_a_map() {
    let f = Fixture::new(&[], &[CLAIMS]);
    assert_eq!(f.warnings, Vec::<String>::new());
    let bytes = cbor(
        r#"{1: "me", 4: 100, 3: -7, "nested": [[1, 2], [3, 4, "p"]], "data": h'A1617605', "more": true}"#,
    );
    // The first rule of the file is proposed without being asked for.
    let doc = f.open(&bytes, "cbor");
    assert_eq!(doc.interp.active.len(), 1, "{:?}", doc.interp.active);
    assert_eq!(problems(&doc, "cddl"), Vec::<String>::new());
    let got = labels(&doc);
    eprintln!("{got:#?}");
    assert_eq!(got[0], "claims");
    for name in ["iss", "exp", "alg", "point", "x", "y", "label"] {
        assert!(
            got.iter().any(|l| l.split([':', '=']).next() == Some(name)),
            "{name} in {got:#?}"
        );
    }
    // A value that a rule gives a name is known by it.
    assert!(got.contains(&"es256".to_string()), "{got:#?}");
    // The byte string that `.cbor` says holds CBOR opens as its rule.
    let data = doc
        .tree_order()
        .into_iter()
        .find(|id| doc.node(*id).embedded.is_some())
        .expect("an embedded document");
    let inner = &doc.node(data).embedded.as_ref().unwrap().doc;
    assert_eq!(labels(inner), ["inner"]);
    assert_eq!(problems(inner, "cddl"), Vec::<String>::new());
}

/// The problems a document read as the first rule of a schema has.
fn cddl_problems(schema: &str, diagnostic: &str) -> Vec<String> {
    let f = Fixture::new(&[], &[schema]);
    let doc = f.read(&cbor(diagnostic), "cbor", "schema0#root");
    assert_eq!(doc.interp.active.len(), 1);
    problems(&doc, "cddl")
}

fn cddl_fits(schema: &str, diagnostic: &str) -> bool {
    cddl_problems(schema, diagnostic).is_empty()
}

#[test]
fn cddl_reports_what_does_not_fit() {
    let schema = r#"
        root = { name: tstr, age: uint .le 150, ? id: bstr .size 4, tags: [+ tstr] }
    "#;
    assert!(cddl_fits(
        schema,
        r#"{"name": "a", "age": 3, "tags": ["x"]}"#
    ));
    assert_eq!(
        cddl_problems(schema, r#"{"name": 1, "age": 3, "tags": ["x"]}"#),
        ["tstr expected, found an integer"]
    );
    assert_eq!(
        cddl_problems(schema, r#"{"name": "a", "tags": ["x"], "extra": 1}"#),
        ["age is missing", "not expected here"]
    );
    assert_eq!(
        cddl_problems(schema, r#"{"name": "a", "age": 200, "tags": ["x"]}"#),
        ["does not meet .le 150"]
    );
    assert_eq!(
        cddl_problems(
            schema,
            r#"{"name": "a", "age": 2, "id": h'0102', "tags": ["x"]}"#
        ),
        ["does not meet .size 4"]
    );
    assert_eq!(
        cddl_problems(schema, r#"{"name": "a", "age": 2, "tags": []}"#),
        ["tstr is missing"]
    );
    assert_eq!(
        cddl_problems(schema, r#"{"name": "a", "age": 2, "tags": ["x", 5]}"#),
        ["not expected here"]
    );
    // A document that does not fit is not proposed to be of the schema.
    let f = Fixture::new(&[], &[schema]);
    let doc = f.open(&cbor(r#"{"name": 1}"#), "cbor");
    assert!(doc.interp.active.is_empty());
}

#[test]
fn cddl_types() {
    // Arrays: an entry gives back what a later one needs.
    assert!(cddl_fits("root = [* int, int]", "[1, 2, 3]"));
    assert!(cddl_fits(
        "root = [* int, tstr, ? int]",
        r#"[1, 2, "a", 3]"#
    ));
    assert!(!cddl_fits("root = [2*3 int]", "[1]"));
    assert!(cddl_fits("root = [2*3 int]", "[1, 2, 3]"));
    assert!(!cddl_fits("root = [2*3 int]", "[1, 2, 3, 4]"));
    // Groups, by name and in brackets, with choices and occurrences.
    let pairs = "root = [* pair]\npair = (name: tstr, value: int // flag: bool)";
    assert!(cddl_fits(pairs, r#"["a", 1, true, "b", 2]"#));
    assert!(!cddl_fits(pairs, r#"["a", 1, "b"]"#));
    assert!(cddl_fits(
        "root = [int, * (tstr, int)]",
        r#"[0, "a", 1, "b", 2]"#
    ));
    // Choices added to with /= and //=.
    let choices =
        "root = [kind, extra]\nkind = 1\nkind /= 2\nextra = (int)\nextra //= (tstr, tstr)";
    assert!(cddl_fits(choices, "[2, 5]"));
    assert!(cddl_fits(choices, r#"[1, "a", "b"]"#));
    assert!(!cddl_fits(choices, "[3, 5]"));
    // Ranges, values, tags and the prelude.
    let schema = r#"
        root = [0..10, -1...1, 1.5, "v", h'0102', #6.42(tstr), tdate, bool / nil, float, ~tagged]
        tagged = #6.99(uint)
    "#;
    assert!(cddl_fits(
        schema,
        r#"[10, 0, 1.5, "v", h'0102', 42("x"), 0("2026-01-01T00:00:00Z"), null, 2.5, 7]"#
    ));
    assert!(!cddl_fits(
        schema,
        r#"[11, 0, 1.5, "v", h'0102', 42("x"), 0("2026-01-01T00:00:00Z"), null, 2.5, 7]"#
    ));
    assert!(!cddl_fits(
        schema,
        r#"[10, 1, 1.5, "v", h'0102', 42("x"), 0("2026-01-01T00:00:00Z"), null, 2.5, 7]"#
    ));
    assert!(!cddl_fits(
        schema,
        r#"[10, 0, 1.5, "v", h'0102', 43("x"), 0("2026-01-01T00:00:00Z"), null, 2.5, 7]"#
    ));
    // Generics.
    let generic = "root = [both<tstr, int>, both<int, int>]\nboth<A, B> = [A, B]";
    assert!(cddl_fits(generic, r#"[["a", 1], [2, 3]]"#));
    assert!(!cddl_fits(generic, r#"[["a", 1], ["b", 3]]"#));
    // A choice taken from a group, and a map with a cut.
    let colours = "root = { colour: &(red: 1, green: 2), ? \"n\" ^ => int, * tstr => tstr }";
    assert!(cddl_fits(colours, r#"{"colour": 2, "other": "x"}"#));
    assert!(!cddl_fits(colours, r#"{"colour": 3}"#));
    assert!(!cddl_fits(colours, r#"{"colour": 1, "n": "text"}"#));
    // Unwrapping a map into another.
    let unwrapped = "root = { ~base, extra: int }\nbase = { name: tstr }";
    assert!(cddl_fits(unwrapped, r#"{"name": "a", "extra": 1}"#));
    assert!(!cddl_fits(unwrapped, r#"{"extra": 1}"#));
}

#[test]
fn cddl_survives_deep_and_long_documents() {
    let f = Fixture::new(&[], &["root = [* root] / int"]);
    let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
    let doc = f.open(&cbor(&deep), "cbor");
    assert_eq!(doc.interp.active.len(), 1);
    assert_eq!(problems(&doc, "cddl"), Vec::<String>::new());
    // Longer than can be matched by trying again: each entry takes what
    // fits.
    let f = Fixture::new(&[], &["root = [* int, tstr]"]);
    let long = format!("[{}\"end\"]", "1, ".repeat(20_000));
    let doc = f.open(&cbor(&long), "cbor");
    assert_eq!(doc.interp.active.len(), 1);
    // A schema that could take for ever gives up instead.
    let f = Fixture::new(
        &[],
        &["root = [* a, * a, * a, * a, * a, tstr]\na = (* int)"],
    );
    let doc = f.read(
        &cbor(&format!("[{}2]", "1, ".repeat(300))),
        "cbor",
        "schema0#root",
    );
    assert!(!problems(&doc, "cddl").is_empty());
}

#[test]
fn cddl_that_cannot_be_read_is_refused() {
    for (text, message) in [
        ("root = {", "expected"),
        ("root = [int", "\"]\" expected"),
        ("root = int\nroot = tstr", "defined twice"),
        ("; nothing", "no rule"),
        ("root = \"open", "never closed"),
        ("root = #9", "major type"),
    ] {
        let error = user::compile(&[], &sources(&[text]))
            .err()
            .unwrap_or_default();
        assert!(error.contains(message), "{text}: {error}");
    }
    // What nothing defines is said, and matches nothing.
    let schemas = user::compile(&[], &sources(&["root = [known, unknown]\nknown = int"])).unwrap();
    assert_eq!(
        schemas.warnings,
        ["schema0: unknown is not defined: it matches nothing"]
    );
}

fn ctx(number: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xa0 | number, content)
}

const TICKETS: &str = r#"
Tickets DEFINITIONS EXPLICIT TAGS ::= BEGIN

Ticket ::= [APPLICATION 1] SEQUENCE {
    tkt-vno  [0] INTEGER (5),
    realm    [1] Realm,
    flags    [2] TicketFlags OPTIONAL,
    kind     [3] Kind DEFAULT plain,
    name     [4] PrincipalName
}

Realm ::= GeneralString

TicketFlags ::= BIT STRING { reserved(0), forwardable(1), proxiable(3) }

Kind ::= ENUMERATED { plain(0), fancy(1), ..., newer(5) }

PrincipalName ::= SEQUENCE {
    name-type    [0] INTEGER (-5..max-type),
    name-string  [1] SEQUENCE SIZE (1..2) OF GeneralString
}

max-type INTEGER ::= 5

END
"#;

fn ticket(version: u8, names: usize) -> Vec<u8> {
    let name = seq(&[ctx(0, &int(1)), ctx(1, &seq(&vec![tlv(0x1b, b"a"); names]))]);
    let body = seq(&[
        ctx(0, &int(version)),
        ctx(1, &tlv(0x1b, b"EXAMPLE")),
        ctx(2, &tlv(0x03, &[0x05, 0x40])),
        ctx(3, &tlv(0x0a, &[1])),
        ctx(4, &name),
    ]);
    tlv(0x61, &body)
}

#[test]
fn application_tags_named_values_and_constraints() {
    let f = Fixture::new(&[TICKETS], &[]);
    assert_eq!(f.warnings, Vec::<String>::new());
    // A type nothing else refers to is proposed for what fits it.
    let doc = f.open(&ticket(5, 2), "ber");
    assert_eq!(doc.interp.active.len(), 1);
    assert_eq!(doc.interp.active[0].1, "Tickets.Ticket");
    assert_eq!(
        f.registry.kind_name(FormatId("ber"), "Tickets.Ticket"),
        Some("Ticket (Tickets)")
    );
    assert_eq!(problems(&doc, "asn1"), Vec::<String>::new());
    let got = labels(&doc);
    for label in [
        "Ticket",
        "realm:Realm",
        "flags:TicketFlags=forwardable",
        "kind:Kind=fancy",
        "name:PrincipalName",
        "name-type",
        "name-string",
    ] {
        assert!(got.iter().any(|l| l == label), "{label} in {got:#?}");
    }
    // The bits and values the schema names reach the editors.
    let reading = f.registry.read(&doc);
    assert_eq!(reading.notes.bits.len(), 1);
    assert_eq!(
        reading.notes.bits[0].1,
        ["reserved", "forwardable", "bit 2", "proxiable"]
    );
    assert!(
        reading
            .notes
            .values
            .iter()
            .any(|(_, names)| names.contains(&(5, "newer")))
    );

    // Constraints: a single value, and the number of elements.
    let doc = f.read(&ticket(4, 3), "ber", "Tickets.Ticket");
    assert_eq!(
        problems(&doc, "asn1"),
        ["value 4 is outside 5", "size 3 is outside 1..2"]
    );
    // What does not fit is not proposed.
    let doc = f.open(&ticket(4, 3), "ber");
    assert!(doc.interp.active.is_empty());
    // A document a built-in kind recognises stays what it is.
    let doc = f.open(CERT, "ber");
    assert_eq!(doc.interp.active[0].1, "Certificate");
}

const BASE: &str = r#"
Base DEFINITIONS IMPLICIT TAGS ::= BEGIN
EXPORTS ALL;
Header ::= SEQUENCE { version INTEGER, id [0] OCTET STRING OPTIONAL }
Which ::= CHOICE { a [0] INTEGER, b [1] UTF8String }
END
"#;

const MAIN: &str = r#"
Main DEFINITIONS IMPLICIT TAGS ::= BEGIN
IMPORTS Header, Which FROM Base
        AlgorithmIdentifier FROM PKIX1Explicit88 { iso(1) 2 3 }
        Missing FROM Nowhere;

Message ::= SEQUENCE {
    COMPONENTS OF Header,
    which   [1] Which,              -- a tag on a CHOICE is explicit
    alg     AlgorithmIdentifier,    -- from the built-in tables
    props   [2] Props,
    wrapped OCTET STRING (CONTAINING Header),
    rest    Missing OPTIONAL
}

Props ::= SET { size [0] INTEGER, label [1] UTF8String OPTIONAL, on BOOLEAN }

END
"#;

#[test]
fn modules_import_from_each_other_and_from_the_built_in_tables() {
    let f = Fixture::new(&[BASE, MAIN], &[]);
    assert_eq!(
        f.warnings,
        ["schema1: Main: Missing is imported from Nowhere, which is not loaded: read as ANY"]
    );
    let bytes = seq(&[
        int(1),
        tlv(0x80, &[0xaa]),
        ctx(1, &tlv(0x80, &[7])),
        seq(&[oid("2.5.4.3")]),
        // A SET in another order than the module lists it.
        ctx(2, &[tlv(0x01, &[0xff]), tlv(0x80, &[9])].concat()),
        tlv(0x04, &seq(&[int(2)])),
    ]);
    let doc = f.read(&bytes, "ber", "Main.Message");
    assert_eq!(problems(&doc, "asn1"), Vec::<String>::new());
    let got = labels(&doc);
    for label in [
        "Message",
        "version",
        "id",
        "which",
        "which:Which=7",
        "alg:AlgorithmIdentifier",
        "algorithm",
        "props:Props",
        "size=9",
        "on",
        "wrapped",
    ] {
        assert!(got.iter().any(|l| l == label), "{label} in {got:#?}");
    }
    // The OCTET STRING opens as the type it is said to contain.
    let wrapped = find(&doc, "wrapped");
    let inner = &doc.node(wrapped).embedded.as_ref().expect("nested").doc;
    assert_eq!(inner.interp.active[0].1, "Base.Header");
    assert_eq!(labels(inner), ["Header", "version"]);

    // What is missing from a SET, and what does not belong in one.
    let bytes = seq(&[
        int(1),
        ctx(1, &tlv(0x80, &[7])),
        seq(&[oid("2.5.4.3")]),
        ctx(2, &[tlv(0x80, &[9]), tlv(0x82, &[0])].concat()),
        tlv(0x04, &seq(&[int(2)])),
    ]);
    let doc = f.read(&bytes, "ber", "Main.Message");
    assert_eq!(
        problems(&doc, "asn1"),
        ["on is missing", "not expected here in Props"]
    );
    // What can be added is offered with its tag.
    let reading = f.registry.read(&doc);
    let missing: Vec<(&str, &[u8])> = reading
        .notes
        .missing
        .iter()
        .map(|m| (m.name, m.bytes.as_slice()))
        .collect();
    assert!(missing.contains(&("id", &[0x80, 0x00][..])), "{missing:?}");
    assert!(
        missing.contains(&("label", &[0x81, 0x00][..])),
        "{missing:?}"
    );
    assert!(
        missing.contains(&("on", &[0x01, 0x01, 0x00][..])),
        "{missing:?}"
    );
}

#[test]
fn automatic_tags_and_extensions() {
    let module = r#"
        Auto DEFINITIONS AUTOMATIC TAGS ::= BEGIN
        Rec ::= SEQUENCE {
            a INTEGER,
            b BOOLEAN OPTIONAL,
            c CHOICE { x INTEGER, y NULL },
            ...,
            [[ 2: d UTF8String, e INTEGER ]]
        }
        Plain ::= SEQUENCE { a [5] INTEGER, b BOOLEAN }
        END
    "#;
    let f = Fixture::new(&[module], &[]);
    assert_eq!(f.warnings, Vec::<String>::new());
    let bytes = seq(&[tlv(0x80, &[5]), ctx(2, &tlv(0x80, &[1]))]);
    let doc = f.read(&bytes, "ber", "Auto.Rec");
    assert_eq!(problems(&doc, "asn1"), Vec::<String>::new());
    // The tag around a CHOICE and the alternative in it.
    assert_eq!(labels(&doc), ["Rec", "a=5", "c", "c:x=1"]);
    // An addition is there or not; a required field is required.
    let doc = f.read(&seq(&[tlv(0x80, &[5]), tlv(0x83, b"t")]), "ber", "Auto.Rec");
    assert_eq!(problems(&doc, "asn1"), ["c is missing"]);
    // A tag written in the text switches automatic tagging off for
    // its type, and is implicit.
    let doc = f.read(
        &seq(&[tlv(0x85, &[5]), tlv(0x01, &[0])]),
        "ber",
        "Auto.Plain",
    );
    assert_eq!(problems(&doc, "asn1"), Vec::<String>::new());
}

#[test]
fn what_cannot_be_read_is_skipped_and_said() {
    let module = r#"
        Modern { 1 2 3 } DEFINITIONS IMPLICIT TAGS ::= BEGIN
        ALGORITHM ::= CLASS {
            &id    OBJECT IDENTIFIER UNIQUE,
            &Type  OPTIONAL
        } WITH SYNTAX { OID &id [PARMS &Type] }

        Algorithms ALGORITHM ::= { { OID id-one PARMS NULL }, ... }

        AlgorithmIdentifier{ALGORITHM:Set} ::= SEQUENCE {
            algorithm   ALGORITHM.&id({Set}),
            parameters  ALGORITHM.&Type({Set}{@algorithm}) OPTIONAL
        }

        Signed ::= SEQUENCE {
            alg    AlgorithmIdentifier{{Algorithms}},
            raw    SEQUENCE {
                id     ALGORITHM.&id({Algorithms}),
                value  ALGORITHM.&Type({Algorithms}{@.id}) OPTIONAL
            },
            count  INTEGER (0..MAX, ...),
            broken ::= nonsense
        }

        Fine ::= SEQUENCE { n INTEGER (1..10), s IA5String (SIZE (2)) }

        id-one OBJECT IDENTIFIER ::= { iso(1) member-body(2) 99999 7 }
        id-two OBJECT IDENTIFIER ::= { id-one two(2) }
        END
    "#;
    let schemas = user::compile(&sources(&[module]), &[]).unwrap();
    let said = schemas.warnings.join("\n");
    for part in [
        "ALGORITHM is skipped: information object classes are not supported",
        "Algorithms is skipped: information objects and value sets are not supported",
        "AlgorithmIdentifier is skipped: parameterised definitions are not supported",
        "Signed: AlgorithmIdentifier is used with parameters, which are not supported",
        "Signed is skipped",
    ] {
        assert!(said.contains(part), "{part} in {said}");
    }
    assert_eq!(schemas.warnings.len(), 5, "{said}");
    assert_eq!(schemas.summary, ["ASN.1 module Modern: 1 types"]);
    // The values of object identifiers give the registry names.
    assert_eq!(
        enctree::oid::lookup("1.2.99999.7").map(|e| e.name),
        Some("id-one")
    );
    assert_eq!(
        enctree::oid::lookup("1.2.99999.7.2").map(|e| e.name),
        Some("id-two")
    );
    assert_eq!(
        enctree::oid::lookup("1.3.6.1.5.5.7.99.1").map(|e| e.name),
        {
            user::compile(&sources(&[PKIX]), &[]).unwrap();
            Some("id-example-policy")
        }
    );

    let mut registry = Registry::builtin();
    registry.add_interpreters(schemas.interpreters);
    let f = Fixture {
        registry,
        opts: DecodeOpts::default(),
        warnings: Vec::new(),
    };
    let doc = f.read(&seq(&[int(11), tlv(0x16, b"abc")]), "ber", "Modern.Fine");
    assert_eq!(
        problems(&doc, "asn1"),
        ["value 11 is outside 1..10", "size 3 is outside 2"]
    );

    // A file without a module is said to be one.
    let schemas = user::compile(&sources(&["just some text"]), &[]).unwrap();
    assert_eq!(schemas.warnings, ["schema0: no ASN.1 module found"]);
    assert!(schemas.interpreters.is_empty());
}

mod no_panics {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        /// Schemas with pieces cut out or doubled still compile to
        /// something, or are refused; documents are read against what
        /// is left.
        #[test]
        fn damaged_schemas(cut in 0usize..4000, len in 0usize..80, double in any::<bool>(), data in proptest::collection::vec(any::<u8>(), 0..64)) {
            for (text, cddl) in [(PKIX, false), (TICKETS, false), (MAIN, false), (CLAIMS, true)] {
                let chars: Vec<char> = text.chars().collect();
                let from = cut % chars.len();
                let to = (from + len).min(chars.len());
                let mut damaged: String = chars[..from].iter().collect();
                if double {
                    damaged.extend(&chars[from..to]);
                    damaged.extend(&chars[from..to]);
                }
                damaged.extend(&chars[to..]);
                let source = sources(&[&damaged]);
                let compiled = if cddl {
                    user::compile(&[], &source)
                } else {
                    user::compile(&source, &[])
                };
                let Ok(schemas) = compiled else { continue };
                let mut registry = Registry::builtin();
                let kinds: Vec<_> = schemas.interpreters.iter().flat_map(|i| i.kinds()).collect();
                registry.add_interpreters(schemas.interpreters);
                let f = Fixture { registry, opts: DecodeOpts::default(), warnings: Vec::new() };
                let format = if cddl { "cbor" } else { "ber" };
                let sample = if cddl { cbor(r#"{1: "me", 3: -7, "nested": [[1, 2]]}"#) } else { ticket(5, 1) };
                for kind in kinds.iter().take(6) {
                    f.read(&sample, format, kind.id);
                    f.read(&data, format, kind.id);
                }
            }
        }
    }
}

mod interface {
    use super::*;
    use enctree::tui::ui;
    use enctree::tui::{App, Mode};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    struct Screen {
        app: App,
        terminal: Terminal<TestBackend>,
    }

    impl Screen {
        fn key(&mut self, code: KeyCode) {
            self.app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
            self.terminal
                .draw(|frame| ui::draw(frame, &mut self.app))
                .unwrap();
        }

        fn text(&self) -> String {
            let buffer = self.terminal.backend().buffer();
            (0..buffer.area.height)
                .map(|y| {
                    let line: String = (0..buffer.area.width)
                        .map(|x| buffer[(x, y)].symbol())
                        .collect();
                    line + "\n"
                })
                .collect()
        }

        /// Chooses the item of the open dialog that contains `label`.
        fn pick(&mut self, label: &str) {
            let Mode::Picker(picker) = &mut self.app.mode else {
                panic!("no dialog open");
            };
            let labels: Vec<String> = picker.items.iter().map(|i| i.label.clone()).collect();
            picker.selected = labels
                .iter()
                .position(|l| l.contains(label))
                .unwrap_or_else(|| panic!("no item {label} in {labels:?}"));
            self.key(KeyCode::Enter);
        }
    }

    #[test]
    fn the_types_of_a_schema_are_offered_and_shown() {
        let f = Fixture::new(&[TICKETS, PKIX], &[CLAIMS]);
        let docs = vec![
            f.open(&ticket(4, 1), "ber"),
            f.open(&cbor(r#"{1: "me", 3: -8, "nested": []}"#), "cbor"),
        ];
        let mut s = Screen {
            app: App::new(f.registry, docs),
            terminal: Terminal::new(TestBackend::new(140, 44)).unwrap(),
        };
        // The version is not the one the schema asks for: nothing is
        // proposed, and the type can still be chosen.
        s.key(KeyCode::Char('f'));
        s.pick("Ticket (Tickets)");
        let text = s.text();
        assert!(text.contains("read as Ticket (Tickets)"), "{text}");
        s.key(KeyCode::Home);
        s.app
            .handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::SHIFT));
        s.key(KeyCode::Down);
        let text = s.text();
        for part in ["tkt-vno", "realm", "flags", "forwardable", "kind", "fancy"] {
            assert!(text.contains(part), "{part} in {text}");
        }
        s.key(KeyCode::Char('v'));
        assert!(s.text().contains("value 4 is outside 5"), "{}", s.text());
        s.key(KeyCode::Esc);
        // The types of the other module are there too.
        s.key(KeyCode::Char('f'));
        s.pick("TBSCertificate (PKIXExcerpt)");
        assert!(s.text().contains("read as TBSCertificate (PKIXExcerpt)"));

        // The CBOR document was read as the first rule of the CDDL file.
        s.app
            .handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::ALT));
        s.key(KeyCode::Down);
        let text = s.text();
        for part in ["claims (schema0)", "iss", "alg", "eddsa"] {
            assert!(text.contains(part), "{part} in {text}");
        }
    }
}

#[test]
fn schemas_that_hold_themselves_end() {
    let module = r#"
        Loops DEFINITIONS IMPLICIT TAGS ::= BEGIN
        A ::= A
        B ::= [0] B
        C ::= CHOICE { c C, n NULL }
        D ::= SEQUENCE { d D }
        E ::= SEQUENCE { e [1] E OPTIONAL, list SEQUENCE OF E }
        END
    "#;
    let f = Fixture::new(&[module], &[]);
    let nested = seq(&[seq(&[ctx(1, &seq(&[seq(&[])])), seq(&[])])]);
    for kind in ["Loops.A", "Loops.B", "Loops.C", "Loops.D", "Loops.E"] {
        for bytes in [tlv(0x80, &[1]), tlv(0x05, &[]), nested.clone()] {
            let doc = f.read(&bytes, "ber", kind);
            // What a node could still hold is worked out too.
            f.registry.read(&doc);
            f.registry.templates(&doc, None);
        }
    }
    let deep = format!("root = {}int{}", "[".repeat(5000), "]".repeat(5000));
    let error = user::compile(&[], &sources(&[&deep])).err().unwrap();
    assert!(error.contains("nested too deep"), "{error}");
    let deep = format!(
        "M DEFINITIONS ::= BEGIN A ::= {} NULL END",
        "SEQUENCE OF ".repeat(5000)
    );
    let schemas = user::compile(&sources(&[&deep]), &[]).unwrap();
    assert!(schemas.warnings[0].contains("nested too deep"));
    for rules in [
        "root = root",
        "root = [root]",
        "root = (root)",
        "root = [g]\ng = (g)",
        "root = x<int>\nx<T> = [x<[T]>]",
    ] {
        let f = Fixture::new(&[], &[rules]);
        f.read(&cbor("[[1]]"), "cbor", "schema0#root");
    }
}
