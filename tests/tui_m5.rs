//! The semantic views through the interface: names and meanings in the
//! tree, the choice of interpretation, named bits and values, fields
//! the schema offers, and verification.
#![cfg(all(
    feature = "ber",
    feature = "pem",
    feature = "cbor",
    feature = "json",
    feature = "jose"
))]
// Some of the samples are only there to be verified.
#![cfg_attr(not(feature = "verify"), allow(dead_code))]

use enctree::core::{Document, Source};
use enctree::format::DecodeOpts;
use enctree::interpret::SIGNATURE_RULE;
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const CERT: &[u8] = include_bytes!("data/cert.der");
const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");
const SIGN1: &[u8] = include_bytes!("data/sign1-es256.cose");
const SIGN1_UNTAGGED: &[u8] = include_bytes!("data/sign1-untagged.cose");
const COSE_KEY: &[u8] = include_bytes!("data/key.cose");
const JWS: &[u8] = include_bytes!("data/rfc7515-a1.jws");

fn open(registry: &Registry, bytes: &[u8]) -> Document {
    registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

struct Screen {
    app: App,
    terminal: Terminal<TestBackend>,
}

impl Screen {
    fn with(docs: impl FnOnce(&Registry) -> Vec<Document>) -> Self {
        let registry = Registry::builtin();
        let docs = docs(&registry);
        let mut screen = Screen {
            app: App::new(registry, docs),
            terminal: Terminal::new(TestBackend::new(140, 44)).unwrap(),
        };
        screen.draw();
        screen
    }

    fn draw(&mut self) {
        self.terminal
            .draw(|frame| ui::draw(frame, &mut self.app))
            .unwrap();
    }

    fn key(&mut self, code: KeyCode) {
        self.key_mod(code, KeyModifiers::NONE);
    }

    fn key_mod(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        self.app.handle_key(KeyEvent::new(code, modifiers));
        self.draw();
    }

    fn char(&mut self, c: char) {
        self.key(KeyCode::Char(c));
    }

    fn ctrl(&mut self, c: char) {
        self.key_mod(KeyCode::Char(c), KeyModifiers::CONTROL);
    }

    fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.char(c);
        }
    }

    /// Replaces what the open input holds and accepts it.
    fn enter(&mut self, text: &str) {
        assert!(
            matches!(self.app.mode, Mode::Input(_)),
            "{:?}",
            self.app.mode
        );
        self.ctrl('u');
        self.type_text(text);
        self.key(KeyCode::Enter);
    }

    fn lines(&self) -> Vec<String> {
        let buffer = self.terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect()
            })
            .collect()
    }

    fn text(&self) -> String {
        self.lines().join("\n")
    }

    fn status(&self) -> String {
        self.lines().pop().unwrap()
    }

    /// The lines of the tree pane, without indentation.
    fn tree(&self) -> Vec<String> {
        let lines = self.lines();
        lines[2..lines.len() - 2]
            .iter()
            .map(|line| {
                let inner: String = line.chars().skip(1).collect();
                inner.split('│').next().unwrap().trim().to_string()
            })
            .filter(|line| !line.is_empty())
            .collect()
    }

    /// The tree line of the selected node, without indentation.
    fn selected_line(&self) -> String {
        let view = self.app.view().unwrap();
        let selected = view.selected.as_ref().expect("a node is selected");
        let row = view
            .rows()
            .iter()
            .position(|r| &r.path == selected)
            .unwrap();
        let line = &self.lines()[2 + row - view.tree_scroll];
        let inner: String = line.chars().skip(1).collect();
        inner.split('│').next().unwrap().trim().to_string()
    }

    /// Chooses the item with this label in the open dialog.
    fn pick(&mut self, label: &str) {
        let index = match &self.app.mode {
            Mode::Picker(picker) => picker
                .items
                .iter()
                .position(|i| i.label == label || i.label.starts_with(label))
                .unwrap_or_else(|| {
                    let labels: Vec<_> = picker.items.iter().map(|i| &i.label).collect();
                    panic!("no item {label} in {labels:?}")
                }),
            other => panic!("no dialog open: {other:?}; status: {}", self.status()),
        };
        self.key(KeyCode::Home);
        for _ in 0..index {
            self.key(KeyCode::Down);
        }
        self.key(KeyCode::Enter);
    }

    /// Selects the first node matching a search.
    fn find(&mut self, text: &str) {
        self.find_nth(text, 0);
    }

    /// Selects the node `skip` hits after the first one matching a search.
    fn find_nth(&mut self, text: &str, skip: usize) {
        self.key(KeyCode::Home);
        self.char('/');
        self.type_text(text);
        self.key(KeyCode::Enter);
        for _ in 0..skip {
            self.char('n');
        }
        self.key(KeyCode::Esc);
        assert!(
            self.selected_line().contains(text),
            "{text} not found; on {}",
            self.selected_line()
        );
    }

    fn doc(&self) -> &Document {
        &self.app.view().unwrap().doc
    }
}

fn picker(s: &Screen) -> Vec<String> {
    match &s.app.mode {
        Mode::Picker(picker) => picker.items.iter().map(|i| i.label.clone()).collect(),
        other => panic!("no dialog open: {other:?}; status: {}", s.status()),
    }
}

fn title(s: &Screen) -> String {
    match &s.app.mode {
        Mode::Picker(picker) => picker.title.clone(),
        other => panic!("no dialog open: {other:?}; status: {}", s.status()),
    }
}

fn stale(doc: &Document) -> usize {
    let mut count = 0;
    doc.walk(|_, _, node| {
        count += node
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == SIGNATURE_RULE)
            .count();
    });
    count
}

#[test]
fn a_certificate_reads_field_by_field() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    assert!(s.status().contains("X.509 certificate"), "{}", s.status());
    let tree = s.tree();
    assert!(tree[0].contains("Certificate"), "{tree:#?}");
    assert!(
        tree.iter().any(|l| l.contains("tbsCertificate")),
        "{tree:#?}"
    );
    // Meanings are searched like values.
    s.find("v3");
    assert!(
        s.selected_line().contains("version"),
        "{}",
        s.selected_line()
    );
    s.find("basicConstraints, critical");
    assert!(s.selected_line().contains("Extension"));
    // The detail pane says what the node is and means.
    s.find("issuer");
    let text = s.text();
    assert!(text.contains("CN=example.test"), "{text}");
    assert!(text.contains("Name"), "{text}");
}

#[test]
fn the_interpretation_is_a_choice() {
    let mut s = Screen::with(|r| vec![open(r, SIGN1_UNTAGGED)]);
    assert!(s.status().contains("COSE_Sign1"), "{}", s.status());
    assert!(s.tree().iter().any(|l| l.contains("signature  bstr")));
    s.char('f');
    let items = picker(&s);
    assert!(
        items.iter().any(|i| i.ends_with("as detected")),
        "{items:#?}"
    );
    let mac = items
        .iter()
        .find(|i| i.contains("COSE_Mac0"))
        .expect("Mac0 offered")
        .clone();
    s.pick(&mac);
    assert!(
        s.status().trim_start().starts_with("read as COSE_Mac0"),
        "{}",
        s.status()
    );
    assert!(
        s.tree().iter().any(|l| l.contains("tag  bstr")),
        "{:#?}",
        s.tree()
    );

    s.char('f');
    let off = picker(&s)
        .into_iter()
        .find(|i| i.ends_with("structure only"))
        .unwrap();
    s.pick(&off);
    assert!(s.status().contains("not interpreted: structure only"));
    assert!(!s.tree().iter().any(|l| l.contains("tag  bstr")));

    s.char('f');
    let auto = picker(&s)
        .into_iter()
        .find(|i| i.ends_with("as detected"))
        .unwrap();
    s.pick(&auto);
    assert!(s.tree().iter().any(|l| l.contains("signature  bstr")));
    // The bytes were never touched.
    assert_eq!(s.doc().buffer, SIGN1_UNTAGGED);
}

#[test]
fn named_bits_are_a_checklist() {
    let mut s = Screen::with(|r| vec![open(r, BUNDLE)]);
    s.find("digitalSignature");
    s.key(KeyCode::Enter);
    let items = picker(&s);
    assert_eq!(items[0], "[x] digitalSignature");
    assert_eq!(items[2], "[ ] keyEncipherment");
    assert_eq!(items.len(), 9);
    s.pick("[ ] keyEncipherment");
    // The list stays open, on the bit that was switched.
    assert_eq!(picker(&s)[2], "[x] keyEncipherment");
    s.key(KeyCode::Esc);
    // (The tree pane is too narrow for the whole line.)
    assert!(
        s.selected_line()
            .contains("BIT STRING  A0  digitalSignature, k"),
        "{}",
        s.selected_line()
    );
    assert!(s.text().contains("digitalSignature, keyEncipherment"));
    // What was signed has changed, and the signature says so.
    assert_eq!(stale(s.doc()), 1);
    assert!(s.status().contains("1 warning"), "{}", s.status());
    s.char('u');
    assert_eq!(stale(s.doc()), 0);
    assert_eq!(s.doc().buffer, BUNDLE);
}

#[test]
fn named_values_are_offered_by_the_editor_dialog() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    s.find("v3");
    s.char('E');
    let items = picker(&s);
    assert!(items.contains(&"value: v1 (0)".to_string()), "{items:#?}");
    s.pick("value: v2 (1)");
    assert!(s.selected_line().contains("1  v2"), "{}", s.selected_line());
    assert_eq!(stale(s.doc()), 1);
}

#[test]
fn the_schema_offers_the_fields_that_are_missing() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    s.find("tbsCertificate");
    s.char('a');
    let items = picker(&s);
    assert_eq!(
        items[..2],
        ["field: issuerUniqueID", "field: subjectUniqueID"],
        "{items:#?}"
    );
    s.pick("field: subjectUniqueID");
    // The editor of the new field opens; its value can wait.
    s.key(KeyCode::Esc);
    let tree = s.tree();
    let unique = tree
        .iter()
        .position(|l| l.contains("subjectUniqueID"))
        .unwrap_or_else(|| panic!("{tree:#?}"));
    // Between the public key and the extensions.
    assert!(tree[unique + 1].contains("extensions"), "{tree:#?}");
    // Once there, it is not offered again.
    s.find("tbsCertificate");
    s.char('a');
    assert!(!picker(&s).contains(&"field: subjectUniqueID".to_string()));
}

#[cfg(feature = "verify")]
#[test]
fn signatures_are_verified_on_request() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    s.char('V');
    assert_eq!(title(&s), "Verification: 1 of 1 verified");
    let items = picker(&s);
    assert!(
        items[0].starts_with("✓ signature over tbsCertificate"),
        "{items:#?}"
    );
    // Enter goes to the signature; its detail keeps the verdict.
    s.key(KeyCode::Enter);
    assert!(
        s.selected_line().contains("signatureValue"),
        "{}",
        s.selected_line()
    );
    assert!(s.text().contains("verifies with"), "{}", s.text());

    // After a change the answer is the other one.
    s.find("serialNumber");
    s.key(KeyCode::Enter);
    s.enter("5");
    s.char('V');
    assert_eq!(title(&s), "Verification: 0 of 1 verified");
    assert!(picker(&s)[0].starts_with("✗ "));
    s.key(KeyCode::Esc);

    // Nothing to check in a file without signatures.
    let mut s = Screen::with(|r| vec![open(r, COSE_KEY)]);
    s.char('V');
    assert!(
        s.status().contains("nothing here carries a signature"),
        "{}",
        s.status()
    );
}

#[cfg(feature = "verify")]
#[test]
fn keys_come_from_other_tabs_and_from_key_files() {
    // Alone, the message names no key.
    let mut s = Screen::with(|r| vec![open(r, SIGN1)]);
    s.char('V');
    assert_eq!(title(&s), "Verification: 0 of 1 verified");
    assert!(picker(&s)[0].starts_with("? "));
    // A key file is asked for and used.
    s.pick("Check again with the keys in a file");
    s.enter("tests/data/no-such-file");
    assert!(s.text().contains("cannot read"), "{}", s.text());
    s.key(KeyCode::Esc);
    s.char('V');
    s.pick("Check again with the keys in a file");
    s.enter("tests/data/key.cose");
    assert_eq!(title(&s), "Verification: 1 of 1 verified");
    assert!(
        picker(&s)[0].contains("the COSE_Key in key.cose"),
        "{:#?}",
        picker(&s)
    );
    s.key(KeyCode::Esc);
    // A file without keys is refused.
    s.char('V');
    s.pick("Check again with the keys in a file");
    s.enter("tests/data/rfc7515-a1.jws");
    assert!(
        s.text()
            .contains("no certificate, public key, JWK or COSE_Key found")
    );

    // The key open in another tab.
    let mut s = Screen::with(|r| vec![open(r, SIGN1), open(r, COSE_KEY)]);
    s.char('V');
    assert_eq!(title(&s), "Verification: 1 of 1 verified");
    // An HMAC cannot be checked without its key, and says so.
    let mut s = Screen::with(|r| vec![open(r, JWS)]);
    s.char('V');
    assert!(
        picker(&s)[0].starts_with("? JWS signature"),
        "{:#?}",
        picker(&s)
    );
}
