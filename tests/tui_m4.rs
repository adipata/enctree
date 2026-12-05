//! The M4 keys and formats through the interface.
#![cfg(all(feature = "ber", feature = "pem", feature = "cbor", feature = "jose"))]

use enctree::core::{Document, FormatId, Source};
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const CERT: &[u8] = include_bytes!("data/cert.der");
const SIGN1: &[u8] = include_bytes!("data/sign1-x5chain.cose");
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

    /// Adds from a template: `a` inside, `i` before, `o` after.
    fn add(&mut self, key: char, template: &str) {
        self.char(key);
        self.pick(template);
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

#[test]
fn a_cose_message_opens_part_by_part() {
    let mut s = Screen::with(|r| vec![open(r, SIGN1)]);
    let tree = s.tree();
    assert_eq!(tree[0], "▾ COSE_Sign1  tag(18) (1)");
    assert_eq!(tree[2], "▸ protected  bstr  A10126  → CBOR");
    assert_eq!(tree[3], "▸ unprotected  map (1)");
    assert!(tree[5].starts_with("• signature  bstr  000102"), "{tree:?}");
    let text = s.text();
    assert!(text.contains("part    COSE message (RFC 9052)"), "{text}");
    assert!(text.contains("valid ✓ deterministic CBOR"), "{text}");
    assert!(s.status().contains("CBOR · 588 bytes"));

    // The certificate in x5chain is one more layer, with names for its
    // object identifiers.
    s.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    let text = s.text();
    assert!(text.contains("→ BER"), "{text}");
    s.find("2.5.4.3");
    assert!(
        s.selected_line()
            .contains("type  OBJECT IDENTIFIER  2.5.4.3")
    );

    s.char('v');
    assert!(s.status().contains("no problems found"), "{}", s.status());
}

#[test]
fn a_compact_jws_shows_its_segments() {
    let mut s = Screen::with(|r| vec![open(r, JWS)]);
    assert_eq!(
        s.tree(),
        [
            "▾ header  segment  → JSON",
            "▾ object (2)",
            "• typ  string  JWT",
            "• alg  string  HS256  HMAC using SHA-256",
            "▾ payload  segment  → JSON",
            "▾ object (3)",
            "• iss  string  joe",
            "• exp  number  1300819380  2011-03-22 18:43:00 UTC",
            "• http://example.com/is_root  boolean  TRUE",
            "• signature  segment",
        ]
    );
    assert!(s.status().contains("JOSE compact"));

    // A value changed inside the header is written back into the segment.
    s.find("HS256");
    s.key(KeyCode::Enter);
    s.enter("none");
    // The interpretation names the algorithm and warns about it.
    assert_eq!(
        s.selected_line(),
        "• alg  string  none  no digital signature or MAC * !"
    );
    let text = String::from_utf8(s.doc().buffer.clone()).unwrap();
    assert!(
        text.starts_with("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJub25lIn0."),
        "{text}"
    );
    assert!(text.ends_with(".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
    s.char('u');
    assert_eq!(s.doc().buffer, JWS);
}

#[test]
fn problems_are_listed_and_canonical_form_clears_them() {
    let ber = [
        0x30, 0x80, 0x31, 0x06, 2, 1, 2, 1, 1, 1, 6, 3, 0x55, 4, 3, 0, 0,
    ];
    let mut s = Screen::with(|r| vec![open(r, &ber)]);
    assert!(s.text().contains("valid ✗ DER"));
    assert!(s.status().contains("3 warnings"), "{}", s.status());

    s.char('v');
    let items = picker(&s);
    assert_eq!(items.len(), 3, "{items:?}");
    assert!(items[0].contains("der.length"), "{items:?}");
    assert!(
        items.iter().any(|i| i.contains("der.set-order")),
        "{items:?}"
    );
    s.pick(&items[2].clone());
    assert_eq!(s.selected_line(), "• BOOLEAN  TRUE !");
    assert!(s.text().contains("der.boolean"));

    // On the root, `c` rewrites the whole encoding.
    s.key(KeyCode::Home);
    s.char('c');
    assert_eq!(
        s.doc().buffer,
        [
            0x30, 0x0d, 0x31, 0x06, 1, 1, 0xff, 2, 1, 2, 6, 3, 0x55, 4, 3
        ]
    );
    assert!(s.text().contains("valid ✓ DER"), "{}", s.text());
    assert!(s.status().contains("rewritten in DER"), "{}", s.status());
    s.char('c');
    assert!(s.status().contains("already"), "{}", s.status());
    s.char('u');
    assert_eq!(s.doc().buffer, ber);
}

#[test]
fn object_identifiers_go_by_name() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    s.find("OBJECT IDENTIFIER");
    s.key(KeyCode::Enter);
    s.ctrl('u');
    s.type_text("sha256W");
    s.key(KeyCode::Tab);
    let Mode::Input(input) = &s.app.mode else {
        panic!("{:?}", s.app.mode)
    };
    assert_eq!(input.text, "sha256WithRSAEncryption");
    s.key(KeyCode::Enter);
    assert!(
        s.selected_line()
            .starts_with("• algorithm  OBJECT IDENTIFIER  1.2.840.113549.1.1.11"),
        "{}",
        s.selected_line()
    );
    assert!(s.text().contains("sha256WithRSAEncryption"));

    // The names are searched as well as the numbers.
    // The first hit is the extension, which is shown by that name.
    s.find("basicConstraints");
    assert!(
        s.selected_line()
            .starts_with("▸ Extension  SEQUENCE (3)  basicConstraints")
    );
}

#[test]
fn the_canonical_setting_is_per_document() {
    // A long-form length that an edit would otherwise keep.
    let mut s = Screen::with(|r| vec![open(r, &[0x30, 0x81, 0x03, 2, 1, 5])]);
    s.find("INTEGER");
    s.key(KeyCode::Enter);
    s.enter("300");
    assert_eq!(s.doc().buffer, [0x30, 0x81, 0x04, 2, 2, 1, 0x2c]);
    s.char('u');

    s.char('C');
    assert!(s.status().contains("canonical"), "{}", s.status());
    s.key(KeyCode::Enter);
    s.enter("300");
    assert_eq!(s.doc().buffer, [0x30, 0x04, 2, 2, 1, 0x2c]);
    s.char('C');
    assert!(
        s.status().contains("keep the style of the file"),
        "{}",
        s.status()
    );
}

#[test]
fn cbor_and_json_are_built_from_nothing() {
    let mut s = Screen::with(|r| vec![r.new_document(FormatId("cbor"))]);
    s.add('a', "map");
    s.add('a', "entry");
    // A new entry asks for its key and value at once.
    s.enter("1: -7");
    assert_eq!(s.tree(), ["▾ map (1) *", "▸ entry  1: -7 *"]);
    assert_eq!(s.doc().buffer, [0xa1, 0x01, 0x26]);
    s.key(KeyCode::Home);
    s.char('E');
    s.pick("diagnostic notation");
    s.enter("{1: -7, \"kid\": h'3131', 4: [1.5, true, null]}");
    assert_eq!(
        s.doc().buffer,
        b"\xa3\x01\x26\x63kid\x42\x31\x31\x04\x83\xf9\x3e\x00\xf5\xf6"
    );
    assert!(s.text().contains("valid ✗ deterministic CBOR"));
    assert!(s.text().contains("det.map-order"));
    s.char('c');
    assert_eq!(
        s.doc().buffer,
        b"\xa3\x01\x26\x04\x83\xf9\x3e\x00\xf5\xf6\x63kid\x42\x31\x31"
    );
    assert!(s.text().contains("valid ✓ deterministic CBOR"));

    let mut s = Screen::with(|r| vec![r.new_document(FormatId("json"))]);
    s.add('a', "object");
    s.add('a', "member: string");
    s.enter("ES256");
    s.char('E');
    assert_eq!(picker(&s), ["text", "tag", "JSON text", "raw encoding"]);
    s.pick("tag");
    s.enter("alg");
    // The object now reads as a JOSE header: the algorithm is named.
    assert_eq!(
        s.tree(),
        [
            "▾ object (1) *",
            "• alg  string  ES256  ECDSA using P-256 and SHA-256 *"
        ]
    );
    assert_eq!(
        String::from_utf8_lossy(&s.doc().buffer),
        "{\"alg\": \"ES256\"}"
    );
}
