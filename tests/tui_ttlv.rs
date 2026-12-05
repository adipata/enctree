//! KMIP TTLV through the interface: the tree of a message, editing by
//! name, the fields a message still needs, and building one from nothing.
#![cfg(feature = "ttlv")]

use enctree::core::{Document, Severity, Source};
use enctree::format::DecodeOpts;
use enctree::format::ttlv;
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const CREATE: &[u8] = include_bytes!("data/kmip-create-request.ttlv");
#[cfg(feature = "ber")]
const BATCH: &[u8] = include_bytes!("data/kmip-get-batch-response.ttlv");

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

#[test]
fn a_message_shows_by_name() {
    let mut s = Screen::with(|r| vec![open(r, CREATE)]);
    s.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    let tree = s.tree();
    assert_eq!(
        tree[0],
        "▾ Request Message  Structure (2)  KMIP 1.2: Create"
    );
    assert!(
        tree.contains(&"• Operation  Enumeration  1  Create".to_string()),
        "{tree:#?}"
    );
    assert!(tree.contains(&"• Attribute Value  Integer  12  Encrypt | Decrypt".to_string()));
    assert!(
        s.status().contains("KMIP request · TTLV · 360 bytes"),
        "{}",
        s.status()
    );
    s.find("Operation");
    let text = s.text();
    for expected in [
        "means   Create",
        "offset  80  header 8  length 4  trailer 4",
        "tag     42005C  Operation",
        "type    05  Enumeration",
        "valid ✓ TTLV ✓ KMIP",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
}

#[test]
fn values_are_chosen_and_typed_by_name() {
    let mut s = Screen::with(|r| vec![open(r, CREATE)]);
    s.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    s.find("Operation");
    s.char('E');
    let items = picker(&s);
    assert!(
        items.contains(&"value: Locate (8)".to_string()),
        "{items:#?}"
    );
    s.pick("value: Get (10)");
    assert_eq!(s.selected_line(), "• Operation  Enumeration  10  Get *");
    assert_eq!(
        s.tree()[0],
        "▾ Request Message  Structure (2)  KMIP 1.2: Get"
    );
    // The editor starts with the name and takes one.
    s.char('e');
    let Mode::Input(input) = &s.app.mode else {
        panic!("no editor: {}", s.status());
    };
    assert_eq!(input.text, "Get");
    s.enter("destroy");
    assert_eq!(s.selected_line(), "• Operation  Enumeration  20  Destroy *");
    s.char('e');
    s.enter("demolish");
    assert!(
        s.text().contains("is not a number or a value of Operation"),
        "{}",
        s.text()
    );
    s.key(KeyCode::Esc);
    s.char('u');
    s.char('u');
    assert_eq!(s.doc().buffer, CREATE);

    // A tag by name, with a type.
    s.find("Batch Count");
    s.char('t');
    s.enter("maximum response size");
    assert_eq!(s.selected_line(), "• Maximum Response Size  Integer  1 *");
    s.char('t');
    s.enter("54ABCD long integer");
    assert!(
        s.selected_line()
            .starts_with("• Extension 54ABCD  Long Integer"),
        "{}",
        s.selected_line()
    );
    assert!(s.doc().count(Severity::Error) > 0);
}

#[test]
fn a_message_says_what_it_still_needs() {
    let mut s = Screen::with(|r| vec![open(r, CREATE)]);
    s.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    s.find("Batch Count");
    s.char('d');
    if matches!(s.app.mode, Mode::Picker(_) | Mode::Input(_)) {
        s.key(KeyCode::Enter);
    }
    assert!(
        !s.tree().iter().any(|l| l.contains("Batch Count")),
        "{:#?}",
        s.tree()
    );
    s.find("Request Header");
    assert!(
        s.text().contains("Request Header needs Batch Count"),
        "{}",
        s.text()
    );
    assert!(s.text().contains("✗ KMIP"));
    s.char('a');
    let items = picker(&s);
    assert_eq!(items[0], "field: Batch Count", "{items:#?}");
    assert!(items.contains(&"Authentication: username and password".to_string()));
    assert!(items.contains(&"Structure".to_string()));
    s.pick("field: Batch Count");
    s.key(KeyCode::Esc);
    assert_eq!(s.doc().buffer, CREATE);
}

#[test]
fn a_message_is_built_from_nothing() {
    let mut s = Screen::with(|r| vec![open(r, CREATE)]);
    s.ctrl('n');
    s.pick("TTLV");
    s.char('a');
    s.pick("Request Message: Get by unique identifier");
    s.key(KeyCode::Esc);
    s.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    assert_eq!(
        s.tree()[0],
        "▾ Request Message  Structure (2)  KMIP 1.4: Get *"
    );
    s.find("Unique Identifier");
    s.char('e');
    s.enter("49a1ca88-6bea-4fb2-b450-7e58802c3038");
    let doc = s.doc();
    assert_eq!(doc.format, ttlv::ID);
    assert_eq!(doc.count(Severity::Error) + doc.count(Severity::Warning), 0);
    assert_eq!(doc.buffer.len(), 152);
    assert_eq!(doc.buffer[doc.buffer.len() - 8..], *b"3038\0\0\0\0");
}

#[cfg(feature = "ber")]
#[test]
fn a_certificate_in_a_response_opens_in_place() {
    let mut s = Screen::with(|r| vec![open(r, BATCH)]);
    s.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    s.find("tbsCertificate");
    s.find("Certificate Value");
    assert!(s.text().contains("BER"), "{}", s.text());
    s.find("Result Reason");
    assert_eq!(
        s.selected_line(),
        "• Result Reason  Enumeration  1  Item Not Found"
    );
}
