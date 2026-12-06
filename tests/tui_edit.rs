//! Editing through the interface: key sequences against a `TestBackend`.
#![cfg(all(feature = "ber", feature = "pem"))]

use std::path::{Path, PathBuf};

use enctree::core::{Document, Severity, Source};
use enctree::format::{DecodeOpts, ber};
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const CERT: &[u8] = include_bytes!("data/cert.der");
const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");

/// A directory for the files of one test, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("enctree-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(registry: &Registry, bytes: &[u8]) -> Document {
    registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

struct Screen {
    app: App,
    terminal: Terminal<TestBackend>,
}

impl Screen {
    fn with(docs: impl FnOnce(&Registry) -> Vec<Document>) -> Self {
        let registry = Registry::generic();
        let docs = docs(&registry);
        let mut screen = Screen {
            app: App::new(registry, docs),
            terminal: Terminal::new(TestBackend::new(140, 44)).unwrap(),
        };
        screen.draw();
        screen
    }

    /// Opens files from disk, as the binary does.
    fn files(paths: &[&Path]) -> Self {
        Self::with(|registry| {
            paths
                .iter()
                .map(|path| {
                    let source = Source {
                        path: Some(path.to_path_buf()),
                        bytes: std::fs::read(path).unwrap(),
                    };
                    registry.open(source, &DecodeOpts::default())
                })
                .collect()
        })
    }

    fn empty() -> Self {
        Self::with(|registry| vec![registry.new_document(ber::ID)])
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

    fn tabs(&self) -> String {
        self.lines().remove(0)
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

    fn depth(&self) -> usize {
        let view = self.app.view().unwrap();
        let selected = view.selected.as_ref().unwrap();
        view.rows()
            .iter()
            .find(|r| &r.path == selected)
            .unwrap()
            .depth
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

    /// Adds a primitive and types its value.
    fn add_value(&mut self, key: char, template: &str, value: &str) {
        self.add(key, template);
        self.enter(value);
        assert!(
            matches!(self.app.mode, Mode::Normal),
            "{value} was not accepted: {:?}",
            self.app.mode
        );
    }

    /// Moves the selection to the parent of the selected node.
    fn up(&mut self) {
        let depth = self.depth();
        assert!(depth > 0);
        while self.depth() >= depth {
            self.key(KeyCode::Left);
        }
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

    /// Selects the serial number of the sample certificate.
    fn find_serial(&mut self) {
        self.find_nth("INTEGER", 1);
        assert!(self.selected_line().starts_with("• INTEGER  0x"));
    }

    fn doc(&self) -> &Document {
        &self.app.view().unwrap().doc
    }
}

/// The types of a document's nodes in tree order, indented by depth.
fn outline(registry: &Registry, doc: &Document) -> Vec<String> {
    let mut out = Vec::new();
    doc.walk(|path, layer, node| {
        let mut depth = path.depth();
        let mut at = path.clone();
        while let Some(parent) = doc.parent_of(&at) {
            depth += usize::from(parent.depth() == at.depth());
            at = parent;
        }
        let mut line = format!(
            "{}{}",
            "  ".repeat(depth),
            registry.type_name(layer, path.id)
        );
        let summary = layer.value_summary(path.id);
        if node.children.is_empty() && !summary.is_empty() && node.embedded.is_none() {
            line.push_str(&format!(" {summary}"));
        }
        out.push(line);
    });
    out
}

/// M3 is done when a certificate-shaped structure can be built from an
/// empty file and saved as PEM.
#[test]
fn a_certificate_shaped_structure_is_built_and_saved_as_pem() {
    let scratch = Scratch::new("build");
    let mut s = Screen::empty();
    assert!(s.text().contains("(empty)  press a to add an element"));
    assert!(s.tabs().contains(" untitled "));

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    s.add('a', "SEQUENCE");
    assert_eq!(s.selected_line(), "• SEQUENCE (0) *");
    assert!(s.tabs().contains(" untitled* "));
    // tbsCertificate
    s.add('a', "SEQUENCE");
    // version [0] EXPLICIT INTEGER
    s.add('a', "[0] constructed");
    s.add_value('a', "INTEGER", "2");
    s.up();
    assert_eq!(s.selected_line(), "▾ [0] (1) *");
    // serialNumber
    s.add_value('o', "INTEGER", "0x1234ABCD5678");
    // signature AlgorithmIdentifier
    s.add('o', "SEQUENCE");
    s.add_value('a', "OBJECT IDENTIFIER", "1.2.840.10045.4.3.2");
    s.up();
    // issuer Name
    s.add('o', "SEQUENCE");
    s.add('a', "SET");
    s.add('a', "SEQUENCE");
    s.add_value('a', "OBJECT IDENTIFIER", "2.5.4.3");
    s.add_value('o', "UTF8String", "Example CA");
    s.up();
    s.up();
    s.up();
    assert_eq!(s.selected_line(), "▾ SEQUENCE (1) *");
    // Kept for the subject.
    s.char('y');
    assert!(
        s.status().contains("copied SEQUENCE (23 bytes)"),
        "{}",
        s.status()
    );
    // validity
    s.add('o', "SEQUENCE");
    s.add_value('a', "UTCTime", "2026-01-01 00:00:00");
    s.add_value('o', "UTCTime", "2027-01-01 00:00");
    s.up();
    // subject: the issuer again.
    s.char('p');
    assert_eq!(s.selected_line(), "▸ SEQUENCE (1) *");
    // subjectPublicKeyInfo
    s.add('o', "SEQUENCE");
    s.add('a', "SEQUENCE");
    s.add_value('a', "OBJECT IDENTIFIER", "1.2.840.10045.2.1");
    s.add_value('o', "OBJECT IDENTIFIER", "1.2.840.10045.3.1.7");
    s.up();
    s.add_value('o', "BIT STRING", "04 AABBCCDD EEFF0011");
    s.up();
    s.up();
    assert_eq!(s.selected_line(), "▾ SEQUENCE (7) *");
    // signatureAlgorithm and signatureValue
    s.add('o', "SEQUENCE");
    s.add_value('a', "OBJECT IDENTIFIER", "1.2.840.10045.4.3.2");
    s.up();
    s.add_value('o', "BIT STRING", "3006020101020102");

    // Save as PEM: the extension suggests the encoding, the label is asked.
    let path = scratch.path("built.pem");
    s.char('S');
    s.enter(&path.display().to_string());
    match &s.app.mode {
        Mode::Picker(picker) => assert_eq!(picker.items[picker.selected].label, "PEM"),
        other => panic!("{other:?}"),
    }
    s.key(KeyCode::Enter);
    assert!(s.text().contains(" PEM label "));
    s.key(KeyCode::Enter);
    assert!(s.status().contains("saved"), "{}", s.status());
    assert!(s.status().contains("PEM"));

    let written = std::fs::read(&path).unwrap();
    let text = String::from_utf8(written.clone()).unwrap();
    assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert!(text.ends_with("-----END CERTIFICATE-----\n"));
    assert!(text.lines().all(|l| l.len() <= 64));

    let registry = Registry::generic();
    let doc = open(&registry, &written);
    assert_eq!(doc.count(Severity::Error), 0);
    assert_eq!(doc.count(Severity::Warning), 0);
    let expected = "\
PEM CERTIFICATE
  SEQUENCE
    SEQUENCE
      [0]
        INTEGER 2
      INTEGER 20017429960312
      SEQUENCE
        OBJECT IDENTIFIER 1.2.840.10045.4.3.2  ecdsa-with-SHA256
      SEQUENCE
        SET
          SEQUENCE
            OBJECT IDENTIFIER 2.5.4.3  commonName
            UTF8String Example CA
      SEQUENCE
        UTCTime 2026-01-01 00:00:00 UTC
        UTCTime 2027-01-01 00:00:00 UTC
      SEQUENCE
        SET
          SEQUENCE
            OBJECT IDENTIFIER 2.5.4.3  commonName
            UTF8String Example CA
      SEQUENCE
        SEQUENCE
          OBJECT IDENTIFIER 1.2.840.10045.2.1  id-ecPublicKey
          OBJECT IDENTIFIER 1.2.840.10045.3.1.7  prime256v1
        BIT STRING 04AABBCCDDEEFF0011
    SEQUENCE
      OBJECT IDENTIFIER 1.2.840.10045.4.3.2  ecdsa-with-SHA256
    BIT STRING
      SEQUENCE
        INTEGER 1
        INTEGER 2";
    assert_eq!(outline(&registry, &doc).join("\n"), expected);

    // The tab now shows the saved file, read as PEM, with nothing unsaved.
    assert!(s.tabs().contains(" built.pem "), "{}", s.tabs());
    assert!(s.tree()[0].starts_with("▾ PEM CERTIFICATE"));
    assert!(!s.doc().dirty);
    s.char('q');
    assert!(s.app.quit);
}

#[test]
fn a_value_is_edited_undone_and_redone() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    s.find_serial();
    let before = s.selected_line();
    s.key(KeyCode::Enter);
    let text = s.text();
    assert!(text.contains(" INTEGER · number "), "{text}");
    assert!(text.contains("decimal or 0x hex"));
    s.enter("42");
    assert_eq!(s.selected_line(), "• INTEGER  42 *");
    assert!(s.tabs().contains(" untitled* "));
    assert_eq!(s.doc().buffer.len(), CERT.len() - 19);
    assert!(s.text().contains("edited  not saved yet"));

    s.char('u');
    assert_eq!(s.selected_line(), before);
    assert!(s.status().contains("undone"));
    assert_eq!(s.doc().buffer, CERT);
    assert!(s.tabs().contains(" untitled "));

    s.ctrl('r');
    assert_eq!(s.selected_line(), "• INTEGER  42 *");
    s.ctrl('r');
    assert!(s.status().contains("nothing to redo"));
    s.char('u');
    s.char('u');
    assert!(s.status().contains("nothing to undo"));
}

#[test]
fn input_that_is_not_accepted_stays_open() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    s.find_serial();
    s.key(KeyCode::Enter);
    s.enter("twelve");
    assert!(s.text().contains("\"twelve\" is not a number"));
    assert!(matches!(s.app.mode, Mode::Input(_)));
    assert_eq!(s.doc().buffer, CERT);
    // The cursor keys edit in place.
    s.ctrl('u');
    s.type_text("1x2");
    s.key(KeyCode::Left);
    s.key(KeyCode::Backspace);
    s.key(KeyCode::Home);
    s.key(KeyCode::Delete);
    s.type_text("7");
    s.key(KeyCode::End);
    s.type_text("9");
    s.key(KeyCode::Enter);
    assert_eq!(s.selected_line(), "• INTEGER  729 *");

    // Text outside the type's character set is refused, then written on
    // request: malformed test input is a legitimate thing to make.
    s.find("PrintableString");
    s.key(KeyCode::Enter);
    s.enter("L@");
    assert!(s.text().contains("'@' is not allowed in a PrintableString"));
    assert!(s.text().contains("Enter again writes it anyway"));
    s.key(KeyCode::Enter);
    assert_eq!(s.selected_line(), "• PrintableString  L@ *");
    // Esc leaves a value alone.
    s.key(KeyCode::Enter);
    s.type_text("zzz");
    s.key(KeyCode::Esc);
    assert_eq!(s.selected_line(), "• PrintableString  L@ *");
}

#[test]
fn editors_follow_the_type() {
    let mut s = Screen::with(|r| vec![open(r, CERT)]);
    // BOOLEAN toggles without typing.
    s.find("BOOLEAN");
    assert_eq!(s.selected_line(), "• BOOLEAN  TRUE");
    s.key(KeyCode::Enter);
    assert_eq!(s.selected_line(), "• BOOLEAN  FALSE *");
    s.char('e');
    assert_eq!(s.selected_line(), "• BOOLEAN  TRUE");

    s.find("2.5.4.6");
    s.key(KeyCode::Enter);
    assert!(s.text().contains(" OBJECT IDENTIFIER · object identifier "));
    s.enter("2.5.4.999999");
    assert_eq!(s.selected_line(), "• OBJECT IDENTIFIER  2.5.4.999999 *");

    s.find("UTCTime");
    s.key(KeyCode::Enter);
    s.enter("2031-02-03 04:05:06");
    assert_eq!(s.selected_line(), "• UTCTime  2031-02-03 04:05:06 UTC *");
    s.key(KeyCode::Enter);
    s.enter("2031-02-30 00:00");
    assert!(s.text().contains("no such date or time"));
    s.key(KeyCode::Esc);

    // Another editor on request: the serial number as hex.
    s.find_serial();
    s.char('E');
    s.pick("hex");
    s.enter("00 ff:01");
    assert_eq!(s.selected_line(), "• INTEGER  65281 *");

    // The raw encoding of anything, decoded again on commit.
    s.char('E');
    s.pick("raw encoding");
    s.enter("0c 02 68 69");
    assert_eq!(s.selected_line(), "• UTF8String  hi *");

    // A container has no value of its own.
    s.up();
    s.key(KeyCode::Enter);
    assert!(
        s.status().contains("holds other elements"),
        "{}",
        s.status()
    );
}

#[test]
fn nodes_are_retagged_deleted_and_moved() {
    let mut s = Screen::with(|r| {
        vec![open(
            r,
            &[0x30, 0x08, 0x02, 0x01, 0x01, 0x05, 0x00, 0x04, 0x01, 0xaa],
        )]
    });
    assert_eq!(
        s.tree(),
        [
            "▾ SEQUENCE (3)",
            "• INTEGER  1",
            "• NULL",
            "• OCTET STRING  AA"
        ]
    );
    s.char('t');
    assert!(s.text().contains("SEQUENCE constructed"));
    s.enter("set");
    // The elements are not in the order DER asks of a SET.
    assert_eq!(s.selected_line(), "▾ SET (3) * !");
    s.char('t');
    s.enter("[5]");
    assert_eq!(s.selected_line(), "▾ [5] (3) *");
    s.char('t');
    s.enter("certificate");
    assert!(s.text().contains("is not a type"));
    s.key(KeyCode::Esc);

    s.key(KeyCode::Down);
    s.key_mod(KeyCode::Down, KeyModifiers::ALT);
    s.key_mod(KeyCode::Down, KeyModifiers::ALT);
    s.key_mod(KeyCode::Down, KeyModifiers::ALT);
    assert_eq!(
        s.tree()[1..],
        ["• NULL", "• OCTET STRING  AA", "• INTEGER  1 *"]
    );
    s.key_mod(KeyCode::Up, KeyModifiers::ALT);
    assert_eq!(
        s.tree()[1..],
        ["• NULL", "• INTEGER  1 *", "• OCTET STRING  AA"]
    );
    assert_eq!(
        s.doc().buffer,
        [0xa5, 0x08, 0x05, 0x00, 0x02, 0x01, 0x01, 0x04, 0x01, 0xaa]
    );
    // `J` and `K` move it too, without a modifier.
    s.char('J');
    assert_eq!(
        s.tree()[1..],
        ["• NULL", "• OCTET STRING  AA", "• INTEGER  1 *"]
    );
    s.char('K');
    assert_eq!(
        s.tree()[1..],
        ["• NULL", "• INTEGER  1 *", "• OCTET STRING  AA"]
    );

    s.char('d');
    assert_eq!(s.selected_line(), "• OCTET STRING  AA");
    s.char('d');
    assert_eq!(s.selected_line(), "• NULL");
    s.char('d');
    assert_eq!(s.selected_line(), "• [5] (0) *");
    assert_eq!(s.doc().buffer, [0xa5, 0x00]);
    s.char('d');
    assert!(s.text().contains("(empty)"));
    assert!(s.doc().buffer.is_empty());
    for _ in 0..11 {
        s.char('u');
    }
    assert_eq!(
        s.doc().buffer,
        [0x30, 0x08, 0x02, 0x01, 0x01, 0x05, 0x00, 0x04, 0x01, 0xaa]
    );
    assert!(!s.doc().dirty);

    // A primitive holds nothing.
    s.key(KeyCode::Down);
    s.char('a');
    assert!(s.status().contains("INTEGER cannot hold other elements"));
}

#[test]
fn saving_writes_the_file_in_its_own_encoding() {
    let scratch = Scratch::new("save");
    let der = scratch.file("cert.der", CERT);
    let pem = scratch.file("bundle.pem", BUNDLE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut s = Screen::files(&[&der, &pem]);

    s.find_serial();
    s.key(KeyCode::Enter);
    s.enter("7");
    assert!(s.tabs().contains(" cert.der* "));
    s.ctrl('s');
    assert!(s.status().contains("saved"), "{}", s.status());
    assert!(s.tabs().contains(" cert.der "));
    let written = std::fs::read(&der).unwrap();
    assert_eq!(written, s.doc().buffer);
    assert_eq!(written.len(), CERT.len() - 19);
    assert!(!s.selected_line().contains('*'));
    // Undo still works after a save, and makes the file unsaved again.
    s.char('u');
    assert!(s.tabs().contains(" cert.der* "));

    s.key_mod(KeyCode::Right, KeyModifiers::ALT);
    s.find("UTF8String");
    s.key(KeyCode::Enter);
    s.enter("someone else");
    s.ctrl('s');
    let text = std::fs::read_to_string(&pem).unwrap();
    assert_eq!(text.matches("-----BEGIN CERTIFICATE-----").count(), 3);
    assert!(text.starts_with("Certificate chain\n"));
    let registry = Registry::builtin();
    let again = open(&registry, text.as_bytes());
    assert_eq!(again.count(Severity::Error), 0);
    assert!(
        outline(&registry, &again).contains(&"            UTF8String someone else".to_string())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pem).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "permissions are kept");
    }
    // No temporary files are left behind.
    let names: Vec<_> = std::fs::read_dir(&scratch.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");

    // Saving a bundle under another name offers no other encoding.
    let copy = scratch.path("copy.pem");
    s.char('S');
    s.enter(&copy.display().to_string());
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), text);
    assert!(s.tabs().contains(" copy.pem "));
}

#[test]
fn save_as_changes_the_wrapper() {
    let scratch = Scratch::new("saveas");
    let der = scratch.file("cert.der", CERT);
    let mut s = Screen::files(&[&der]);
    for (name, choice, check) in [
        ("cert.hex", "Hex", "308201e5"),
        ("cert.b64", "Base64", "MIIB5TCCAYqg"),
        ("cert.bin", "Binary", ""),
    ] {
        let path = scratch.path(name);
        s.char('S');
        s.enter(&path.display().to_string());
        s.pick(choice);
        let written = std::fs::read(&path).unwrap();
        if check.is_empty() {
            assert_eq!(written, CERT);
        } else {
            assert!(written.starts_with(check.as_bytes()), "{name}");
        }
        assert!(s.tabs().contains(&format!(" {name} ")));
        assert_eq!(s.doc().buffer, written);
    }
    // A file that cannot be written says so and changes nothing.
    s.char('S');
    s.enter(&scratch.path("missing/dir/x.der").display().to_string());
    s.pick("Binary");
    assert!(s.status().contains("cannot write"), "{}", s.status());
    assert!(s.tabs().contains(" cert.bin "));
}

#[test]
fn copy_and_paste_within_and_across_formats() {
    let mut s = Screen::with(|r| vec![open(r, &[0x30, 0x03, 0x02, 0x01, 0x05]), open(r, BUNDLE)]);
    s.key(KeyCode::Down);
    s.char('y');
    s.char('p');
    s.char('p');
    assert_eq!(
        s.tree(),
        [
            "▾ SEQUENCE (3)",
            "• INTEGER  5",
            "• INTEGER  5 *",
            "• INTEGER  5 *"
        ]
    );
    // Inside the selected node.
    s.key(KeyCode::Up);
    s.key(KeyCode::Up);
    s.key(KeyCode::Up);
    s.char('y');
    s.char('P');
    assert_eq!(s.selected_line(), "▸ SEQUENCE (3) *");
    assert_eq!(s.depth(), 1);

    // Text copied in another program: hex becomes nodes.
    s.app.clipboard.set("0c 02 68 69");
    s.char('p');
    assert_eq!(s.selected_line(), "• UTF8String  hi *");
    // So does Base64, and a PEM block around it.
    s.app.clipboard.set("BAGq");
    s.char('p');
    assert_eq!(s.selected_line(), "• OCTET STRING  AA *");
    let pem = String::from_utf8(enctree::format::pem::encode_block("X", &[0x05, 0x00])).unwrap();
    s.app.clipboard.set(&pem);
    s.char('p');
    assert_eq!(s.selected_line(), "• NULL *");
    s.app.clipboard.set("not an encoding!");
    s.char('p');
    assert!(s.status().contains("cannot paste"), "{}", s.status());

    // Copy as text for other programs.
    s.char('Y');
    s.pick("Hex");
    assert_eq!(s.app.clipboard.get().unwrap(), "0500");
    s.char('Y');
    s.pick("Base64");
    assert_eq!(s.app.clipboard.get().unwrap(), "BQA=");
    s.char('Y');
    s.pick("PEM");
    assert!(
        s.app
            .clipboard
            .get()
            .unwrap()
            .starts_with("-----BEGIN DATA-----\nBQA=\n")
    );
    s.char('Y');
    s.pick("Path");
    assert_eq!(s.app.clipboard.get().unwrap(), "/SEQUENCE[0]/NULL[6]");
    s.key(KeyCode::Up);
    s.key(KeyCode::Up);
    s.char('Y');
    s.pick("Value");
    assert_eq!(s.app.clipboard.get().unwrap(), "hi");

    // A PEM block pasted into BER goes into a byte string, decoded as
    // what it is.
    s.key_mod(KeyCode::Right, KeyModifiers::ALT);
    s.find("PEM CERTIFICATE");
    s.char('y');
    s.key_mod(KeyCode::Left, KeyModifiers::ALT);
    s.char('p');
    assert!(
        s.status().contains("PEM put into a byte string of BER"),
        "{}",
        s.status()
    );
    assert!(
        s.selected_line().starts_with("▸ OCTET STRING"),
        "{}",
        s.selected_line()
    );
    assert!(s.selected_line().contains("→ PEM"));
    s.key(KeyCode::Right);
    s.key(KeyCode::Right);
    assert!(s.selected_line().contains("PEM CERTIFICATE"));
}

#[test]
fn content_is_loaded_from_and_written_to_files() {
    let scratch = Scratch::new("files");
    let mut s = Screen::with(|r| vec![open(r, &[0x30, 0x05, 0x04, 0x01, 0xaa, 0x05, 0x00])]);
    s.key(KeyCode::Down);

    let out = scratch.path("node.bin");
    s.char('w');
    s.enter(&out.display().to_string());
    s.pick("The whole node");
    assert_eq!(std::fs::read(&out).unwrap(), [0x04, 0x01, 0xaa]);
    s.char('w');
    s.enter(&out.display().to_string());
    s.pick("Its content");
    assert_eq!(std::fs::read(&out).unwrap(), [0xaa]);

    // The file as it is, or what its hex text stands for.
    let hex = scratch.file("value.hex", b"02 01 2a\n");
    s.char('l');
    s.enter(&hex.display().to_string());
    s.pick("Content of OCTET STRING: the file decoded from hex");
    // The bytes are an INTEGER, which is offered as a nested document.
    assert!(
        s.selected_line().starts_with("▸ OCTET STRING"),
        "{}",
        s.selected_line()
    );
    assert_eq!(
        s.doc().buffer,
        [0x30, 0x07, 0x04, 0x03, 0x02, 0x01, 0x2a, 0x05, 0x00]
    );
    s.char('l');
    s.enter(&hex.display().to_string());
    s.pick("Content of OCTET STRING: the file (");
    assert_eq!(s.doc().buffer[..5], [0x30, 0x0d, 0x04, 0x09, b'0']);
    // As nodes of their own.
    s.char('l');
    s.enter(&hex.display().to_string());
    s.pick("New nodes after");
    assert_eq!(s.selected_line(), "• INTEGER  42 *");
    s.char('l');
    s.enter(&scratch.path("nothing").display().to_string());
    assert!(s.text().contains("cannot read"));
    s.key(KeyCode::Esc);
}

#[test]
fn an_edit_in_a_nested_document_keeps_the_tree_open() {
    let mut s = Screen::with(|r| vec![open(r, BUNDLE)]);
    s.find("UTF8String");
    let rows = s.tree().len();
    s.key(KeyCode::Enter);
    s.enter("changed");
    assert_eq!(s.selected_line(), "• UTF8String  changed *");
    assert_eq!(s.tree().len(), rows);
    assert!(s.tabs().contains(" untitled* "));
    // Reading the file again would drop the change.
    s.char('f');
    s.key(KeyCode::Enter);
    assert!(s.status().contains("unsaved changes"), "{}", s.status());
    assert_eq!(s.selected_line(), "• UTF8String  changed *");
    s.char('u');
    assert_eq!(s.doc().buffer, BUNDLE);
    assert_eq!(s.tree().len(), rows);
}

#[test]
fn unsaved_changes_are_asked_about() {
    let mut s = Screen::with(|r| vec![open(r, CERT), open(r, CERT)]);
    s.find("BOOLEAN");
    s.key(KeyCode::Enter);
    s.char('q');
    assert!(
        s.status()
            .contains("1 file unsaved; quit without saving? (y/n)"),
        "{}",
        s.status()
    );
    s.char('n');
    assert!(!s.app.quit);
    s.ctrl('w');
    assert!(s.status().contains("close without saving?"));
    s.key(KeyCode::Esc);
    assert_eq!(s.app.views.len(), 2);
    s.ctrl('w');
    s.char('y');
    assert_eq!(s.app.views.len(), 1);
    s.char('q');
    assert!(s.app.quit);
}

#[test]
fn files_are_created_and_opened() {
    let scratch = Scratch::new("open");
    let der = scratch.file("cert.der", CERT);
    let mut s = Screen::with(|r| vec![open(r, BUNDLE)]);
    s.ctrl('n');
    s.pick("BER");
    assert_eq!(s.app.views.len(), 2);
    assert!(s.text().contains("(empty)"));
    assert!(s.status().contains("new file"));
    s.add_value('a', "INTEGER", "-129");
    assert_eq!(s.doc().buffer, [0x02, 0x02, 0xff, 0x7f]);

    s.ctrl('o');
    s.enter(&der.display().to_string());
    assert_eq!(s.app.views.len(), 3);
    assert!(s.tabs().contains(" cert.der "));
    assert!(s.tree()[0].starts_with("▾ SEQUENCE (3)"));
    s.ctrl('o');
    s.enter("/no/such/file");
    assert!(s.text().contains("cannot read /no/such/file"));
    s.key(KeyCode::Esc);

    // The help lists the editing keys.
    s.char('?');
    let help = s.text();
    for line in [
        "Add inside / before / after",
        "Undo / redo",
        "Save / save as",
    ] {
        assert!(help.contains(line), "{line}");
    }
}
