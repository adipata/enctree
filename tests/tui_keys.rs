//! Keys that are plain byte strings, through the interface.
#![cfg(all(feature = "ber", feature = "pem"))]

use enctree::core::{Document, Source};
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const MLDSA_EXPANDED: &[u8] = include_bytes!("data/mldsa65-expanded.der");
const MLDSA_PK: &[u8] = include_bytes!("data/mldsa65.pk");
const MLKEM_DK: &[u8] = include_bytes!("data/mlkem768.dk");

fn open(registry: &Registry, bytes: &[u8]) -> Document {
    registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

struct Screen {
    app: App,
    terminal: Terminal<TestBackend>,
}

impl Screen {
    fn with(bytes: &[u8]) -> Self {
        let registry = Registry::builtin();
        let docs = vec![open(&registry, bytes)];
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
        self.app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        self.draw();
    }

    fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.key(KeyCode::Char(c));
        }
    }

    fn text(&self) -> String {
        let buffer = self.terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Selects the first node matching a search.
    fn find(&mut self, text: &str) {
        self.key(KeyCode::Home);
        self.key(KeyCode::Char('/'));
        self.type_text(text);
        self.key(KeyCode::Enter);
        self.key(KeyCode::Esc);
    }
}

#[test]
fn the_parts_of_a_key_are_nodes_and_a_table_in_the_detail_pane() {
    let mut s = Screen::with(MLDSA_EXPANDED);
    // The key is under the OCTET STRING that carries it.
    s.find("ML-DSA-65 private key");
    let text = s.text();
    for line in [
        "layout  FIPS 204: skEncode",
        "rho     at 0       32 bytes  ρ, public seed of the matrix A",
        "K       at 32      32 bytes  secret seed for signing randomness",
        "tr      at 64      64 bytes  hash of the public key (SHAKE256)",
        "s1      at 128    640 bytes  secret vector s1",
        "s2      at 768    768 bytes  secret vector s2",
        "t0      at 1536  2496 bytes  low bits of t = A·s1 + s2",
    ] {
        assert!(text.contains(line), "{line} in\n{text}");
    }
    // Each part can be selected: the detail pane says what it is and
    // where it lies in the key.
    s.find("s1");
    let text = s.text();
    assert!(
        text.contains("secret vector s1: 5 polynomials of 256"),
        "{text}"
    );
    assert!(text.contains("offset  128  header 0  length 640"), "{text}");
    assert!(text.contains("OCTET STRING › ML-DSA private key"), "{text}");
}

#[test]
fn a_part_inside_a_part() {
    let mut s = Screen::with(MLKEM_DK);
    assert!(s.text().contains("ML-KEM private key · 2400 bytes"));
    s.find("ek");
    let text = s.text();
    assert!(
        text.contains("part    encapsulation (public) key"),
        "{text}"
    );
    assert!(
        text.contains("t       at 1152  1152 bytes  public vector t̂"),
        "{text}"
    );
    assert!(text.contains("rho     at 2304    32 bytes"), "{text}");
}

#[test]
fn a_bare_key_is_offered_as_what_its_size_says() {
    let mut s = Screen::with(MLDSA_PK);
    s.key(KeyCode::Char('f'));
    let Mode::Picker(picker) = &s.app.mode else {
        panic!("no dialog open");
    };
    let items: Vec<(&str, &str)> = picker
        .items
        .iter()
        .map(|i| (i.label.as_str(), i.note))
        .collect();
    assert_eq!(items[0], ("ML-DSA public key", "fits by its size"));
    // Not every kind of key: only those of 1952 bytes.
    assert!(
        !items.iter().any(|(label, _)| label.contains("ML-KEM")),
        "{items:?}"
    );
}

#[test]
fn a_part_is_edited_and_the_edit_undone() {
    let mut s = Screen::with(MLDSA_PK);
    s.find("rho");
    s.key(KeyCode::Enter);
    assert!(matches!(s.app.mode, Mode::Input(_)), "{:?}", s.app.mode);
    s.app
        .handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    s.type_text(&"5A".repeat(32));
    s.key(KeyCode::Enter);
    let doc = &s.app.view().unwrap().doc;
    assert_eq!(doc.buffer[..32], [0x5a; 32]);
    assert_eq!(doc.buffer[32..], MLDSA_PK[32..]);
    assert!(s.text().contains("rho  bytes  5A5A5A5A"), "{}", s.text());
    s.key(KeyCode::Char('u'));
    assert!(s.app.view().unwrap().doc.buffer == MLDSA_PK);
    assert!(s.text().contains("rho  bytes  48683D91"), "{}", s.text());
}

#[test]
fn a_point_says_how_it_is_written() {
    let mut s = Screen::with(include_bytes!("data/ec-pubkey.pem"));
    s.find("P-256 public point");
    let text = s.text();
    for line in [
        "layout  SEC 1, 2.3.3: Elliptic-Curve-Point-to-Octet-String",
        "form    at 0    1 bytes  how the point is written",
        "X       at 1   32 bytes  X coordinate",
        "Y       at 33  32 bytes  Y coordinate",
    ] {
        assert!(text.contains(line), "{line} in\n{text}");
    }
    s.find("form");
    assert!(s.text().contains("means   uncompressed"), "{}", s.text());
}

#[test]
fn a_type_code_has_its_name() {
    let mut s = Screen::with(include_bytes!("data/hss-lms-pub.pem"));
    s.find("lmots");
    let text = s.text();
    assert!(text.contains("means   LMOTS_SHA256_N32_W8"), "{text}");
    assert!(
        text.contains("part    LM-OTS type: hash and Winternitz width"),
        "{text}"
    );
}
