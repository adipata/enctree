//! Interface tests: key sequences against a `TestBackend`.

use std::path::PathBuf;

use enctree::core::Source;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::ui::{self, CONTENT_STYLE, HEADER_STYLE};
use enctree::tui::{App, Focus};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Color;

const CERT: &[u8] = include_bytes!("data/cert.der");

fn app(files: &[(&str, &[u8])]) -> App {
    let registry = Registry::builtin();
    let docs = files
        .iter()
        .map(|(name, bytes)| {
            let source = Source {
                path: Some(PathBuf::from(name)),
                bytes: bytes.to_vec(),
            };
            registry.open(source, &DecodeOpts::default())
        })
        .collect();
    App::new(registry, docs)
}

struct Screen {
    app: App,
    terminal: Terminal<TestBackend>,
}

impl Screen {
    fn new(app: App, width: u16, height: u16) -> Self {
        let mut screen = Screen {
            app,
            terminal: Terminal::new(TestBackend::new(width, height)).unwrap(),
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

    fn buffer(&self) -> &Buffer {
        self.terminal.backend().buffer()
    }

    fn lines(&self) -> Vec<String> {
        let buffer = self.buffer();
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

    /// Background colours of the two hex digits of the byte at `offset`.
    /// Panics if the byte is not on screen.
    fn hex_bg(&self, offset: usize) -> Color {
        let view = self.app.view().unwrap();
        let per_row = view.bytes_per_row;
        let row_label = format!("{:08X} ", offset / per_row * per_row);
        let lines = self.lines();
        let (y, line) = lines
            .iter()
            .enumerate()
            .find(|(_, l)| l.contains(&row_label))
            .unwrap_or_else(|| panic!("hex row {row_label} not on screen"));
        let column = line.find(&row_label).unwrap();
        // Columns, not bytes: the text before the label is box drawing.
        let x = line[..column].chars().count() + row_label.len() + 3 * (offset % per_row);
        let buffer = self.buffer();
        let cell = &buffer[(x as u16, y as u16)];
        assert_eq!(
            cell.symbol().to_lowercase(),
            format!("{:x}", view.doc.buffer[offset] >> 4),
            "hex digit of byte {offset}"
        );
        let next = &buffer[(x as u16 + 1, y as u16)];
        assert_eq!(cell.bg, next.bg);
        cell.bg
    }

    /// Asserts that exactly `header` and `content` are highlighted among
    /// the bytes on screen in `visible`.
    fn assert_highlight(
        &self,
        visible: std::ops::Range<usize>,
        header: std::ops::Range<usize>,
        content: std::ops::Range<usize>,
    ) {
        for offset in visible {
            let expected = if content.contains(&offset) {
                CONTENT_STYLE.bg.unwrap()
            } else if header.contains(&offset) {
                HEADER_STYLE.bg.unwrap()
            } else {
                Color::Reset
            };
            assert_eq!(self.hex_bg(offset), expected, "byte {offset}");
        }
    }
}

#[test]
fn certificate_opens_with_tree_detail_and_hex() {
    let screen = Screen::new(app(&[("cert.der", CERT)]), 140, 40);
    let text = screen.text();
    assert!(text.contains(" cert.der "));
    assert!(text.contains("▾ SEQUENCE (3)"));
    assert!(text.contains("  ▾ SEQUENCE (8)"));
    assert!(text.contains("    ▸ [0] (1)"));
    assert!(text.contains("• INTEGER  0x69339663FF4C391392098B96…"));
    assert!(text.contains("• BIT STRING"));
    assert!(text.contains("offset  0  header 4  length 485"));
    assert!(text.contains("tag     universal 16, constructed"));
    assert!(text.contains("length  long form, 2 octets"));
    assert!(text.contains("decoded ✓   valid –   verified –"));
    assert!(text.contains("00000000 30 82 01 E5 30 82 01 8A"));
    assert!(text.contains("BER · 489 bytes"));
    assert_eq!(screen.app.view().unwrap().bytes_per_row, 16);

    // The root is selected: 4 header bytes, everything else content.
    screen.assert_highlight(0..160, 0..4, 4..489);
}

#[test]
fn hex_highlight_follows_tree_navigation() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 40);
    // Root -> tbsCertificate -> [0] -> serialNumber.
    for _ in 0..3 {
        screen.key(KeyCode::Down);
    }
    assert!(screen.text().contains("offset  13  header 2  length 20"));
    assert!(
        screen
            .text()
            .contains("decimal 600594469811821212168884346616446815004256954140")
    );
    screen.assert_highlight(0..160, 13..15, 15..35);

    // Into the collapsed [0]: expand, then step to the version INTEGER.
    screen.key(KeyCode::Up);
    screen.key(KeyCode::Right);
    screen.key(KeyCode::Right);
    assert!(screen.text().contains("offset  10  header 2  length 1"));
    screen.assert_highlight(0..160, 10..12, 12..13);

    // Left goes to the parent, left again collapses it.
    screen.key(KeyCode::Left);
    screen.assert_highlight(0..160, 8..10, 10..13);
    assert!(screen.text().contains("▾ [0] (1)"));
    screen.key(KeyCode::Left);
    assert!(screen.text().contains("▸ [0] (1)"));

    // End selects the signature at the end of the file; the hex pane
    // scrolls to its first byte.
    screen.key(KeyCode::End);
    assert!(screen.text().contains("offset  414  header 2  length 73"));
    screen.assert_highlight(400..432, 414..416, 416..489);
    screen.key(KeyCode::Home);
    screen.assert_highlight(0..160, 0..4, 4..489);
}

#[test]
fn expand_and_collapse_whole_subtree() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 60);
    let initial = screen.app.view().unwrap().rows().len();
    screen.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    let view = screen.app.view().unwrap();
    assert_eq!(view.rows().len(), view.doc.nodes.len());
    assert!(screen.text().contains("PrintableString  LU"));
    assert!(screen.text().contains("OBJECT IDENTIFIER  2.5.4.6"));

    screen.key_mod(KeyCode::Left, KeyModifiers::SHIFT);
    assert_eq!(screen.app.view().unwrap().rows().len(), 1);
    assert!(initial > 1);
}

#[test]
fn hex_cursor_selects_deepest_node() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 40);
    screen.key(KeyCode::Tab);
    screen.key(KeyCode::Tab);
    assert_eq!(screen.app.focus, Focus::Hex);

    // Three rows down and ten right: byte 58, the PrintableString "LU" in
    // the issuer, five levels deep and not yet visible in the tree.
    for _ in 0..3 {
        screen.key(KeyCode::Down);
    }
    for _ in 0..10 {
        screen.key(KeyCode::Right);
    }
    let view = screen.app.view().unwrap();
    assert_eq!(view.hex_cursor, 58);
    assert!(screen.text().contains("offset  58  header 2  length 2"));
    assert!(screen.text().contains("• PrintableString  LU"));
    assert!(view.rows().iter().any(|r| Some(r.id) == view.selected));

    // The cursor does not leave the buffer.
    screen.key(KeyCode::End);
    assert_eq!(screen.app.view().unwrap().hex_cursor, CERT.len() - 1);
    screen.key(KeyCode::Down);
    screen.key(KeyCode::Right);
    assert_eq!(screen.app.view().unwrap().hex_cursor, CERT.len() - 1);
    screen.key(KeyCode::Home);
    screen.key(KeyCode::Up);
    screen.key(KeyCode::Left);
    assert_eq!(screen.app.view().unwrap().hex_cursor, 0);
}

#[test]
fn several_files_in_tabs() {
    let hex = include_bytes!("data/cert.hex");
    let broken: &[u8] = &[0x30, 0x10, 0x02, 0x01, 0x07];
    let mut screen = Screen::new(
        app(&[
            ("cert.der", CERT),
            ("cert.hex", hex),
            ("broken.bin", broken),
        ]),
        120,
        30,
    );
    assert!(screen.lines()[0].contains(" cert.der │ cert.hex │ broken.bin "));
    assert!(screen.text().contains("BER · 489 bytes"));

    screen.key_mod(KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(screen.app.active, 1);
    assert!(screen.text().contains("BER · from hex · 489 bytes"));

    screen.key_mod(KeyCode::Char('3'), KeyModifiers::ALT);
    assert_eq!(screen.app.active, 2);
    let text = screen.text();
    assert!(text.contains("BER · 5 bytes · 1 error"));
    assert!(text.contains("▾ SEQUENCE (1) ✗"));
    assert!(text.contains("decoded ✗"));
    assert!(text.contains("ber.length: length 16 exceeds the 3 bytes available"));

    screen.key_mod(KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(screen.app.active, 0);
    screen.key_mod(KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(screen.app.active, 2);

    // Closing files one by one ends the session.
    screen.key_mod(KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert_eq!(screen.app.views.len(), 2);
    assert_eq!(screen.app.active, 1);
    assert!(!screen.app.quit);
    screen.key_mod(KeyCode::Char('w'), KeyModifiers::CONTROL);
    screen.key_mod(KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert!(screen.app.quit);
}

#[test]
fn help_quit_and_small_terminals() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 80, 24);
    // A narrow hex pane falls back to 8 bytes per row.
    assert_eq!(screen.app.view().unwrap().bytes_per_row, 8);
    screen.key(KeyCode::Down);
    screen.assert_highlight(0..64, 4..8, 8..402);

    screen.key(KeyCode::Char('?'));
    assert!(
        screen
            .text()
            .contains("Expand / collapse the whole subtree")
    );
    screen.key(KeyCode::Esc);
    assert!(
        !screen
            .text()
            .contains("Expand / collapse the whole subtree")
    );
    assert!(!screen.app.quit);
    screen.key(KeyCode::Char('q'));
    assert!(screen.app.quit);

    // Nothing panics at tiny sizes or with an empty file.
    for (w, h) in [(1, 1), (10, 3), (20, 5), (40, 8)] {
        let mut small = Screen::new(app(&[("cert.der", CERT), ("empty", b"")]), w, h);
        small.key(KeyCode::Char('?'));
        small.key(KeyCode::Esc);
        small.key(KeyCode::End);
        small.key_mod(KeyCode::Char('2'), KeyModifiers::ALT);
        small.key(KeyCode::Down);
        small.key(KeyCode::Tab);
        small.key(KeyCode::Down);
    }
}
