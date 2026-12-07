//! Interface tests: key sequences against a `TestBackend`.
#![cfg(all(feature = "ber", feature = "pem"))]

use std::path::PathBuf;

use enctree::core::Source;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::ui::{self, CONTENT_STYLE, HEADER_STYLE, HIT_STYLE};
use enctree::tui::{App, Focus, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Color;

const CERT: &[u8] = include_bytes!("data/cert.der");

/// The generic view: these tests are about the tree, the panes and
/// navigation, not about what an interpreter calls the nodes.
fn app(files: &[(&str, &[u8])]) -> App {
    let registry = Registry::generic();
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

    fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.key(KeyCode::Char(c));
        }
    }

    /// The last line of the screen.
    fn status(&self) -> String {
        self.lines().pop().unwrap()
    }

    /// The tree line of the selected node, without indentation.
    fn selected_line(&self) -> String {
        let view = self.app.view().unwrap();
        let selected = view.selected.as_ref().unwrap();
        let row = view
            .rows()
            .iter()
            .position(|r| &r.path == selected)
            .unwrap();
        let line = &self.lines()[1 + 1 + row - view.tree_scroll];
        let inner: String = line.chars().skip(1).collect();
        inner.split('│').next().unwrap().trim().to_string()
    }

    /// Foreground colour of the first character of the selected tree line.
    fn selected_fg(&self) -> Color {
        let view = self.app.view().unwrap();
        let selected = view.selected.as_ref().unwrap();
        let row = view
            .rows()
            .iter()
            .position(|r| &r.path == selected)
            .unwrap();
        let y = (2 + row - view.tree_scroll) as u16;
        let depth = view.rows()[row].depth as u16;
        self.buffer()[(1 + 2 * depth, y)].fg
    }

    fn picker_labels(&self) -> Vec<String> {
        match &self.app.mode {
            Mode::Picker(picker) => picker.items.iter().map(|i| i.label.clone()).collect(),
            other => panic!("no dialog open: {other:?}"),
        }
    }

    /// Moves the dialog selection to the item with this label and chooses
    /// it.
    fn pick(&mut self, label: &str) {
        let index = self
            .picker_labels()
            .iter()
            .position(|l| l == label)
            .unwrap_or_else(|| panic!("no item {label}"));
        self.key(KeyCode::Home);
        for _ in 0..index {
            self.key(KeyCode::Down);
        }
        self.key(KeyCode::Enter);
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
            format!("{:x}", view.layer().buffer[offset] >> 4),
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
    // The ECDSA signature parses as an encoding of its own: a suggestion.
    assert!(text.contains("▸ BIT STRING  30"));
    assert!(text.contains("→ BER?"));
    assert!(text.contains("offset  0  header 4  length 485"));
    assert!(text.contains("tag     universal 16, constructed"));
    assert!(text.contains("length  long form, 2 octets"));
    assert!(text.contains("decoded ✓   valid ✓ DER   verified –"));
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
    // Everything is open, the nested encodings of extensions included.
    assert_eq!(view.rows().len(), view.doc.total_nodes());
    assert!(view.doc.total_nodes() > view.doc.nodes.len());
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
    assert!(
        view.rows()
            .iter()
            .any(|r| Some(&r.path) == view.selected.as_ref())
    );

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
    assert!(screen.text().contains("BER · from hex · 995 bytes"));
    assert!(screen.text().contains("▾ hex text  → BER"));
    assert!(screen.text().contains("  ▾ SEQUENCE (3)"));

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

    // What Terminal.app on macOS sends for Option+→ and Option+←, and the
    // keys that need no modifier.
    screen.key_mod(KeyCode::Char('f'), KeyModifiers::ALT);
    assert_eq!(screen.app.active, 0);
    screen.key_mod(KeyCode::Char('b'), KeyModifiers::ALT);
    assert_eq!(screen.app.active, 2);
    screen.key(KeyCode::Char('.'));
    assert_eq!(screen.app.active, 0);
    screen.key(KeyCode::Char(','));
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
        small.type_text("/seq");
        small.key(KeyCode::Enter);
        small.type_text("nNg12");
        small.key(KeyCode::Enter);
        small.type_text("x");
        small.key(KeyCode::End);
        small.key(KeyCode::Enter);
        small.type_text("f");
        small.key(KeyCode::Down);
        small.key(KeyCode::Enter);
    }
}

#[test]
fn about_shows_the_cargo_version() {
    // Tall enough for the whole help in one column.
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 80, 40);
    screen.key(KeyCode::Char('?'));
    assert!(screen.text().contains("About: version"));
    screen.key(KeyCode::Esc);

    screen.key(KeyCode::Char('A'));
    assert_eq!(screen.app.mode, Mode::About);
    let version = format!("Version {}", env!("CARGO_PKG_VERSION"));
    assert!(screen.text().contains(&version));
    assert!(screen.text().contains(r"o-''|\_____/)"));
    assert_eq!(ui::VERSION, env!("CARGO_PKG_VERSION"));
    // Any key closes it without acting on the tree.
    screen.key(KeyCode::Down);
    assert_eq!(screen.app.mode, Mode::Normal);
    assert!(!screen.text().contains(&version));
    assert!(!screen.app.quit);

    // Tiny screens do not panic.
    for (w, h) in [(1, 1), (10, 3), (20, 5)] {
        let mut small = Screen::new(app(&[("cert.der", CERT)]), w, h);
        small.key(KeyCode::Char('A'));
        small.key(KeyCode::Esc);
    }
}

const BUNDLE: &[u8] = include_bytes!("data/bundle.pem");

#[test]
fn pem_bundle_opens_as_several_certificates() {
    let mut screen = Screen::new(app(&[("bundle.pem", BUNDLE)]), 140, 60);
    let text = screen.text();
    assert_eq!(text.matches("▾ PEM CERTIFICATE  → BER").count(), 3);
    assert!(text.contains("• text  Certificate chain"));
    // Each block shows its certificate, two levels open as for a DER file.
    assert_eq!(text.matches("  ▾ SEQUENCE (3)").count(), 3);
    assert!(text.contains("    ▾ SEQUENCE (8)"));
    assert!(screen.status().contains("PEM · 2937 bytes"));
    assert!(!screen.status().contains("error"));

    // The block itself: its bytes are the PEM text.
    screen.key(KeyCode::Down);
    let text = screen.text();
    assert!(text.contains("label   CERTIFICATE"));
    assert!(text.contains("nested  BER via Base64 · 742 bytes · from the wrapper"));
    assert!(text.contains("┌ Hex ─"));
    assert!(text.contains("MIIC4jCCAcqgAwIBAgIUYNTxbmQHMqJ6h+AB4Tphgj9G6T0wDQYJKoZIhvcNAQEL"));
    let block = screen.app.view().unwrap().selected_node().unwrap().1.span;
    assert_eq!((block.offset, block.header_len), (117, 28));
    screen.assert_highlight(
        112..240,
        117..145,
        145..block.offset + 28 + block.content_len,
    );

    // One step down is the certificate, in a layer of its own: offsets and
    // the hex pane refer to the decoded bytes.
    screen.key(KeyCode::Down);
    let text = screen.text();
    assert!(text.contains("┌ Hex · PEM CERTIFICATE › BER ─"));
    assert!(text.contains("offset  0  header 4  length 738"));
    assert!(text.contains("00000000 30 82 02 E2 30 82 01 CA"));
    screen.assert_highlight(0..160, 0..4, 4..742);
    assert_eq!(screen.app.view().unwrap().layer().buffer.len(), 742);

    // The hex cursor moves within that layer.
    screen.key(KeyCode::Tab);
    screen.key(KeyCode::Tab);
    for _ in 0..15 {
        screen.key(KeyCode::Right);
    }
    let view = screen.app.view().unwrap();
    assert_eq!(view.hex_cursor, 15);
    assert_eq!(view.selected.as_ref().unwrap().depth(), 1);
    assert!(screen.text().contains("offset  13  header 2  length 20"));
    screen.key(KeyCode::End);
    assert_eq!(screen.app.view().unwrap().hex_cursor, 741);

    // Left from a nested root goes back to the block that holds it.
    screen.key(KeyCode::BackTab);
    screen.key(KeyCode::BackTab);
    screen.key(KeyCode::Home);
    screen.key(KeyCode::Down);
    screen.key(KeyCode::Down);
    screen.key(KeyCode::Left);
    screen.key(KeyCode::Left);
    assert_eq!(screen.selected_line(), "▾ PEM CERTIFICATE  → BER");
    screen.key(KeyCode::Left);
    assert_eq!(screen.selected_line(), "▸ PEM CERTIFICATE  → BER");
}

#[test]
fn suggested_nested_encoding_opens_on_request() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 40);
    screen.key(KeyCode::End);
    // The signature: closed, marked as a guess.
    let line = screen.selected_line();
    assert!(line.starts_with("▸ BIT STRING  30"), "{line}");
    assert!(line.ends_with("→ BER?"), "{line}");
    assert!(screen.text().contains("nested  BER · 72 bytes · suggested"));
    assert!(screen.text().contains("┌ Hex ─"));

    screen.key(KeyCode::Right);
    screen.key(KeyCode::Right);
    assert_eq!(screen.selected_line(), "▸ SEQUENCE (2)");
    let text = screen.text();
    assert!(text.contains("┌ Hex · BIT STRING › BER ─"));
    assert!(text.contains("offset  0  header 2  length 70"));
    screen.assert_highlight(0..72, 0..2, 2..72);

    // Back out, and remove the guess with the "decode as" dialog.
    screen.key(KeyCode::Left);
    screen.key(KeyCode::Left);
    screen.key(KeyCode::Char('x'));
    assert!(
        screen
            .text()
            .contains("┌ Decode content of BIT STRING as ─")
    );
    assert_eq!(screen.picker_labels()[0], "BER");
    screen.pick("Remove nested decoding");
    assert_eq!(screen.app.mode, Mode::Normal);
    assert!(screen.status().contains("nested decoding removed"));
    let line = screen.selected_line();
    assert!(line.starts_with("• BIT STRING  30"), "{line}");
    assert!(!line.contains("→"));
}

#[test]
fn search_steps_through_hits_in_every_layer() {
    let mut screen = Screen::new(app(&[("bundle.pem", BUNDLE)]), 140, 50);
    screen.key(KeyCode::Char('/'));
    assert!(screen.status().starts_with(" /█"));

    // Incremental: the selection follows what has been typed so far.
    screen.type_text("enctree test r");
    // Issuer of the intermediate, then issuer and subject of the root.
    assert!(screen.status().starts_with(" /enctree test r█  1 of 3"));
    assert_eq!(screen.selected_line(), "• UTF8String  enctree test root");
    assert_eq!(screen.selected_fg(), HIT_STYLE.fg.unwrap());
    // Typing more can leave nothing; the selection goes back.
    screen.type_text("x");
    assert!(screen.status().contains("no matches"));
    assert_eq!(screen.selected_line(), "• text  Certificate chain");
    screen.key(KeyCode::Backspace);
    assert_eq!(screen.selected_line(), "• UTF8String  enctree test root");

    // Enter keeps the hits; n and N step and wrap around.
    screen.key(KeyCode::Enter);
    assert_eq!(screen.app.mode, Mode::Normal);
    assert!(screen.status().contains("/enctree test r  1 of 3"));
    let first = screen.app.view().unwrap().selected.clone();
    screen.key(KeyCode::Char('n'));
    assert!(screen.status().contains("2 of 3"));
    assert_ne!(screen.app.view().unwrap().selected, first);
    screen.key(KeyCode::Char('n'));
    screen.key(KeyCode::Char('n'));
    assert_eq!(screen.app.view().unwrap().selected, first);
    screen.key(KeyCode::Char('N'));
    assert!(screen.status().contains("3 of 3"));

    // From a node that is not a hit, n goes to the next hit below it.
    screen.key(KeyCode::Home);
    assert!(screen.status().contains("3 matches"));
    screen.key(KeyCode::Char('n'));
    assert_eq!(screen.app.view().unwrap().selected, first);
    screen.key(KeyCode::Home);
    screen.key(KeyCode::Char('N'));
    assert!(screen.status().contains("3 of 3"));

    // Esc clears the hits.
    screen.key(KeyCode::Esc);
    assert!(!screen.status().contains("/enctree"));
    assert_ne!(screen.selected_fg(), HIT_STYLE.fg.unwrap());
    screen.key(KeyCode::Char('n'));
    assert!(screen.status().contains("no search hits"));

    // Type names, OIDs, numbers and times are searched; case is ignored.
    for (query, line) in [
        ("x509", ""),
        ("pem cert", "▾ PEM CERTIFICATE  → BER"),
        (
            "2.5.29.17",
            "• OBJECT IDENTIFIER  2.5.29.17  subjectAltName",
        ),
        (
            "subjectalt",
            "• OBJECT IDENTIFIER  2.5.29.17  subjectAltName",
        ),
        ("utctime", "• UTCTime  2026-12-05 14:34:24 UTC"),
        ("2027-12", "• UTCTime  2027-12-05 14:34:24 UTC"),
        ("65537", "• INTEGER  65537"),
    ] {
        screen.key(KeyCode::Home);
        screen.key(KeyCode::Char('/'));
        screen.type_text(query);
        screen.key(KeyCode::Enter);
        if line.is_empty() {
            assert!(screen.status().contains("nothing matches \"x509\""));
        } else {
            assert_eq!(screen.selected_line(), line, "{query}");
        }
    }
    // 65537 is the RSA exponent, inside a suggested nested encoding inside
    // the certificate inside the PEM block: three layers down.
    assert_eq!(
        screen
            .app
            .view()
            .unwrap()
            .selected
            .as_ref()
            .unwrap()
            .depth(),
        2
    );
    assert!(
        screen
            .text()
            .contains("┌ Hex · PEM CERTIFICATE › BIT STRING › BER ─")
    );

    // Hex bytes find the deepest node holding them, in any layer: here the
    // DER of the subjectAltName OID.
    screen.key(KeyCode::Home);
    screen.key(KeyCode::Char('/'));
    screen.type_text("06 03 55 1d 11");
    assert_eq!(
        screen.selected_line(),
        "• OBJECT IDENTIFIER  2.5.29.17  subjectAltName"
    );
    assert!(screen.status().contains("1 of 1"));
    // ... and in the PEM text itself.
    screen.key(KeyCode::Esc);
    assert_eq!(screen.selected_line(), "• text  Certificate chain");
    screen.key(KeyCode::Char('/'));
    screen.type_text("0x2d2d2d2d2d454e44");
    assert!(screen.status().contains("1 of 3"));
    assert_eq!(screen.selected_line(), "▾ PEM CERTIFICATE  → BER");
}

#[test]
fn go_to_offset() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 40);
    screen.key(KeyCode::Char('g'));
    assert!(screen.status().starts_with(" go to offset: █"));
    screen.type_text("58");
    assert!(screen.status().starts_with(" go to offset: 58█"));
    screen.key(KeyCode::Enter);
    assert_eq!(screen.app.view().unwrap().hex_cursor, 58);
    assert_eq!(screen.selected_line(), "• PrintableString  LU");
    screen.assert_highlight(48..80, 58..60, 60..62);

    // Hex offsets; the end of the file scrolls into view.
    screen.type_text("g0x1E8");
    screen.key(KeyCode::Enter);
    assert_eq!(screen.app.view().unwrap().hex_cursor, 488);
    assert!(screen.text().contains("000001E0 "));

    // Out of range and not a number are reported and change nothing.
    screen.type_text("g489");
    screen.key(KeyCode::Enter);
    assert!(
        screen
            .status()
            .contains("offset 489 is beyond the 489 bytes shown")
    );
    screen.type_text("gzz");
    screen.key(KeyCode::Enter);
    assert!(screen.status().contains("\"zz\" is not an offset"));
    screen.type_text("g12");
    screen.key(KeyCode::Esc);
    assert_eq!(screen.app.view().unwrap().hex_cursor, 488);

    // Inside a nested document the offset is in that document.
    let mut screen = Screen::new(app(&[("bundle.pem", BUNDLE)]), 140, 40);
    screen.key(KeyCode::Down);
    screen.key(KeyCode::Down);
    screen.type_text("g203");
    screen.key(KeyCode::Enter);
    assert_eq!(screen.selected_line(), "• UTF8String  leaf.example");
}

#[test]
fn decode_as_dialog_for_a_node() {
    // SEQUENCE { UTF8String "MAMCAQU=" }: the text is Base64 of a DER
    // SEQUENCE { INTEGER 5 }.
    let mut bytes = vec![0x30, 0x0a, 0x0c, 0x08];
    bytes.extend_from_slice(b"MAMCAQU=");
    let mut screen = Screen::new(app(&[("nested.der", &bytes)]), 120, 30);

    // A node with children has nothing to decode.
    screen.key(KeyCode::Char('x'));
    assert_eq!(screen.app.mode, Mode::Normal);
    assert!(screen.status().contains("the node has children"));

    screen.key(KeyCode::Down);
    assert_eq!(screen.selected_line(), "• UTF8String  MAMCAQU=");
    screen.key(KeyCode::Char('x'));
    let text = screen.text();
    assert!(text.contains("┌ Decode content of UTF8String as ─"));
    // Detection ranks the reading that parses cleanly first.
    assert!(
        text.lines()
            .any(|l| l.contains(" Base64 → BER ") && l.contains("parses cleanly"))
    );
    assert_eq!(screen.picker_labels()[0], "Base64 → BER");
    assert!(
        !screen
            .picker_labels()
            .contains(&"Remove nested decoding".to_string())
    );

    // Esc changes nothing.
    screen.key(KeyCode::Esc);
    assert_eq!(screen.selected_line(), "• UTF8String  MAMCAQU=");

    // A reading that does not apply is refused with the reason.
    screen.key(KeyCode::Char('x'));
    screen.pick("hex → BER");
    assert!(screen.status().contains("content is not hex"));
    assert_eq!(screen.selected_line(), "• UTF8String  MAMCAQU=");

    screen.key(KeyCode::Char('x'));
    screen.key(KeyCode::Enter);
    assert!(screen.status().contains("content decoded as Base64 → BER"));
    assert_eq!(screen.selected_line(), "▾ UTF8String  MAMCAQU=  → BER");
    let text = screen.text();
    assert!(text.contains("nested  BER via Base64 · 5 bytes · chosen"));
    assert!(text.contains("    ▾ SEQUENCE (1)"));
    assert!(text.contains("      • INTEGER  5"));
    screen.key(KeyCode::Right);
    assert!(screen.text().contains("┌ Hex · UTF8String › BER ─"));
    screen.assert_highlight(0..5, 0..2, 2..5);

    // A forced reading shows its errors, on the host as well.
    screen.key(KeyCode::Up);
    screen.key(KeyCode::Char('x'));
    assert_eq!(
        screen.picker_labels().last().unwrap(),
        "Remove nested decoding"
    );
    screen.pick("BER");
    assert!(screen.status().contains("content decoded as BER, with"));
    assert!(screen.selected_line().ends_with("→ BER ✗"));
    assert!(screen.lines()[1 + 1].contains("▾ SEQUENCE (1) ✗"));

    // Removing it restores the plain node.
    screen.key(KeyCode::Char('x'));
    screen.pick("Remove nested decoding");
    assert_eq!(screen.selected_line(), "• UTF8String  MAMCAQU=");
    assert!(screen.lines()[1 + 1].contains("▾ SEQUENCE (1)  "));
    assert!(!screen.status().contains("error"));
}

#[test]
fn decode_as_dialog_for_the_file() {
    let hex = include_bytes!("data/cert.hex");
    let mut screen = Screen::new(app(&[("cert.hex", hex)]), 120, 30);
    assert!(screen.status().contains("BER · from hex · 995 bytes"));

    screen.key(KeyCode::Char('f'));
    let text = screen.text();
    assert!(text.contains("┌ Read file as ─"));
    assert!(
        text.lines()
            .any(|l| l.contains(" hex → BER ") && l.contains("parses cleanly"))
    );
    assert_eq!(screen.picker_labels()[0], "hex → BER");

    // Reading the hex digits themselves as BER is allowed, and wrong.
    screen.pick("BER");
    assert!(screen.status().contains("file read as BER, with"));
    screen.key(KeyCode::Down);
    assert!(screen.status().starts_with(" BER · 995 bytes · "));
    assert!(screen.status().contains("error"));
    assert_eq!(screen.app.view().unwrap().doc.source.bytes, hex);
    assert!(screen.lines()[0].contains(" cert.hex "));

    // And back.
    screen.key(KeyCode::Char('f'));
    screen.key(KeyCode::Enter);
    screen.key(KeyCode::Down);
    assert!(screen.status().contains("BER · from hex · 995 bytes"));
    assert!(!screen.status().contains("error"));
}

#[test]
fn detail_scrolls_only_past_what_fits() {
    // Everything about the root fits: the keys leave the pane alone.
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 40);
    let before = screen.text();
    screen.key(KeyCode::Tab);
    assert_eq!(screen.app.focus, Focus::Detail);
    for key in [KeyCode::Down, KeyCode::PageDown, KeyCode::PageDown] {
        screen.key(key);
        assert_eq!(screen.app.view().unwrap().detail_scroll, 0);
    }
    assert!(screen.text().contains("offset  0  header 4  length 485"));
    screen.key(KeyCode::BackTab);
    assert_eq!(screen.text(), before);

    // A small screen cuts the text off: it scrolls, and stops with the
    // last line at the bottom of the pane instead of at its top.
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 60, 10);
    assert!(!screen.text().contains("verified –"));
    screen.key(KeyCode::Tab);
    for _ in 0..20 {
        screen.key(KeyCode::PageDown);
    }
    let end = screen.app.view().unwrap().detail_scroll;
    assert!(end > 0);
    let text = screen.text();
    assert!(text.contains("verified –"));
    // No row of the pane is left empty below the text.
    let detail_rows = text
        .lines()
        .skip_while(|l| !l.contains(" Detail "))
        .skip(1)
        .take_while(|l| !l.contains(" Hex ") && !l.contains('└'))
        .map(|l| l.rsplit('│').nth(1).unwrap_or("").trim().to_string())
        .collect::<Vec<_>>();
    assert!(!detail_rows.is_empty());
    assert!(detail_rows.iter().all(|row| !row.is_empty()), "{text}");
    screen.key(KeyCode::Down);
    assert_eq!(screen.app.view().unwrap().detail_scroll, end);

    // A screen that grows shows the whole text again.
    screen.terminal.backend_mut().resize(140, 40);
    screen.draw();
    assert_eq!(screen.app.view().unwrap().detail_scroll, 0);
    assert!(screen.text().contains("offset  0  header 4  length 485"));
}

#[test]
fn tree_and_hex_fill_a_screen_that_grows() {
    let mut screen = Screen::new(app(&[("cert.der", CERT)]), 140, 10);
    screen.key_mod(KeyCode::Right, KeyModifiers::SHIFT);
    screen.key(KeyCode::End);
    assert!(screen.app.view().unwrap().tree_scroll > 0);
    screen.key(KeyCode::Tab);
    screen.key(KeyCode::Tab);
    for _ in 0..10 {
        screen.key(KeyCode::Down);
    }
    assert!(screen.app.view().unwrap().hex_scroll > 0);

    // Tall enough for every row of both panes: nothing stays scrolled off.
    screen.terminal.backend_mut().resize(140, 200);
    screen.draw();
    let view = screen.app.view().unwrap();
    assert_eq!(view.tree_scroll, 0);
    assert_eq!(view.hex_scroll, 0);
    assert!(screen.text().contains("00000000 30 46 02 21"));
}

/// The text inside the help box, one string per row, without its borders.
fn help_rows(screen: &Screen) -> Vec<String> {
    let lines = screen.lines();
    let top = lines.iter().position(|l| l.contains("┌ Keys ")).unwrap();
    let left = lines[top].find("┌ Keys ").unwrap();
    let left = lines[top][..left].chars().count();
    let width = lines[top]
        .chars()
        .skip(left)
        .take_while(|&c| c != '┐')
        .count()
        + 1;
    lines[top + 1..]
        .iter()
        .take_while(|l| l.chars().nth(left) != Some('└'))
        .map(|l| l.chars().skip(left + 1).take(width - 2).collect())
        .collect()
}

#[test]
fn help_wraps_long_descriptions_and_scrolls() {
    let search = "Search names, types, values, OID names, hex bytes";
    let hex = "arrows move the byte cursor and select the deepest node covering that byte";

    // Where the screen is tall enough, the box holds every description in
    // full and any key closes it, as before.
    let mut s = Screen::new(app(&[("cert.der", CERT)]), 100, 50);
    s.key(KeyCode::Char('?'));
    let rows = help_rows(&s);
    assert!(rows.iter().any(|r| r.contains(search)));
    assert!(!s.text().contains("scroll"));
    s.key(KeyCode::Down);
    assert!(!s.text().contains(search));

    // On a narrow screen descriptions wrap under their own column: every
    // continuation line starts where the descriptions do, with no keys.
    let mut s = Screen::new(app(&[("cert.der", CERT)]), 60, 40);
    s.key(KeyCode::Char('?'));
    // Every row of the list: the first screen, then the row each step
    // down brings in, until it stops moving.
    let mut seen = help_rows(&s);
    loop {
        let before = help_rows(&s);
        s.key(KeyCode::Down);
        let after = help_rows(&s);
        if after == before {
            break;
        }
        seen.push(after.last().unwrap().clone());
    }
    let column = seen[0].chars().position(|c| c == 'M').unwrap();
    let mut descriptions: Vec<String> = Vec::new();
    for row in &seen {
        assert!(row.chars().count() <= 58, "{row}");
        let keys: String = row.chars().take(column).collect();
        let text: String = row.chars().skip(column).collect();
        if keys.trim().is_empty() && !text.trim().is_empty() {
            assert!(!text.starts_with(' '), "{row}");
            let last = descriptions.last_mut().unwrap();
            last.push(' ');
            last.push_str(text.trim());
        } else {
            descriptions.push(text.trim().to_string());
        }
    }
    assert!(descriptions.iter().any(|d| d == search), "{descriptions:?}");
    assert!(descriptions.iter().any(|d| d == hex), "{descriptions:?}");

    // On a short screen the list scrolls, and the scroll keys keep it open.
    let mut s = Screen::new(app(&[("cert.der", CERT)]), 80, 24);
    s.key(KeyCode::Char('?'));
    assert!(s.text().contains("PgUp PgDn scroll"));
    assert!(!s.text().contains("In the hex pane"));
    s.key(KeyCode::End);
    assert!(s.text().contains("In the hex pane"));
    s.key(KeyCode::Home);
    s.key(KeyCode::Down);
    assert!(s.text().contains("PgUp PgDn scroll"));
    assert!(!s.text().contains("Move; collapse"));
    s.key(KeyCode::Esc);
    assert!(!s.text().contains("PgUp PgDn scroll"));
    assert!(!s.app.quit);
}
