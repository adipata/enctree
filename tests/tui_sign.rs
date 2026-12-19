//! Signing a changed certificate, request or CRL again (`s`).
#![cfg(all(feature = "sign", feature = "pem"))]

use std::rc::Rc;

use enctree::core::{Document, Source};
use enctree::crypto::{Alg, Key, Signer, Verifier};
use enctree::format::DecodeOpts;
use enctree::interpret::SIGNATURE_RULE;
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const CA: &[u8] = include_bytes!("data/sign-ca.pem");
const CA_KEY: &[u8] = include_bytes!("data/sign-ca-key.pem");
const LEAF: &[u8] = include_bytes!("data/sign-leaf.pem");
const LEAF_KEY: &[u8] = include_bytes!("data/sign-leaf-key.pem");
const ED25519: &[u8] = include_bytes!("data/sign-ed25519.pem");
const ED25519_KEY: &[u8] = include_bytes!("data/sign-ed25519-key.pem");
const PSS: &[u8] = include_bytes!("data/sign-pss.pem");
const P384_KEY: &[u8] = include_bytes!("data/sign-p384-key.pem");
const COSE_KEY: &[u8] = include_bytes!("data/key.cose");

fn open(registry: &Registry, bytes: &[u8]) -> Document {
    registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

struct Screen {
    app: App,
    terminal: Terminal<TestBackend>,
}

#[allow(dead_code)]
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

#[allow(dead_code)]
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

/// Changes the serial number, so that the signature no longer fits.
fn change(s: &mut Screen) {
    s.find("serialNumber");
    s.key(KeyCode::Enter);
    s.enter("4242");
    s.char('V');
    assert!(picker(s)[0].starts_with("✗ "), "{:#?}", picker(s));
    s.key(KeyCode::Esc);
    assert_eq!(stale(s.doc()), 1);
}

/// Checks that `V` now verifies the signature.
fn verifies(s: &mut Screen, with: &str) {
    s.char('V');
    assert_eq!(
        title(s),
        "Verification: 1 of 1 verified",
        "{:#?}",
        picker(s)
    );
    assert!(picker(s)[0].contains(with), "{:#?}", picker(s));
    s.key(KeyCode::Esc);
}

#[test]
fn a_self_signed_certificate_is_signed_with_its_key_in_another_tab() {
    let mut s = Screen::with(|r| vec![open(r, ED25519), open(r, ED25519_KEY)]);
    change(&mut s);
    s.char('s');
    assert_eq!(title(&s), "Sign again: choose a key");
    let items = picker(&s);
    assert!(
        items[0].starts_with(
            "✓ Sign signature over tbsCertificate (id-Ed25519) with the Ed25519 private key"
        ),
        "{items:#?}"
    );
    assert!(
        items.contains(&"Sign with the key in a file…".to_string()),
        "{items:#?}"
    );
    s.pick("✓ Sign");
    assert!(
        s.status().contains("signed signature over tbsCertificate"),
        "{}",
        s.status()
    );
    // The new signature is checked at once: nothing is stale any more.
    assert_eq!(stale(s.doc()), 0);
    verifies(&mut s, "self-signed");
    // Undo brings the old signature back.
    s.char('u');
    s.char('V');
    assert!(picker(&s)[0].starts_with("✗ "), "{:#?}", picker(&s));
}

#[test]
fn an_issued_certificate_is_signed_with_the_issuers_key() {
    let mut s = Screen::with(|r| {
        vec![
            open(r, LEAF),
            open(r, LEAF_KEY),
            open(r, CA),
            open(r, CA_KEY),
        ]
    });
    change(&mut s);
    s.char('s');
    let items = picker(&s);
    // The leaf's own RSA key cannot make an ECDSA signature.
    assert_eq!(
        items
            .iter()
            .filter(|i| i.contains("private key in untitled"))
            .count(),
        1,
        "{items:#?}"
    );
    assert!(
        items[0].starts_with(
            "✓ Sign signature over tbsCertificate (ecdsa-with-SHA256) with the P-256 private key"
        ),
        "{items:#?}"
    );
    s.pick("✓ Sign");
    verifies(&mut s, "signing ca");
}

#[test]
fn another_key_than_the_expected_one_is_marked_and_named() {
    let mut s = Screen::with(|r| vec![open(r, CA), open(r, P384_KEY)]);
    change(&mut s);
    s.char('s');
    let items = picker(&s);
    assert!(items[0].starts_with("! Sign"), "{items:#?}");
    s.pick("! Sign");
    assert!(
        s.status().contains("NOT the expected key"),
        "{}",
        s.status()
    );
    s.char('V');
    assert!(picker(&s)[0].starts_with("✗ "), "{:#?}", picker(&s));
}

#[test]
fn the_key_can_come_from_a_file() {
    let mut s = Screen::with(|r| vec![open(r, PSS)]);
    change(&mut s);
    s.char('s');
    let items = picker(&s);
    assert!(
        items[0]
            .starts_with("? signature over tbsCertificate (id-RSASSA-PSS): no key at hand fits it"),
        "{items:#?}"
    );
    s.pick("Sign with the key in a file");
    // Files that hold no key that can sign are refused, with the reason.
    s.enter("tests/data/no-such-file");
    assert!(s.text().contains("cannot read"), "{}", s.text());
    s.enter("tests/data/sign-ca-key-encrypted.pem");
    assert!(
        s.text().contains("the private key is encrypted"),
        "{}",
        s.text()
    );
    s.enter("tests/data/ec-p256-sec1.pem");
    assert!(s.text().contains("not PKCS#8"), "{}", s.text());
    s.enter("tests/data/sign-ca.pem");
    assert!(
        s.text()
            .contains("no PKCS#8 private key or secret key found"),
        "{}",
        s.text()
    );
    s.enter("tests/data/sign-leaf-key.pem");
    let items = picker(&s);
    assert!(items[0].starts_with("✓ Sign signature over tbsCertificate (id-RSASSA-PSS) with the RSA private key in sign-leaf-key.pem"), "{items:#?}");
    s.pick("✓ Sign");
    verifies(&mut s, "self-signed");
}

#[test]
fn nothing_to_sign_says_so() {
    let mut s = Screen::with(|r| vec![open(r, COSE_KEY)]);
    s.char('s');
    assert!(
        s.status()
            .contains("nothing here carries a signature or MAC that can be made again"),
        "{}",
        s.status()
    );
}

/// A signing service: here a PKCS#8 key under another name, as a token
/// or a PKI would hold it.
struct Token(Box<dyn Signer>);

impl Signer for Token {
    fn name(&self) -> &str {
        "the key on the token"
    }
    fn public_key(&self) -> Option<Key> {
        self.0.public_key()
    }
    fn supports(&self, alg: &Alg) -> bool {
        self.0.supports(alg)
    }
    fn sign(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, String> {
        self.0.sign(alg, message)
    }
}

/// A verification service that is down.
struct Unreachable;

impl Verifier for Unreachable {
    fn name(&self) -> &str {
        "an unreachable service"
    }
    fn supports(&self, _: &Alg, _: &Key) -> bool {
        true
    }
    fn verify(&self, _: &Alg, _: &Key, _: &[u8], _: &[u8]) -> Result<bool, String> {
        Err("the verification service did not answer".to_string())
    }
}

#[test]
fn signing_and_verifying_go_through_the_services_given() {
    let registry = Registry::builtin();
    let key = open(&registry, ED25519_KEY);
    let (mut found, _) = enctree::sign::signers(&key, "key.pem");
    let token = Token(found.remove(0));
    let mut s = Screen::with(|r| vec![open(r, ED25519)]);
    s.app.signers.push(Rc::new(token));
    change(&mut s);
    s.char('s');
    assert!(
        picker(&s)[0].starts_with(
            "✓ Sign signature over tbsCertificate (id-Ed25519) with the key on the token"
        ),
        "{:#?}",
        picker(&s)
    );
    s.pick("✓ Sign");
    verifies(&mut s, "self-signed");

    // Checks go to the verifier the program is given.
    s.app.verifier = Box::new(Unreachable);
    s.char('V');
    assert!(
        picker(&s)[0].contains("the verification service did not answer"),
        "{:#?}",
        picker(&s)
    );
}

const JWS_HS256: &[u8] = include_bytes!("data/rfc7515-a1.jws");
const JWS_KEY: &[u8] = include_bytes!("data/rfc7515-a1-key.json");
const JWS_ES256: &[u8] = include_bytes!("data/es256-jwk.jws");
const JWS_JSON: &[u8] = include_bytes!("data/jws-flattened.json");
const SIGN1: &[u8] = include_bytes!("data/sign1-es256.cose");
const MAC0: &[u8] = include_bytes!("data/mac0.cose");
const CA_PUB: &[u8] = include_bytes!("data/sign-ca-pub.pem");

/// The outcome lines of `V`.
fn verdicts(s: &mut Screen) -> Vec<String> {
    s.char('V');
    let items = picker(s);
    s.key(KeyCode::Esc);
    items
}

#[test]
fn a_jwt_gets_a_new_mac_from_the_key_in_another_tab() {
    let mut s = Screen::with(|r| vec![open(r, JWS_HS256), open(r, JWS_KEY)]);
    assert!(verdicts(&mut s)[0].starts_with("✓ JWS signature"));
    // Another issuer: the MAC no longer fits.
    s.find("iss");
    s.key(KeyCode::Enter);
    s.enter("jane");
    assert!(
        !verdicts(&mut s)[0].starts_with("✓"),
        "{:#?}",
        verdicts(&mut s)
    );
    s.char('s');
    let items = picker(&s);
    assert!(
        items[0].contains(
            "Sign JWS signature over the protected header and the payload (HS256) with the JWK"
        ),
        "{items:#?}"
    );
    s.key(KeyCode::Enter);
    assert!(
        s.status().contains("signed JWS signature"),
        "{}",
        s.status()
    );
    assert!(verdicts(&mut s)[0].starts_with("✓ JWS signature"));
    // The token is three base64url segments still, the last one new.
    let text = String::from_utf8(s.doc().buffer.clone()).unwrap();
    let original = String::from_utf8_lossy(JWS_HS256);
    let (new, old): (Vec<&str>, Vec<&str>) = (
        text.trim().split('.').collect(),
        original.trim().split('.').collect(),
    );
    assert_eq!(new.len(), 3);
    assert_eq!(new[0], old[0]);
    assert_ne!(new[1], old[1]);
    assert_ne!(new[2], old[2]);
    assert_eq!(new[2].len(), 43);
    // Undo takes the MAC back.
    s.char('u');
    assert!(!verdicts(&mut s)[0].starts_with("✓"));
}

#[test]
fn a_jws_is_signed_with_a_key_on_the_curve_its_algorithm_names() {
    // ES256 wants P-256: the P-384 and P-521 keys are not offered.
    let mut s = Screen::with(|r| {
        vec![
            open(r, JWS_ES256),
            open(r, P384_KEY),
            open(r, CA_KEY),
            open(r, CA_PUB),
        ]
    });
    s.char('s');
    let items = picker(&s);
    assert_eq!(
        items
            .iter()
            .filter(|i| i.contains("private key in"))
            .count(),
        1,
        "{items:#?}"
    );
    // The header names another key as the signer's.
    assert!(items[0].starts_with("! Sign JWS signature"), "{items:#?}");
    assert!(items[0].contains("the P-256 private key"), "{items:#?}");
    s.key(KeyCode::Enter);
    assert!(
        s.status().contains("NOT the expected key"),
        "{}",
        s.status()
    );
    // It is r || s, 64 bytes, in base64url.
    let text = String::from_utf8(s.doc().buffer.clone()).unwrap();
    assert_eq!(text.trim().rsplit('.').next().unwrap().len(), 86);
    // The public key in the other tab verifies it.
    let verdict = &verdicts(&mut s)[0];
    assert!(verdict.starts_with("✓ JWS signature"), "{verdict}");
    assert!(verdict.contains("the public key in"), "{verdict}");
}

#[test]
fn a_json_jws_and_the_certificate_in_it_are_signed_apart() {
    let mut s = Screen::with(|r| vec![open(r, JWS_JSON), open(r, CA_KEY), open(r, CA_PUB)]);
    s.char('s');
    let items = picker(&s);
    assert!(items[0].contains("Sign JWS signature"), "{items:#?}");
    assert!(
        items[1].contains("Sign signature over tbsCertificate"),
        "{items:#?}"
    );
    s.key(KeyCode::Enter);
    let verdicts = verdicts(&mut s);
    assert!(verdicts[0].starts_with("✓ JWS signature"), "{verdicts:#?}");
    // The file is JSON still, with the new signature as a string.
    let text = String::from_utf8(s.doc().buffer.clone()).unwrap();
    assert!(text.contains("\"signature\""), "{text}");
    assert!(text.trim_end().ends_with('}'), "{text}");
}

#[test]
fn cose_signatures_and_tags_are_made_again() {
    let mut s = Screen::with(|r| vec![open(r, SIGN1), open(r, CA_KEY), open(r, CA_PUB)]);
    s.char('s');
    let items = picker(&s);
    assert!(
        items[0].contains(
            "Sign COSE signature over the protected header and the payload (ES256) with the P-256"
        ),
        "{items:#?}"
    );
    s.key(KeyCode::Enter);
    assert!(
        s.status().contains("signed COSE signature"),
        "{}",
        s.status()
    );
    let verdict = &verdicts(&mut s)[0];
    assert!(verdict.starts_with("✓ COSE signature"), "{verdict}");
    // The byte string holds r || s: the file is as long as it was.
    assert_eq!(s.doc().buffer.len(), SIGN1.len());

    // A tag: HMAC with the secret key of a JWK.
    let mut s = Screen::with(|r| vec![open(r, MAC0), open(r, JWS_KEY)]);
    assert!(verdicts(&mut s)[0].starts_with("✓ COSE tag"));
    s.find("payload");
    s.key(KeyCode::Enter);
    s.enter("CAFE");
    assert!(!verdicts(&mut s)[0].starts_with("✓"));
    s.char('s');
    assert!(picker(&s)[0].contains("Sign COSE tag"), "{:#?}", picker(&s));
    s.key(KeyCode::Enter);
    assert!(verdicts(&mut s)[0].starts_with("✓ COSE tag"));
}
