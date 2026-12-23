//! Signing and verifying with keys that r2 holds, against a stand-in
//! for r2's HTTP API.
#![cfg(all(feature = "r2", feature = "pem", feature = "jose"))]

mod r2_mock;

use std::time::Duration;

use enctree::core::{Document, Source};
use enctree::crypto::r2::json::Json;
use enctree::crypto::r2::{Client, Url};
use enctree::crypto::{Alg, Key, Verifier};
use enctree::format::DecodeOpts;
use enctree::interpret::SIGNATURE_RULE;
use enctree::registry::Registry;
use enctree::tui::ui;
use enctree::tui::{App, Mode};
use r2_mock::{Mock, MockKey, Refusal};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const CA: &[u8] = include_bytes!("data/sign-ca.pem");
const CA_KEY: &[u8] = include_bytes!("data/sign-ca-key.pem");
const CA_PUB: &[u8] = include_bytes!("data/sign-ca-pub.pem");
const LEAF: &[u8] = include_bytes!("data/sign-leaf.pem");
const LEAF_KEY: &[u8] = include_bytes!("data/sign-leaf-key.pem");
const LEAF_PUB: &[u8] = include_bytes!("data/sign-leaf-pub.pem");
const ED25519: &[u8] = include_bytes!("data/sign-ed25519.pem");
const ED25519_KEY: &[u8] = include_bytes!("data/sign-ed25519-key.pem");
const ED25519_PUB: &[u8] = include_bytes!("data/sign-ed25519-pub.pem");
const ED448: &[u8] = include_bytes!("data/sign-ed448.pem");
const ED448_PUB: &[u8] = include_bytes!("data/sign-ed448-pub.pem");
const P521: &[u8] = include_bytes!("data/sign-p521.pem");
const P521_KEY: &[u8] = include_bytes!("data/sign-p521-key.pem");
const P521_PUB: &[u8] = include_bytes!("data/sign-p521-pub.pem");
const PSS: &[u8] = include_bytes!("data/sign-pss.pem");
const JWS: &[u8] = include_bytes!("data/rfc7515-a1.jws");

/// The key of RFC 7515 appendix A.1.
const HS256_KEY: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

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

    /// Lets the request that the status line announces be made.
    fn wait(&mut self) {
        assert!(
            self.status().contains("waiting for r2 at"),
            "{}",
            self.status()
        );
        assert!(self.app.run_pending());
        self.draw();
    }

    /// The lines of the message box that is open.
    fn notice(&self) -> String {
        match &self.app.mode {
            Mode::Notice { lines, .. } => lines.join("\n"),
            other => panic!("no message box: {other:?}; status: {}", self.status()),
        }
    }

    /// The title and the text of the input that is open.
    fn input(&self) -> (String, String) {
        match &self.app.mode {
            Mode::Input(input) => (input.title.clone(), input.text.clone()),
            other => panic!("no input: {other:?}; status: {}", self.status()),
        }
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

/// What r2 holds in these tests.
fn keys() -> Vec<MockKey> {
    use base64::Engine;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(HS256_KEY)
        .unwrap();
    vec![
        MockKey::private("mem:leaf:priv", "rsa", None, LEAF_KEY, LEAF_PUB),
        MockKey::private("mem:ca:priv", "ec", Some("p256"), CA_KEY, CA_PUB),
        MockKey::public("mem:ca:pub", "ec", Some("p256"), CA_PUB),
        MockKey::private(
            "mem:ed:priv",
            "ec-edwards",
            Some("ed25519"),
            ED25519_KEY,
            ED25519_PUB,
        ),
        MockKey::private("mem:big:priv", "ec", Some("p521"), P521_KEY, P521_PUB),
        MockKey::private(
            "mem:odd \"label\" \\ é:priv",
            "ec",
            Some("p256"),
            CA_KEY,
            CA_PUB,
        ),
        MockKey::secret("mem:hs:secret", &secret),
        MockKey {
            verdict: Some(true),
            ..MockKey::public("mem:goldilocks:pub", "ec-edwards", Some("ed448"), ED448_PUB)
        },
    ]
}

/// Changes the serial number, so that the signature no longer fits.
fn change(s: &mut Screen) {
    // Another number each time.
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(4242);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    s.find("serialNumber");
    s.key(KeyCode::Enter);
    s.enter(&serial.to_string());
    assert_eq!(stale(s.doc()), 1);
}

/// `s`, r2, and the address of the mock the first time.
fn list_r2_keys(s: &mut Screen, mock: &Mock) {
    s.char('s');
    s.pick("Sign with a key in r2");
    if s.app.r2.client.is_none() {
        assert_eq!(
            s.input(),
            (
                "r2 API address".to_string(),
                "http://localhost:7272".to_string()
            )
        );
        s.enter(&mock.url);
    }
    s.wait();
}

/// Checks that `V` verifies the one signature by itself.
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

fn params(body: &Json) -> &Json {
    body.get("params").expect("the request has params")
}

fn data(body: &Json) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(body.member_text("data").unwrap())
        .unwrap()
}

#[test]
fn a_certificate_is_signed_with_the_issuers_key_in_r2() {
    let mock = Mock::start(keys());
    mock.set(|state| {
        state.not_logged_in = vec!["prodhsm"];
        state.incomplete = vec!["bigtoken"];
    });
    let mut s = Screen::with(|r| vec![open(r, LEAF), open(r, CA)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    assert_eq!(title(&s), format!("Sign with a key in r2 ({})", mock.url));
    let items = picker(&s);
    // The private EC keys, the issuer's first; then the keys of another
    // type, which would change the algorithm; then what is left out.
    assert_eq!(
        items,
        [
            "✓ mem:ca:priv  (EC p256)",
            "✓ mem:odd \"label\" \\ é:priv  (EC p256)",
            "! mem:big:priv  (EC p521)",
            "  mem:leaf:priv  (RSA 2048)…",
            "  mem:ed:priv  (EdDSA ed25519)…",
            "prodhsm is left out: not logged in. Run `login prodhsm` in r2.",
            "r2 is still reading the keys of bigtoken: the list may grow.",
        ]
    );
    // Typing narrows the list.
    s.type_text("BIG:");
    let Mode::Picker(open) = &s.app.mode else {
        panic!()
    };
    assert_eq!(open.shown().len(), 1);
    assert!(s.text().contains("Filter: BIG:"), "{}", s.text());
    s.ctrl('u');
    s.type_text("ca:");
    s.key(KeyCode::Enter);
    s.wait();
    assert!(
        s.status()
            .contains("signed signature over tbsCertificate (ecdsa-with-SHA256) with the EC p256 key mem:ca:priv in r2"),
        "{}",
        s.status()
    );
    // It was checked here with the public key r2 gave: nothing is stale.
    assert_eq!(stale(s.doc()), 0);
    verifies(&mut s, "signing ca");

    // One request to sign, with the digest and not the certificate.
    let signs = mock.bodies("/v1/sign");
    assert_eq!(signs.len(), 1);
    assert_eq!(signs[0].member_text("key"), Some("mem:ca:priv"));
    assert_eq!(signs[0].member_text("mechanism"), Some("ecdsa"));
    assert_eq!(params(&signs[0]).member_text("hash"), Some("sha256"));
    assert_eq!(params(&signs[0]).get("prehashed"), Some(&Json::Bool(true)));
    assert_eq!(data(&signs[0]).len(), 32);
    assert!(mock.bodies("/v1/verify").is_empty());
    mock.assert_clean();

    // The address is not asked for again, and a label with quotes and a
    // backslash comes back as r2 gave it.
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    s.pick("✓ mem:odd");
    s.wait();
    assert!(s.status().contains("signed signature"), "{}", s.status());
    assert_eq!(
        mock.bodies("/v1/sign")[1].member_text("key"),
        Some("mem:odd \"label\" \\ é:priv")
    );
    mock.assert_clean();
}

#[test]
fn each_algorithm_is_asked_of_r2_in_its_own_way() {
    let mock = Mock::start(keys());
    // RSA-PSS: hash, MGF and salt length, and the digest.
    let mut s = Screen::with(|r| vec![open(r, PSS)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    assert_eq!(picker(&s)[0], "✓ mem:leaf:priv  (RSA 2048)");
    s.pick("✓ mem:leaf");
    s.wait();
    verifies(&mut s, "self-signed");
    let body = &mock.bodies("/v1/sign")[0];
    assert_eq!(body.member_text("mechanism"), Some("pss"));
    assert_eq!(params(body).member_text("hash"), Some("sha256"));
    assert_eq!(params(body).member_text("mgf_hash"), Some("sha256"));
    assert_eq!(params(body).get("salt_len"), Some(&Json::Number(32.0)));
    assert_eq!(params(body).get("prehashed"), Some(&Json::Bool(true)));
    assert_eq!(data(body).len(), 32);

    // Ed25519 signs the message itself: the whole tbsCertificate goes.
    let mut s = Screen::with(|r| vec![open(r, ED25519)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    s.pick("✓ mem:ed");
    s.wait();
    verifies(&mut s, "self-signed");
    let body = &mock.bodies("/v1/sign")[1];
    assert_eq!(body.member_text("mechanism"), Some("eddsa"));
    assert_eq!(body.get("params"), None);
    assert!(data(body).len() > 100);

    // P-521 with SHA-512: r and s of 66 bytes each become DER.
    let mut s = Screen::with(|r| vec![open(r, P521)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    s.pick("✓ mem:big");
    s.wait();
    verifies(&mut s, "self-signed");
    let body = &mock.bodies("/v1/sign")[2];
    assert_eq!(params(body).member_text("hash"), Some("sha512"));
    assert_eq!(data(body).len(), 64);
    mock.assert_clean();
}

#[test]
fn the_api_key_is_asked_for_when_r2_wants_one() {
    let mock = Mock::start(keys());
    mock.set(|state| state.api_key = Some("3f6c0c1e".to_string()));
    let mut s = Screen::with(|r| vec![open(r, CA)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    assert_eq!(s.input().0, "r2 API key");
    assert!(
        s.text().contains("the key r2 printed at `api start`"),
        "{}",
        s.text()
    );
    // A wrong key is asked for again.
    s.enter("wrong");
    s.wait();
    assert_eq!(s.input().0, "r2 API key");
    assert!(s.text().contains("r2 refused that key"), "{}", s.text());
    s.enter("3f6c0c1e");
    s.wait();
    s.pick("✓ mem:ca");
    s.wait();
    assert!(s.status().contains("signed signature"), "{}", s.status());
    // It is kept: the next request carries it without a question.
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    assert!(matches!(s.app.mode, Mode::Picker(_)), "{:?}", s.app.mode);
    // After `api start` again the key is another one.
    mock.set(|state| state.api_key = Some("new".to_string()));
    s.pick("✓ mem:ca");
    s.wait();
    assert_eq!(s.input().0, "r2 API key");
    s.enter("new");
    s.wait();
    assert!(s.status().contains("signed signature"), "{}", s.status());
    // The request that was refused made no signature: two in all.
    assert_eq!(mock.bodies("/v1/sign").len(), 2);
    mock.assert_clean();
}

#[test]
fn errors_of_r2_are_shown_with_their_hint() {
    let mock = Mock::start(keys());
    let mut s = Screen::with(|r| vec![open(r, CA)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    mock.set(|state| {
        state.refuse_next = Some(Refusal {
            status: 409,
            kind: "not_logged_in",
            message: "provider mem is logged out",
            hint: Some("run `login mem`"),
            candidates: Vec::new(),
        });
    });
    s.pick("✓ mem:ca");
    s.wait();
    let notice = s.notice();
    assert!(
        notice.contains("r2: provider mem is logged out"),
        "{notice}"
    );
    assert!(notice.contains("run `login mem`"), "{notice}");
    assert!(notice.contains("Log in at the r2 console"), "{notice}");
    assert!(
        s.text().contains("provider mem is logged out"),
        "{}",
        s.text()
    );
    s.key(KeyCode::Enter);
    assert_eq!(stale(s.doc()), 1);

    // Several objects by one reference: r2's candidates are offered.
    list_r2_keys(&mut s, &mock);
    mock.set(|state| {
        state.refuse_next = Some(Refusal {
            status: 409,
            kind: "ambiguous_key",
            message: "2 objects match mem:ca:priv",
            hint: None,
            candidates: vec!["mem:ca:priv@1", "mem:ca:priv"],
        });
    });
    s.pick("✓ mem:ca");
    s.wait();
    assert_eq!(title(&s), "r2: several keys go by that reference");
    assert_eq!(picker(&s), ["mem:ca:priv@1", "mem:ca:priv"]);
    s.pick("mem:ca:priv");
    // That one r2 does not know: its answer is shown as it is.
    s.wait();
    assert!(
        s.notice().contains("no key 'mem:ca:priv@1'"),
        "{}",
        s.notice()
    );
    s.key(KeyCode::Enter);

    // An answer that is not HTTP.
    mock.set(|state| state.garbage = true);
    s.char('s');
    s.pick("Sign with a key in r2");
    s.wait();
    assert!(s.notice().contains("not HTTP"), "{}", s.notice());
    mock.assert_clean();
}

#[test]
fn a_request_without_an_answer_is_not_sent_again() {
    let mock = Mock::start(keys());
    let mut s = Screen::with(|r| vec![open(r, CA)]);
    change(&mut s);
    list_r2_keys(&mut s, &mock);
    // The operator is busy: r2 answers later than this client waits.
    mock.set(|state| state.delay = Some(Duration::from_millis(600)));
    s.app.r2.client.as_mut().unwrap().response_timeout = Duration::from_millis(100);
    s.pick("✓ mem:ca");
    s.wait();
    let notice = s.notice();
    assert!(notice.contains("no answer from"), "{notice}");
    assert!(notice.contains("r2 may still carry it out"), "{notice}");
    s.key(KeyCode::Enter);
    assert_eq!(stale(s.doc()), 1);
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(mock.bodies("/v1/sign").len(), 1);
}

#[test]
fn an_address_nobody_answers_at_is_asked_for_again() {
    // A port that was free a moment ago.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut s = Screen::with(|r| vec![open(r, CA)]);
    s.char('s');
    s.pick("Sign with a key in r2");
    // What is not an address is refused in the dialog.
    s.enter("https://localhost:7272");
    assert!(s.text().contains("r2 speaks plain HTTP"), "{}", s.text());
    s.enter(&format!("http://127.0.0.1:{port}"));
    s.wait();
    let notice = s.notice();
    assert!(notice.contains("cannot connect"), "{notice}");
    assert!(
        notice.contains("Run `api start` at the r2 prompt"),
        "{notice}"
    );
    s.key(KeyCode::Enter);
    s.char('s');
    s.pick("Sign with a key in r2");
    assert_eq!(s.input().0, "r2 API address");
}

/// A verifier that has no algorithm: everything is left to r2.
struct Nothing;

impl Verifier for Nothing {
    fn name(&self) -> &str {
        "nothing"
    }
    fn supports(&self, _: &Alg, _: &Key) -> bool {
        false
    }
    fn verify(&self, _: &Alg, _: &Key, _: &[u8], _: &[u8]) -> Result<bool, String> {
        Err("nothing verifies here".to_string())
    }
}

#[test]
fn signatures_and_macs_are_checked_with_keys_in_r2() {
    let mock = Mock::start(keys());
    // A MAC: the secret key never leaves r2.
    let mut s = Screen::with(|r| vec![open(r, JWS)]);
    s.char('V');
    assert!(
        picker(&s)[0].starts_with("? JWS signature"),
        "{:#?}",
        picker(&s)
    );
    s.pick("Check with a key in r2");
    s.enter(&mock.url);
    s.wait();
    assert_eq!(picker(&s), ["mem:hs:secret  (secret 512)"]);
    s.pick("mem:hs");
    s.wait();
    assert_eq!(title(&s), "Verification: 1 of 1 verified");
    assert!(
        picker(&s)[0].ends_with("verifies with the key mem:hs:secret in r2"),
        "{:#?}",
        picker(&s)
    );
    let body = &mock.bodies("/v1/verify")[0];
    assert_eq!(body.member_text("mechanism"), Some("hmac"));
    assert_eq!(params(body).member_text("hash"), Some("sha256"));
    assert_eq!(params(body).get("mac_len"), Some(&Json::Number(32.0)));
    assert_eq!(params(body).get("prehashed"), None);

    // Ed448, which this program does not compute itself.
    let mut s = Screen::with(|r| vec![open(r, ED448)]);
    s.char('V');
    assert!(
        picker(&s)[0].contains("enctree (RustCrypto) does not have this algorithm"),
        "{:#?}",
        picker(&s)
    );
    s.pick("Check with a key in r2");
    s.enter(&mock.url);
    s.wait();
    assert_eq!(picker(&s), ["mem:goldilocks:pub  (EdDSA ed448)"]);
    s.pick("mem:goldilocks");
    s.wait();
    assert_eq!(title(&s), "Verification: 1 of 1 verified");
    let body = &mock.bodies("/v1/verify")[1];
    assert_eq!(body.member_text("mechanism"), Some("eddsa"));

    // ECDSA from a certificate: the DER signature goes as r || s, with
    // the digest.
    let mut s = Screen::with(|r| vec![open(r, CA)]);
    s.app.verifier = Box::new(Nothing);
    s.char('V');
    s.pick("Check with a key in r2");
    s.enter(&mock.url);
    s.wait();
    s.pick("mem:ca:pub");
    s.wait();
    assert_eq!(
        title(&s),
        "Verification: 1 of 1 verified",
        "{:#?}",
        picker(&s)
    );
    let body = &mock.bodies("/v1/verify")[2];
    assert_eq!(body.member_text("key"), Some("mem:ca:pub"));
    assert_eq!(params(body).get("prehashed"), Some(&Json::Bool(true)));
    assert_eq!(data(body).len(), 32);
    use base64::Engine;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(body.member_text("signature").unwrap())
        .unwrap();
    assert_eq!(signature.len(), 64);
    // A key that is not the signer's says so, and is no proof of a
    // forgery.
    s.key(KeyCode::Esc);
    change(&mut s);
    s.char('V');
    s.pick("Check with a key in r2");
    s.wait();
    s.pick("mem:ca:pub");
    s.wait();
    assert_eq!(title(&s), "Verification: 0 of 1 verified");
    mock.assert_clean();
}

#[test]
fn the_client_follows_the_contract_on_its_own() {
    let mock = Mock::start(keys());
    let mut client = Client::new(Url::parse(&mock.url).unwrap());
    let list = client.keys(Some("ca")).unwrap();
    let references: Vec<&str> = list.keys.iter().map(|k| k.reference.as_str()).collect();
    assert_eq!(references, ["mem:ca:priv", "mem:ca:pub"]);
    assert!(list.keys[0].key().is_some());
    // A request larger than r2 reads is not sent.
    let big = vec![0u8; 800_000];
    let error = client.sign("mem:ed:priv", &Alg::Ed25519, &big).unwrap_err();
    assert!(
        error.to_string().contains("larger than the 1 MiB"),
        "{error}"
    );
    assert!(mock.bodies("/v1/sign").is_empty());
    // With a digest, the size of what is signed does not matter.
    let alg = Alg::RsaPkcs1(enctree::crypto::Hash::Sha384);
    let signature = client.sign("mem:leaf:priv", &alg, &big).unwrap();
    assert_eq!(signature.len(), 256);
    assert_eq!(
        client.verify("mem:leaf:priv", &alg, &big, &signature, None),
        Ok(true)
    );
    assert_eq!(
        client.verify("mem:leaf:priv", &alg, b"other", &signature, None),
        Ok(false)
    );
    // An unknown key is r2's error, with its kind.
    let error = client.sign("mem:nobody", &alg, b"x").unwrap_err();
    assert_eq!(error.kind(), "key_not_found");
    client.api_key = Some("not needed".to_string());
    assert!(client.keys(None).is_ok());
    mock.assert_clean();
}

#[test]
fn jws_and_cose_are_signed_with_keys_in_r2() {
    let mock = Mock::start(keys());
    // A JWT with HS256: the secret key stays in r2, which also checks
    // the new MAC.
    let mut s = Screen::with(|r| vec![open(r, JWS)]);
    s.find("iss");
    s.key(KeyCode::Enter);
    s.enter("jane");
    list_r2_keys(&mut s, &mock);
    assert_eq!(picker(&s)[0], "  mem:hs:secret  (secret 512)");
    s.key(KeyCode::Enter);
    s.wait();
    assert!(
        s.status()
            .contains("signed JWS signature over the protected header and the payload (HS256)"),
        "{}",
        s.status()
    );
    let sign = &mock.bodies("/v1/sign")[0];
    assert_eq!(sign.member_text("key"), Some("mem:hs:secret"));
    assert_eq!(sign.member_text("mechanism"), Some("hmac"));
    assert_eq!(params(sign).member_text("hash"), Some("sha256"));
    assert_eq!(params(sign).get("mac_len"), Some(&Json::Number(32.0)));
    // The message is the two segments as they are in the token.
    let text = String::from_utf8(s.doc().buffer.clone()).unwrap();
    let signed = text.trim().rsplit_once('.').unwrap().0;
    assert_eq!(data(sign), signed.as_bytes());
    // r2 verified what it made, and the detail of the signature says so.
    assert_eq!(mock.bodies("/v1/verify").len(), 1);
    s.find("signature");
    assert!(
        s.text()
            .contains("verifies with the key mem:hs:secret in r2"),
        "{}",
        s.text()
    );

    // COSE_Sign1 with ES256: r || s goes into the byte string as it is.
    let sample = include_bytes!("data/sign1-es256.cose");
    let mut s = Screen::with(|r| vec![open(r, sample), open(r, CA_PUB)]);
    list_r2_keys(&mut s, &mock);
    let items = picker(&s);
    // P-521 is an EC key too; ES256 does not name a curve in COSE.
    assert!(
        items.iter().any(|i| i.contains("mem:ca:priv")),
        "{items:#?}"
    );
    s.pick("  mem:ca:priv");
    s.wait();
    assert!(
        s.status().contains("signed COSE signature"),
        "{}",
        s.status()
    );
    assert_eq!(s.doc().buffer.len(), sample.len());
    verifies(&mut s, "the public key in");

    // JWS ES256 names P-256: the P-521 key would change the algorithm.
    let mut s = Screen::with(|r| vec![open(r, include_bytes!("data/es256-jwk.jws"))]);
    list_r2_keys(&mut s, &mock);
    let items = picker(&s);
    assert!(
        items.contains(&"  mem:big:priv  (EC p521)…".to_string()),
        "{items:#?}"
    );
    assert!(
        items.iter().any(|i| i.contains("mem:ca:priv")),
        "{items:#?}"
    );
    mock.assert_clean();
}

#[test]
fn a_key_of_another_type_in_r2_changes_the_algorithm() {
    let mock = Mock::start(keys());
    // A self-signed EC certificate, signed with an RSA key that r2 holds.
    let mut s = Screen::with(|r| vec![open(r, CA), open(r, LEAF_PUB)]);
    let original = s.doc().buffer.clone();
    list_r2_keys(&mut s, &mock);
    s.pick("  mem:leaf:priv  (RSA 2048)…");
    // The algorithms come from the list r2 gave: nothing more is asked.
    assert_eq!(
        title(&s),
        "Sign with the RSA 2048 key mem:leaf:priv in r2: choose the algorithm"
    );
    assert_eq!(picker(&s)[0], "sha256WithRSAEncryption");
    assert!(mock.bodies("/v1/sign").is_empty());
    s.pick("RSASSA-PSS with SHA-384");
    s.wait();
    assert!(
        s.status()
            .starts_with(" now RSASSA-PSS with SHA-384: signed with the RSA 2048 key"),
        "{}",
        s.status()
    );
    // The digest is that of the body with the new algorithm in it.
    let signs = mock.bodies("/v1/sign");
    assert_eq!(signs.len(), 1);
    assert_eq!(signs[0].member_text("key"), Some("mem:leaf:priv"));
    assert_eq!(signs[0].member_text("mechanism"), Some("pss"));
    assert_eq!(params(&signs[0]).member_text("hash"), Some("sha384"));
    assert_eq!(data(&signs[0]).len(), 48);
    assert_eq!(stale(s.doc()), 0);
    s.char('V');
    assert!(
        picker(&s)[0].starts_with("✓ signature over tbsCertificate (id-RSASSA-PSS)"),
        "{:#?}",
        picker(&s)
    );
    s.key(KeyCode::Esc);
    s.char('u');
    assert_eq!(s.doc().buffer, original);
    mock.assert_clean();

    // With "under another algorithm", every key leads to its algorithms:
    // the issuer's own key signs with another hash.
    let mut s = Screen::with(|r| vec![open(r, CA)]);
    s.char('s');
    s.pick("Sign with a key in r2, under another algorithm…");
    s.enter(&mock.url);
    s.wait();
    let items = picker(&s);
    assert!(items[..5].iter().all(|i| i.ends_with('…')), "{items:#?}");
    s.pick("  mem:ca:priv");
    assert_eq!(
        picker(&s),
        [
            "ecdsa-with-SHA256",
            "ecdsa-with-SHA384",
            "ecdsa-with-SHA512",
            "ecdsa-with-SHA224",
            "ecdsa-with-SHA1"
        ]
    );
    s.pick("ecdsa-with-SHA384");
    s.wait();
    assert!(
        s.status().starts_with(" now ecdsa-with-SHA384: signed"),
        "{}",
        s.status()
    );
    verifies(&mut s, "self-signed");
    mock.assert_clean();
}
