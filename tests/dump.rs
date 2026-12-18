//! The text dump of a node and its subtree.

use enctree::core::{Document, Source};
use enctree::dump::dump;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::{App, Mode};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// A self-signed certificate for `localhost` with a P-256 key.
const CERT: &[u8] = include_bytes!("data/localhost-ec.der");
/// What the dump of its tbsCertificate is.
const TBS: &str = include_str!("expected/localhost-ec-tbs.txt");
const MLDSA: &[u8] = include_bytes!("data/mldsa65-pub.pem");

fn open(registry: &Registry, bytes: &[u8]) -> Document {
    registry.open(Source::from_bytes(bytes.to_vec()), &DecodeOpts::default())
}

#[test]
fn a_node_of_a_certificate_is_a_table_of_its_subtree() {
    let registry = Registry::builtin();
    let doc = open(&registry, CERT);
    let root = doc.root_paths().remove(0);
    let tbs = doc.children_of(&root).remove(0);
    let text = dump(&registry, &doc, &tbs, &|_| false);
    assert_eq!(text, TBS);

    // Offset, length of the content, and bytes of the length, as in the
    // file: the names are found by OID, the extension value is decoded
    // in place and keeps the offsets of the file.
    let has = |line: &str| assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    has("     4|   235|      2|   tbsCertificate SEQUENCE :");
    has(
        "    12|    20|      1|      serialNumber INTEGER : '6f0c65885af08c5d28899ce41aaf01a22cb570ac'",
    );
    has("    73|    13|      1|         notBefore UTCTime : '2026-11-30 13:46:58 UTC'");
    has("   231|     9|      1|                     dNSName [2] : 'localhost'");
    // The key is a document of its own, the point, whose parts have no
    // header: their offsets go on from the BIT STRING.
    has("   148|    66|      1|         subjectPublicKey BIT STRING : (unused bits: 0)");
    has("   151|    65|      0|            P-256 public point :");
    has(
        "   184|    32|      0|               Y bytes : '1bde5a908e40a53d1fef6ed741d748aed04516111daaace85057c0da1c9b6f75'",
    );
    assert!(text.lines().all(|l| l == l.trim_end()));

    // The whole certificate holds the same lines, one level deeper.
    let whole = dump(&registry, &doc, &root, &|_| false);
    assert!(whole.contains("\n     0|   514|      3|   Certificate SEQUENCE :\n"));
    assert!(whole.contains("\n     4|   235|      2|      tbsCertificate SEQUENCE :\n"));
    assert!(whole.contains("\n   257|   257|      3|      signatureValue BIT STRING :\n"));
}

#[test]
fn the_parts_of_a_raw_key_are_in_the_table() {
    let registry = Registry::builtin();
    let doc = open(&registry, MLDSA);
    let root = doc.root_paths().remove(0);
    let text = dump(&registry, &doc, &root, &|_| false);
    let has = |line: &str| assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    // Base64 text has no offsets to give to what it carries.
    has(
        "      |      |       |      (BER via Base64: offsets below count from the start of the decoded bytes)",
    );
    has("    17|  1953|      3|         subjectPublicKey BIT STRING : (unused bits: 0)");
    // The key follows the unused-bits octet, and its parts have no
    // header: their offsets go on from the BIT STRING.
    has("    22|  1952|      0|            ML-DSA-65 public key :");
    has(
        "    22|    32|      0|               rho bytes : '48683d91978e31eb3dddb8b0473482d2b88a5f625949fd8f58a561e696bd4c27'",
    );
    has("    54|  1920|      0|               t1 bytes :");
    // 1920 bytes at 32 to a line.
    let wrapped = text
        .lines()
        .filter(|l| l.starts_with("      |      |       |                  "))
        .count();
    assert_eq!(wrapped, 60);
}

#[test]
fn other_formats_have_their_own_lengths() {
    let registry = Registry::builtin();
    let ttlv = include_bytes!("data/kmip-create-request.ttlv");
    let doc = open(&registry, ttlv);
    let text = dump(&registry, &doc, &doc.root_paths().remove(0), &|_| false);
    assert!(
        text.contains("\n    24|     4|      4|            Protocol Version Major Integer : '1'\n"),
        "{text}"
    );
}

#[test]
fn w_writes_the_dump_of_the_selected_node() {
    let dir = std::env::temp_dir().join(format!("enctree-dump-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("tbs.txt");

    let registry = Registry::builtin();
    let doc = open(&registry, CERT);
    let mut app = App::new(registry, vec![doc]);
    let key = |app: &mut App, code| app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    // From the certificate to its tbsCertificate.
    key(&mut app, KeyCode::Down);
    key(&mut app, KeyCode::Char('w'));
    for c in out.display().to_string().chars() {
        key(&mut app, KeyCode::Char(c));
    }
    key(&mut app, KeyCode::Enter);
    let Mode::Picker(picker) = &app.mode else {
        panic!("no choices for what to write");
    };
    let at = picker
        .items
        .iter()
        .position(|i| i.label == "A text dump of the node and what is under it (36 lines)")
        .expect("the text dump is offered");
    for _ in 0..at {
        key(&mut app, KeyCode::Down);
    }
    key(&mut app, KeyCode::Enter);
    let written = std::fs::read_to_string(&out);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(written.unwrap(), TBS);
    assert!(app.message.as_deref().unwrap_or("").starts_with("wrote "));
}
