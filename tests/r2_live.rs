//! The r2 client against a real r2. Not run by default: it needs r2
//! with its API started, which only its operator can do.
//!
//! `scripts/r2-live-test.sh` builds r2, starts it under a
//! pseudo-terminal with keys in its memory provider, and runs this:
//!
//! ```sh
//! ENCTREE_R2_URL=http://127.0.0.1:7272 cargo test --test r2_live -- --ignored
//! ```
//!
//! It expects, on the logged-in providers, private keys of the kinds
//! named below (those it finds are tried, and at least one must be
//! there), and takes `ENCTREE_R2_KEY` as the API key if r2 wants one.
#![cfg(feature = "r2")]

use enctree::crypto::r2::{Client, Url};
use enctree::crypto::software::Software;
use enctree::crypto::{Alg, Hash, Verifier};

fn client() -> Client {
    let url = std::env::var("ENCTREE_R2_URL").expect("ENCTREE_R2_URL names where r2 listens");
    let mut client = Client::new(Url::parse(&url).unwrap());
    client.api_key = std::env::var("ENCTREE_R2_KEY").ok();
    client
}

/// The algorithms to try with a key of some type.
fn algorithms(algorithm: &str, curve: Option<&str>) -> Vec<Alg> {
    let hashes = [
        Hash::Sha1,
        Hash::Sha224,
        Hash::Sha256,
        Hash::Sha384,
        Hash::Sha512,
    ];
    match (algorithm, curve) {
        ("rsa", _) => hashes
            .iter()
            .map(|&hash| Alg::RsaPkcs1(hash))
            .chain([
                Alg::RsaPss {
                    hash: Hash::Sha256,
                    salt: 32,
                },
                Alg::RsaPss {
                    hash: Hash::Sha384,
                    salt: 20,
                },
            ])
            .collect(),
        // A digest shorter than half the order is refused by some
        // implementations: the hashes X.509 pairs with each curve.
        ("ec", Some("p256")) => [Hash::Sha224, Hash::Sha256, Hash::Sha384, Hash::Sha512]
            .iter()
            .flat_map(|&hash| [true, false].map(|der| Alg::Ecdsa { hash, der }))
            .collect(),
        ("ec", Some("p384" | "p521")) => [Hash::Sha384, Hash::Sha512]
            .iter()
            .flat_map(|&hash| [true, false].map(|der| Alg::Ecdsa { hash, der }))
            .collect(),
        ("ec-edwards", Some("ed25519")) => vec![Alg::Ed25519],
        ("ec-edwards", Some("ed448")) => vec![Alg::Ed448],
        ("generic", _) => vec![
            Alg::Hmac {
                hash: Hash::Sha256,
                tag_len: 32,
            },
            Alg::Hmac {
                hash: Hash::Sha512,
                tag_len: 16,
            },
        ],
        _ => Vec::new(),
    }
}

#[test]
#[ignore = "needs a running r2: see scripts/r2-live-test.sh"]
fn r2_signs_what_verifies_here_and_there() {
    let client = client();
    let list = client.keys(None).unwrap();
    assert!(
        list.not_logged_in.is_empty(),
        "log in: {:?}",
        list.not_logged_in
    );
    // The filter is r2's.
    let some = &list.keys[0].reference;
    let filtered = client.keys(Some(some)).unwrap();
    assert!(filtered.keys.iter().any(|k| &k.reference == some));

    let message = b"what enctree asks r2 to sign";
    let mut tried = 0;
    for entry in &list.keys {
        for alg in algorithms(&entry.algorithm, entry.curve.as_deref()) {
            if !entry.signs(&alg) {
                continue;
            }
            let what = format!("{} {alg:?}", entry.reference);
            let signature = client
                .sign(&entry.reference, &alg, message)
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            // r2 verifies its own signature, and refuses it for
            // another message.
            let by_r2 = |data: &[u8]| {
                client
                    .verify(&entry.reference, &alg, data, &signature, entry.half())
                    .unwrap_or_else(|e| panic!("{what}: {e}"))
            };
            assert!(by_r2(message), "{what}");
            assert!(!by_r2(b"something else"), "{what}");
            // So does this program, with the public key r2 listed.
            if let Some(key) = entry.key()
                && Software.supports(&alg, &key)
            {
                assert_eq!(
                    Software.verify(&alg, &key, message, &signature),
                    Ok(true),
                    "{what}"
                );
            } else {
                assert!(
                    matches!(alg, Alg::Ed448 | Alg::Hmac { .. }),
                    "{what}: no public key to check with here"
                );
            }
            tried += 1;
        }
    }
    assert!(tried > 0, "r2 lists no key this test can sign with");
    println!("{tried} signatures made by r2 and verified");

    // Errors come with their kind.
    let error = client
        .sign("no-such-provider:key", &Alg::Ed25519, message)
        .unwrap_err();
    assert_eq!(error.kind(), "provider_not_found", "{error}");
}
