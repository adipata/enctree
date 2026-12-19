//! A private key from a PKCS#8 PrivateKeyInfo (RFC 5208, RFC 5958):
//! RSA, ECDSA on P-256 and P-384, Ed25519.

use ed25519_dalek::Signer as _;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use rsa::rand_core::OsRng;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, Pss, RsaPrivateKey};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

use super::Signer;
use super::software::digest;
use super::{Alg, Curve, Hash, Key};
use crate::core::Value;
use crate::format::DecodeOpts;

enum Private {
    Rsa(Box<RsaPrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(Box<p521::ecdsa::SigningKey>),
    Ed25519(Box<ed25519_dalek::SigningKey>),
}

/// A private key read from a PKCS#8 file.
pub struct Pkcs8Key {
    name: String,
    key: Private,
}

// The key stays out of logs and panics.
impl std::fmt::Debug for Pkcs8Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pkcs8Key({})", self.name)
    }
}

/// The algorithm OID of a PrivateKeyInfo, and that of its parameters.
fn algorithm(der: &[u8]) -> Option<(String, Option<String>)> {
    let opts = DecodeOpts {
        max_nodes: 10_000,
        ..DecodeOpts::default()
    };
    let doc = crate::format::ber::decode(der, &opts);
    let root = *doc.roots.first()?;
    let identifier = *doc.node(root).children.get(1)?;
    let oid = |id| match &doc.node(id).value {
        Value::Oid(oid) => Some(oid.to_string()),
        _ => None,
    };
    let parts = &doc.node(identifier).children;
    Some((oid(*parts.first()?)?, parts.get(1).and_then(|&p| oid(p))))
}

impl Pkcs8Key {
    /// Reads a DER PrivateKeyInfo. `source` names the file it is from.
    pub fn from_der(der: &[u8], source: &str) -> Result<Self, String> {
        let (oid, parameters) =
            algorithm(der).ok_or("the PrivateKeyInfo cannot be read".to_string())?;
        let broken = |e: &dyn std::fmt::Display| format!("the private key is not valid: {e}");
        let (key, kind) = match (oid.as_str(), parameters.as_deref()) {
            ("1.2.840.113549.1.1.1", _) => {
                let key = RsaPrivateKey::from_pkcs8_der(der).map_err(|e| broken(&e))?;
                (Private::Rsa(Box::new(key)), "RSA")
            }
            ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => (
                Private::P256(
                    p256::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|e| broken(&e))?,
                ),
                "P-256",
            ),
            ("1.2.840.10045.2.1", Some("1.3.132.0.34")) => (
                Private::P384(
                    p384::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|e| broken(&e))?,
                ),
                "P-384",
            ),
            ("1.2.840.10045.2.1", Some("1.3.132.0.35")) => {
                use p521::pkcs8::DecodePrivateKey as _;
                let secret = p521::SecretKey::from_pkcs8_der(der).map_err(|e| broken(&e))?;
                let key = p521::ecdsa::SigningKey::from_slice(&secret.to_bytes())
                    .map_err(|e| broken(&e))?;
                (Private::P521(Box::new(key)), "P-521")
            }
            ("1.2.840.10045.2.1", other) => {
                return Err(format!(
                    "EC keys on the curve {} cannot sign here; P-256, P-384 and P-521 can",
                    other.map_or("(not named)".to_string(), crate::interpret::asn1::oid_name)
                ));
            }
            ("1.3.101.112", _) => (
                Private::Ed25519(Box::new(
                    ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|e| broken(&e))?,
                )),
                "Ed25519",
            ),
            (other, _) => {
                return Err(format!(
                    "{} keys cannot sign here; RSA, EC (P-256, P-384, P-521) and Ed25519 keys can",
                    crate::interpret::asn1::oid_name(other)
                ));
            }
        };
        Ok(Pkcs8Key {
            name: format!("the {kind} private key in {source}"),
            key,
        })
    }
}

impl Signer for Pkcs8Key {
    fn name(&self) -> &str {
        &self.name
    }

    fn public_key(&self) -> Option<Key> {
        Some(match &self.key {
            Private::Rsa(key) => Key::Rsa {
                n: key.n().to_bytes_be(),
                e: key.e().to_bytes_be(),
            },
            Private::P256(key) => Key::Ec {
                curve: Curve::P256,
                point: key
                    .verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            },
            Private::P384(key) => Key::Ec {
                curve: Curve::P384,
                point: key
                    .verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            },
            Private::P521(key) => Key::Ec {
                curve: Curve::P521,
                point: p521::ecdsa::VerifyingKey::from(key.as_ref())
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            },
            Private::Ed25519(key) => Key::Ed25519(key.verifying_key().to_bytes().to_vec()),
        })
    }

    fn supports(&self, alg: &Alg) -> bool {
        matches!(
            (alg, &self.key),
            (Alg::RsaPkcs1(_) | Alg::RsaPss { .. }, Private::Rsa(_))
                | (
                    Alg::Ecdsa { .. },
                    Private::P256(_) | Private::P384(_) | Private::P521(_)
                )
                | (Alg::Ed25519, Private::Ed25519(_))
        )
    }

    fn sign(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, String> {
        match (alg, &self.key) {
            (Alg::Ed25519, Private::Ed25519(key)) => Ok(key.sign(message).to_bytes().to_vec()),
            (Alg::RsaPkcs1(hash) | Alg::RsaPss { hash, .. } | Alg::Ecdsa { hash, .. }, _) => {
                self.sign_digest(alg, &digest(*hash, message))
            }
            _ => Err("the key is of another type than the algorithm".to_string()),
        }
    }
}

impl Pkcs8Key {
    /// A signature over a message whose digest, under the hash of the
    /// algorithm, is `digest`. Not for Ed25519, which signs the message
    /// itself.
    pub fn sign_digest(&self, alg: &Alg, digest: &[u8]) -> Result<Vec<u8>, String> {
        let failed = |e: &dyn std::fmt::Display| format!("signing failed: {e}");
        match (alg, &self.key) {
            (Alg::RsaPkcs1(hash), Private::Rsa(key)) => {
                let scheme = match hash {
                    Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                    Hash::Sha224 => Pkcs1v15Sign::new::<Sha224>(),
                    Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                    Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                    Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
                };
                // With a random number generator the operation is blinded.
                key.sign_with_rng(&mut OsRng, scheme, digest)
                    .map_err(|e| failed(&e))
            }
            (Alg::RsaPss { hash, salt }, Private::Rsa(key)) => {
                let scheme = match hash {
                    Hash::Sha1 => Pss::new_with_salt::<Sha1>(*salt),
                    Hash::Sha224 => Pss::new_with_salt::<Sha224>(*salt),
                    Hash::Sha256 => Pss::new_with_salt::<Sha256>(*salt),
                    Hash::Sha384 => Pss::new_with_salt::<Sha384>(*salt),
                    Hash::Sha512 => Pss::new_with_salt::<Sha512>(*salt),
                };
                key.sign_with_rng(&mut OsRng, scheme, digest)
                    .map_err(|e| failed(&e))
            }
            (Alg::Ecdsa { der, .. }, Private::P256(key)) => {
                let signature: p256::ecdsa::Signature =
                    key.sign_prehash(digest).map_err(|e| failed(&e))?;
                Ok(if *der {
                    signature.to_der().as_bytes().to_vec()
                } else {
                    signature.to_bytes().to_vec()
                })
            }
            (Alg::Ecdsa { der, .. }, Private::P384(key)) => {
                let signature: p384::ecdsa::Signature =
                    key.sign_prehash(digest).map_err(|e| failed(&e))?;
                Ok(if *der {
                    signature.to_der().as_bytes().to_vec()
                } else {
                    signature.to_bytes().to_vec()
                })
            }
            (Alg::Ecdsa { der, .. }, Private::P521(key)) => {
                let signature: p521::ecdsa::Signature =
                    key.sign_prehash(digest).map_err(|e| failed(&e))?;
                Ok(if *der {
                    signature.to_der().as_bytes().to_vec()
                } else {
                    signature.to_bytes().to_vec()
                })
            }
            _ => Err("the key is of another type than the algorithm".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::software::check;
    use super::*;
    use crate::core::Source;
    use crate::registry::Registry;

    fn key(name: &str) -> Box<dyn Signer> {
        let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        let registry = Registry::builtin();
        let doc = registry.open(
            Source::from_bytes(std::fs::read(path).unwrap()),
            &DecodeOpts::default(),
        );
        let (mut found, problems) = crate::sign::signers(&doc, name);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(found.len(), 1);
        found.remove(0)
    }

    #[test]
    fn every_algorithm_signs_what_verifies() {
        let rsa = key("sign-leaf-key.pem");
        let p256 = key("sign-ca-key.pem");
        let p384 = key("sign-p384-key.pem");
        let ed25519 = key("sign-ed25519-key.pem");
        let p521 = key("sign-p521-key.pem");
        let cases: Vec<(&dyn Signer, Alg)> = vec![
            (&*rsa, Alg::RsaPkcs1(Hash::Sha1)),
            (&*rsa, Alg::RsaPkcs1(Hash::Sha256)),
            (&*rsa, Alg::RsaPkcs1(Hash::Sha512)),
            (
                &*rsa,
                Alg::RsaPss {
                    hash: Hash::Sha256,
                    salt: 32,
                },
            ),
            (
                &*rsa,
                Alg::RsaPss {
                    hash: Hash::Sha384,
                    salt: 20,
                },
            ),
            (
                &*p256,
                Alg::Ecdsa {
                    hash: Hash::Sha256,
                    der: true,
                },
            ),
            (
                &*p256,
                Alg::Ecdsa {
                    hash: Hash::Sha384,
                    der: false,
                },
            ),
            (
                &*p384,
                Alg::Ecdsa {
                    hash: Hash::Sha384,
                    der: true,
                },
            ),
            (
                &*p384,
                Alg::Ecdsa {
                    hash: Hash::Sha512,
                    der: false,
                },
            ),
            (&*rsa, Alg::RsaPkcs1(Hash::Sha224)),
            (
                &*p256,
                Alg::Ecdsa {
                    hash: Hash::Sha224,
                    der: true,
                },
            ),
            (
                &*p521,
                Alg::Ecdsa {
                    hash: Hash::Sha512,
                    der: true,
                },
            ),
            (
                &*p521,
                Alg::Ecdsa {
                    hash: Hash::Sha384,
                    der: false,
                },
            ),
            (&*ed25519, Alg::Ed25519),
        ];
        let message = b"to be signed";
        for (signer, alg) in cases {
            assert!(signer.supports(&alg), "{} {alg:?}", signer.name());
            let signature = signer.sign(&alg, message).unwrap();
            let public = signer.public_key().unwrap();
            assert_eq!(
                check(&alg, &public, message, &signature),
                Ok(true),
                "{alg:?}"
            );
            assert_eq!(
                check(&alg, &public, b"something else", &signature),
                Ok(false),
                "{alg:?}"
            );
        }
        // A key of another type is refused.
        assert!(!ed25519.supports(&Alg::RsaPkcs1(Hash::Sha256)));
        assert!(ed25519.sign(&Alg::RsaPkcs1(Hash::Sha256), message).is_err());
        assert!(!rsa.supports(&Alg::Ed25519));
    }

    #[test]
    fn keys_that_cannot_sign_say_why() {
        let registry = Registry::builtin();
        let open = |name: &str| {
            let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
            registry.open(
                Source::from_bytes(std::fs::read(path).unwrap()),
                &DecodeOpts::default(),
            )
        };
        let (found, problems) = crate::sign::signers(&open("sign-ca-key-encrypted.pem"), "enc.pem");
        assert!(found.is_empty());
        assert!(problems[0].contains("encrypted"), "{problems:?}");
        let (found, problems) = crate::sign::signers(&open("ec-p256-sec1.pem"), "sec1.pem");
        assert!(found.is_empty());
        assert!(problems[0].contains("not PKCS#8"), "{problems:?}");
        let (found, problems) = crate::sign::signers(&open("x25519-pkcs8.pem"), "x.pem");
        assert!(found.is_empty());
        assert!(problems[0].contains("cannot sign"), "{problems:?}");
        // A certificate holds no private key.
        let (found, problems) = crate::sign::signers(&open("sign-ca.pem"), "ca.pem");
        assert!(found.is_empty() && problems.is_empty());
    }
}
