//! Verification in process, with the RustCrypto crates.

use ed25519_dalek::Verifier as _;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::{BigUint, Pkcs1v15Sign, Pss, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use super::{Alg, Curve, Hash, Key, Verifier};

/// Checks signatures and MACs in process.
#[derive(Debug, Clone, Copy, Default)]
pub struct Software;

impl Verifier for Software {
    fn name(&self) -> &str {
        "enctree (RustCrypto)"
    }

    fn supports(&self, alg: &Alg, key: &Key) -> bool {
        // Ed448 is not implemented here, and a held key is not here.
        key.fits(alg) && !matches!(key, Key::Ed448(_) | Key::Held(_))
    }

    fn verify(
        &self,
        alg: &Alg,
        key: &Key,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        check(alg, key, message, signature)
    }
}

/// A secret key to compute MACs with, such as the `oct` key of a JWK.
pub struct MacKey {
    name: String,
    secret: Vec<u8>,
}

impl MacKey {
    /// `name` says where the key is from: `the JWK "mac" in keys.json`.
    pub fn new(name: impl Into<String>, secret: Vec<u8>) -> Self {
        MacKey {
            name: name.into(),
            secret,
        }
    }
}

// The key stays out of logs and panics.
impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MacKey({})", self.name)
    }
}

impl super::Signer for MacKey {
    fn name(&self) -> &str {
        &self.name
    }

    /// A MAC is checked with the key that makes it: the key itself.
    fn public_key(&self) -> Option<Key> {
        Some(Key::Secret(self.secret.clone()))
    }

    fn supports(&self, alg: &Alg) -> bool {
        matches!(alg, Alg::Hmac { .. })
    }

    fn sign(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, String> {
        match alg {
            Alg::Hmac { hash, tag_len } => {
                let mut tag = hmac(*hash, &self.secret, message)?;
                tag.truncate(*tag_len);
                Ok(tag)
            }
            _ => Err("a secret key makes MACs, not signatures".to_string()),
        }
    }
}

pub fn digest(hash: Hash, data: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha1 => Sha1::digest(data).to_vec(),
        Hash::Sha224 => Sha224::digest(data).to_vec(),
        Hash::Sha256 => Sha256::digest(data).to_vec(),
        Hash::Sha384 => Sha384::digest(data).to_vec(),
        Hash::Sha512 => Sha512::digest(data).to_vec(),
    }
}

fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    macro_rules! mac {
        ($digest:ty) => {{
            let mut mac = Hmac::<$digest>::new_from_slice(key).map_err(|e| e.to_string())?;
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    Ok(match hash {
        Hash::Sha1 => mac!(Sha1),
        Hash::Sha224 => mac!(Sha224),
        Hash::Sha256 => mac!(Sha256),
        Hash::Sha384 => mac!(Sha384),
        Hash::Sha512 => mac!(Sha512),
    })
}

/// Whether `signature` is one over `message` under the key. An error
/// means the key cannot be used: it is malformed, or of the wrong type.
pub fn check(alg: &Alg, key: &Key, message: &[u8], signature: &[u8]) -> Result<bool, String> {
    match alg {
        Alg::RsaPkcs1(hash) | Alg::RsaPss { hash, .. } | Alg::Ecdsa { hash, .. }
            if matches!(key, Key::Rsa { .. } | Key::Ec { .. }) =>
        {
            check_digest(alg, key, &digest(*hash, message), signature)
        }
        _ => check_message(alg, key, message, signature),
    }
}

/// [`check`] for RSA and ECDSA, with the digest of the message under
/// the hash of the algorithm in place of the message.
pub fn check_digest(alg: &Alg, key: &Key, hashed: &[u8], signature: &[u8]) -> Result<bool, String> {
    match (alg, key) {
        (Alg::RsaPkcs1(hash), Key::Rsa { n, e }) => {
            let key = rsa_key(n, e)?;
            let scheme = match hash {
                Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                Hash::Sha224 => Pkcs1v15Sign::new::<Sha224>(),
                Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
            };
            Ok(key.verify(scheme, hashed, signature).is_ok())
        }
        (Alg::RsaPss { hash, salt }, Key::Rsa { n, e }) => {
            let key = rsa_key(n, e)?;
            let scheme = match hash {
                Hash::Sha1 => Pss::new_with_salt::<Sha1>(*salt),
                Hash::Sha224 => Pss::new_with_salt::<Sha224>(*salt),
                Hash::Sha256 => Pss::new_with_salt::<Sha256>(*salt),
                Hash::Sha384 => Pss::new_with_salt::<Sha384>(*salt),
                Hash::Sha512 => Pss::new_with_salt::<Sha512>(*salt),
            };
            Ok(key.verify(scheme, hashed, signature).is_ok())
        }
        (Alg::Ecdsa { der, .. }, Key::Ec { curve, point }) => {
            macro_rules! ecdsa {
                ($curve:ident) => {{
                    use $curve::ecdsa::{Signature, VerifyingKey};
                    let key = VerifyingKey::from_sec1_bytes(point)
                        .map_err(|_| "the public key is not a point on the curve".to_string())?;
                    let parsed = if *der {
                        Signature::from_der(signature)
                    } else {
                        Signature::from_slice(signature)
                    };
                    Ok(parsed.is_ok_and(|s| key.verify_prehash(hashed, &s).is_ok()))
                }};
            }
            match curve {
                Curve::P256 => ecdsa!(p256),
                Curve::P384 => ecdsa!(p384),
                Curve::P521 => ecdsa!(p521),
            }
        }
        _ => Err("the key is of another type than the algorithm".to_string()),
    }
}

/// [`check`] for the algorithms that take the message itself.
fn check_message(alg: &Alg, key: &Key, message: &[u8], signature: &[u8]) -> Result<bool, String> {
    match (alg, key) {
        (Alg::Ed25519, Key::Ed25519(public)) => {
            let bytes: &[u8; 32] = public
                .as_slice()
                .try_into()
                .map_err(|_| "an Ed25519 public key is 32 bytes".to_string())?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                .map_err(|_| "the Ed25519 public key is not valid".to_string())?;
            Ok(ed25519_dalek::Signature::from_slice(signature)
                .is_ok_and(|s| key.verify(message, &s).is_ok()))
        }
        (Alg::Hmac { hash, tag_len }, Key::Secret(secret)) => {
            let tag = hmac(*hash, secret, message)?;
            Ok(tag.get(..*tag_len) == Some(signature))
        }
        (Alg::Ed448, Key::Ed448(_)) => {
            Err("Ed448 is not checked by enctree itself; a key held by r2 can check it".to_string())
        }
        (_, Key::Held(reference)) => Err(format!(
            "the key {reference} is held by a service: only that service can check with it"
        )),
        _ => Err("the key is of another type than the algorithm".to_string()),
    }
}

fn rsa_key(n: &[u8], e: &[u8]) -> Result<RsaPublicKey, String> {
    RsaPublicKey::new_with_max_size(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e), 16_384)
        .map_err(|e| format!("the RSA public key is not usable: {e}"))
}
