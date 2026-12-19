//! The cryptographic operations behind verifying and signing, behind
//! two traits so that they can be served by different services:
//! [`Verifier`] checks a signature or MAC with a key it is given,
//! [`Signer`] makes a signature with a key it holds.
//!
//! [`software::Software`] verifies in process with the RustCrypto crates
//! and [`Pkcs8Key`] signs with a private key from a PKCS#8 file. A key
//! on a token (PKCS#11) or a remote service (a PKI's REST API) is
//! another implementation of the same traits; the rest of the program
//! only uses the traits, and the algorithm and key types here.

#[cfg(feature = "sign")]
mod pkcs8;
#[cfg(feature = "r2")]
pub mod r2;
pub mod software;

#[cfg(feature = "sign")]
pub use pkcs8::Pkcs8Key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub(crate) fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// The width of a coordinate, and of each half of a signature, in
    /// bytes.
    pub fn width(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alg {
    RsaPkcs1(Hash),
    RsaPss {
        hash: Hash,
        salt: usize,
    },
    /// `der`: the signature is an ECDSA-Sig-Value, as in X.509; otherwise
    /// r and s side by side, as in COSE and JOSE.
    Ecdsa {
        hash: Hash,
        der: bool,
    },
    Ed25519,
    Ed448,
    /// The tag is the first `tag_len` bytes of the HMAC.
    Hmac {
        hash: Hash,
        tag_len: usize,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub enum Key {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// The point in uncompressed SEC1 form.
    Ec {
        curve: Curve,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
    Ed448(Vec<u8>),
    Secret(Vec<u8>),
    /// A key that a service holds and does not give out, such as a
    /// secret key on a token: its reference there. Only the verifier of
    /// that service can use it.
    Held(String),
}

// Keys can be secret: their bytes stay out of logs and panics.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Key::Rsa { .. } => "Key::Rsa",
            Key::Ec { .. } => "Key::Ec",
            Key::Ed25519(_) => "Key::Ed25519",
            Key::Ed448(_) => "Key::Ed448",
            Key::Secret(_) => "Key::Secret",
            Key::Held(_) => "Key::Held",
        })
    }
}

impl Key {
    pub(crate) fn fits(&self, alg: &Alg) -> bool {
        matches!(
            (alg, self),
            (Alg::RsaPkcs1(_) | Alg::RsaPss { .. }, Key::Rsa { .. })
                | (Alg::Ecdsa { .. }, Key::Ec { .. })
                | (Alg::Ed25519, Key::Ed25519(_))
                | (Alg::Ed448, Key::Ed448(_))
                | (Alg::Hmac { .. }, Key::Secret(_))
                // What a held key is, only its service knows.
                | (_, Key::Held(_))
        )
    }
}

/// Checks signatures and MACs.
pub trait Verifier {
    /// Names the service in messages.
    fn name(&self) -> &str;

    /// Whether it can check this algorithm with this key.
    fn supports(&self, alg: &Alg, key: &Key) -> bool;

    /// Whether `signature` is one over `message` under the key, in the
    /// form the algorithm gives it (an ECDSA-Sig-Value when
    /// `Alg::Ecdsa` says `der`). An error means the check could not be
    /// made: the key is malformed or of the wrong type, or the service
    /// failed.
    fn verify(
        &self,
        alg: &Alg,
        key: &Key,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, String>;
}

/// Makes signatures with a key it holds.
pub trait Signer {
    /// Names the signer in messages: `the private key in ca-key.pem`.
    fn name(&self) -> &str;

    /// The public key that goes with the signatures, if the signer can
    /// tell. With it, the program checks that the key is the one the
    /// structure expects, and verifies the signature it gets.
    fn public_key(&self) -> Option<Key>;

    /// Whether it can make signatures of this algorithm.
    fn supports(&self, alg: &Alg) -> bool;

    /// A signature over `message`, in the form the algorithm gives it.
    /// The message is whole; a service that signs digests hashes it
    /// with the algorithm's hash first.
    fn sign(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, String>;
}
