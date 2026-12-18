//! Signing a changed structure again: a certificate, a certification
//! request or a CRL whose body was edited gets a new signature over the
//! body as it is now, with the algorithm its `signatureAlgorithm` names.
//!
//! Who makes the signature is behind [`Signer`]. [`Pkcs8Key`] is a
//! private key from a PKCS#8 file; a key on a token (PKCS#11) or a
//! remote signing service can be added as another implementation
//! without changes elsewhere: the rest of the program only asks a
//! signer for its name, its public key if it knows it, whether it can
//! make a given algorithm, and a signature.

mod pkcs8;

pub use pkcs8::Pkcs8Key;

use crate::core::{Document, NodeId};
use crate::verify::{self, Alg, Candidate, Key, Target};

/// Something that makes signatures.
pub trait Signer {
    /// Names the signer in messages: `the private key in ca-key.pem`.
    fn name(&self) -> &str;

    /// The public key that goes with the signatures, if the signer can
    /// tell. With it, the program checks that the key is the one the
    /// structure expects, and verifies the signature it gets.
    fn public_key(&self) -> Option<Key>;

    /// Whether it can make signatures of this algorithm.
    fn supports(&self, alg: &Alg) -> bool;

    /// A signature over `message`, in the form the algorithm gives it:
    /// an ECDSA-Sig-Value when `Alg::Ecdsa` says `der`. The message is
    /// whole; a signer that signs digests hashes it with the algorithm's
    /// hash.
    fn sign(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// The signatures in a document that can be made again.
pub fn targets(doc: &Document) -> Vec<Target> {
    verify::targets(doc)
        .into_iter()
        .filter(|t| t.resignable)
        .collect()
}

/// The private keys in a document and in the documents nested in it,
/// and why some that look like keys cannot be used. `source` names the
/// file, for messages.
pub fn signers(doc: &Document, source: &str) -> (Vec<Box<dyn Signer>>, Vec<String>) {
    let mut found: Vec<Box<dyn Signer>> = Vec::new();
    let mut problems = Vec::new();
    // The key inside a PrivateKeyInfo is read as an RSAPrivateKey or an
    // ECPrivateKey too: only on its own is that one not PKCS#8.
    let mut wrapped = false;
    let mut bare = None;
    verify::each_layer(doc, &mut Vec::new(), &mut |layer, _| {
        if layer.format.0 != "ber" {
            return;
        }
        for &(root, kind) in &layer.interp.active {
            let der = verify::span_bytes(layer, root);
            match kind {
                "PrivateKeyInfo" | "EncryptedPrivateKeyInfo" => wrapped = true,
                _ => {}
            }
            match kind {
                "PrivateKeyInfo" => match Pkcs8Key::from_der(der, source) {
                    Ok(key) => found.push(Box::new(key)),
                    Err(reason) => problems.push(format!("{source}: {reason}")),
                },
                "EncryptedPrivateKeyInfo" => problems.push(format!(
                    "{source}: the private key is encrypted; decrypt it first, e.g. \
                     openssl pkcs8 -in {source} -out plain.pem"
                )),
                "RSAPrivateKey" | "ECPrivateKey" => {
                    bare = Some(format!(
                        "{source}: the private key is not PKCS#8; convert it, e.g. \
                         openssl pkcs8 -topk8 -nocrypt -in {source} -out key.pem"
                    ));
                }
                _ => {}
            }
        }
    });
    if !wrapped {
        problems.extend(bare);
    }
    (found, problems)
}

/// How the key of a signer stands to the key the structure expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fit {
    /// It is the expected key: that of the issuer, or the structure's
    /// own for a self-signed certificate or a request.
    Expected(String),
    /// It is not the expected key, which is named.
    Other(String),
    /// Nothing says which key is expected, or the signer does not tell
    /// its public key.
    Unknown,
}

/// The keys a target expects: those it names itself, and those of the
/// certificates in `others` whose subject is its issuer.
fn expected<'a>(target: &'a Target, others: &'a [Candidate]) -> Vec<&'a Candidate> {
    target
        .own
        .iter()
        .chain(
            others
                .iter()
                .filter(|c| target.issuer.is_some() && c.subject == target.issuer),
        )
        .collect()
}

/// Whether a signer holds the key a target expects. `others` are the
/// public keys at hand, as [`verify::keys`] finds them.
pub fn fit(target: &Target, signer: &dyn Signer, others: &[Candidate]) -> Fit {
    let wanted = expected(target, others);
    let Some(key) = signer.public_key() else {
        return Fit::Unknown;
    };
    if let Some(found) = wanted.iter().find(|c| c.key == key) {
        return Fit::Expected(found.from.clone());
    }
    match wanted.first() {
        Some(first) => Fit::Other(first.from.clone()),
        None => Fit::Unknown,
    }
}

/// Whether a signer can make the signature of a target.
pub fn can_sign(target: &Target, signer: &dyn Signer) -> bool {
    target.alg.as_ref().is_ok_and(|alg| signer.supports(alg))
}

/// The new content of the signature BIT STRING of a target: no unused
/// bits, then the signature.
pub fn sign(target: &Target, signer: &dyn Signer) -> Result<Vec<u8>, String> {
    let alg = target
        .alg
        .as_ref()
        .map_err(|reason| format!("{} cannot be made: {reason}", target.what))?;
    if !signer.supports(alg) {
        return Err(format!(
            "{} cannot make this signature: the key is of another type than the algorithm",
            signer.name()
        ));
    }
    let signature = signer.sign(alg, &target.message)?;
    Ok([&[0][..], &signature].concat())
}

/// The target at the same place in a document after it was signed: the
/// node of the signature is the same, its content new.
pub fn target_at(doc: &Document, hosts: &[NodeId], node: NodeId) -> Option<Target> {
    targets(doc)
        .into_iter()
        .find(|t| t.hosts == hosts && t.node == node)
}

/// The public key of a signer as a key to verify with.
pub fn candidate(signer: &dyn Signer) -> Option<Candidate> {
    Some(Candidate {
        key: signer.public_key()?,
        from: signer.name().to_string(),
        id: None,
        subject: None,
    })
}
