//! Keys held by [r2](https://github.com/adipata/r2), through its local
//! HTTP API (`docs/api.md` there, version `v1`): list them, sign with
//! one, verify with one. The operator starts the API in the r2 console
//! and logs in to the providers; nothing here does that.
//!
//! [`Client`] speaks the API. [`R2Key`] is a [`Signer`] for one private
//! key, [`R2Verifier`] a [`Verifier`] for the keys r2 listed: a public
//! key is found there by its value, a key that never leaves r2 (a
//! secret key for a MAC) by its reference, as [`Key::Held`].
//!
//! For RSA and ECDSA the digest is computed here and sent with
//! `prehashed`, so the request is small whatever is signed. Ed25519,
//! Ed448 and the MACs take the message. ECDSA signatures are `r || s`
//! in the API and are converted where the structure wants DER.

mod http;
#[doc(hidden)]
pub mod json;

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

pub use http::Url;
use http::{Request, Timeouts};
use json::{Json, quote};

use super::software::digest;
use super::{Alg, Hash, Key, Signer, Verifier};

/// Where r2 listens unless the operator chose otherwise.
pub const DEFAULT_URL: &str = "http://localhost:7272";

/// The largest request body r2 reads.
const MAX_BODY: usize = 1 << 20;

/// What went wrong with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No answer was had. `sent`: the request went out, so r2 may still
    /// act on it (a signature may be made although nobody receives it).
    Transport { message: String, sent: bool },
    /// r2 answered with an error.
    Api {
        status: u16,
        kind: String,
        /// The text the r2 console would show.
        message: String,
        /// How to fix it.
        hint: Option<String>,
        /// The field or mechanism parameter that is wrong.
        param: Option<String>,
        /// For `ambiguous_key`: references that tell the objects apart.
        candidates: Vec<String>,
    },
    /// The answer is not what the contract says.
    Protocol(String),
    /// The request cannot be made.
    Request(String),
}

impl Error {
    /// r2 wants an API key, or another one.
    pub fn unauthorized(&self) -> bool {
        matches!(self, Error::Api { status: 401, .. })
    }

    /// The `kind` of an error r2 answered with, or nothing.
    pub fn kind(&self) -> &str {
        match self {
            Error::Api { kind, .. } => kind,
            _ => "",
        }
    }

    /// The lines to show: what failed, then how to fix it.
    pub fn lines(&self) -> Vec<String> {
        match self {
            Error::Transport { message, sent } => {
                let mut lines = vec![message.clone()];
                if *sent {
                    lines.push(
                        "The request was sent: r2 may still carry it out when it is back at \
                         its prompt. Look at the r2 console."
                            .to_string(),
                    );
                } else {
                    lines.push("Is the API started? Run `api start` at the r2 prompt.".to_string());
                }
                lines
            }
            Error::Api {
                kind,
                message,
                hint,
                param,
                candidates,
                ..
            } => {
                let mut lines = vec![format!("r2: {message}")];
                if let Some(param) = param {
                    lines.push(format!("Parameter: {param}"));
                }
                lines.extend(hint.clone());
                match kind.as_str() {
                    "not_logged_in" => lines.push(
                        "Log in at the r2 console (`login <provider>`), then try again."
                            .to_string(),
                    ),
                    "unauthorized" => lines.push(
                        "The API key is the one r2 printed at `api start`; it is new each time."
                            .to_string(),
                    ),
                    _ => {}
                }
                if !candidates.is_empty() {
                    lines.push(format!("Candidates: {}", candidates.join(", ")));
                }
                lines
            }
            Error::Protocol(message) => vec![
                format!("r2 gave an answer that is not understood: {message}"),
                "Is this address r2's API, and is r2 recent enough?".to_string(),
            ],
            Error::Request(message) => vec![message.clone()],
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.lines().join(" "))
    }
}

/// One entry of `GET /v1/keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The reference to pass back as `key`.
    pub reference: String,
    pub provider: String,
    pub label: String,
    /// `secret`, `private`, `public`, `cert` or `data`.
    pub class: String,
    /// `aes`, `rsa`, `ec`, `ec-edwards`, `ec-montgomery`, `generic`, ...
    pub algorithm: String,
    pub size_bits: Option<u32>,
    pub curve: Option<String>,
    /// The DER SubjectPublicKeyInfo, where r2 has it.
    pub public_key: Option<Vec<u8>>,
}

impl KeyEntry {
    /// The public key, if it is of a kind this program reads.
    pub fn key(&self) -> Option<Key> {
        crate::verify::key_of_spki(self.public_key.as_deref()?)
    }

    /// `EC P-256`, `RSA 2048`.
    pub fn kind(&self) -> String {
        let name = match self.algorithm.as_str() {
            "rsa" => "RSA",
            "ec" => "EC",
            "ec-edwards" => "EdDSA",
            "ec-montgomery" => "ECDH",
            "aes" => "AES",
            "generic" => "secret",
            other => other,
        };
        match (&self.curve, self.size_bits) {
            (Some(curve), _) => format!("{name} {curve}"),
            (None, Some(bits)) => format!("{name} {bits}"),
            (None, None) => name.to_string(),
        }
    }

    /// Whether a key of this type goes with an algorithm.
    pub fn fits(&self, alg: &Alg) -> bool {
        let curve = self.curve.as_deref();
        match alg {
            Alg::RsaPkcs1(_) | Alg::RsaPss { .. } => self.algorithm == "rsa",
            Alg::Ecdsa { .. } => self.algorithm == "ec",
            Alg::Ed25519 => self.algorithm == "ec-edwards" && curve == Some("ed25519"),
            Alg::Ed448 => self.algorithm == "ec-edwards" && curve == Some("ed448"),
            Alg::Hmac { .. } => self.algorithm == "generic",
        }
    }

    /// Whether r2 can sign (or compute a MAC) with it for an algorithm.
    pub fn signs(&self, alg: &Alg) -> bool {
        let class = match alg {
            Alg::Hmac { .. } => "secret",
            _ => "private",
        };
        self.class == class && self.fits(alg)
    }

    /// Whether r2 can verify with it for an algorithm: with a public
    /// key, a certificate, the public half of a private key, or a secret
    /// key.
    pub fn verifies(&self, alg: &Alg) -> bool {
        let classes: &[&str] = match alg {
            Alg::Hmac { .. } => &["secret"],
            _ => &["public", "cert", "private"],
        };
        classes.contains(&self.class.as_str()) && self.fits(alg)
    }

    /// The width of each half of an ECDSA signature of this key: that
    /// of its curve, by its name or by the size of the public point.
    pub fn half(&self) -> Option<usize> {
        match self.curve.as_deref() {
            Some("p256") => Some(32),
            Some("p384") => Some(48),
            Some("p521") => Some(66),
            _ => match self.key()? {
                Key::Ec { curve, .. } => Some(curve.width()),
                _ => None,
            },
        }
    }
}

/// The answer of `GET /v1/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyList {
    pub keys: Vec<KeyEntry>,
    /// Providers r2 is still reading: the list may grow.
    pub incomplete: Vec<String>,
    /// Providers left out because the operator has not logged in.
    pub not_logged_in: Vec<String>,
}

/// A mechanism parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Param {
    Text(&'static str),
    Number(usize),
    Flag(bool),
}

/// How an algorithm is asked of r2: the mechanism, its parameters, and
/// what goes as `data`.
struct Operation {
    mechanism: &'static str,
    params: Vec<(&'static str, Param)>,
    data: Vec<u8>,
}

fn hash_name(hash: Hash) -> Param {
    Param::Text(match hash {
        Hash::Sha1 => "sha1",
        Hash::Sha224 => "sha224",
        Hash::Sha256 => "sha256",
        Hash::Sha384 => "sha384",
        Hash::Sha512 => "sha512",
    })
}

fn operation(alg: &Alg, message: &[u8]) -> Operation {
    // The digest is made here: the request stays small, and what is
    // signed does not leave this program.
    let prehashed = |mechanism, hash: Hash, mut more: Vec<(&'static str, Param)>| {
        let mut params = vec![("hash", hash_name(hash))];
        params.append(&mut more);
        params.push(("prehashed", Param::Flag(true)));
        Operation {
            mechanism,
            params,
            data: digest(hash, message),
        }
    };
    match alg {
        Alg::RsaPkcs1(hash) => prehashed("pkcs1", *hash, Vec::new()),
        Alg::RsaPss { hash, salt } => prehashed(
            "pss",
            *hash,
            vec![
                ("mgf_hash", hash_name(*hash)),
                ("salt_len", Param::Number(*salt)),
            ],
        ),
        Alg::Ecdsa { hash, .. } => prehashed("ecdsa", *hash, Vec::new()),
        Alg::Ed25519 | Alg::Ed448 => Operation {
            mechanism: "eddsa",
            params: Vec::new(),
            data: message.to_vec(),
        },
        Alg::Hmac { hash, tag_len } => Operation {
            mechanism: "hmac",
            params: vec![
                ("hash", hash_name(*hash)),
                ("mac_len", Param::Number(*tag_len)),
            ],
            data: message.to_vec(),
        },
    }
}

/// `r || s` as an ECDSA-Sig-Value: `SEQUENCE { INTEGER r, INTEGER s }`.
pub fn ecdsa_to_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(format!(
            "an ECDSA signature of {} bytes is not r followed by s",
            raw.len()
        ));
    }
    let integer = |bytes: &[u8]| {
        let start = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        let mut content = Vec::new();
        if bytes[start] & 0x80 != 0 {
            content.push(0);
        }
        content.extend_from_slice(&bytes[start..]);
        let mut out = vec![0x02];
        length(content.len(), &mut out);
        out.extend(content);
        out
    };
    let (r, s) = raw.split_at(raw.len() / 2);
    let body = [integer(r), integer(s)].concat();
    let mut out = vec![0x30];
    length(body.len(), &mut out);
    out.extend(body);
    Ok(out)
}

fn length(n: usize, out: &mut Vec<u8>) {
    match n {
        0..=0x7f => out.push(n as u8),
        0x80..=0xff => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
}

/// An ECDSA-Sig-Value as `r || s`, each `half` bytes wide. `None` if it
/// is not one, or does not fit.
pub fn ecdsa_from_der(der: &[u8], half: usize) -> Option<Vec<u8>> {
    // A length and what follows it.
    fn element(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&found, rest) = bytes.split_first()?;
        (found == tag).then_some(())?;
        let (&first, rest) = rest.split_first()?;
        let (n, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => (usize::from(*rest.first()?), &rest[1..]),
            _ => return None,
        };
        (rest.len() >= n).then(|| rest.split_at(n))
    }
    let (body, after) = element(der, 0x30)?;
    let (r, rest) = element(body, 0x02)?;
    let (s, end) = element(rest, 0x02)?;
    if !after.is_empty() || !end.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(2 * half);
    for integer in [r, s] {
        let start = integer
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(integer.len());
        let magnitude = &integer[start..];
        if magnitude.len() > half {
            return None;
        }
        out.resize(out.len() + half - magnitude.len(), 0);
        out.extend_from_slice(magnitude);
    }
    Some(out)
}

/// A connection to r2's API: its address, and the API key once one was
/// needed.
#[derive(Clone, PartialEq, Eq)]
pub struct Client {
    pub url: Url,
    pub api_key: Option<String>,
    pub connect_timeout: Duration,
    /// r2 answers when it is back at its prompt, and a token can take
    /// seconds: the contract asks for 30 seconds at least.
    pub response_timeout: Duration,
}

// The API key stays out of logs and panics.
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Client({})", self.url)
    }
}

impl Client {
    pub fn new(url: Url) -> Self {
        Client {
            url,
            api_key: None,
            connect_timeout: Duration::from_secs(5),
            response_timeout: Duration::from_secs(30),
        }
    }

    /// One request. It is never sent twice: a request that got no answer
    /// may still be carried out by r2.
    fn call(&self, method: &str, target: &str, body: Option<&str>) -> Result<Json, Error> {
        if body.is_some_and(|body| body.len() > MAX_BODY) {
            return Err(Error::Request(
                "the request is larger than the 1 MiB that r2 reads; only RSA and ECDSA \
                 signatures, which send a digest, work on data this large"
                    .to_string(),
            ));
        }
        let response = http::send(
            &self.url,
            &Request {
                method,
                target,
                bearer: self.api_key.as_deref(),
                body: body.map(str::as_bytes),
            },
            Timeouts {
                connect: self.connect_timeout,
                response: self.response_timeout,
            },
        )
        .map_err(|failure| Error::Transport {
            message: failure.message,
            sent: failure.sent,
        })?;
        let status = response.status;
        let json = std::str::from_utf8(&response.body)
            .map_err(|e| e.to_string())
            .and_then(Json::parse);
        if status == 200 {
            return json.map_err(Error::Protocol);
        }
        // An error of the API, or of something else at this address.
        let error = json.ok().and_then(|json| json.get("error").cloned());
        let Some(error) = error else {
            return Err(Error::Protocol(format!(
                "HTTP status {status} without an error object"
            )));
        };
        let text = |name: &str| error.member_text(name).map(str::to_string);
        Err(Error::Api {
            status,
            kind: text("kind").unwrap_or_default(),
            message: text("message").unwrap_or_else(|| format!("HTTP status {status}")),
            hint: text("hint"),
            param: text("param"),
            candidates: error
                .get("candidates")
                .map(|list| {
                    list.items()
                        .iter()
                        .filter_map(|c| c.text().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// The keys of the providers the operator is logged in to. `filter`
    /// keeps the entries whose reference contains it.
    pub fn keys(&self, filter: Option<&str>) -> Result<KeyList, Error> {
        let mut target = "/v1/keys".to_string();
        if let Some(filter) = filter.filter(|f| !f.is_empty()) {
            target.push_str(&format!("?filter={}", http::query_value(filter)));
        }
        let json = self.call("GET", &target, None)?;
        let missing = |what: &str| Error::Protocol(format!("the key list has no {what}"));
        let mut list = KeyList::default();
        for entry in json.get("keys").ok_or_else(|| missing("keys"))?.items() {
            let text = |name: &str| entry.member_text(name).map(str::to_string);
            let public_key = match entry.member_text("public_key") {
                Some(encoded) => Some(
                    STANDARD
                        .decode(encoded)
                        .map_err(|_| Error::Protocol("a public_key is not base64".to_string()))?,
                ),
                None => None,
            };
            list.keys.push(KeyEntry {
                reference: text("ref").ok_or_else(|| missing("ref on an entry"))?,
                provider: text("provider").unwrap_or_default(),
                label: text("label").unwrap_or_default(),
                class: text("class").unwrap_or_default(),
                algorithm: text("algorithm").unwrap_or_default(),
                size_bits: match entry.get("size_bits") {
                    Some(Json::Number(n)) => Some(*n as u32),
                    _ => None,
                },
                curve: text("curve"),
                public_key,
            });
        }
        if let Some(providers) = json.get("providers") {
            for provider in providers.items() {
                if provider.get("complete") == Some(&Json::Bool(false)) {
                    list.incomplete
                        .extend(provider.member_text("name").map(str::to_string));
                }
            }
        }
        if let Some(names) = json.get("not_logged_in") {
            list.not_logged_in.extend(
                names
                    .items()
                    .iter()
                    .filter_map(|n| n.text().map(str::to_string)),
            );
        }
        Ok(list)
    }

    fn body(key: &str, operation: &Operation, signature: Option<&[u8]>) -> String {
        let mut body = format!(
            "{{\"key\":{},\"mechanism\":{}",
            quote(key),
            quote(operation.mechanism)
        );
        if !operation.params.is_empty() {
            let params: Vec<String> = operation
                .params
                .iter()
                .map(|(name, value)| {
                    let value = match value {
                        Param::Text(text) => quote(text),
                        Param::Number(n) => n.to_string(),
                        Param::Flag(flag) => flag.to_string(),
                    };
                    format!("{}:{value}", quote(name))
                })
                .collect();
            body.push_str(&format!(",\"params\":{{{}}}", params.join(",")));
        }
        body.push_str(&format!(
            ",\"data\":{}",
            quote(&STANDARD.encode(&operation.data))
        ));
        if let Some(signature) = signature {
            body.push_str(&format!(
                ",\"signature\":{}",
                quote(&STANDARD.encode(signature))
            ));
        }
        body.push('}');
        body
    }

    /// A signature or MAC over `message` with the key r2 knows as `key`,
    /// in the form the algorithm gives it.
    pub fn sign(&self, key: &str, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, Error> {
        let body = Self::body(key, &operation(alg, message), None);
        let json = self.call("POST", "/v1/sign", Some(&body))?;
        let signature = json
            .member_text("signature")
            .and_then(|s| STANDARD.decode(s).ok())
            .ok_or_else(|| Error::Protocol("the answer has no base64 signature".to_string()))?;
        match alg {
            Alg::Ecdsa { der: true, .. } => ecdsa_to_der(&signature).map_err(Error::Protocol),
            _ => Ok(signature),
        }
    }

    /// Whether `signature` is one over `message` under the key r2 knows
    /// as `key`. `half` is the width of half an ECDSA signature of that
    /// key, where it is known.
    pub fn verify(
        &self,
        key: &str,
        alg: &Alg,
        message: &[u8],
        signature: &[u8],
        half: Option<usize>,
    ) -> Result<bool, Error> {
        let raw;
        let signature = match alg {
            Alg::Ecdsa { der: true, .. } => {
                // Where the curve is not known: the narrowest of the
                // usual widths that holds both integers.
                let converted = match half {
                    Some(half) => ecdsa_from_der(signature, half),
                    None => [20, 24, 28, 32, 40, 48, 64, 66]
                        .into_iter()
                        .find_map(|half| ecdsa_from_der(signature, half)),
                };
                match converted {
                    Some(converted) => {
                        raw = converted;
                        &raw[..]
                    }
                    // Not an ECDSA-Sig-Value: it cannot be a signature.
                    None => return Ok(false),
                }
            }
            _ => signature,
        };
        let body = Self::body(key, &operation(alg, message), Some(signature));
        let json = self.call("POST", "/v1/verify", Some(&body))?;
        match json.get("valid") {
            Some(Json::Bool(valid)) => Ok(*valid),
            _ => Err(Error::Protocol("the answer does not say valid".to_string())),
        }
    }
}

/// A private key in r2, to sign with.
#[derive(Debug, Clone)]
pub struct R2Key {
    client: Client,
    entry: KeyEntry,
    name: String,
}

impl R2Key {
    pub fn new(client: Client, entry: KeyEntry) -> Self {
        let name = format!("the {} key {} in r2", entry.kind(), entry.reference);
        R2Key {
            client,
            entry,
            name,
        }
    }

    pub fn entry(&self) -> &KeyEntry {
        &self.entry
    }

    /// [`Signer::sign`], with the error as r2 gave it.
    pub fn sign_with_r2(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.client.sign(&self.entry.reference, alg, message)
    }
}

impl Signer for R2Key {
    fn name(&self) -> &str {
        &self.name
    }

    fn public_key(&self) -> Option<Key> {
        self.entry.key()
    }

    fn supports(&self, alg: &Alg) -> bool {
        self.entry.signs(alg)
    }

    fn sign(&self, alg: &Alg, message: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_with_r2(alg, message).map_err(|e| e.to_string())
    }
}

/// Verification by r2, with the keys it listed.
#[derive(Debug, Clone)]
pub struct R2Verifier {
    client: Client,
    keys: Vec<KeyEntry>,
    /// The last error of a check made through [`Verifier::verify`], which
    /// can only pass on its text.
    last_error: std::cell::RefCell<Option<Error>>,
}

impl R2Verifier {
    pub fn new(client: Client, keys: Vec<KeyEntry>) -> Self {
        R2Verifier {
            client,
            keys,
            last_error: std::cell::RefCell::new(None),
        }
    }

    /// The error of the last check that failed through
    /// [`Verifier::verify`], once.
    pub fn take_error(&self) -> Option<Error> {
        self.last_error.borrow_mut().take()
    }

    /// The entry r2 would verify with: the one a held key names, or one
    /// that holds this public key.
    fn entry(&self, alg: &Alg, key: &Key) -> Option<&KeyEntry> {
        self.keys.iter().find(|entry| {
            entry.verifies(alg)
                && match key {
                    Key::Held(reference) => entry.reference == *reference,
                    key => entry.key().as_ref() == Some(key),
                }
        })
    }

    /// [`Verifier::verify`], with the error as r2 gave it.
    pub fn verify_with_r2(
        &self,
        alg: &Alg,
        key: &Key,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        let entry = self.entry(alg, key).ok_or_else(|| {
            Error::Request("r2 holds no key of this type to check with".to_string())
        })?;
        self.client
            .verify(&entry.reference, alg, message, signature, entry.half())
    }
}

impl Verifier for R2Verifier {
    fn name(&self) -> &str {
        "r2"
    }

    fn supports(&self, alg: &Alg, key: &Key) -> bool {
        self.entry(alg, key).is_some()
    }

    fn verify(
        &self,
        alg: &Alg,
        key: &Key,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        self.verify_with_r2(alg, key, message, signature)
            .map_err(|e| {
                let text = e.to_string();
                *self.last_error.borrow_mut() = Some(e);
                text
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_signatures_change_form_and_back() {
        // Leading zeros go, a high bit gets a zero in front.
        let mut raw = vec![0u8; 64];
        raw[31] = 0x7f;
        raw[32] = 0x80;
        raw[63] = 1;
        let der = ecdsa_to_der(&raw).unwrap();
        let mut expected = vec![0x30, 0x26, 0x02, 0x01, 0x7f, 0x02, 0x21, 0x00, 0x80];
        expected.extend([0u8; 30]);
        expected.push(1);
        assert_eq!(der, expected);
        assert_eq!(ecdsa_from_der(&der, 32), Some(raw));
        // P-521: the SEQUENCE needs a long length.
        let raw = vec![0xffu8; 132];
        let der = ecdsa_to_der(&raw).unwrap();
        assert_eq!(&der[..3], [0x30, 0x81, 0x8a]);
        assert_eq!(ecdsa_from_der(&der, 66), Some(raw));
        // Zero is one zero octet.
        assert_eq!(
            ecdsa_to_der(&[0, 0, 0, 5]).unwrap(),
            [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05]
        );
        assert!(ecdsa_to_der(&[1, 2, 3]).is_err());
        assert!(ecdsa_to_der(&[]).is_err());
        // What is not a signature, or is too wide for the curve.
        assert_eq!(ecdsa_from_der(&der, 32), None);
        assert_eq!(ecdsa_from_der(&[0x30, 0x03, 0x02, 0x01, 0x01], 32), None);
        assert_eq!(ecdsa_from_der(b"junk", 32), None);
        assert_eq!(ecdsa_from_der(&[0x30, 0x06, 2, 1, 1, 2, 1, 1, 0], 32), None);
    }

    #[test]
    fn requests_carry_the_digest_where_r2_takes_one() {
        let op = operation(
            &Alg::Ecdsa {
                hash: Hash::Sha256,
                der: true,
            },
            b"hello",
        );
        let body = Client::body("mem:\"sig\"", &op, None);
        assert_eq!(
            body,
            "{\"key\":\"mem:\\\"sig\\\"\",\"mechanism\":\"ecdsa\",\"params\":{\"hash\":\"sha256\",\
             \"prehashed\":true},\"data\":\"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=\"}"
        );
        let op = operation(
            &Alg::RsaPss {
                hash: Hash::Sha384,
                salt: 48,
            },
            b"hello",
        );
        assert_eq!(op.mechanism, "pss");
        assert_eq!(op.data.len(), 48);
        assert_eq!(
            op.params,
            [
                ("hash", Param::Text("sha384")),
                ("mgf_hash", Param::Text("sha384")),
                ("salt_len", Param::Number(48)),
                ("prehashed", Param::Flag(true)),
            ]
        );
        // Ed25519 and MACs take the message.
        let op = operation(&Alg::Ed25519, b"hello");
        assert_eq!((op.mechanism, op.data.as_slice()), ("eddsa", &b"hello"[..]));
        assert!(op.params.is_empty());
        let body = Client::body("mem:ed", &op, Some(b"sig"));
        assert_eq!(
            body,
            "{\"key\":\"mem:ed\",\"mechanism\":\"eddsa\",\"data\":\"aGVsbG8=\",\"signature\":\"c2ln\"}"
        );
        let op = operation(
            &Alg::Hmac {
                hash: Hash::Sha256,
                tag_len: 8,
            },
            b"hello",
        );
        assert_eq!(op.mechanism, "hmac");
        assert_eq!(op.data, b"hello");
        assert_eq!(
            op.params,
            [
                ("hash", Param::Text("sha256")),
                ("mac_len", Param::Number(8))
            ]
        );
    }
}
