//! A stand-in for r2's local HTTP API, as `docs/api.md` of r2 describes
//! version `v1`: it lists keys, signs and verifies with keys from the
//! sample files, answers errors in r2's shape, and notes every way a
//! request breaks the contract.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use enctree::crypto::r2::json::{Json, quote};
use enctree::crypto::software::{MacKey, check, check_digest};
use enctree::crypto::{Alg, Hash, Key, Pkcs8Key, Signer};

/// The DER in a PEM file.
pub fn pem(text: &[u8]) -> Vec<u8> {
    let body: String = String::from_utf8_lossy(text)
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    STANDARD.decode(body).unwrap()
}

pub struct MockKey {
    pub reference: String,
    pub class: &'static str,
    pub algorithm: &'static str,
    pub size_bits: Option<u32>,
    pub curve: Option<&'static str>,
    /// The DER SubjectPublicKeyInfo.
    pub public: Option<Vec<u8>>,
    /// The PKCS#8 key a private key signs with.
    pub private: Option<Vec<u8>>,
    /// The bytes of a secret key.
    pub secret: Option<Vec<u8>>,
    /// What verify answers where the mock cannot compute (Ed448).
    pub verdict: Option<bool>,
}

impl MockKey {
    fn new(reference: &str, class: &'static str, algorithm: &'static str) -> Self {
        MockKey {
            reference: reference.to_string(),
            class,
            algorithm,
            size_bits: None,
            curve: None,
            public: None,
            private: None,
            secret: None,
            verdict: None,
        }
    }

    /// A private key, with the public key beside it.
    pub fn private(
        reference: &str,
        algorithm: &'static str,
        curve: Option<&'static str>,
        pkcs8: &[u8],
        spki: &[u8],
    ) -> Self {
        MockKey {
            curve,
            size_bits: (algorithm == "rsa").then_some(2048),
            private: Some(pem(pkcs8)),
            public: Some(pem(spki)),
            ..Self::new(reference, "private", algorithm)
        }
    }

    pub fn public(
        reference: &str,
        algorithm: &'static str,
        curve: Option<&'static str>,
        spki: &[u8],
    ) -> Self {
        MockKey {
            curve,
            public: Some(pem(spki)),
            ..Self::new(reference, "public", algorithm)
        }
    }

    pub fn secret(reference: &str, bytes: &[u8]) -> Self {
        MockKey {
            size_bits: Some(bytes.len() as u32 * 8),
            secret: Some(bytes.to_vec()),
            ..Self::new(reference, "secret", "generic")
        }
    }
}

/// An error to answer the next sign or verify with.
#[derive(Clone)]
pub struct Refusal {
    pub status: u16,
    pub kind: &'static str,
    pub message: &'static str,
    pub hint: Option<&'static str>,
    pub candidates: Vec<&'static str>,
}

#[derive(Default)]
pub struct State {
    pub keys: Vec<MockKey>,
    pub api_key: Option<String>,
    pub not_logged_in: Vec<&'static str>,
    pub incomplete: Vec<&'static str>,
    /// Answered once, to the next sign or verify.
    pub refuse_next: Option<Refusal>,
    /// How long an answer takes.
    pub delay: Option<Duration>,
    /// Answer with something that is not HTTP.
    pub garbage: bool,
    /// The requests that arrived: method and target, and the body.
    pub requests: Vec<(String, Json)>,
    /// Where a request broke the contract.
    pub violations: Vec<String>,
}

pub struct Mock {
    pub url: String,
    pub state: Arc<Mutex<State>>,
}

impl Mock {
    pub fn start(keys: Vec<MockKey>) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            keys,
            ..State::default()
        }));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, &shared);
            }
        });
        Mock { url, state }
    }

    /// The bodies of the requests to a path, in order.
    pub fn bodies(&self, target: &str) -> Vec<Json> {
        let state = self.state.lock().unwrap();
        state
            .requests
            .iter()
            .filter(|(t, _)| t == target)
            .map(|(_, body)| body.clone())
            .collect()
    }

    pub fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }

    /// Fails if a request broke the contract.
    pub fn assert_clean(&self) {
        let state = self.state.lock().unwrap();
        assert!(state.violations.is_empty(), "{:#?}", state.violations);
    }
}

fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

fn error(kind: &str, message: &str, hint: Option<&str>, extra: &str) -> String {
    format!(
        "{{\"error\":{{\"kind\":{},\"message\":{},\"hint\":{}{extra}}}}}",
        quote(kind),
        quote(message),
        hint.map_or("null".to_string(), quote)
    )
}

fn serve(mut stream: TcpStream, state: &Arc<Mutex<State>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The head, then as much body as Content-Length says.
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    let (head, body) = loop {
        let Ok(n) = stream.read(&mut buffer) else {
            return;
        };
        if n == 0 {
            return;
        }
        received.extend_from_slice(&buffer[..n]);
        let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&received[..end]).into_owned();
        let length = head
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        if received.len() >= end + 4 + length {
            break (head, received[end + 4..end + 4 + length].to_vec());
        }
    };
    let mut state = state.lock().unwrap();
    if let Some(delay) = state.delay {
        std::thread::sleep(delay);
    }
    if state.garbage {
        let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n\r\n");
        return;
    }
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("").to_string();
    let mut parts = request_line.split(' ');
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };

    // What the contract asks of every request.
    let mut violations = Vec::new();
    if !request_line.ends_with(" HTTP/1.1") {
        violations.push(format!("not HTTP/1.1: {request_line}"));
    }
    if header("origin").is_some() {
        violations.push("an Origin header was sent".to_string());
    }
    if header("transfer-encoding").is_some() {
        violations.push("Transfer-Encoding was used".to_string());
    }
    let host = header("host").unwrap_or("");
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    if name != "localhost" && name.parse::<std::net::IpAddr>().is_err() {
        violations.push(format!("Host is not an IP address or localhost: {host:?}"));
    }
    if method == "POST" {
        if header("content-type") != Some("application/json") {
            violations.push("POST without Content-Type: application/json".to_string());
        }
        if header("content-length").is_none() {
            violations.push("POST without Content-Length".to_string());
        }
    }
    if body.len() > 1 << 20 {
        violations.push("the body is larger than 1 MiB".to_string());
    }
    state.violations.extend(violations);

    if let Some(key) = &state.api_key
        && header("authorization") != Some(&format!("Bearer {key}"))
    {
        let body = error("unauthorized", "the API key is missing or wrong", None, "");
        respond(&mut stream, 401, &body);
        return;
    }
    let json = if body.is_empty() {
        Json::Null
    } else {
        match Json::parse(&String::from_utf8_lossy(&body)) {
            Ok(json) => json,
            Err(e) => {
                respond(&mut stream, 400, &error("bad_request", &e, None, ""));
                return;
            }
        }
    };
    state.requests.push((target.to_string(), json.clone()));
    let path = target.split('?').next().unwrap_or("");
    let (status, body) = match (method, path) {
        ("GET", "/v1/keys") => (200, list(&state, target)),
        ("POST", "/v1/sign" | "/v1/verify") => {
            if let Some(refusal) = state.refuse_next.take() {
                let candidates = if refusal.candidates.is_empty() {
                    String::new()
                } else {
                    let list: Vec<String> = refusal.candidates.iter().map(|c| quote(c)).collect();
                    format!(",\"candidates\":[{}]", list.join(","))
                };
                (
                    refusal.status,
                    error(refusal.kind, refusal.message, refusal.hint, &candidates),
                )
            } else {
                match operate(&state, path == "/v1/verify", &json) {
                    Ok(body) => (200, body),
                    Err((status, body)) => (status, body),
                }
            }
        }
        (_, "/v1/keys" | "/v1/sign" | "/v1/verify") => {
            (405, error("method_not_allowed", "wrong method", None, ""))
        }
        _ => (404, error("not_found", "no such endpoint", None, "")),
    };
    respond(&mut stream, status, &body);
}

fn list(state: &State, target: &str) -> String {
    let filter = target
        .split_once("filter=")
        .map(|(_, f)| f.split('&').next().unwrap_or("").to_lowercase());
    let keys: Vec<String> = state
        .keys
        .iter()
        .filter(|k| {
            filter
                .as_ref()
                .is_none_or(|f| k.reference.to_lowercase().contains(f))
        })
        .map(|k| {
            let (provider, rest) = k.reference.split_once(':').unwrap();
            let label = rest.rsplit_once(':').map_or(rest, |(label, _)| label);
            let optional = |text: Option<String>| text.map_or("null".to_string(), |t| quote(&t));
            format!(
                "{{\"ref\":{},\"provider\":{},\"label\":{},\"id\":null,\"class\":{},\
                 \"algorithm\":{},\"size_bits\":{},\"curve\":{},\"exportable\":false,\
                 \"public_key\":{}}}",
                quote(&k.reference),
                quote(provider),
                quote(label),
                quote(k.class),
                quote(k.algorithm),
                k.size_bits.map_or("null".to_string(), |b| b.to_string()),
                optional(k.curve.map(str::to_string)),
                optional(k.public.as_ref().map(|p| STANDARD.encode(p))),
            )
        })
        .collect();
    let providers: Vec<String> = state
        .incomplete
        .iter()
        .map(|p| format!("{{\"name\":{},\"complete\":false}}", quote(p)))
        .chain(std::iter::once(
            "{\"name\":\"mem\",\"complete\":true}".to_string(),
        ))
        .collect();
    let logged_out: Vec<String> = state.not_logged_in.iter().map(|p| quote(p)).collect();
    format!(
        "{{\"count\":{},\"keys\":[{}],\"providers\":[{}],\"not_logged_in\":[{}]}}",
        keys.len(),
        keys.join(","),
        providers.join(","),
        logged_out.join(",")
    )
}

fn param_error(name: &str, message: &str) -> (u16, String) {
    (
        400,
        error(
            "param",
            message,
            None,
            &format!(",\"param\":{}", quote(name)),
        ),
    )
}

/// Sign or verify, as r2 would.
fn operate(state: &State, verify: bool, json: &Json) -> Result<String, (u16, String)> {
    let Json::Object(members) = json else {
        return Err((400, error("bad_request", "the body is no object", None, "")));
    };
    let known = [
        "key",
        "data",
        "mechanism",
        "params",
        "encoding",
        "signature",
    ];
    if let Some((name, _)) = members.iter().find(|(n, _)| !known.contains(&n.as_str())) {
        return Err(param_error(name, "unknown field"));
    }
    let text = |name: &str| {
        json.member_text(name)
            .ok_or_else(|| param_error(name, "missing"))
    };
    let bytes = |name: &str| {
        STANDARD
            .decode(text(name)?)
            .map_err(|_| param_error(name, "not base64"))
    };
    let reference = text("key")?;
    let key = state
        .keys
        .iter()
        .find(|k| k.reference == reference)
        .ok_or_else(|| {
            (
                404,
                error("key_not_found", &format!("no key '{reference}'"), None, ""),
            )
        })?;
    let data = bytes("data")?;
    let params = json.get("params").cloned().unwrap_or(Json::Null);
    let hash = match params.member_text("hash").unwrap_or("sha256") {
        "sha1" => Hash::Sha1,
        "sha224" => Hash::Sha224,
        "sha256" => Hash::Sha256,
        "sha384" => Hash::Sha384,
        "sha512" => Hash::Sha512,
        _ => return Err(param_error("hash", "unknown hash")),
    };
    let number = |name: &str| match params.get(name) {
        Some(Json::Number(n)) => Some(*n as usize),
        _ => None,
    };
    let hash_len = [20, 28, 32, 48, 64][[
        Hash::Sha1,
        Hash::Sha224,
        Hash::Sha256,
        Hash::Sha384,
        Hash::Sha512,
    ]
    .iter()
    .position(|h| *h == hash)
    .unwrap()];
    let prehashed = params.get("prehashed") == Some(&Json::Bool(true));
    let mechanism = text("mechanism")?;
    let alg = match (key.algorithm, mechanism) {
        ("rsa", "pkcs1") => Alg::RsaPkcs1(hash),
        ("rsa", "pss") => Alg::RsaPss {
            hash,
            salt: number("salt_len").unwrap_or(hash_len),
        },
        ("ec", "ecdsa") => Alg::Ecdsa { hash, der: false },
        ("ec-edwards", "eddsa") if key.curve == Some("ed448") => Alg::Ed448,
        ("ec-edwards", "eddsa") => Alg::Ed25519,
        ("generic", "hmac") => Alg::Hmac {
            hash,
            tag_len: number("mac_len").unwrap_or(hash_len),
        },
        _ => {
            return Err((
                400,
                error(
                    "unknown_mechanism",
                    &format!("no mechanism '{mechanism}' for this key"),
                    Some("ops lists the mechanisms"),
                    "",
                ),
            ));
        }
    };
    let takes_digest = matches!(
        alg,
        Alg::RsaPkcs1(_) | Alg::RsaPss { .. } | Alg::Ecdsa { .. }
    );
    if prehashed && (!takes_digest || data.len() != hash_len) {
        return Err(param_error(
            "prehashed",
            "the data is not a digest of the hash",
        ));
    }
    if verify {
        let signature = bytes("signature")?;
        let valid = match (&key.verdict, &key.public, &key.secret) {
            (Some(verdict), _, _) => *verdict,
            (None, _, Some(secret)) => {
                check(&alg, &Key::Secret(secret.clone()), &data, &signature).unwrap()
            }
            (None, Some(spki), None) => {
                let public = enctree::verify::key_of_spki(spki).unwrap();
                if prehashed {
                    check_digest(&alg, &public, &data, &signature).unwrap()
                } else {
                    check(&alg, &public, &data, &signature).unwrap()
                }
            }
            _ => return Err((400, error("unsupported", "the key cannot verify", None, ""))),
        };
        return Ok(format!(
            "{{\"key\":{},\"mechanism\":{},\"valid\":{valid}}}",
            quote(reference),
            quote(mechanism)
        ));
    }
    if let Some(secret) = &key.secret {
        let tag = MacKey::new("mock", secret.clone())
            .sign(&alg, &data)
            .map_err(|e| (500, error("crypto", &e, None, "")))?;
        return Ok(format!(
            "{{\"key\":{},\"mechanism\":{},\"encoding\":\"base64\",\"signature\":{}}}",
            quote(reference),
            quote(mechanism),
            quote(&STANDARD.encode(tag))
        ));
    }
    let Some(pkcs8) = &key.private else {
        return Err((400, error("unsupported", "the key cannot sign", None, "")));
    };
    let signer = Pkcs8Key::from_der(pkcs8, "mock").unwrap();
    let signature = if prehashed {
        signer.sign_digest(&alg, &data)
    } else {
        signer.sign(&alg, &data)
    }
    .map_err(|e| (500, error("crypto", &e, None, "")))?;
    Ok(format!(
        "{{\"key\":{},\"mechanism\":{},\"encoding\":\"base64\",\"signature\":{}}}",
        quote(reference),
        quote(mechanism),
        quote(&STANDARD.encode(signature))
    ))
}
