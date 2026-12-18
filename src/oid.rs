//! Names for object identifiers: a built-in table, and entries the user
//! adds from a file.
//!
//! The registry is shared by every view: the tree and the detail pane show
//! names, search matches them, and the OID editor accepts and completes
//! them.

use std::path::PathBuf;
use std::sync::RwLock;

/// A named object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Dotted form.
    pub oid: &'static str,
    pub name: &'static str,
    /// Empty when there is nothing to add to the name.
    pub description: &'static str,
}

/// Entries added at run time. They come before the built-in ones, so a
/// user's file can rename what is built in.
static USER: RwLock<Vec<Entry>> = RwLock::new(Vec::new());

fn user() -> Vec<Entry> {
    USER.read().map(|u| u.clone()).unwrap_or_default()
}

fn builtin() -> impl Iterator<Item = Entry> {
    BUILTIN.iter().map(|&(oid, name, description)| Entry {
        oid,
        name,
        description,
    })
}

/// Every entry, the user's first.
pub fn entries() -> impl Iterator<Item = Entry> {
    user().into_iter().chain(builtin())
}

/// The entry for an identifier in dotted form.
pub fn lookup(oid: &str) -> Option<Entry> {
    if let Ok(user) = USER.read()
        && let Some(found) = user.iter().find(|e| e.oid == oid)
    {
        return Some(*found);
    }
    builtin().find(|e| e.oid == oid)
}

/// The entry with this name, ignoring case.
pub fn by_name(name: &str) -> Option<Entry> {
    let name = name.trim();
    entries().find(|e| e.name.eq_ignore_ascii_case(name))
}

/// Entries whose name starts with `prefix`, ignoring case; then those that
/// only contain it. A prefix that reads as dotted numbers matches
/// identifiers instead.
pub fn complete(prefix: &str) -> Vec<Entry> {
    let prefix = prefix.trim().to_ascii_lowercase();
    if prefix.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<Entry> = Vec::new();
    let mut add = |entry: Entry| {
        if !found.iter().any(|e| e.oid == entry.oid) {
            found.push(entry);
        }
    };
    if prefix.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        entries()
            .filter(|e| e.oid.starts_with(&prefix))
            .for_each(&mut add);
        return found;
    }
    entries()
        .filter(|e| e.name.to_ascii_lowercase().starts_with(&prefix))
        .for_each(&mut add);
    entries()
        .filter(|e| e.name.to_ascii_lowercase().contains(&prefix))
        .for_each(&mut add);
    found
}

/// Whether the name or description of an identifier contains `needle`
/// (lower case).
pub fn matches(oid: &str, needle: &str) -> bool {
    lookup(oid).is_some_and(|e| {
        e.name.to_lowercase().contains(needle) || e.description.to_lowercase().contains(needle)
    })
}

fn is_dotted(text: &str) -> bool {
    text.split('.').count() >= 2
        && text
            .split('.')
            .all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()))
}

/// The dotted form of what was typed: dotted numbers as they are, or the
/// identifier a name stands for.
pub fn resolve(text: &str) -> Option<String> {
    let text = text.trim();
    if is_dotted(text) {
        return Some(text.to_string());
    }
    by_name(text).map(|e| e.oid.to_string())
}

/// Adds entries from the text of a user file: one per line, the dotted
/// identifier, a name without spaces, and optionally a description.
/// Blank lines and lines starting with `#` are skipped. Returns how many
/// entries were added; a malformed line is an error naming the line.
pub fn load(text: &str) -> Result<usize, String> {
    let mut added = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, char::is_whitespace);
        let oid = parts.next().unwrap_or_default();
        let name = parts.next().unwrap_or_default().trim();
        let description = parts.next().unwrap_or_default().trim();
        if !is_dotted(oid) {
            return Err(format!(
                "line {}: \"{oid}\" is not a dotted object identifier",
                number + 1
            ));
        }
        if name.is_empty() {
            return Err(format!("line {}: no name after {oid}", number + 1));
        }
        // Entries live as long as the program: a handful of short strings.
        added.push(Entry {
            oid: String::from(oid).leak(),
            name: String::from(name).leak(),
            description: String::from(description).leak(),
        });
    }
    let count = added.len();
    if let Ok(mut user) = USER.write() {
        // Later definitions win over earlier ones.
        user.retain(|e| !added.iter().any(|a| a.oid == e.oid));
        added.append(&mut user);
        *user = added;
    }
    Ok(count)
}

/// Where the user's entries are read from when the file exists:
/// `$XDG_CONFIG_HOME/enctree/oids.txt`, or `~/.config/enctree/oids.txt`.
pub fn default_path() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
    };
    Some(base.join("enctree").join("oids.txt"))
}

/// Identifier, name, description.
const BUILTIN: &[(&str, &str, &str)] = &[
    // X.520 attribute types.
    ("2.5.4.3", "commonName", "X.520 attribute (CN)"),
    ("2.5.4.4", "surname", "X.520 attribute (SN)"),
    ("2.5.4.5", "serialNumber", "X.520 attribute"),
    ("2.5.4.6", "countryName", "X.520 attribute (C)"),
    ("2.5.4.7", "localityName", "X.520 attribute (L)"),
    ("2.5.4.8", "stateOrProvinceName", "X.520 attribute (ST)"),
    ("2.5.4.9", "streetAddress", "X.520 attribute"),
    ("2.5.4.10", "organizationName", "X.520 attribute (O)"),
    ("2.5.4.11", "organizationalUnitName", "X.520 attribute (OU)"),
    ("2.5.4.12", "title", "X.520 attribute"),
    ("2.5.4.13", "description", "X.520 attribute"),
    ("2.5.4.15", "businessCategory", "X.520 attribute"),
    ("2.5.4.17", "postalCode", "X.520 attribute"),
    ("2.5.4.41", "name", "X.520 attribute"),
    ("2.5.4.42", "givenName", "X.520 attribute (GN)"),
    ("2.5.4.43", "initials", "X.520 attribute"),
    ("2.5.4.44", "generationQualifier", "X.520 attribute"),
    ("2.5.4.45", "x500UniqueIdentifier", "X.520 attribute"),
    ("2.5.4.46", "dnQualifier", "X.520 attribute"),
    ("2.5.4.65", "pseudonym", "X.520 attribute"),
    ("2.5.4.97", "organizationIdentifier", "X.520 attribute"),
    (
        "0.9.2342.19200300.100.1.1",
        "userId",
        "RFC 4519 attribute (UID)",
    ),
    (
        "0.9.2342.19200300.100.1.25",
        "domainComponent",
        "RFC 4519 attribute (DC)",
    ),
    ("1.2.840.113549.1.9.1", "emailAddress", "PKCS #9 attribute"),
    (
        "1.3.6.1.4.1.311.60.2.1.1",
        "jurisdictionLocalityName",
        "EV certificate attribute",
    ),
    (
        "1.3.6.1.4.1.311.60.2.1.2",
        "jurisdictionStateOrProvinceName",
        "EV certificate attribute",
    ),
    (
        "1.3.6.1.4.1.311.60.2.1.3",
        "jurisdictionCountryName",
        "EV certificate attribute",
    ),
    // X.509 certificate and CRL extensions.
    ("2.5.29.9", "subjectDirectoryAttributes", "X.509 extension"),
    ("2.5.29.14", "subjectKeyIdentifier", "X.509 extension"),
    ("2.5.29.15", "keyUsage", "X.509 extension"),
    ("2.5.29.16", "privateKeyUsagePeriod", "X.509 extension"),
    ("2.5.29.17", "subjectAltName", "X.509 extension"),
    ("2.5.29.18", "issuerAltName", "X.509 extension"),
    ("2.5.29.19", "basicConstraints", "X.509 extension"),
    ("2.5.29.20", "cRLNumber", "X.509 CRL extension"),
    ("2.5.29.21", "reasonCode", "X.509 CRL entry extension"),
    (
        "2.5.29.23",
        "holdInstructionCode",
        "X.509 CRL entry extension",
    ),
    ("2.5.29.24", "invalidityDate", "X.509 CRL entry extension"),
    ("2.5.29.27", "deltaCRLIndicator", "X.509 CRL extension"),
    (
        "2.5.29.28",
        "issuingDistributionPoint",
        "X.509 CRL extension",
    ),
    (
        "2.5.29.29",
        "certificateIssuer",
        "X.509 CRL entry extension",
    ),
    ("2.5.29.30", "nameConstraints", "X.509 extension"),
    ("2.5.29.31", "cRLDistributionPoints", "X.509 extension"),
    ("2.5.29.32", "certificatePolicies", "X.509 extension"),
    ("2.5.29.32.0", "anyPolicy", "X.509 certificate policy"),
    ("2.5.29.33", "policyMappings", "X.509 extension"),
    ("2.5.29.35", "authorityKeyIdentifier", "X.509 extension"),
    ("2.5.29.36", "policyConstraints", "X.509 extension"),
    ("2.5.29.37", "extKeyUsage", "X.509 extension"),
    ("2.5.29.37.0", "anyExtendedKeyUsage", "Extended key usage"),
    ("2.5.29.46", "freshestCRL", "X.509 extension"),
    ("2.5.29.54", "inhibitAnyPolicy", "X.509 extension"),
    ("1.3.6.1.5.5.7.1.1", "authorityInfoAccess", "PKIX extension"),
    ("1.3.6.1.5.5.7.1.11", "subjectInfoAccess", "PKIX extension"),
    (
        "1.3.6.1.5.5.7.1.24",
        "tlsFeature",
        "PKIX extension (OCSP must-staple)",
    ),
    (
        "1.3.6.1.4.1.11129.2.4.2",
        "signedCertificateTimestampList",
        "Certificate Transparency extension",
    ),
    (
        "1.3.6.1.4.1.11129.2.4.3",
        "ctPoison",
        "Certificate Transparency precertificate poison",
    ),
    (
        "2.16.840.1.113730.1.1",
        "netscapeCertType",
        "Netscape extension",
    ),
    (
        "2.16.840.1.113730.1.13",
        "netscapeComment",
        "Netscape extension",
    ),
    // PKIX: policy qualifiers, key purposes, access methods.
    ("1.3.6.1.5.5.7.2.1", "cps", "Policy qualifier: CPS pointer"),
    (
        "1.3.6.1.5.5.7.2.2",
        "unotice",
        "Policy qualifier: user notice",
    ),
    (
        "1.3.6.1.5.5.7.3.1",
        "serverAuth",
        "Extended key usage: TLS server",
    ),
    (
        "1.3.6.1.5.5.7.3.2",
        "clientAuth",
        "Extended key usage: TLS client",
    ),
    ("1.3.6.1.5.5.7.3.3", "codeSigning", "Extended key usage"),
    ("1.3.6.1.5.5.7.3.4", "emailProtection", "Extended key usage"),
    ("1.3.6.1.5.5.7.3.8", "timeStamping", "Extended key usage"),
    ("1.3.6.1.5.5.7.3.9", "OCSPSigning", "Extended key usage"),
    (
        "1.3.6.1.5.5.7.48.1",
        "ocsp",
        "Access method: OCSP responder",
    ),
    ("1.3.6.1.5.5.7.48.1.1", "ocspBasic", "OCSP basic response"),
    ("1.3.6.1.5.5.7.48.1.2", "ocspNonce", "OCSP nonce extension"),
    (
        "1.3.6.1.5.5.7.48.1.5",
        "ocspNoCheck",
        "OCSP no-check extension",
    ),
    (
        "1.3.6.1.5.5.7.48.2",
        "caIssuers",
        "Access method: issuer certificates",
    ),
    (
        "1.3.6.1.5.5.7.48.3",
        "ad-timeStamping",
        "Access method: time-stamp authority",
    ),
    (
        "1.3.6.1.5.5.7.48.5",
        "caRepository",
        "Access method: CA repository",
    ),
    (
        "2.23.140.1.1",
        "extendedValidation",
        "CA/Browser Forum policy",
    ),
    (
        "2.23.140.1.2.1",
        "domainValidated",
        "CA/Browser Forum policy",
    ),
    (
        "2.23.140.1.2.2",
        "organizationValidated",
        "CA/Browser Forum policy",
    ),
    (
        "2.23.140.1.2.3",
        "individualValidated",
        "CA/Browser Forum policy",
    ),
    // RSA (PKCS #1).
    ("1.2.840.113549.1.1.1", "rsaEncryption", "RSA public key"),
    (
        "1.2.840.113549.1.1.2",
        "md2WithRSAEncryption",
        "RSA signature with MD2",
    ),
    (
        "1.2.840.113549.1.1.4",
        "md5WithRSAEncryption",
        "RSA signature with MD5",
    ),
    (
        "1.2.840.113549.1.1.5",
        "sha1WithRSAEncryption",
        "RSA signature with SHA-1",
    ),
    (
        "1.2.840.113549.1.1.7",
        "id-RSAES-OAEP",
        "RSA encryption with OAEP",
    ),
    (
        "1.2.840.113549.1.1.8",
        "id-mgf1",
        "Mask generation function 1",
    ),
    ("1.2.840.113549.1.1.9", "id-pSpecified", "OAEP label source"),
    (
        "1.2.840.113549.1.1.10",
        "id-RSASSA-PSS",
        "RSA signature with PSS",
    ),
    (
        "1.2.840.113549.1.1.11",
        "sha256WithRSAEncryption",
        "RSA signature with SHA-256",
    ),
    (
        "1.2.840.113549.1.1.12",
        "sha384WithRSAEncryption",
        "RSA signature with SHA-384",
    ),
    (
        "1.2.840.113549.1.1.13",
        "sha512WithRSAEncryption",
        "RSA signature with SHA-512",
    ),
    (
        "1.2.840.113549.1.1.14",
        "sha224WithRSAEncryption",
        "RSA signature with SHA-224",
    ),
    // Elliptic curves.
    (
        "1.2.840.10045.2.1",
        "id-ecPublicKey",
        "Elliptic curve public key",
    ),
    (
        "1.2.840.10045.3.1.1",
        "prime192v1",
        "NIST P-192 (secp192r1)",
    ),
    (
        "1.2.840.10045.3.1.7",
        "prime256v1",
        "NIST P-256 (secp256r1)",
    ),
    ("1.3.132.0.10", "secp256k1", "Elliptic curve secp256k1"),
    ("1.3.132.0.33", "secp224r1", "NIST P-224"),
    ("1.3.132.0.34", "secp384r1", "NIST P-384"),
    ("1.3.132.0.35", "secp521r1", "NIST P-521"),
    ("1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1", "Brainpool curve"),
    (
        "1.3.36.3.3.2.8.1.1.11",
        "brainpoolP384r1",
        "Brainpool curve",
    ),
    (
        "1.3.36.3.3.2.8.1.1.13",
        "brainpoolP512r1",
        "Brainpool curve",
    ),
    (
        "1.2.840.10045.4.1",
        "ecdsa-with-SHA1",
        "ECDSA signature with SHA-1",
    ),
    (
        "1.2.840.10045.4.3.1",
        "ecdsa-with-SHA224",
        "ECDSA signature with SHA-224",
    ),
    (
        "1.2.840.10045.4.3.2",
        "ecdsa-with-SHA256",
        "ECDSA signature with SHA-256",
    ),
    (
        "1.2.840.10045.4.3.3",
        "ecdsa-with-SHA384",
        "ECDSA signature with SHA-384",
    ),
    (
        "1.2.840.10045.4.3.4",
        "ecdsa-with-SHA512",
        "ECDSA signature with SHA-512",
    ),
    ("1.3.101.110", "id-X25519", "X25519 key agreement"),
    ("1.3.101.111", "id-X448", "X448 key agreement"),
    ("1.3.101.112", "id-Ed25519", "Ed25519 signature"),
    ("1.3.101.113", "id-Ed448", "Ed448 signature"),
    // DSA and Diffie-Hellman.
    ("1.2.840.10040.4.1", "id-dsa", "DSA public key"),
    (
        "1.2.840.10040.4.3",
        "dsa-with-SHA1",
        "DSA signature with SHA-1",
    ),
    (
        "2.16.840.1.101.3.4.3.1",
        "dsa-with-SHA224",
        "DSA signature with SHA-224",
    ),
    (
        "2.16.840.1.101.3.4.3.2",
        "dsa-with-SHA256",
        "DSA signature with SHA-256",
    ),
    (
        "1.2.840.10046.2.1",
        "dhpublicnumber",
        "X9.42 Diffie-Hellman public key",
    ),
    (
        "1.2.840.113549.1.3.1",
        "dhKeyAgreement",
        "PKCS #3 Diffie-Hellman",
    ),
    // Post-quantum signatures and key encapsulation (FIPS 203, 204).
    (
        "2.16.840.1.101.3.4.3.17",
        "id-ml-dsa-44",
        "ML-DSA-44 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.18",
        "id-ml-dsa-65",
        "ML-DSA-65 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.19",
        "id-ml-dsa-87",
        "ML-DSA-87 signature",
    ),
    (
        "2.16.840.1.101.3.4.4.1",
        "id-ml-kem-512",
        "ML-KEM-512 key encapsulation",
    ),
    (
        "2.16.840.1.101.3.4.4.2",
        "id-ml-kem-768",
        "ML-KEM-768 key encapsulation",
    ),
    (
        "2.16.840.1.101.3.4.4.3",
        "id-ml-kem-1024",
        "ML-KEM-1024 key encapsulation",
    ),
    // SLH-DSA (FIPS 205, RFC 9909).
    (
        "2.16.840.1.101.3.4.3.20",
        "id-slh-dsa-sha2-128s",
        "SLH-DSA-SHA2-128s signature",
    ),
    (
        "2.16.840.1.101.3.4.3.21",
        "id-slh-dsa-sha2-128f",
        "SLH-DSA-SHA2-128f signature",
    ),
    (
        "2.16.840.1.101.3.4.3.22",
        "id-slh-dsa-sha2-192s",
        "SLH-DSA-SHA2-192s signature",
    ),
    (
        "2.16.840.1.101.3.4.3.23",
        "id-slh-dsa-sha2-192f",
        "SLH-DSA-SHA2-192f signature",
    ),
    (
        "2.16.840.1.101.3.4.3.24",
        "id-slh-dsa-sha2-256s",
        "SLH-DSA-SHA2-256s signature",
    ),
    (
        "2.16.840.1.101.3.4.3.25",
        "id-slh-dsa-sha2-256f",
        "SLH-DSA-SHA2-256f signature",
    ),
    (
        "2.16.840.1.101.3.4.3.26",
        "id-slh-dsa-shake-128s",
        "SLH-DSA-SHAKE-128s signature",
    ),
    (
        "2.16.840.1.101.3.4.3.27",
        "id-slh-dsa-shake-128f",
        "SLH-DSA-SHAKE-128f signature",
    ),
    (
        "2.16.840.1.101.3.4.3.28",
        "id-slh-dsa-shake-192s",
        "SLH-DSA-SHAKE-192s signature",
    ),
    (
        "2.16.840.1.101.3.4.3.29",
        "id-slh-dsa-shake-192f",
        "SLH-DSA-SHAKE-192f signature",
    ),
    (
        "2.16.840.1.101.3.4.3.30",
        "id-slh-dsa-shake-256s",
        "SLH-DSA-SHAKE-256s signature",
    ),
    (
        "2.16.840.1.101.3.4.3.31",
        "id-slh-dsa-shake-256f",
        "SLH-DSA-SHAKE-256f signature",
    ),
    // Pre-hash ML-DSA and SLH-DSA (FIPS 204, 205).
    (
        "2.16.840.1.101.3.4.3.32",
        "id-hash-ml-dsa-44-with-sha512",
        "HashML-DSA-44 with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.33",
        "id-hash-ml-dsa-65-with-sha512",
        "HashML-DSA-65 with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.34",
        "id-hash-ml-dsa-87-with-sha512",
        "HashML-DSA-87 with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.35",
        "id-hash-slh-dsa-sha2-128s-with-sha256",
        "HashSLH-DSA-SHA2-128s with SHA-256 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.36",
        "id-hash-slh-dsa-sha2-128f-with-sha256",
        "HashSLH-DSA-SHA2-128f with SHA-256 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.37",
        "id-hash-slh-dsa-sha2-192s-with-sha512",
        "HashSLH-DSA-SHA2-192s with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.38",
        "id-hash-slh-dsa-sha2-192f-with-sha512",
        "HashSLH-DSA-SHA2-192f with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.39",
        "id-hash-slh-dsa-sha2-256s-with-sha512",
        "HashSLH-DSA-SHA2-256s with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.40",
        "id-hash-slh-dsa-sha2-256f-with-sha512",
        "HashSLH-DSA-SHA2-256f with SHA-512 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.41",
        "id-hash-slh-dsa-shake-128s-with-shake128",
        "HashSLH-DSA-SHAKE-128s with SHAKE128 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.42",
        "id-hash-slh-dsa-shake-128f-with-shake128",
        "HashSLH-DSA-SHAKE-128f with SHAKE128 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.43",
        "id-hash-slh-dsa-shake-192s-with-shake256",
        "HashSLH-DSA-SHAKE-192s with SHAKE256 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.44",
        "id-hash-slh-dsa-shake-192f-with-shake256",
        "HashSLH-DSA-SHAKE-192f with SHAKE256 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.45",
        "id-hash-slh-dsa-shake-256s-with-shake256",
        "HashSLH-DSA-SHAKE-256s with SHAKE256 signature",
    ),
    (
        "2.16.840.1.101.3.4.3.46",
        "id-hash-slh-dsa-shake-256f-with-shake256",
        "HashSLH-DSA-SHAKE-256f with SHAKE256 signature",
    ),
    // Stateful hash-based signatures (RFC 9708, RFC 9802).
    (
        "1.2.840.113549.1.9.16.3.17",
        "id-alg-hss-lms-hashsig",
        "HSS/LMS hash-based signature",
    ),
    (
        "1.3.6.1.5.5.7.6.34",
        "id-alg-xmss-hashsig",
        "XMSS hash-based signature",
    ),
    (
        "1.3.6.1.5.5.7.6.35",
        "id-alg-xmssmt-hashsig",
        "XMSS^MT hash-based signature",
    ),
    // Hash functions and MACs.
    ("1.2.840.113549.2.5", "md5", "MD5 hash"),
    ("1.3.14.3.2.26", "sha1", "SHA-1 hash"),
    ("2.16.840.1.101.3.4.2.1", "sha256", "SHA-256 hash"),
    ("2.16.840.1.101.3.4.2.2", "sha384", "SHA-384 hash"),
    ("2.16.840.1.101.3.4.2.3", "sha512", "SHA-512 hash"),
    ("2.16.840.1.101.3.4.2.4", "sha224", "SHA-224 hash"),
    ("2.16.840.1.101.3.4.2.5", "sha512-224", "SHA-512/224 hash"),
    ("2.16.840.1.101.3.4.2.6", "sha512-256", "SHA-512/256 hash"),
    ("2.16.840.1.101.3.4.2.7", "sha3-224", "SHA3-224 hash"),
    ("2.16.840.1.101.3.4.2.8", "sha3-256", "SHA3-256 hash"),
    ("2.16.840.1.101.3.4.2.9", "sha3-384", "SHA3-384 hash"),
    ("2.16.840.1.101.3.4.2.10", "sha3-512", "SHA3-512 hash"),
    ("2.16.840.1.101.3.4.2.11", "shake128", "SHAKE128"),
    ("2.16.840.1.101.3.4.2.12", "shake256", "SHAKE256"),
    ("1.2.840.113549.2.7", "hmacWithSHA1", "HMAC with SHA-1"),
    ("1.2.840.113549.2.8", "hmacWithSHA224", "HMAC with SHA-224"),
    ("1.2.840.113549.2.9", "hmacWithSHA256", "HMAC with SHA-256"),
    ("1.2.840.113549.2.10", "hmacWithSHA384", "HMAC with SHA-384"),
    ("1.2.840.113549.2.11", "hmacWithSHA512", "HMAC with SHA-512"),
    // Symmetric ciphers.
    (
        "1.2.840.113549.3.7",
        "des-ede3-cbc",
        "Triple DES in CBC mode",
    ),
    ("1.3.14.3.2.7", "desCBC", "DES in CBC mode"),
    (
        "2.16.840.1.101.3.4.1.2",
        "aes128-CBC",
        "AES-128 in CBC mode",
    ),
    (
        "2.16.840.1.101.3.4.1.5",
        "id-aes128-wrap",
        "AES-128 key wrap",
    ),
    (
        "2.16.840.1.101.3.4.1.6",
        "aes128-GCM",
        "AES-128 in GCM mode",
    ),
    (
        "2.16.840.1.101.3.4.1.22",
        "aes192-CBC",
        "AES-192 in CBC mode",
    ),
    (
        "2.16.840.1.101.3.4.1.25",
        "id-aes192-wrap",
        "AES-192 key wrap",
    ),
    (
        "2.16.840.1.101.3.4.1.26",
        "aes192-GCM",
        "AES-192 in GCM mode",
    ),
    (
        "2.16.840.1.101.3.4.1.42",
        "aes256-CBC",
        "AES-256 in CBC mode",
    ),
    (
        "2.16.840.1.101.3.4.1.45",
        "id-aes256-wrap",
        "AES-256 key wrap",
    ),
    (
        "2.16.840.1.101.3.4.1.46",
        "aes256-GCM",
        "AES-256 in GCM mode",
    ),
    (
        "1.2.840.113549.1.9.16.3.18",
        "id-alg-AEADChaCha20Poly1305",
        "ChaCha20-Poly1305",
    ),
    // PKCS #5: password-based encryption.
    (
        "1.2.840.113549.1.5.12",
        "id-PBKDF2",
        "PBKDF2 key derivation",
    ),
    (
        "1.2.840.113549.1.5.13",
        "id-PBES2",
        "Password-based encryption scheme 2",
    ),
    ("1.2.840.113549.1.5.14", "id-PBMAC1", "Password-based MAC"),
    (
        "1.3.6.1.4.1.11591.4.11",
        "id-scrypt",
        "scrypt key derivation",
    ),
    // PKCS #7 and CMS.
    ("1.2.840.113549.1.7.1", "id-data", "CMS content type: data"),
    (
        "1.2.840.113549.1.7.2",
        "id-signedData",
        "CMS content type: signed data",
    ),
    (
        "1.2.840.113549.1.7.3",
        "id-envelopedData",
        "CMS content type: enveloped data",
    ),
    (
        "1.2.840.113549.1.7.5",
        "id-digestedData",
        "CMS content type: digested data",
    ),
    (
        "1.2.840.113549.1.7.6",
        "id-encryptedData",
        "CMS content type: encrypted data",
    ),
    (
        "1.2.840.113549.1.9.16.1.2",
        "id-ct-authData",
        "CMS content type: authenticated data",
    ),
    (
        "1.2.840.113549.1.9.16.1.4",
        "id-ct-TSTInfo",
        "Time-stamp token content",
    ),
    (
        "1.2.840.113549.1.9.16.1.23",
        "id-ct-authEnvelopedData",
        "CMS content type: authenticated-enveloped data",
    ),
    // PKCS #9 attributes.
    (
        "1.2.840.113549.1.9.2",
        "unstructuredName",
        "PKCS #9 attribute",
    ),
    ("1.2.840.113549.1.9.3", "contentType", "PKCS #9 attribute"),
    ("1.2.840.113549.1.9.4", "messageDigest", "PKCS #9 attribute"),
    ("1.2.840.113549.1.9.5", "signingTime", "PKCS #9 attribute"),
    (
        "1.2.840.113549.1.9.6",
        "countersignature",
        "PKCS #9 attribute",
    ),
    (
        "1.2.840.113549.1.9.7",
        "challengePassword",
        "PKCS #9 attribute",
    ),
    (
        "1.2.840.113549.1.9.14",
        "extensionRequest",
        "PKCS #9 attribute: requested extensions",
    ),
    (
        "1.2.840.113549.1.9.15",
        "smimeCapabilities",
        "PKCS #9 attribute",
    ),
    ("1.2.840.113549.1.9.20", "friendlyName", "PKCS #9 attribute"),
    ("1.2.840.113549.1.9.21", "localKeyId", "PKCS #9 attribute"),
    (
        "1.2.840.113549.1.9.22.1",
        "x509Certificate",
        "PKCS #9 certificate type",
    ),
    (
        "1.2.840.113549.1.9.16.2.12",
        "signingCertificate",
        "S/MIME attribute",
    ),
    (
        "1.2.840.113549.1.9.16.2.14",
        "timeStampToken",
        "S/MIME attribute",
    ),
    (
        "1.2.840.113549.1.9.16.2.47",
        "signingCertificateV2",
        "S/MIME attribute",
    ),
    // PKCS #12.
    (
        "1.2.840.113549.1.12.1.3",
        "pbeWithSHAAnd3-KeyTripleDES-CBC",
        "PKCS #12 password-based encryption",
    ),
    (
        "1.2.840.113549.1.12.1.6",
        "pbeWithSHAAnd40BitRC2-CBC",
        "PKCS #12 password-based encryption",
    ),
    ("1.2.840.113549.1.12.10.1.1", "keyBag", "PKCS #12 bag type"),
    (
        "1.2.840.113549.1.12.10.1.2",
        "pkcs8ShroudedKeyBag",
        "PKCS #12 bag type",
    ),
    ("1.2.840.113549.1.12.10.1.3", "certBag", "PKCS #12 bag type"),
    ("1.2.840.113549.1.12.10.1.4", "crlBag", "PKCS #12 bag type"),
    (
        "1.2.840.113549.1.12.10.1.5",
        "secretBag",
        "PKCS #12 bag type",
    ),
    (
        "1.2.840.113549.1.12.10.1.6",
        "safeContentsBag",
        "PKCS #12 bag type",
    ),
    // Microsoft.
    (
        "1.3.6.1.4.1.311.20.2",
        "certificateTemplateName",
        "Microsoft extension",
    ),
    (
        "1.3.6.1.4.1.311.20.2.3",
        "userPrincipalName",
        "Microsoft other name (UPN)",
    ),
    (
        "1.3.6.1.4.1.311.21.1",
        "cAKeyCertIndexPair",
        "Microsoft extension: CA version",
    ),
    (
        "1.3.6.1.4.1.311.21.7",
        "certificateTemplate",
        "Microsoft extension",
    ),
    (
        "1.3.6.1.4.1.311.10.3.3",
        "serverGatedCrypto",
        "Microsoft extended key usage",
    ),
    (
        "2.16.840.1.113730.4.1",
        "netscapeServerGatedCrypto",
        "Netscape extended key usage",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_well_formed() {
        for (i, (oid, name, _)) in BUILTIN.iter().enumerate() {
            assert!(is_dotted(oid), "{oid}");
            assert!(!name.is_empty() && !name.contains(' '), "{name}");
            assert!(
                !BUILTIN[..i].iter().any(|(other, _, _)| other == oid),
                "{oid} is listed twice"
            );
        }
    }

    #[test]
    fn names_and_numbers() {
        let entry = lookup("1.2.840.113549.1.1.11").unwrap();
        assert_eq!(entry.name, "sha256WithRSAEncryption");
        assert_eq!(by_name("COMMONNAME").unwrap().oid, "2.5.4.3");
        assert_eq!(resolve(" keyUsage ").as_deref(), Some("2.5.29.15"));
        assert_eq!(resolve("1.2.3").as_deref(), Some("1.2.3"));
        assert_eq!(resolve("noSuchName"), None);
        assert!(lookup("1.2.3.4.5.6").is_none());
    }

    #[test]
    fn completion() {
        let names: Vec<&str> = complete("sha256").iter().map(|e| e.name).collect();
        assert_eq!(names[0], "sha256WithRSAEncryption");
        assert!(names.contains(&"sha256"));
        // Names that only contain the text come after those starting with it.
        assert!(names.contains(&"ecdsa-with-SHA256"));
        assert!(complete("2.5.29.3").iter().any(|e| e.name == "extKeyUsage"));
        assert!(complete("").is_empty());
    }

    #[test]
    fn stateful_and_pre_hash_signatures() {
        assert_eq!(
            lookup("1.2.840.113549.1.9.16.3.17").unwrap().name,
            "id-alg-hss-lms-hashsig"
        );
        assert_eq!(
            by_name("id-alg-xmssmt-hashsig").unwrap().oid,
            "1.3.6.1.5.5.7.6.35"
        );
        assert_eq!(
            lookup("2.16.840.1.101.3.4.3.34").unwrap().name,
            "id-hash-ml-dsa-87-with-sha512"
        );
        assert_eq!(
            lookup("2.16.840.1.101.3.4.3.46").unwrap().name,
            "id-hash-slh-dsa-shake-256f-with-shake256"
        );
    }

    #[test]
    fn user_entries() {
        assert_eq!(
            load(
                "# mine\n1.3.6.1.4.1.99999.1 exampleThing An example\n\n1.3.6.1.4.1.99999.2 bare\n"
            ),
            Ok(2)
        );
        let entry = lookup("1.3.6.1.4.1.99999.1").unwrap();
        assert_eq!(
            (entry.name, entry.description),
            ("exampleThing", "An example")
        );
        assert_eq!(by_name("bare").unwrap().oid, "1.3.6.1.4.1.99999.2");
        assert!(load("1.2 ").unwrap_err().contains("line 1"));
        assert!(load("x.y name").is_err());
    }
}
