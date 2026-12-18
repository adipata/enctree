//! Certification requests (PKCS#10, RFC 2986) and key formats: PKCS#1
//! (RFC 8017), PKCS#8 (RFC 5958), SEC1 EC keys (RFC 5915), and the
//! parameters of the algorithms they use.

use crate::format::key;
use crate::interpret::schema::*;

/// The type of the values of an attribute.
pub fn attribute(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.9.14" => "Extensions",
        "1.2.840.113549.1.9.3" => "ContentType",
        "1.2.840.113549.1.9.4" => "MessageDigest",
        "1.2.840.113549.1.9.5" => "Time",
        "1.2.840.113549.1.9.6" => "SignerInfo",
        _ => return None,
    })
}

/// What the `privateKey` of a PKCS#8 structure holds.
fn private_key(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => "RSAPrivateKey",
        "1.2.840.10045.2.1" => "ECPrivateKey",
        _ => return crate::format::key::private_kind(oid),
    })
}

pub fn define(s: &mut Schema) {
    s.define(
        "CertificationRequest",
        seq([
            field("certificationRequestInfo", ref_("CertificationRequestInfo")),
            field("signatureAlgorithm", ref_("AlgorithmIdentifier")),
            field(
                "signature",
                bits_of(open("signatureAlgorithm", super::x509::signature)),
            ),
        ]),
    );
    s.define(
        "CertificationRequestInfo",
        seq([
            field("version", named(INTEGER, &[(0, "v1")])),
            field("subject", ref_("Name")),
            field("subjectPKInfo", ref_("SubjectPublicKeyInfo")),
            field("attributes", implicit(0, set_of(ref_("Attribute")))),
        ]),
    );
    s.define(
        "Attribute",
        seq([
            field("type", OID),
            field("values", set_of(open("type", attribute))),
        ]),
    );

    s.define(
        "RSAPublicKey",
        seq([field("modulus", INTEGER), field("publicExponent", INTEGER)]),
    );
    s.define(
        "RSAPrivateKey",
        seq([
            field(
                "version",
                named(INTEGER, &[(0, "two-prime"), (1, "multi-prime")]),
            ),
            field("modulus", INTEGER),
            field("publicExponent", INTEGER),
            field("privateExponent", INTEGER),
            field("prime1", INTEGER),
            field("prime2", INTEGER),
            field("exponent1", INTEGER),
            field("exponent2", INTEGER),
            field("coefficient", INTEGER),
            field("otherPrimeInfos", seq_of(ANY)).optional(),
        ]),
    );
    s.define(
        "PrivateKeyInfo",
        seq([
            field("version", named(INTEGER, &[(0, "v1"), (1, "v2")])),
            field("privateKeyAlgorithm", ref_("AlgorithmIdentifier")),
            field(
                "privateKey",
                octets(open("privateKeyAlgorithm", private_key)),
            ),
            field("attributes", implicit(0, set_of(ref_("Attribute")))).optional(),
            field("publicKey", implicit(1, BIT_STRING)).optional(),
        ]),
    );
    // Keys that are byte strings with no ASN.1 in them, and what
    // PKCS#8 puts around some of them.
    s.define(key::EC_POINT, OCTET_STRING);
    for set in key::sets() {
        match set.private {
            key::Private::Undefined | key::Private::Bare { .. } => {}
            // RFC 8410: CurvePrivateKey ::= OCTET STRING.
            key::Private::Wrapped { kind, key_kind, .. } => {
                s.define(key_kind, OCTET_STRING);
                s.define(kind, octets(ref_(key_kind)));
            }
            // ML-DSA (RFC 9881) and ML-KEM (RFC 9935): the seed, the
            // expanded key, or both.
            key::Private::Choice {
                kind,
                seed_kind,
                expanded_kind,
                ..
            } => {
                s.define(seed_kind, OCTET_STRING);
                s.define(expanded_kind, OCTET_STRING);
                let seed = || octets(ref_(seed_kind));
                let expanded = || octets(ref_(expanded_kind));
                s.define(
                    kind,
                    choice([
                        field("seed", implicit(0, seed())),
                        field("expandedKey", expanded()),
                        field(
                            "both",
                            seq([field("seed", seed()), field("expandedKey", expanded())]),
                        ),
                    ]),
                );
            }
        }
    }
    s.define(
        "EncryptedPrivateKeyInfo",
        seq([
            field("encryptionAlgorithm", ref_("AlgorithmIdentifier")),
            field("encryptedData", OCTET_STRING),
        ]),
    );
    s.define("ECPrivateKey", ec_private_key(key::EC_POINT));
    // Inside PKCS#8 the curve is named outside the ECPrivateKey, which
    // is then read as that of the curve, so that its point is too.
    for kinds in key::curve_kinds() {
        s.define(kinds.point, OCTET_STRING);
        s.define(kinds.private, ec_private_key(kinds.point));
    }
    s.define(
        "ECParameters",
        choice([
            field("namedCurve", OID),
            field("implicitCurve", NULL),
            field("specifiedCurve", seq_of(ANY)),
        ]),
    );
    s.define(
        "ECDSA-Sig-Value",
        seq([field("r", INTEGER), field("s", INTEGER)]),
    );
    s.define(
        "Dss-Sig-Value",
        seq([field("r", INTEGER), field("s", INTEGER)]),
    );
    s.define(
        "Dss-Parms",
        seq([
            field("p", INTEGER),
            field("q", INTEGER),
            field("g", INTEGER),
        ]),
    );
    s.define(
        "RSASSA-PSS-params",
        seq([
            field("hashAlgorithm", explicit(0, ref_("AlgorithmIdentifier"))).default("sha1"),
            field("maskGenAlgorithm", explicit(1, ref_("AlgorithmIdentifier"))).default("mgf1SHA1"),
            field("saltLength", explicit(2, INTEGER)).default("20"),
            field("trailerField", explicit(3, INTEGER)).default("1"),
        ]),
    );
    s.define(
        "PBES2-params",
        seq([
            field("keyDerivationFunc", ref_("AlgorithmIdentifier")),
            field("encryptionScheme", ref_("AlgorithmIdentifier")),
        ]),
    );
    s.define(
        "PBKDF2-params",
        seq([
            field(
                "salt",
                choice([
                    field("specified", OCTET_STRING),
                    field("otherSource", ref_("AlgorithmIdentifier")),
                ]),
            ),
            field("iterationCount", INTEGER),
            field("keyLength", INTEGER).optional(),
            field("prf", ref_("AlgorithmIdentifier")).default("hmacWithSHA1"),
        ]),
    );
}

/// RFC 5915: an ECPrivateKey whose public key is a point of this kind.
fn ec_private_key(point: &'static str) -> Ty {
    seq([
        field("version", named(INTEGER, &[(1, "ecPrivkeyVer1")])),
        field("privateKey", OCTET_STRING),
        field("parameters", explicit(0, ref_("ECParameters"))).optional(),
        field("publicKey", explicit(1, bits_of(ref_(point)))).optional(),
    ])
}
