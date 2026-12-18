//! Cryptographic Message Syntax (RFC 5652) and its PKCS#7 ancestor.

use crate::interpret::schema::*;

const VERSION: &[(i64, &str)] = &[
    (0, "v0"),
    (1, "v1"),
    (2, "v2"),
    (3, "v3"),
    (4, "v4"),
    (5, "v5"),
];

/// The type of the content by `contentType`.
fn content(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.7.1" => "Data",
        "1.2.840.113549.1.7.2" => "SignedData",
        "1.2.840.113549.1.7.3" => "EnvelopedData",
        "1.2.840.113549.1.7.5" => "DigestedData",
        "1.2.840.113549.1.7.6" => "EncryptedData",
        _ => return None,
    })
}

fn identifier() -> Ty {
    choice([
        field("issuerAndSerialNumber", ref_("IssuerAndSerialNumber")),
        field("subjectKeyIdentifier", implicit(0, OCTET_STRING)),
    ])
}

pub fn define(s: &mut Schema) {
    s.define(
        "ContentInfo",
        seq([
            field("contentType", OID),
            field("content", explicit(0, open("contentType", content))),
        ]),
    );
    s.define("Data", OCTET_STRING);
    s.define("ContentType", OID);
    s.define("MessageDigest", OCTET_STRING);
    s.define(
        "SignedData",
        seq([
            field("version", named(INTEGER, VERSION)),
            field("digestAlgorithms", set_of(ref_("AlgorithmIdentifier"))),
            field("encapContentInfo", ref_("EncapsulatedContentInfo")),
            field(
                "certificates",
                implicit(0, set_of(ref_("CertificateChoices"))),
            )
            .optional(),
            field("crls", implicit(1, set_of(ref_("CertificateList")))).optional(),
            field("signerInfos", set_of(ref_("SignerInfo"))),
        ]),
    );
    s.define(
        "EncapsulatedContentInfo",
        seq([
            field("eContentType", OID),
            field("eContent", explicit(0, OCTET_STRING)).optional(),
        ]),
    );
    s.define(
        "CertificateChoices",
        choice([
            field("certificate", ref_("Certificate")),
            field("extendedCertificate", implicit(0, ANY)),
            field("v1AttrCert", implicit(1, ANY)),
            field("v2AttrCert", implicit(2, ANY)),
            field("other", implicit(3, ANY)),
        ]),
    );
    s.define(
        "SignerInfo",
        seq([
            field("version", named(INTEGER, VERSION)),
            field("sid", identifier()),
            field("digestAlgorithm", ref_("AlgorithmIdentifier")),
            field("signedAttrs", implicit(0, set_of(ref_("Attribute")))).optional(),
            field("signatureAlgorithm", ref_("AlgorithmIdentifier")),
            field(
                "signature",
                octets(open("signatureAlgorithm", super::x509::signature)),
            ),
            field("unsignedAttrs", implicit(1, set_of(ref_("Attribute")))).optional(),
        ]),
    );
    s.define(
        "IssuerAndSerialNumber",
        seq([
            field("issuer", ref_("Name")),
            field("serialNumber", INTEGER),
        ]),
    );
    s.define(
        "EnvelopedData",
        seq([
            field("version", named(INTEGER, VERSION)),
            field("originatorInfo", implicit(0, ANY)).optional(),
            field("recipientInfos", set_of(ref_("RecipientInfo"))),
            field("encryptedContentInfo", ref_("EncryptedContentInfo")),
            field("unprotectedAttrs", implicit(1, set_of(ref_("Attribute")))).optional(),
        ]),
    );
    s.define(
        "RecipientInfo",
        choice([
            field("ktri", ref_("KeyTransRecipientInfo")),
            field("kari", implicit(1, ANY)),
            field("kekri", implicit(2, ANY)),
            field("pwri", implicit(3, ANY)),
            field("ori", implicit(4, ANY)),
        ]),
    );
    s.define(
        "KeyTransRecipientInfo",
        seq([
            field("version", named(INTEGER, VERSION)),
            field("rid", identifier()),
            field("keyEncryptionAlgorithm", ref_("AlgorithmIdentifier")),
            field("encryptedKey", OCTET_STRING),
        ]),
    );
    s.define(
        "EncryptedContentInfo",
        seq([
            field("contentType", OID),
            field("contentEncryptionAlgorithm", ref_("AlgorithmIdentifier")),
            field("encryptedContent", implicit(0, OCTET_STRING)).optional(),
        ]),
    );
    s.define(
        "EncryptedData",
        seq([
            field("version", named(INTEGER, VERSION)),
            field("encryptedContentInfo", ref_("EncryptedContentInfo")),
            field("unprotectedAttrs", implicit(1, set_of(ref_("Attribute")))).optional(),
        ]),
    );
    s.define(
        "DigestedData",
        seq([
            field("version", named(INTEGER, VERSION)),
            field("digestAlgorithm", ref_("AlgorithmIdentifier")),
            field("encapContentInfo", ref_("EncapsulatedContentInfo")),
            field("digest", OCTET_STRING),
        ]),
    );
}
