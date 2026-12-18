//! X.509 certificates, CRLs and their extensions (RFC 5280).

use crate::interpret::schema::*;

pub const KEY_USAGE: &[&str] = &[
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
];

const REASON_FLAGS: &[&str] = &[
    "unused",
    "keyCompromise",
    "cACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "certificateHold",
    "privilegeWithdrawn",
    "aACompromise",
];

const CRL_REASON: &[(i64, &str)] = &[
    (0, "unspecified"),
    (1, "keyCompromise"),
    (2, "cACompromise"),
    (3, "affiliationChanged"),
    (4, "superseded"),
    (5, "cessationOfOperation"),
    (6, "certificateHold"),
    (8, "removeFromCRL"),
    (9, "privilegeWithdrawn"),
    (10, "aACompromise"),
];

const VERSION: &[(i64, &str)] = &[(0, "v1"), (1, "v2"), (2, "v3")];

/// The type of `extnValue` by `extnID`.
pub fn extension(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.29.14" => "SubjectKeyIdentifier",
        "2.5.29.15" => "KeyUsage",
        "2.5.29.17" | "2.5.29.18" | "2.5.29.29" => "GeneralNames",
        "2.5.29.19" => "BasicConstraints",
        "2.5.29.20" | "2.5.29.27" => "CRLNumber",
        "2.5.29.21" => "CRLReason",
        "2.5.29.24" => "InvalidityDate",
        "2.5.29.28" => "IssuingDistributionPoint",
        "2.5.29.30" => "NameConstraints",
        "2.5.29.31" | "2.5.29.46" => "CRLDistributionPoints",
        "2.5.29.32" => "CertificatePolicies",
        "2.5.29.35" => "AuthorityKeyIdentifier",
        "2.5.29.37" => "ExtKeyUsageSyntax",
        "2.5.29.54" => "SkipCerts",
        "1.3.6.1.5.5.7.1.1" | "1.3.6.1.5.5.7.1.11" => "AuthorityInfoAccessSyntax",
        _ => return None,
    })
}

/// The type of the parameters of an algorithm.
pub fn parameters(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.10045.2.1" => "ECParameters",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS-params",
        "1.2.840.113549.1.1.8" => "AlgorithmIdentifier",
        "1.2.840.113549.1.5.13" => "PBES2-params",
        "1.2.840.113549.1.5.12" => "PBKDF2-params",
        "1.2.840.10040.4.1" => "Dss-Parms",
        _ => return None,
    })
}

/// What a `subjectPublicKey` holds, by the algorithm of the key.
pub fn public_key(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => Some("RSAPublicKey"),
        "1.2.840.10045.2.1" => Some(crate::format::key::EC_POINT),
        _ => crate::format::key::public_kind(oid),
    }
}

/// What a signature value holds, by the signature algorithm.
pub fn signature(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4" => Some("ECDSA-Sig-Value"),
        "1.2.840.10040.4.3" | "2.16.840.1.101.3.4.3.1" | "2.16.840.1.101.3.4.3.2" => {
            Some("Dss-Sig-Value")
        }
        _ => crate::format::key::signature_kind(oid),
    }
}

fn general_name() -> Ty {
    choice([
        field(
            "otherName",
            implicit(
                0,
                seq([field("type-id", OID), field("value", explicit(0, ANY))]),
            ),
        ),
        field("rfc822Name", implicit(1, IA5_STRING)),
        field("dNSName", implicit(2, IA5_STRING)),
        field("x400Address", implicit(3, ANY)),
        field("directoryName", explicit(4, ref_("Name"))),
        field("ediPartyName", implicit(5, ANY)),
        field("uniformResourceIdentifier", implicit(6, IA5_STRING)),
        field("iPAddress", implicit(7, OCTET_STRING)),
        field("registeredID", implicit(8, OID)),
    ])
}

fn distribution_point_name() -> Ty {
    choice([
        field("fullName", implicit(0, ref_("GeneralNames"))),
        field(
            "nameRelativeToCRLIssuer",
            implicit(1, ref_("RelativeDistinguishedName")),
        ),
    ])
}

pub fn define(s: &mut Schema) {
    s.define(
        "Certificate",
        seq([
            field("tbsCertificate", ref_("TBSCertificate")),
            field("signatureAlgorithm", ref_("AlgorithmIdentifier")),
            field(
                "signatureValue",
                bits_of(open("signatureAlgorithm", signature)),
            ),
        ]),
    );
    s.define(
        "TBSCertificate",
        seq([
            field("version", explicit(0, named(INTEGER, VERSION))).default("v1"),
            field("serialNumber", INTEGER),
            field("signature", ref_("AlgorithmIdentifier")),
            field("issuer", ref_("Name")),
            field("validity", ref_("Validity")),
            field("subject", ref_("Name")),
            field("subjectPublicKeyInfo", ref_("SubjectPublicKeyInfo")),
            field("issuerUniqueID", implicit(1, BIT_STRING)).optional(),
            field("subjectUniqueID", implicit(2, BIT_STRING)).optional(),
            field("extensions", explicit(3, ref_("Extensions"))).optional(),
        ]),
    );
    s.define(
        "AlgorithmIdentifier",
        seq([
            field("algorithm", OID),
            field("parameters", open("algorithm", parameters)).optional(),
        ]),
    );
    s.define("Name", seq_of(ref_("RelativeDistinguishedName")));
    s.define(
        "RelativeDistinguishedName",
        set_of(ref_("AttributeTypeAndValue")),
    );
    s.define(
        "AttributeTypeAndValue",
        seq([field("type", OID), field("value", ANY)]),
    );
    s.define(
        "Validity",
        seq([
            field("notBefore", ref_("Time")),
            field("notAfter", ref_("Time")),
        ]),
    );
    s.define(
        "Time",
        choice([
            field("utcTime", UTC_TIME),
            field("generalTime", GENERALIZED_TIME),
        ]),
    );
    s.define(
        "SubjectPublicKeyInfo",
        seq([
            field("algorithm", ref_("AlgorithmIdentifier")),
            field("subjectPublicKey", bits_of(open("algorithm", public_key))),
        ]),
    );
    s.define("Extensions", seq_of(ref_("Extension")));
    s.define(
        "Extension",
        seq([
            field("extnID", OID),
            field("critical", BOOLEAN).default("FALSE"),
            field("extnValue", octets(open("extnID", extension))),
        ]),
    );
    s.define("GeneralName", general_name());
    s.define("GeneralNames", seq_of(ref_("GeneralName")));

    // Extensions.
    s.define(
        "BasicConstraints",
        seq([
            field("cA", BOOLEAN).default("FALSE"),
            field("pathLenConstraint", INTEGER).optional(),
        ]),
    );
    s.define("KeyUsage", bits(KEY_USAGE));
    s.define("ExtKeyUsageSyntax", seq_of(OID));
    s.define("SubjectKeyIdentifier", OCTET_STRING);
    s.define(
        "AuthorityKeyIdentifier",
        seq([
            field("keyIdentifier", implicit(0, OCTET_STRING)).optional(),
            field("authorityCertIssuer", implicit(1, ref_("GeneralNames"))).optional(),
            field("authorityCertSerialNumber", implicit(2, INTEGER)).optional(),
        ]),
    );
    s.define("CRLDistributionPoints", seq_of(ref_("DistributionPoint")));
    s.define(
        "DistributionPoint",
        seq([
            field("distributionPoint", explicit(0, distribution_point_name())).optional(),
            field("reasons", implicit(1, bits(REASON_FLAGS))).optional(),
            field("cRLIssuer", implicit(2, ref_("GeneralNames"))).optional(),
        ]),
    );
    s.define(
        "IssuingDistributionPoint",
        seq([
            field("distributionPoint", explicit(0, distribution_point_name())).optional(),
            field("onlyContainsUserCerts", implicit(1, BOOLEAN)).default("FALSE"),
            field("onlyContainsCACerts", implicit(2, BOOLEAN)).default("FALSE"),
            field("onlySomeReasons", implicit(3, bits(REASON_FLAGS))).optional(),
            field("indirectCRL", implicit(4, BOOLEAN)).default("FALSE"),
            field("onlyContainsAttributeCerts", implicit(5, BOOLEAN)).default("FALSE"),
        ]),
    );
    s.define(
        "AuthorityInfoAccessSyntax",
        seq_of(ref_("AccessDescription")),
    );
    s.define(
        "AccessDescription",
        seq([
            field("accessMethod", OID),
            field("accessLocation", ref_("GeneralName")),
        ]),
    );
    s.define("CertificatePolicies", seq_of(ref_("PolicyInformation")));
    s.define(
        "PolicyInformation",
        seq([
            field("policyIdentifier", OID),
            field("policyQualifiers", seq_of(ref_("PolicyQualifierInfo"))).optional(),
        ]),
    );
    s.define(
        "PolicyQualifierInfo",
        seq([field("policyQualifierId", OID), field("qualifier", ANY)]),
    );
    s.define(
        "NameConstraints",
        seq([
            field(
                "permittedSubtrees",
                implicit(0, seq_of(ref_("GeneralSubtree"))),
            )
            .optional(),
            field(
                "excludedSubtrees",
                implicit(1, seq_of(ref_("GeneralSubtree"))),
            )
            .optional(),
        ]),
    );
    s.define(
        "GeneralSubtree",
        seq([
            field("base", ref_("GeneralName")),
            field("minimum", implicit(0, INTEGER)).default("0"),
            field("maximum", implicit(1, INTEGER)).optional(),
        ]),
    );
    s.define("SkipCerts", INTEGER);
    s.define("CRLNumber", INTEGER);
    s.define("CRLReason", named(ENUMERATED, CRL_REASON));
    s.define("InvalidityDate", GENERALIZED_TIME);

    // Certificate revocation lists.
    s.define(
        "CertificateList",
        seq([
            field("tbsCertList", ref_("TBSCertList")),
            field("signatureAlgorithm", ref_("AlgorithmIdentifier")),
            field(
                "signatureValue",
                bits_of(open("signatureAlgorithm", signature)),
            ),
        ]),
    );
    s.define(
        "TBSCertList",
        seq([
            field("version", named(INTEGER, VERSION)).optional(),
            field("signature", ref_("AlgorithmIdentifier")),
            field("issuer", ref_("Name")),
            field("thisUpdate", ref_("Time")),
            field("nextUpdate", ref_("Time")).optional(),
            field("revokedCertificates", seq_of(ref_("RevokedCertificate"))).optional(),
            field("crlExtensions", explicit(0, ref_("Extensions"))).optional(),
        ]),
    );
    s.define(
        "RevokedCertificate",
        seq([
            field("userCertificate", INTEGER),
            field("revocationDate", ref_("Time")),
            field("crlEntryExtensions", ref_("Extensions")).optional(),
        ]),
    );
}
