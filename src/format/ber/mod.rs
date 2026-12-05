//! ASN.1 BER (and therefore DER) as a generic tag-length-value tree.
//!
//! The decoder keeps every offset and the form of every length, and reports
//! violations of BER well-formedness under the `ber` rule set. DER rules are
//! a later milestone.

mod decode;
mod value;

pub use decode::decode;

use crate::core::{
    BerHeader, Confidence, Document, FormatId, Header, LengthForm, Node, Severity, TagClass,
};
use crate::format::{DecodeOpts, Format};

pub const ID: FormatId = FormatId("ber");

pub struct Ber;

impl Format for Ber {
    fn id(&self) -> FormatId {
        ID
    }

    fn name(&self) -> &'static str {
        "BER"
    }

    fn detect(&self, bytes: &[u8]) -> Confidence {
        if bytes.is_empty() {
            return Confidence::None;
        }
        // Detection only needs to know whether the bytes parse; a modest
        // node budget keeps it cheap on large files.
        let opts = DecodeOpts {
            max_nodes: 50_000,
            ..DecodeOpts::default()
        };
        let doc = decode(bytes, &opts);
        let root_ok = doc
            .roots
            .first()
            .is_some_and(|&r| doc.node(r).max_severity() < Some(Severity::Error));
        if doc.count(Severity::Error) == 0 {
            Confidence::High
        } else if root_ok {
            Confidence::Medium
        } else {
            Confidence::Low
        }
    }

    fn decode(&self, bytes: &[u8], opts: &DecodeOpts) -> Document {
        decode(bytes, opts)
    }

    fn type_name(&self, node: &Node) -> String {
        match &node.header {
            Header::Ber(h) => type_name(h),
            Header::None => "(undecoded)".to_string(),
        }
    }

    fn header_details(&self, node: &Node) -> Vec<(&'static str, String)> {
        let Header::Ber(h) = &node.header else {
            return Vec::new();
        };
        let class = match h.class {
            TagClass::Universal => "universal",
            TagClass::Application => "application",
            TagClass::ContextSpecific => "context-specific",
            TagClass::Private => "private",
        };
        let form = if h.constructed {
            "constructed"
        } else {
            "primitive"
        };
        let length = match h.length_form {
            LengthForm::Short => "short form".to_string(),
            LengthForm::Long(1) => "long form, 1 octet".to_string(),
            LengthForm::Long(n) => format!("long form, {n} octets"),
            LengthForm::Indefinite => "indefinite".to_string(),
        };
        vec![
            ("tag", format!("{class} {}, {form}", h.number)),
            ("length", length),
        ]
    }
}

/// Name of a universal tag number, if it has one.
pub fn universal_name(number: u64) -> Option<&'static str> {
    Some(match number {
        0 => "END-OF-CONTENTS",
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT IDENTIFIER",
        7 => "ObjectDescriptor",
        8 => "EXTERNAL",
        9 => "REAL",
        10 => "ENUMERATED",
        11 => "EMBEDDED PDV",
        12 => "UTF8String",
        13 => "RELATIVE-OID",
        14 => "TIME",
        16 => "SEQUENCE",
        17 => "SET",
        18 => "NumericString",
        19 => "PrintableString",
        20 => "T61String",
        21 => "VideotexString",
        22 => "IA5String",
        23 => "UTCTime",
        24 => "GeneralizedTime",
        25 => "GraphicString",
        26 => "VisibleString",
        27 => "GeneralString",
        28 => "UniversalString",
        29 => "CHARACTER STRING",
        30 => "BMPString",
        31 => "DATE",
        32 => "TIME-OF-DAY",
        33 => "DATE-TIME",
        34 => "DURATION",
        35 => "OID-IRI",
        36 => "RELATIVE-OID-IRI",
        _ => return None,
    })
}

pub fn type_name(h: &BerHeader) -> String {
    match h.class {
        TagClass::Universal => match universal_name(h.number) {
            Some(name) => name.to_string(),
            None => format!("[UNIVERSAL {}]", h.number),
        },
        TagClass::Application => format!("[APPLICATION {}]", h.number),
        TagClass::ContextSpecific => format!("[{}]", h.number),
        TagClass::Private => format!("[PRIVATE {}]", h.number),
    }
}
