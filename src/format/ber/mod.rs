//! ASN.1 BER (and therefore DER) as a generic tag-length-value tree.
//!
//! The decoder keeps every offset and the form of every length, and reports
//! violations of BER well-formedness under the `ber` rule set. DER is a rule
//! set of its own on top, in [`der`].

mod decode;
pub mod der;
pub mod edit;
mod encode;
mod value;

pub use decode::decode;
pub use value::decode_primitive;
pub use encode::{encode, identifier_len, write_header, write_identifier, write_length};

use crate::core::{
    BerHeader, Confidence, Diagnostic, Document, FormatId, Header, LengthForm, NodeId, Severity,
    TagClass, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, RuleSet, Template,
};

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

    fn encode(&self, doc: &Document, overrides: &ContentOverrides, fresh: bool, out: &mut Vec<u8>) {
        encode(doc, overrides, fresh, out);
    }

    /// Primitive OCTET STRINGs and BIT STRINGs may hold another encoding.
    /// A BIT STRING qualifies only with no unused bits, and content that
    /// starts with a zero octet is never a nested encoding.
    fn embed_sites(&self, doc: &Document) -> Vec<EmbedSite> {
        doc.live()
            .filter(|(id, node)| {
                let Header::Ber(h) = node.header else {
                    return false;
                };
                let carrier = h.class == TagClass::Universal
                    && !h.constructed
                    && matches!(
                        (h.number, &node.value),
                        (4, Value::Bytes) | (3, Value::BitString { unused_bits: 0 })
                    );
                let payload = doc.content(*id).get(node.payload_skip()..).unwrap_or(&[]);
                carrier && payload.len() >= 2 && payload[0] != 0
            })
            .map(|(node, _)| EmbedSite::guess(node))
            .collect()
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        match &doc.node(id).header {
            Header::Ber(h) => type_name(h),
            _ => "(undecoded)".to_string(),
        }
    }

    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        let Header::Ber(h) = &doc.node(id).header else {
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

    fn write_header(
        &self,
        doc: &Document,
        id: NodeId,
        content_len: usize,
        out: &mut Vec<u8>,
    ) -> Header {
        edit::rewrite_header(doc, id, content_len, out)
    }

    fn retag(&self, doc: &Document, id: NodeId, header: &Header) -> Option<Vec<u8>> {
        edit::retag(doc, id, header)
    }

    fn templates(&self, _doc: &Document, _parent: Option<NodeId>) -> Vec<Template> {
        edit::templates()
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        edit::editors(doc, id)
    }

    fn has_tag_editor(&self, doc: &Document, id: NodeId) -> bool {
        edit::has_tag_editor(doc, id)
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        edit::edit_text(doc, id, kind)
    }

    fn parse_edit(
        &self,
        doc: &Document,
        id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        edit::parse_edit(doc, id, kind, text)
    }

    fn carrier(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(edit::octet_string(bytes))
    }

    /// A length that became definite has no end-of-contents octets.
    fn trailer(&self, doc: &Document, id: NodeId) -> Option<Vec<u8>> {
        let node = doc.node(id);
        match node.header {
            Header::Ber(h)
                if h.length_form != LengthForm::Indefinite && node.span.trailer_len > 0 =>
            {
                Some(Vec::new())
            }
            _ => None,
        }
    }

    fn rule_set(&self) -> Option<RuleSet> {
        Some(der::RULES)
    }

    fn validate(&self, doc: &Document) -> Vec<Diagnostic> {
        der::check(doc)
    }

    fn canonical(&self, doc: &Document, id: NodeId) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        der::canonical(doc, id, &mut out);
        Some(out)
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
