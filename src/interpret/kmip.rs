//! KMIP messages on TTLV trees: what belongs in a request and in a
//! response, what a batch item asks for and how it ended, attributes
//! whose value is read by their name, and the certificates and keys that
//! are carried as DER.
//!
//! The names of tags and of enumeration values belong to the format (see
//! `format::ttlv::tables`); they show without any interpretation.

use super::{Interpreter, Kind, Missing, Notes};
use crate::core::{Confidence, Document, FormatId, Hint, NodeId, Severity, Value};
use crate::format::ttlv::{
    self, Names, byte_string, date_time, enumeration, integer, kind, named, structure, text_string,
    ttlv_header,
};
use crate::format::{RuleSet, Template};

pub struct Kmip;

const RULES: RuleSet = RuleSet {
    id: "kmip",
    name: "KMIP",
};
const RULE_SETS: [RuleSet; 1] = [RULES];

pub const REQUEST: &str = "RequestMessage";
pub const RESPONSE: &str = "ResponseMessage";
/// Anything else the specification has a tag for: a key, an attribute.
pub const OBJECT: &str = "KmipObject";

/// The tags the interpretation looks for.
pub mod tag {
    pub const ASYNCHRONOUS_CORRELATION_VALUE: u32 = 0x42_0006;
    pub const ATTRIBUTE: u32 = 0x42_0008;
    pub const ATTRIBUTE_NAME: u32 = 0x42_000A;
    pub const ATTRIBUTE_VALUE: u32 = 0x42_000B;
    pub const AUTHENTICATION: u32 = 0x42_000C;
    pub const BATCH_COUNT: u32 = 0x42_000D;
    pub const BATCH_ITEM: u32 = 0x42_000F;
    pub const CERTIFICATE_TYPE: u32 = 0x42_001D;
    pub const CERTIFICATE_VALUE: u32 = 0x42_001E;
    pub const CREDENTIAL: u32 = 0x42_0023;
    pub const CREDENTIAL_TYPE: u32 = 0x42_0024;
    pub const CREDENTIAL_VALUE: u32 = 0x42_0025;
    pub const CRYPTOGRAPHIC_ALGORITHM: u32 = 0x42_0028;
    pub const CRYPTOGRAPHIC_LENGTH: u32 = 0x42_002A;
    pub const CRYPTOGRAPHIC_USAGE_MASK: u32 = 0x42_002C;
    pub const KEY_BLOCK: u32 = 0x42_0040;
    pub const KEY_FORMAT_TYPE: u32 = 0x42_0042;
    pub const KEY_MATERIAL: u32 = 0x42_0043;
    pub const KEY_VALUE: u32 = 0x42_0045;
    pub const KEY_WRAPPING_DATA: u32 = 0x42_0046;
    pub const NAME: u32 = 0x42_0053;
    pub const NAME_TYPE: u32 = 0x42_0054;
    pub const NAME_VALUE: u32 = 0x42_0055;
    pub const OBJECT_TYPE: u32 = 0x42_0057;
    pub const OPERATION: u32 = 0x42_005C;
    pub const PRIVATE_KEY: u32 = 0x42_0064;
    pub const PROTOCOL_VERSION: u32 = 0x42_0069;
    pub const PROTOCOL_VERSION_MAJOR: u32 = 0x42_006A;
    pub const PROTOCOL_VERSION_MINOR: u32 = 0x42_006B;
    pub const PUBLIC_KEY: u32 = 0x42_006D;
    pub const QUERY_FUNCTION: u32 = 0x42_0074;
    pub const REQUEST_HEADER: u32 = 0x42_0077;
    pub const REQUEST_MESSAGE: u32 = 0x42_0078;
    pub const REQUEST_PAYLOAD: u32 = 0x42_0079;
    pub const RESPONSE_HEADER: u32 = 0x42_007A;
    pub const RESPONSE_MESSAGE: u32 = 0x42_007B;
    pub const RESPONSE_PAYLOAD: u32 = 0x42_007C;
    pub const RESULT_MESSAGE: u32 = 0x42_007D;
    pub const RESULT_REASON: u32 = 0x42_007E;
    pub const RESULT_STATUS: u32 = 0x42_007F;
    pub const TEMPLATE_ATTRIBUTE: u32 = 0x42_0091;
    pub const TIME_STAMP: u32 = 0x42_0092;
    pub const UNIQUE_BATCH_ITEM_ID: u32 = 0x42_0093;
    pub const UNIQUE_IDENTIFIER: u32 = 0x42_0094;
    pub const USERNAME: u32 = 0x42_0099;
    pub const PASSWORD: u32 = 0x42_00A1;
}

/// Result Status values.
const FAILED: i64 = 1;
const PENDING: i64 = 2;

/// Values of an enumeration from here on are extensions.
const EXTENSIONS: i64 = 0x8000_0000;

struct Reader<'a> {
    doc: &'a Document,
    notes: &'a mut Notes,
}

impl Reader<'_> {
    fn child(&self, parent: NodeId, tag: u32) -> Option<NodeId> {
        let doc = self.doc;
        let children = &doc.node(parent).children;
        children
            .iter()
            .copied()
            .find(|&c| ttlv::has_tag(doc, c, tag))
    }

    fn is_structure(&self, id: NodeId) -> bool {
        ttlv_header(self.doc, id).is_some_and(|h| h.kind == kind::STRUCTURE)
    }

    /// The name of the value of an enumeration.
    fn value_name(&self, id: NodeId) -> Option<&'static str> {
        let h = ttlv_header(self.doc, id)?;
        match ttlv::names(h.tag) {
            Names::Values(table) if h.kind == kind::ENUMERATION => {
                named(table, ttlv::number(self.doc, id)?)
            }
            _ => None,
        }
    }

    fn warn(&mut self, id: NodeId, rule_id: &'static str, message: impl Into<String>) {
        self.notes.warn(self.doc, id, rule_id, message);
    }

    /// Adds to the name the format gives a node.
    fn label(&mut self, id: NodeId, description: Option<&str>, meaning: Option<String>) {
        let Some(mut label) = ttlv::label(self.doc, id) else {
            return;
        };
        label.description = description.map(str::to_string);
        if meaning.is_some() {
            label.meaning = meaning;
        }
        self.notes.labels.push((id, label));
    }

    /// Reports a required item that is not there, and offers it.
    fn require(&mut self, parent: NodeId, wanted: u32, index: usize, bytes: Vec<u8>) -> bool {
        if self.child(parent, wanted).is_some() {
            return true;
        }
        let name = ttlv::known_tag(wanted).unwrap_or("item");
        let holder = ttlv::label(self.doc, parent).map_or(String::new(), |l| l.name);
        self.warn(parent, "kmip.required", format!("{holder} needs {name}"));
        self.notes.missing.push(Missing {
            parent,
            index: index.min(self.doc.node(parent).children.len()),
            name,
            bytes,
        });
        false
    }

    /// What holds for every item, whatever it is part of.
    fn items(&mut self, root: NodeId) {
        let doc = self.doc;
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            stack.extend(doc.node(id).children.iter().rev());
            let Some(h) = ttlv_header(doc, id) else {
                continue;
            };
            let name = ttlv::tag_name(h.tag);
            match ttlv::names(h.tag) {
                Names::Values(table) if h.kind == kind::ENUMERATION => {
                    self.notes.values.push((id, table));
                    if let Some(n) = ttlv::number(doc, id)
                        && n < EXTENSIONS
                        && named(table, n).is_none()
                    {
                        self.notes.problem(
                            doc,
                            id,
                            Severity::Info,
                            "kmip.value",
                            format!("{n} is not a value of {name} this program knows"),
                        );
                    }
                }
                // A Unique Identifier is text, or since KMIP 2.0 one of a
                // few named values.
                Names::Values(_) if h.tag != tag::UNIQUE_IDENTIFIER => {
                    self.warn(id, "kmip.type", format!("{name} is an Enumeration"));
                }
                Names::Mask(_) if h.kind != kind::INTEGER => {
                    self.warn(id, "kmip.type", format!("{name} is an Integer"));
                }
                _ => {}
            }
            match h.tag {
                tag::ATTRIBUTE => self.attribute(id),
                tag::KEY_BLOCK => self.key_block(id),
                tag::CERTIFICATE_VALUE => self.certificate(id),
                tag::PROTOCOL_VERSION => {
                    let part = |tag| self.child(id, tag).and_then(|c| ttlv::number(doc, c));
                    let version = part(tag::PROTOCOL_VERSION_MAJOR)
                        .zip(part(tag::PROTOCOL_VERSION_MINOR))
                        .map(|(major, minor)| format!("{major}.{minor}"));
                    if version.is_none() {
                        self.warn(
                            id,
                            "kmip.required",
                            "Protocol Version needs a major and a minor number",
                        );
                    }
                    self.label(id, None, version);
                }
                _ => {}
            }
        }
    }

    /// An attribute as KMIP 1 writes it: a name, and a value that is read
    /// by that name.
    fn attribute(&mut self, id: NodeId) {
        let doc = self.doc;
        if !self.is_structure(id) {
            return;
        }
        let name = self.child(id, tag::ATTRIBUTE_NAME);
        let Some(Value::Text(name)) = name.map(|n| &doc.node(n).value) else {
            self.warn(id, "kmip.attribute", "an Attribute has an Attribute Name");
            return;
        };
        let known = ttlv::tag_named(name).filter(|t| ttlv::known_tag(*t) == Some(name.as_str()));
        let custom = name.starts_with("x-") || name.starts_with("y-");
        if known.is_none() && !custom {
            self.notes.problem(
                doc,
                id,
                Severity::Info,
                "kmip.attribute",
                format!(
                    "\"{name}\" is not an attribute this program knows; custom attributes start with x- or y-"
                ),
            );
        }
        let Some(value) = self.child(id, tag::ATTRIBUTE_VALUE) else {
            // Without a value an attribute is named only: Get Attributes.
            self.label(id, None, Some(name.clone()));
            return;
        };
        let number = ttlv::number(doc, value);
        let item = ttlv_header(doc, value).map(|h| h.kind);
        let named_value = match (known.map(ttlv::names), item, number) {
            (Some(Names::Values(table)), Some(kind::ENUMERATION), Some(n)) => {
                self.notes.values.push((value, table));
                named(table, n).map(str::to_string)
            }
            (Some(Names::Mask(table)), Some(kind::INTEGER), Some(n)) => {
                Some(ttlv::mask_text(table, n))
            }
            _ => None,
        };
        let shown = match &named_value {
            Some(text) => text.clone(),
            None if doc.node(value).value == Value::Container => "…".to_string(),
            None => doc.value_summary(value),
        };
        self.label(value, None, named_value);
        self.label(id, None, Some(format!("{name} = {shown}")));
    }

    /// A key: how its material is encoded, and whether it is as long as
    /// it says.
    fn key_block(&mut self, id: NodeId) {
        let doc = self.doc;
        if !self.is_structure(id) {
            return;
        }
        let format = self.child(id, tag::KEY_FORMAT_TYPE);
        if format.is_none() {
            self.warn(id, "kmip.key", "a Key Block has a Key Format Type");
        }
        let wrapped = self.child(id, tag::KEY_WRAPPING_DATA).is_some();
        let algorithm = self.child(id, tag::CRYPTOGRAPHIC_ALGORITHM);
        let length = self
            .child(id, tag::CRYPTOGRAPHIC_LENGTH)
            .and_then(|l| Some((l, ttlv::number(doc, l)?)));
        let mut parts: Vec<String> = Vec::new();
        parts.extend(format.and_then(|f| self.value_name(f)).map(str::to_string));
        let algorithm = algorithm.and_then(|a| self.value_name(a));
        match (algorithm, length) {
            (Some(algorithm), Some((_, bits))) => parts.push(format!("{algorithm} {bits}")),
            (Some(algorithm), None) => parts.push(algorithm.to_string()),
            (None, Some((_, bits))) => parts.push(format!("{bits} bits")),
            (None, None) => {}
        }
        if wrapped {
            parts.push("wrapped".to_string());
        }
        self.label(id, None, Some(parts.join(", ")).filter(|p| !p.is_empty()));

        let material = self
            .child(id, tag::KEY_VALUE)
            .filter(|&v| self.is_structure(v))
            .and_then(|v| self.child(v, tag::KEY_MATERIAL))
            .filter(|&m| doc.node(m).value == Value::Bytes);
        let (Some(material), false) = (material, wrapped) else {
            return;
        };
        let private = doc
            .node(id)
            .parent
            .is_some_and(|p| ttlv::has_tag(doc, p, tag::PRIVATE_KEY));
        // Key Format Type: Raw 1, PKCS#1 3, PKCS#8 4, X.509 5,
        // ECPrivateKey 6.
        let der = match format.and_then(|f| ttlv::number(doc, f)) {
            Some(1) => {
                let bits = 8 * doc.node(material).span.content_len as i64;
                if let Some((node, said)) = length
                    && said != bits
                {
                    self.warn(
                        node,
                        "kmip.key",
                        format!(
                            "Cryptographic Length is {said}, but the key material has {bits} bits"
                        ),
                    );
                }
                None
            }
            Some(3) if private => Some("RSAPrivateKey"),
            Some(3) => Some("RSAPublicKey"),
            Some(4) => Some("PrivateKeyInfo"),
            Some(5) => Some("SubjectPublicKeyInfo"),
            Some(6) => Some("ECPrivateKey"),
            _ => None,
        };
        if let Some(der) = der {
            self.der(material, der);
        }
    }

    /// The value of a node is DER of this kind. Without the BER format in
    /// the build it stays a byte string.
    fn der(&mut self, node: NodeId, der: &'static str) {
        if cfg!(feature = "ber") {
            self.notes.hints.push(Hint {
                node,
                format: FormatId("ber"),
                kind: Some(der),
            });
        }
    }

    /// A certificate value is DER unless its type says PGP.
    fn certificate(&mut self, id: NodeId) {
        let doc = self.doc;
        let x509 = doc
            .node(id)
            .parent
            .and_then(|p| self.child(p, tag::CERTIFICATE_TYPE))
            .and_then(|t| ttlv::number(doc, t))
            .is_none_or(|t| t == 1);
        if x509 && doc.node(id).value == Value::Bytes {
            self.der(id, "Certificate");
        }
    }

    fn message(&mut self, root: NodeId, request: bool) {
        let doc = self.doc;
        let what = if request { "request" } else { "response" };
        if !self.is_structure(root) {
            self.warn(
                root,
                "kmip.message",
                format!("a {what} message is a Structure"),
            );
            return;
        }
        let header_tag = if request {
            tag::REQUEST_HEADER
        } else {
            tag::RESPONSE_HEADER
        };
        let version = structure(
            tag::PROTOCOL_VERSION,
            &[
                integer(tag::PROTOCOL_VERSION_MAJOR, 1),
                integer(tag::PROTOCOL_VERSION_MINOR, 4),
            ],
        );
        let count = integer(tag::BATCH_COUNT, 1);
        let stamp = date_time(tag::TIME_STAMP, 0);
        let mut fields = vec![version.clone()];
        if !request {
            fields.push(stamp.clone());
        }
        fields.push(count.clone());
        self.require(root, header_tag, 0, structure(header_tag, &fields));

        let children = doc.node(root).children.clone();
        let items: Vec<NodeId> = children
            .iter()
            .copied()
            .filter(|&c| ttlv::has_tag(doc, c, tag::BATCH_ITEM))
            .collect();
        let header = self.child(root, header_tag);
        for (index, &child) in children.iter().enumerate() {
            if Some(child) == header {
                if index > 0 {
                    self.warn(child, "kmip.message", "the header comes first in a message");
                }
            } else if !items.contains(&child) {
                let name = ttlv::label(doc, child).map_or("this".to_string(), |l| l.name);
                self.warn(
                    child,
                    "kmip.message",
                    format!(
                        "{name} does not belong in a {what} message: a header, then batch items"
                    ),
                );
            }
        }
        let mut version_text = None;
        if let Some(header) = header.filter(|&h| self.is_structure(h)) {
            self.require(header, tag::PROTOCOL_VERSION, 0, version);
            if !request {
                self.require(header, tag::TIME_STAMP, usize::MAX, stamp);
            }
            self.require(header, tag::BATCH_COUNT, usize::MAX, count);
            if let Some(count) = self.child(header, tag::BATCH_COUNT)
                && let Some(said) = ttlv::number(doc, count)
                && said != items.len() as i64
            {
                self.warn(
                    count,
                    "kmip.batch-count",
                    format!(
                        "Batch Count is {said}, but the message has {} batch item{}",
                        items.len(),
                        if items.len() == 1 { "" } else { "s" }
                    ),
                );
            }
            version_text = self.child(header, tag::PROTOCOL_VERSION).and_then(|v| {
                let part = |tag| self.child(v, tag).and_then(|c| ttlv::number(doc, c));
                let major = part(tag::PROTOCOL_VERSION_MAJOR)?;
                Some(format!(
                    "KMIP {major}.{}",
                    part(tag::PROTOCOL_VERSION_MINOR)?
                ))
            });
        }
        let mut operations = Vec::new();
        for &item in &items {
            operations.extend(self.batch_item(item, request, items.len()));
        }
        let mut summary: Vec<String> = version_text.into_iter().collect();
        if !operations.is_empty() {
            let more = operations.len().saturating_sub(4);
            let mut listed = operations[..operations.len() - more].join(", ");
            if more > 0 {
                listed.push_str(&format!(" and {more} more"));
            }
            summary.push(listed);
        }
        let description = if request {
            "KMIP request message"
        } else {
            "KMIP response message"
        };
        self.label(
            root,
            Some(description),
            Some(summary.join(": ")).filter(|s| !s.is_empty()),
        );
    }

    /// One operation of a batch. Returns what the item is shown as.
    fn batch_item(&mut self, item: NodeId, request: bool, total: usize) -> Option<String> {
        let doc = self.doc;
        if !self.is_structure(item) {
            self.warn(item, "kmip.message", "a Batch Item is a Structure");
            return None;
        }
        let operation = self.child(item, tag::OPERATION);
        let operation_name = operation.and_then(|o| self.value_name(o));
        let (description, meaning) = if request {
            self.require(item, tag::OPERATION, 0, enumeration(tag::OPERATION, 0x18));
            if total > 1 && self.child(item, tag::UNIQUE_BATCH_ITEM_ID).is_none() {
                self.warn(
                    item,
                    "kmip.required",
                    "each item of a batch of several needs a Unique Batch Item ID",
                );
            }
            self.require(
                item,
                tag::REQUEST_PAYLOAD,
                usize::MAX,
                structure(tag::REQUEST_PAYLOAD, &[]),
            );
            if let Some(payload) = self.child(item, tag::RESPONSE_PAYLOAD) {
                self.warn(
                    payload,
                    "kmip.message",
                    "a request carries a Request Payload",
                );
            }
            ("Request batch item", operation_name.map(str::to_string))
        } else {
            self.require(
                item,
                tag::RESULT_STATUS,
                usize::from(operation.is_some()),
                enumeration(tag::RESULT_STATUS, 0),
            );
            let status = self.child(item, tag::RESULT_STATUS);
            let code = status.and_then(|s| ttlv::number(doc, s));
            let reason = self.child(item, tag::RESULT_REASON);
            if code == Some(FAILED) && reason.is_none() {
                self.warn(
                    item,
                    "kmip.required",
                    "an operation that failed needs a Result Reason",
                );
            }
            if code == Some(PENDING)
                && self
                    .child(item, tag::ASYNCHRONOUS_CORRELATION_VALUE)
                    .is_none()
            {
                self.warn(
                    item,
                    "kmip.required",
                    "a pending operation needs an Asynchronous Correlation Value",
                );
            }
            if let Some(payload) = self.child(item, tag::REQUEST_PAYLOAD) {
                self.warn(
                    payload,
                    "kmip.message",
                    "a response carries a Response Payload",
                );
            }
            let mut outcome: Vec<&str> = Vec::new();
            outcome.extend(status.and_then(|s| self.value_name(s)));
            outcome.extend(reason.and_then(|r| self.value_name(r)));
            let outcome = outcome.join(", ");
            let meaning = match (operation_name, outcome.is_empty()) {
                (Some(operation), false) => Some(format!("{operation}: {outcome}")),
                (Some(operation), true) => Some(operation.to_string()),
                (None, false) => Some(outcome),
                (None, true) => None,
            };
            ("Response batch item", meaning)
        };
        self.label(item, Some(description), meaning.clone());
        meaning
    }
}

impl Interpreter for Kmip {
    fn applies_to(&self) -> FormatId {
        ttlv::ID
    }

    fn kinds(&self) -> Vec<Kind> {
        vec![
            Kind {
                id: REQUEST,
                name: "KMIP request",
            },
            Kind {
                id: RESPONSE,
                name: "KMIP response",
            },
            Kind {
                id: OBJECT,
                name: "KMIP object",
            },
        ]
    }

    fn detect(&self, doc: &Document, root: NodeId) -> Option<(&'static str, Confidence)> {
        let h = ttlv_header(doc, root)?;
        match h.tag {
            tag::REQUEST_MESSAGE => Some((REQUEST, Confidence::High)),
            tag::RESPONSE_MESSAGE => Some((RESPONSE, Confidence::High)),
            known if ttlv::known_tag(known).is_some() => Some((OBJECT, Confidence::Medium)),
            _ => None,
        }
    }

    fn rule_set(&self, _kind: &str) -> RuleSet {
        RULES
    }

    fn rule_sets(&self) -> &'static [RuleSet] {
        &RULE_SETS
    }

    fn annotate(&self, doc: &Document, root: NodeId, kind: &'static str, notes: &mut Notes) {
        let mut reader = Reader { doc, notes };
        reader.items(root);
        match kind {
            REQUEST => reader.message(root, true),
            RESPONSE => reader.message(root, false),
            _ => {}
        }
    }

    fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        let version = || {
            structure(
                tag::PROTOCOL_VERSION,
                &[
                    integer(tag::PROTOCOL_VERSION_MAJOR, 1),
                    integer(tag::PROTOCOL_VERSION_MINOR, 4),
                ],
            )
        };
        let attribute = |name: &str, value: Vec<u8>| {
            structure(
                tag::ATTRIBUTE,
                &[text_string(tag::ATTRIBUTE_NAME, name), value],
            )
        };
        let request_item = |operation: u32, payload: &[Vec<u8>]| {
            structure(
                tag::BATCH_ITEM,
                &[
                    enumeration(tag::OPERATION, operation),
                    structure(tag::REQUEST_PAYLOAD, payload),
                ],
            )
        };
        let response_item = |operation: u32, payload: &[Vec<u8>]| {
            structure(
                tag::BATCH_ITEM,
                &[
                    enumeration(tag::OPERATION, operation),
                    enumeration(tag::RESULT_STATUS, 0),
                    structure(tag::RESPONSE_PAYLOAD, payload),
                ],
            )
        };
        let request = |item: Vec<u8>| {
            structure(
                tag::REQUEST_MESSAGE,
                &[
                    structure(
                        tag::REQUEST_HEADER,
                        &[version(), integer(tag::BATCH_COUNT, 1)],
                    ),
                    item,
                ],
            )
        };
        let query = [
            enumeration(tag::QUERY_FUNCTION, 1),
            enumeration(tag::QUERY_FUNCTION, 2),
        ];
        let identifier = || text_string(tag::UNIQUE_IDENTIFIER, "");
        let aes = [
            attribute(
                "Cryptographic Algorithm",
                enumeration(tag::ATTRIBUTE_VALUE, 3),
            ),
            attribute("Cryptographic Length", integer(tag::ATTRIBUTE_VALUE, 256)),
            attribute(
                "Cryptographic Usage Mask",
                integer(tag::ATTRIBUTE_VALUE, 0xC),
            ),
        ];
        let create = [
            enumeration(tag::OBJECT_TYPE, 2),
            structure(tag::TEMPLATE_ATTRIBUTE, &aes),
        ];
        let header = parent.and_then(|p| ttlv_header(doc, p));
        let items: Vec<(&'static str, Vec<u8>)> = match header {
            Some(h) if h.kind != kind::STRUCTURE => Vec::new(),
            None => vec![
                (
                    "Request Message: Query operations and objects, KMIP 1.4",
                    request(request_item(0x18, &query)),
                ),
                (
                    "Request Message: Create a 256-bit AES key",
                    request(request_item(1, &create)),
                ),
                (
                    "Request Message: Get by unique identifier",
                    request(request_item(0xA, &[identifier()])),
                ),
                (
                    "Response Message: one successful operation",
                    structure(
                        tag::RESPONSE_MESSAGE,
                        &[
                            structure(
                                tag::RESPONSE_HEADER,
                                &[
                                    version(),
                                    date_time(tag::TIME_STAMP, 0),
                                    integer(tag::BATCH_COUNT, 1),
                                ],
                            ),
                            response_item(1, &[enumeration(tag::OBJECT_TYPE, 2), identifier()]),
                        ],
                    ),
                ),
            ],
            Some(h) => {
                let mut items = match h.tag {
                    tag::REQUEST_MESSAGE => vec![
                        ("Batch Item: Query", request_item(0x18, &query)),
                        ("Batch Item: Get", request_item(0xA, &[identifier()])),
                        ("Batch Item: Destroy", request_item(0x14, &[identifier()])),
                    ],
                    tag::RESPONSE_MESSAGE => vec![
                        ("Batch Item: success", response_item(0xA, &[identifier()])),
                        (
                            "Batch Item: failure, Item Not Found",
                            structure(
                                tag::BATCH_ITEM,
                                &[
                                    enumeration(tag::OPERATION, 0xA),
                                    enumeration(tag::RESULT_STATUS, 1),
                                    enumeration(tag::RESULT_REASON, 1),
                                    text_string(tag::RESULT_MESSAGE, ""),
                                ],
                            ),
                        ),
                    ],
                    tag::REQUEST_HEADER => vec![(
                        "Authentication: username and password",
                        structure(
                            tag::AUTHENTICATION,
                            &[structure(
                                tag::CREDENTIAL,
                                &[
                                    enumeration(tag::CREDENTIAL_TYPE, 1),
                                    structure(
                                        tag::CREDENTIAL_VALUE,
                                        &[
                                            text_string(tag::USERNAME, ""),
                                            text_string(tag::PASSWORD, ""),
                                        ],
                                    ),
                                ],
                            )],
                        ),
                    )],
                    _ => Vec::new(),
                };
                items.extend([
                    ("Unique Identifier", identifier()),
                    (
                        "Unique Batch Item ID",
                        byte_string(tag::UNIQUE_BATCH_ITEM_ID, &[1]),
                    ),
                    (
                        "Object Type: Symmetric Key",
                        enumeration(tag::OBJECT_TYPE, 2),
                    ),
                    (
                        "Template-Attribute: AES, 256 bits, encrypt and decrypt",
                        structure(tag::TEMPLATE_ATTRIBUTE, &aes),
                    ),
                    (
                        "Attribute: Name",
                        attribute(
                            "Name",
                            structure(
                                tag::ATTRIBUTE_VALUE,
                                &[
                                    text_string(tag::NAME_VALUE, ""),
                                    enumeration(tag::NAME_TYPE, 1),
                                ],
                            ),
                        ),
                    ),
                    ("Attribute: Cryptographic Algorithm = AES", aes[0].clone()),
                    ("Attribute: Cryptographic Length = 256", aes[1].clone()),
                    (
                        "Attribute: Cryptographic Usage Mask = Encrypt | Decrypt",
                        aes[2].clone(),
                    ),
                    (
                        "Attribute: custom, x-",
                        attribute("x-", text_string(tag::ATTRIBUTE_VALUE, "")),
                    ),
                    (
                        "Cryptographic Algorithm: AES",
                        enumeration(tag::CRYPTOGRAPHIC_ALGORITHM, 3),
                    ),
                    (
                        "Cryptographic Length: 256",
                        integer(tag::CRYPTOGRAPHIC_LENGTH, 256),
                    ),
                    (
                        "Cryptographic Usage Mask: Encrypt | Decrypt",
                        integer(tag::CRYPTOGRAPHIC_USAGE_MASK, 0xC),
                    ),
                    (
                        "Key Block: raw, empty",
                        structure(
                            tag::KEY_BLOCK,
                            &[
                                enumeration(tag::KEY_FORMAT_TYPE, 1),
                                structure(tag::KEY_VALUE, &[byte_string(tag::KEY_MATERIAL, &[])]),
                            ],
                        ),
                    ),
                    ("Protocol Version: 1.4", version()),
                    ("Result Status: Success", enumeration(tag::RESULT_STATUS, 0)),
                    (
                        "Result Reason: Item Not Found",
                        enumeration(tag::RESULT_REASON, 1),
                    ),
                    ("Result Message", text_string(tag::RESULT_MESSAGE, "")),
                    ("Time Stamp", date_time(tag::TIME_STAMP, 0)),
                ]);
                items
            }
        };
        items
            .into_iter()
            .map(|(name, bytes)| Template { name, bytes })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tags_are_the_ones_meant() {
        for (number, name) in [
            (
                tag::ASYNCHRONOUS_CORRELATION_VALUE,
                "Asynchronous Correlation Value",
            ),
            (tag::ATTRIBUTE, "Attribute"),
            (tag::ATTRIBUTE_NAME, "Attribute Name"),
            (tag::ATTRIBUTE_VALUE, "Attribute Value"),
            (tag::AUTHENTICATION, "Authentication"),
            (tag::BATCH_COUNT, "Batch Count"),
            (tag::BATCH_ITEM, "Batch Item"),
            (tag::CERTIFICATE_TYPE, "Certificate Type"),
            (tag::CERTIFICATE_VALUE, "Certificate Value"),
            (tag::CREDENTIAL, "Credential"),
            (tag::CREDENTIAL_TYPE, "Credential Type"),
            (tag::CREDENTIAL_VALUE, "Credential Value"),
            (tag::CRYPTOGRAPHIC_ALGORITHM, "Cryptographic Algorithm"),
            (tag::CRYPTOGRAPHIC_LENGTH, "Cryptographic Length"),
            (tag::CRYPTOGRAPHIC_USAGE_MASK, "Cryptographic Usage Mask"),
            (tag::KEY_BLOCK, "Key Block"),
            (tag::KEY_FORMAT_TYPE, "Key Format Type"),
            (tag::KEY_MATERIAL, "Key Material"),
            (tag::KEY_VALUE, "Key Value"),
            (tag::KEY_WRAPPING_DATA, "Key Wrapping Data"),
            (tag::NAME, "Name"),
            (tag::NAME_TYPE, "Name Type"),
            (tag::NAME_VALUE, "Name Value"),
            (tag::OBJECT_TYPE, "Object Type"),
            (tag::OPERATION, "Operation"),
            (tag::PRIVATE_KEY, "Private Key"),
            (tag::PROTOCOL_VERSION, "Protocol Version"),
            (tag::PROTOCOL_VERSION_MAJOR, "Protocol Version Major"),
            (tag::PROTOCOL_VERSION_MINOR, "Protocol Version Minor"),
            (tag::PUBLIC_KEY, "Public Key"),
            (tag::QUERY_FUNCTION, "Query Function"),
            (tag::REQUEST_HEADER, "Request Header"),
            (tag::REQUEST_MESSAGE, "Request Message"),
            (tag::REQUEST_PAYLOAD, "Request Payload"),
            (tag::RESPONSE_HEADER, "Response Header"),
            (tag::RESPONSE_MESSAGE, "Response Message"),
            (tag::RESPONSE_PAYLOAD, "Response Payload"),
            (tag::RESULT_MESSAGE, "Result Message"),
            (tag::RESULT_REASON, "Result Reason"),
            (tag::RESULT_STATUS, "Result Status"),
            (tag::TEMPLATE_ATTRIBUTE, "Template-Attribute"),
            (tag::TIME_STAMP, "Time Stamp"),
            (tag::UNIQUE_BATCH_ITEM_ID, "Unique Batch Item ID"),
            (tag::UNIQUE_IDENTIFIER, "Unique Identifier"),
            (tag::USERNAME, "Username"),
            (tag::PASSWORD, "Password"),
        ] {
            assert_eq!(ttlv::known_tag(number), Some(name));
        }
    }

    #[test]
    fn the_values_templates_use_are_the_ones_meant() {
        let value = |tag, n| match ttlv::names(tag) {
            Names::Values(table) => named(table, n),
            _ => None,
        };
        assert_eq!(value(tag::OPERATION, 1), Some("Create"));
        assert_eq!(value(tag::OPERATION, 0xA), Some("Get"));
        assert_eq!(value(tag::OPERATION, 0x14), Some("Destroy"));
        assert_eq!(value(tag::OPERATION, 0x18), Some("Query"));
        assert_eq!(value(tag::OBJECT_TYPE, 2), Some("Symmetric Key"));
        assert_eq!(value(tag::CRYPTOGRAPHIC_ALGORITHM, 3), Some("AES"));
        assert_eq!(value(tag::RESULT_STATUS, 0), Some("Success"));
        assert_eq!(value(tag::RESULT_STATUS, FAILED), Some("Operation Failed"));
        assert_eq!(
            value(tag::RESULT_STATUS, PENDING),
            Some("Operation Pending")
        );
        assert_eq!(value(tag::RESULT_REASON, 1), Some("Item Not Found"));
        assert_eq!(value(tag::KEY_FORMAT_TYPE, 1), Some("Raw"));
        assert_eq!(value(tag::KEY_FORMAT_TYPE, 3), Some("PKCS#1"));
        assert_eq!(value(tag::KEY_FORMAT_TYPE, 4), Some("PKCS#8"));
        assert_eq!(value(tag::KEY_FORMAT_TYPE, 5), Some("X.509"));
        assert_eq!(value(tag::KEY_FORMAT_TYPE, 6), Some("EC Private Key"));
        assert_eq!(
            value(tag::CREDENTIAL_TYPE, 1),
            Some("Username and Password")
        );
        assert_eq!(value(tag::QUERY_FUNCTION, 1), Some("Query Operations"));
        assert_eq!(value(tag::NAME_TYPE, 1), Some("Uninterpreted Text String"));
        assert_eq!(value(0x42_001D, 1), Some("X.509"));
    }
}
