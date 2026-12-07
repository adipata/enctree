//! Keys that are byte strings with no encoding of their own: the parts
//! lie side by side at fixed offsets, and only the length says which
//! parameter set a key belongs to. ML-KEM (FIPS 203), ML-DSA (FIPS 204)
//! and SLH-DSA (FIPS 205) keys are of this kind, bare in a file or in
//! the BIT STRING of a SubjectPublicKeyInfo and the OCTET STRING of a
//! PKCS#8 structure.
//!
//! There is one format for the public keys and one for the private keys
//! of each family. Within a format the length decides the layout, so a
//! document can be decoded again from its bytes alone, as editing needs.
//! What carries a key may also name its parameter set: that arrives as
//! the kind the host gives the document, and is checked against the
//! length.

use std::sync::LazyLock;

use crate::core::{
    Confidence, Diagnostic, Document, FormatId, Header, InterpChoice, Label, Node, NodeId,
    Severity, Span, Value,
};
use crate::format::{
    ContentOverrides, DecodeOpts, Edit, EditError, EditorKind, EmbedSite, Format, hex_text,
    parse_hex,
};

/// Keys this short are not told apart by their length: 32 bytes are an
/// ML-DSA seed, an SLH-DSA public key, and much else.
const AMBIGUOUS: usize = 128;

/// A limit on the numbers packed into a part, `bits` each, low bits
/// first: every one is below `limit`.
#[derive(Debug, Clone, Copy)]
struct Packed {
    bits: u32,
    limit: u32,
}

impl Packed {
    /// The first number that is not below the limit.
    fn excess(self, bytes: &[u8]) -> Option<u32> {
        let (mut acc, mut held) = (0u32, 0u32);
        for &byte in bytes {
            acc |= u32::from(byte) << held;
            held += 8;
            while held >= self.bits {
                let value = acc & ((1 << self.bits) - 1);
                if value >= self.limit {
                    return Some(value);
                }
                acc >>= self.bits;
                held -= self.bits;
            }
        }
        None
    }
}

/// One part of a key.
#[derive(Debug)]
struct Part {
    name: &'static str,
    len: usize,
    /// In a few words, for the table of parts.
    what: &'static str,
    /// What more there is to say, shown on the part itself.
    detail: Option<String>,
    /// The parts of a part: the public key inside an ML-KEM private key.
    parts: Vec<Part>,
    packed: Option<Packed>,
}

impl Part {
    fn new(name: &'static str, len: usize, what: &'static str) -> Self {
        Part {
            name,
            len,
            what,
            detail: None,
            parts: Vec::new(),
            packed: None,
        }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// `secret vector s1: 5 polynomials …`.
    fn description(&self) -> String {
        match &self.detail {
            Some(detail) => format!("{}: {detail}", self.what),
            None => self.what.to_string(),
        }
    }

    fn packed(mut self, bits: u32, limit: u32) -> Self {
        self.packed = Some(Packed { bits, limit });
        self
    }

    fn group(name: &'static str, what: &'static str, parts: Vec<Part>) -> Self {
        Part {
            name,
            len: parts.iter().map(|p| p.len).sum(),
            what,
            detail: None,
            parts,
            packed: None,
        }
    }
}

/// The parts of one size of key.
#[derive(Debug)]
struct Layout {
    /// `public key`, `private key`, `private key seed`.
    what: &'static str,
    /// Where the layout is defined.
    spec: &'static str,
    /// The parameter sets whose keys have this layout.
    sets: Vec<&'static str>,
    parts: Vec<Part>,
}

impl Layout {
    fn total(&self) -> usize {
        self.parts.iter().map(|p| p.len).sum()
    }

    /// Whether every packed number is in range.
    fn plausible(&self, bytes: &[u8]) -> bool {
        fn check(parts: &[Part], bytes: &[u8]) -> bool {
            let mut at = 0;
            parts.iter().all(|part| {
                let slice = &bytes[at..at + part.len];
                at += part.len;
                part.packed.is_none_or(|p| p.excess(slice).is_none()) && check(&part.parts, slice)
            })
        }
        bytes.len() == self.total() && check(&self.parts, bytes)
    }
}

/// The public or the private keys of a family of algorithms.
#[derive(Debug)]
pub struct Family {
    id: FormatId,
    name: &'static str,
    /// `ML-DSA`.
    short: &'static str,
    layouts: Vec<Layout>,
}

impl Family {
    fn layout(&self, len: usize) -> Option<&Layout> {
        self.layouts.iter().find(|l| l.total() == len)
    }

    /// The sizes of the keys of a parameter set, or of all of them.
    fn sizes(&self, set: Option<&str>) -> String {
        let sizes: Vec<String> = self
            .layouts
            .iter()
            .filter(|l| set.is_none_or(|set| l.sets.contains(&set)))
            .map(|l| l.total().to_string())
            .collect();
        match sizes.as_slice() {
            [] => "?".to_string(),
            [one] => one.clone(),
            [first @ .., last] => format!("{} or {last}", first.join(", ")),
        }
    }

    fn knows(&self, set: &str) -> bool {
        self.layouts.iter().any(|l| l.sets.contains(&set))
    }
}

/// A parameter set, and the names its keys go by in ASN.1.
#[derive(Debug)]
pub struct Set {
    pub name: &'static str,
    pub oid: &'static str,
    /// `ML-DSA-65-PublicKey`: the content of a subjectPublicKey.
    pub public_kind: &'static str,
    /// `ML-DSA-65-PrivateKey`: the content of a PKCS#8 privateKey.
    pub private_kind: &'static str,
    /// The private key is a CHOICE of a seed, an expanded key, or both
    /// (RFC 9881, RFC 9935), with these names for the byte strings in
    /// it. `None`: the private key is the byte string itself (RFC 9909).
    pub choice: Option<Choice>,
    public: FormatId,
    private: FormatId,
}

#[derive(Debug)]
pub struct Choice {
    pub seed_kind: &'static str,
    pub expanded_kind: &'static str,
}

struct Tables {
    families: Vec<Family>,
    sets: Vec<Set>,
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

const NIST: &str = "2.16.840.1.101.3.4";

fn ml_dsa(sets: &mut Vec<Set>) -> [Family; 2] {
    let (public, private) = (FormatId("mldsa-pub"), FormatId("mldsa-priv"));
    // Name, arc under sigAlgs, k, l, eta (FIPS 204, table 1).
    let params = [
        ("ML-DSA-44", 17, 4usize, 4usize, 2u32),
        ("ML-DSA-65", 18, 6, 5, 4),
        ("ML-DSA-87", 19, 8, 7, 2),
    ];
    let rho = || {
        Part::new("rho", 32, "ρ, public seed of the matrix A")
            .detail("the matrix is expanded from it, not stored")
    };
    let mut public_layouts = Vec::new();
    let mut private_layouts = vec![Layout {
        what: "private key seed",
        spec: "FIPS 204: the seed ξ of ML-DSA.KeyGen_internal",
        sets: params.iter().map(|p| p.0).collect(),
        parts: vec![
            Part::new("seed", 32, "ξ, seed of the whole key pair")
                .detail("the public and the expanded private key are derived from it"),
        ],
    }];
    for (name, arc, k, l, eta) in params {
        // A coefficient of s1 or s2 is in [-eta, eta], written as eta
        // minus it in as many bits as 2·eta takes.
        let bits = if eta == 2 { 3 } else { 4 };
        let secret = |name, count: usize, of| {
            let detail = format!(
                "{count} polynomials of 256 coefficients in [−{eta}, {eta}], {bits} bits each"
            );
            Part::new(name, count * 32 * bits as usize, of)
                .detail(detail)
                .packed(bits, 2 * eta + 1)
        };
        let polynomials =
            |bits: u32| format!("{k} polynomials of 256 coefficients, {bits} bits each");
        public_layouts.push(Layout {
            what: "public key",
            spec: "FIPS 204: pkEncode",
            sets: vec![name],
            parts: vec![
                rho(),
                Part::new("t1", k * 320, "high bits of t = A·s1 + s2").detail(polynomials(10)),
            ],
        });
        private_layouts.push(Layout {
            what: "private key",
            spec: "FIPS 204: skEncode",
            sets: vec![name],
            parts: vec![
                rho(),
                Part::new("K", 32, "secret seed for signing randomness")
                    .detail("mixed into the mask of each signature"),
                Part::new("tr", 64, "hash of the public key (SHAKE256)")
                    .detail("kept so that signing need not hash the key again"),
                secret("s1", l, "secret vector s1"),
                secret("s2", k, "secret vector s2"),
                Part::new("t0", k * 416, "low bits of t = A·s1 + s2").detail(polynomials(13)),
            ],
        });
        sets.push(Set {
            name,
            oid: leak(format!("{NIST}.3.{arc}")),
            public_kind: leak(format!("{name}-PublicKey")),
            private_kind: leak(format!("{name}-PrivateKey")),
            choice: Some(Choice {
                seed_kind: leak(format!("{name}-Seed")),
                expanded_kind: leak(format!("{name}-ExpandedKey")),
            }),
            public,
            private,
        });
    }
    [
        Family {
            id: public,
            name: "ML-DSA public key",
            short: "ML-DSA",
            layouts: public_layouts,
        },
        Family {
            id: private,
            name: "ML-DSA private key",
            short: "ML-DSA",
            layouts: private_layouts,
        },
    ]
}

fn ml_kem(sets: &mut Vec<Set>) -> [Family; 2] {
    let (public, private) = (FormatId("mlkem-pub"), FormatId("mlkem-priv"));
    // Name, arc under kems, k (FIPS 203, table 2).
    let params = [
        ("ML-KEM-512", 1, 2usize),
        ("ML-KEM-768", 2, 3),
        ("ML-KEM-1024", 3, 4),
    ];
    const Q: u32 = 3329;
    let z = || {
        Part::new("z", 32, "implicit-rejection seed")
            .detail("what an invalid ciphertext is answered from")
    };
    let polynomials =
        |k: usize| format!("{k} polynomials of 256 coefficients below {Q}, 12 bits each");
    let encapsulation = |k: usize| {
        vec![
            Part::new("t", k * 384, "public vector t̂")
                .detail(polynomials(k))
                .packed(12, Q),
            Part::new("rho", 32, "ρ, public seed of the matrix Â")
                .detail("the matrix is expanded from it, not stored"),
        ]
    };
    let mut public_layouts = Vec::new();
    let mut private_layouts = vec![Layout {
        what: "private key seed",
        spec: "FIPS 203: the seeds d and z of ML-KEM.KeyGen_internal",
        sets: params.iter().map(|p| p.0).collect(),
        parts: vec![Part::new("d", 32, "seed of the K-PKE key pair"), z()],
    }];
    for (name, arc, k) in params {
        public_layouts.push(Layout {
            what: "public key",
            spec: "FIPS 203: the encapsulation key ek",
            sets: vec![name],
            parts: encapsulation(k),
        });
        private_layouts.push(Layout {
            what: "private key",
            spec: "FIPS 203: the decapsulation key dk",
            sets: vec![name],
            parts: vec![
                Part::new("s", k * 384, "secret vector ŝ")
                    .detail(format!("the K-PKE decryption key, {}", polynomials(k)))
                    .packed(12, Q),
                Part::group("ek", "encapsulation (public) key", encapsulation(k)),
                Part::new("h", 32, "hash of the encapsulation key (SHA3-256)"),
                z(),
            ],
        });
        sets.push(Set {
            name,
            oid: leak(format!("{NIST}.4.{arc}")),
            public_kind: leak(format!("{name}-PublicKey")),
            private_kind: leak(format!("{name}-PrivateKey")),
            choice: Some(Choice {
                seed_kind: leak(format!("{name}-Seed")),
                expanded_kind: leak(format!("{name}-ExpandedKey")),
            }),
            public,
            private,
        });
    }
    [
        Family {
            id: public,
            name: "ML-KEM public key",
            short: "ML-KEM",
            layouts: public_layouts,
        },
        Family {
            id: private,
            name: "ML-KEM private key",
            short: "ML-KEM",
            layouts: private_layouts,
        },
    ]
}

fn slh_dsa(sets: &mut Vec<Set>) -> [Family; 2] {
    let (public, private) = (FormatId("slhdsa-pub"), FormatId("slhdsa-priv"));
    let pk = |n: usize| {
        vec![
            Part::new("PK.seed", n, "public seed")
                .detail("sets the hashes of this key pair apart from those of others"),
            Part::new("PK.root", n, "root of the top tree of the hypertree"),
        ]
    };
    let mut public_layouts = Vec::new();
    let mut private_layouts = Vec::new();
    // Arcs 20 to 31 under sigAlgs: SHA2 then SHAKE, each 128s, 128f,
    // 192s, 192f, 256s, 256f (RFC 9909).
    for (i, n) in [16usize, 24, 32].into_iter().enumerate() {
        let level = [128, 192, 256][i];
        let mut names = Vec::new();
        for (h, hash) in ["SHA2", "SHAKE"].into_iter().enumerate() {
            for (v, variant) in ["s", "f"].into_iter().enumerate() {
                let name = leak(format!("SLH-DSA-{hash}-{level}{variant}"));
                names.push(name);
                sets.push(Set {
                    name,
                    oid: leak(format!("{NIST}.3.{}", 20 + h * 6 + i * 2 + v)),
                    public_kind: leak(format!("{name}-PublicKey")),
                    private_kind: leak(format!("{name}-PrivateKey")),
                    choice: None,
                    public,
                    private,
                });
            }
        }
        public_layouts.push(Layout {
            what: "public key",
            spec: "FIPS 205: PK.seed ‖ PK.root",
            sets: names.clone(),
            parts: pk(n),
        });
        let mut parts = vec![
            Part::new("SK.seed", n, "secret seed")
                .detail("every WOTS+ and FORS secret is derived from it"),
            Part::new("SK.prf", n, "secret key for signature randomizers"),
        ];
        parts.extend(pk(n));
        private_layouts.push(Layout {
            what: "private key",
            spec: "FIPS 205: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root",
            sets: names,
            parts,
        });
    }
    [
        Family {
            id: public,
            name: "SLH-DSA public key",
            short: "SLH-DSA",
            layouts: public_layouts,
        },
        Family {
            id: private,
            name: "SLH-DSA private key",
            short: "SLH-DSA",
            layouts: private_layouts,
        },
    ]
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let mut sets = Vec::new();
    let mut families = Vec::new();
    families.extend(ml_dsa(&mut sets));
    families.extend(ml_kem(&mut sets));
    families.extend(slh_dsa(&mut sets));
    Tables { families, sets }
});

/// The parameter sets whose keys are understood.
pub fn sets() -> &'static [Set] {
    &TABLES.sets
}

fn set_of(oid: &str) -> Option<&'static Set> {
    sets().iter().find(|set| set.oid == oid)
}

/// What a subjectPublicKey holds, by the algorithm of the key.
pub fn public_kind(oid: &str) -> Option<&'static str> {
    set_of(oid).map(|set| set.public_kind)
}

/// What the privateKey of a PKCS#8 structure holds, by the algorithm.
pub fn private_kind(oid: &str) -> Option<&'static str> {
    set_of(oid).map(|set| set.private_kind)
}

/// Where a kind named in an ASN.1 schema is a key of this module: the
/// format to read `len` bytes of it with, and its parameter set.
///
/// A private key that should be a CHOICE is also taken as the bare seed
/// or expanded key when it has exactly that length: the form in use
/// before the CHOICE was settled, which no encoding of the CHOICE can
/// be mistaken for.
pub fn site(kind: &str, len: usize) -> Option<(FormatId, &'static str)> {
    sets().iter().find_map(|set| {
        let private = || Some((set.private, set.name));
        if kind == set.public_kind {
            return Some((set.public, set.name));
        }
        match &set.choice {
            None if kind == set.private_kind => private(),
            Some(choice) if kind == choice.seed_kind || kind == choice.expanded_kind => private(),
            Some(_) if kind == set.private_kind => {
                let family = TABLES.families.iter().find(|f| f.id == set.private)?;
                family
                    .layout(len)
                    .filter(|l| l.sets.contains(&set.name))
                    .and_then(|_| private())
            }
            _ => None,
        }
    })
}

/// One of the formats of this module.
pub struct Key(&'static Family);

/// A format for each family, public and private.
pub fn formats() -> Vec<Key> {
    TABLES.families.iter().map(Key).collect()
}

const LAYOUT_RULE: &str = "key.layout";
const SET_RULE: &str = "key.set";
const RANGE_RULE: &str = "key.range";

impl Key {
    /// The layout a document has: that of its length, while its parts
    /// still have the sizes of that layout.
    fn layout(&self, doc: &Document) -> Option<&'static Layout> {
        fn fits(doc: &Document, id: NodeId, parts: &[Part]) -> bool {
            let children = &doc.node(id).children;
            children.len() == parts.len()
                && children.iter().zip(parts).all(|(&child, part)| {
                    let node = doc.node(child);
                    node.span.content_len == part.len
                        && if part.parts.is_empty() {
                            node.value != Value::Container
                        } else {
                            node.value == Value::Container && fits(doc, child, &part.parts)
                        }
                })
        }
        let [root] = doc.roots.as_slice() else {
            return None;
        };
        let node = doc.node(*root);
        let layout = self.0.layout(node.span.content_len)?;
        (node.value == Value::Container && fits(doc, *root, &layout.parts)).then_some(layout)
    }

    /// The part of the layout a node is.
    fn part(&self, doc: &Document, id: NodeId) -> Option<&'static Part> {
        let parent = doc.node(id).parent?;
        let index = doc.node(parent).children.iter().position(|&c| c == id)?;
        self.parts(doc, parent)?.get(index)
    }

    /// The parts a node is made of.
    fn parts(&self, doc: &Document, id: NodeId) -> Option<&'static [Part]> {
        match doc.node(id).parent {
            None => self.layout(doc).map(|l| l.parts.as_slice()),
            Some(_) => self.part(doc, id).map(|p| p.parts.as_slice()),
        }
    }

    /// The parameter set named by what carries the key, where it is one
    /// of this family.
    fn named(&self, doc: &Document) -> Option<&'static str> {
        match doc.interp.choice {
            InterpChoice::Host(set) | InterpChoice::User(set) if self.0.knows(set) => Some(set),
            _ => None,
        }
    }

    /// `ML-DSA-65 public key`.
    fn title(&self, doc: &Document, layout: &Layout) -> String {
        let named = self.named(doc).filter(|set| layout.sets.contains(set));
        let set = match (named, layout.sets.as_slice()) {
            (Some(set), _) => set,
            (None, [only]) => only,
            _ => self.0.short,
        };
        format!("{set} {}", layout.what)
    }
}

/// Whether no byte value is much more frequent than the others, as in
/// a key, whose parts are seeds, hashes and packed numbers that are
/// spread evenly. Text and encodings with tags and lengths are not
/// like that: an ML-DSA public key has nothing else to tell it from a
/// damaged file of another format that happens to have its size.
fn even(bytes: &[u8]) -> bool {
    let mut counts = [0usize; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    // A value is expected in one byte of 256; one in 64 is far out of
    // reach of chance at these sizes, and common in anything structured.
    counts.iter().all(|&count| count <= bytes.len() / 64)
}

fn leaf(doc: &mut Document, parent: Option<NodeId>, offset: usize, len: usize) -> NodeId {
    let span = Span {
        offset,
        header_len: 0,
        content_len: len,
        trailer_len: 0,
    };
    let id = doc
        .nodes
        .alloc(Node::new(parent, span, Header::Raw, Value::Bytes));
    match parent {
        Some(parent) => doc.nodes[parent].children.push(id),
        None => doc.roots.push(id),
    }
    id
}

fn build(doc: &mut Document, parent: NodeId, parts: &[Part], mut offset: usize) {
    for part in parts {
        let id = leaf(doc, Some(parent), offset, part.len);
        if !part.parts.is_empty() {
            doc.nodes[id].value = Value::Container;
            build(doc, id, &part.parts, offset);
        }
        offset += part.len;
    }
}

fn write(doc: &Document, id: NodeId, overrides: &ContentOverrides, out: &mut Vec<u8>) {
    let node = doc.node(id);
    if let Some(content) = overrides.get(&id) {
        out.extend_from_slice(content);
    } else if node.value == Value::Container {
        for &child in &node.children {
            write(doc, child, overrides, out);
        }
    } else {
        out.extend_from_slice(&doc.buffer[node.span.range()]);
    }
}

impl Format for Key {
    fn id(&self) -> FormatId {
        self.0.id
    }

    fn name(&self) -> &'static str {
        self.0.name
    }

    /// Offered for bytes that have the size of one of the keys.
    fn offered_for(&self, bytes: &[u8]) -> bool {
        self.0.layout(bytes.len()).is_some()
    }

    fn exacting(&self) -> bool {
        true
    }

    /// A file is taken for a key when it has exactly the size of one,
    /// looks like the output of a hash function throughout, and every
    /// number packed into it is in range. Short keys are left alone: too
    /// much else has their sizes.
    fn detect(&self, bytes: &[u8]) -> Confidence {
        match self.0.layout(bytes.len()) {
            Some(layout) if bytes.len() > AMBIGUOUS && even(bytes) && layout.plausible(bytes) => {
                Confidence::Medium
            }
            _ => Confidence::None,
        }
    }

    /// One node for the key, with its parts under it. Bytes that are not
    /// the size of a key are a key with one part of no name.
    fn decode(&self, bytes: &[u8], _opts: &DecodeOpts) -> Document {
        let mut doc = Document::new(self.0.id, bytes.to_vec());
        if !bytes.is_empty() {
            let root = leaf(&mut doc, None, 0, bytes.len());
            doc.nodes[root].value = Value::Container;
            match self.0.layout(bytes.len()) {
                Some(layout) => build(&mut doc, root, &layout.parts, 0),
                None => {
                    leaf(&mut doc, Some(root), 0, bytes.len());
                }
            }
        }
        doc.finish();
        doc
    }

    /// What replaces a part is a part: bytes, whatever their length.
    fn decode_under(
        &self,
        _doc: &Document,
        parent: Option<NodeId>,
        bytes: &[u8],
        opts: &DecodeOpts,
    ) -> Document {
        if parent.is_none() {
            return self.decode(bytes, opts);
        }
        let mut doc = Document::new(self.0.id, bytes.to_vec());
        if !bytes.is_empty() {
            leaf(&mut doc, None, 0, bytes.len());
        }
        doc.finish();
        doc
    }

    fn encode(
        &self,
        doc: &Document,
        overrides: &ContentOverrides,
        _fresh: bool,
        out: &mut Vec<u8>,
    ) {
        for &root in &doc.roots {
            write(doc, root, overrides, out);
        }
    }

    fn embed_sites(&self, _doc: &Document) -> Vec<EmbedSite> {
        Vec::new()
    }

    fn type_name(&self, doc: &Document, id: NodeId) -> String {
        let node = doc.node(id);
        if node.value != Value::Container {
            return "bytes".to_string();
        }
        match (node.parent, self.layout(doc)) {
            (None, Some(layout)) => self.title(doc, layout),
            (None, None) => self.0.name.to_string(),
            _ => "parts".to_string(),
        }
    }

    /// The parts of a key or of a group of parts, as a table: where
    /// each starts in the key, its size, and what it is.
    fn header_details(&self, doc: &Document, id: NodeId) -> Vec<(&'static str, String)> {
        let node = doc.node(id);
        let mut lines = Vec::new();
        if node.parent.is_none()
            && let Some(layout) = self.layout(doc)
        {
            lines.push(("layout", layout.spec.to_string()));
            if layout.sets.len() > 1 && self.named(doc).is_none() {
                lines.push(("fits", layout.sets.join(", ")));
            }
        }
        if let Some(parts) = self.parts(doc, id) {
            let width = parts
                .iter()
                .map(|p| p.len)
                .max()
                .unwrap_or(0)
                .to_string()
                .len();
            for (part, &child) in parts.iter().zip(&node.children) {
                let offset = doc.node(child).span.offset;
                lines.push((
                    part.name,
                    format!(
                        "at {offset:<width$}  {:>width$} bytes  {}",
                        part.len, part.what
                    ),
                ));
            }
        }
        lines
    }

    fn editors(&self, doc: &Document, id: NodeId) -> Vec<EditorKind> {
        match doc.node(id).value {
            Value::Container => Vec::new(),
            _ => vec![EditorKind::Hex],
        }
    }

    fn edit_text(&self, doc: &Document, id: NodeId, kind: EditorKind) -> String {
        match kind {
            EditorKind::Hex => hex_text(doc.content(id)),
            _ => String::new(),
        }
    }

    fn parse_edit(
        &self,
        doc: &Document,
        id: NodeId,
        kind: EditorKind,
        text: &str,
    ) -> Result<Edit, EditError> {
        if kind != EditorKind::Hex {
            return Err(EditError::new(format!(
                "no {} editor for this node",
                kind.label()
            )));
        }
        let bytes = parse_hex(text).map_err(EditError::new)?;
        match self.part(doc, id) {
            Some(part) if part.len != bytes.len() => Err(EditError::forcible(
                format!("{} is {} bytes, not {}", part.name, part.len, bytes.len()),
                Edit::Content(bytes),
            )),
            _ => Ok(Edit::Content(bytes)),
        }
    }

    fn owns_rule(&self, rule_id: &str) -> bool {
        rule_id.starts_with("key.")
    }

    fn validate(&self, doc: &Document) -> Vec<Diagnostic> {
        let mut found = Vec::new();
        let [root] = doc.roots.as_slice() else {
            return found;
        };
        let node = doc.node(*root);
        // A part on its own, on its way into a key.
        if node.value != Value::Container {
            return found;
        }
        let len = node.span.content_len;
        let named = self.named(doc);
        let mut warn = |id: NodeId, rule_id, message: String| {
            found.push(Diagnostic {
                severity: Severity::Warning,
                rule_id,
                message,
                node: Some(id),
                byte_range: doc.node(id).span.range(),
            });
        };
        let Some(layout) = self.layout(doc) else {
            let family = self.0;
            warn(
                *root,
                LAYOUT_RULE,
                match family.layout(len) {
                    Some(_) => format!(
                        "the parts no longer have the sizes of those of {}",
                        article(family.name)
                    ),
                    None => format!(
                        "{len} bytes is not the size of {}: that is {}",
                        article(family.name),
                        family.sizes(None)
                    ),
                },
            );
            return found;
        };
        if let Some(set) = named
            && !layout.sets.contains(&set)
        {
            warn(
                *root,
                SET_RULE,
                format!(
                    "named {set} by what carries it, whose {} is {} bytes; {len} bytes is the size of {}",
                    layout.what,
                    self.0.sizes(Some(set)),
                    article(&self.title(doc, layout)),
                ),
            );
        }
        let mut stack: Vec<(NodeId, &[Part])> = vec![(*root, &layout.parts)];
        while let Some((id, parts)) = stack.pop() {
            for (part, &child) in parts.iter().zip(&doc.node(id).children) {
                if let Some(packed) = part.packed
                    && let Some(value) = packed.excess(doc.content(child))
                {
                    warn(
                        child,
                        RANGE_RULE,
                        format!(
                            "holds the number {value}; the largest a valid key has here is {}",
                            packed.limit - 1
                        ),
                    );
                }
                stack.push((child, &part.parts));
            }
        }
        found
    }

    fn annotate(&self, doc: &Document) -> Vec<(NodeId, Label)> {
        let mut labels = Vec::new();
        let Some(layout) = self.layout(doc) else {
            return labels;
        };
        let mut stack: Vec<(NodeId, &[Part])> = vec![(doc.roots[0], &layout.parts)];
        while let Some((id, parts)) = stack.pop() {
            for (part, &child) in parts.iter().zip(&doc.node(id).children) {
                labels.push((child, Label::described(part.name, part.description())));
                stack.push((child, &part.parts));
            }
        }
        labels
    }
}

/// `an ML-DSA public key`, `a SLH-DSA public key`.
fn article(name: &str) -> String {
    let an = name.starts_with("ML") || name.starts_with("SLH");
    format!("{} {name}", if an { "an" } else { "a" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family(id: &str) -> &'static Family {
        TABLES.families.iter().find(|f| f.id.0 == id).unwrap()
    }

    /// The sizes FIPS 203, 204 and 205 give for each parameter set.
    #[test]
    fn sizes() {
        let sizes =
            |id: &str| -> Vec<usize> { family(id).layouts.iter().map(Layout::total).collect() };
        assert_eq!(sizes("mldsa-pub"), [1312, 1952, 2592]);
        assert_eq!(sizes("mldsa-priv"), [32, 2560, 4032, 4896]);
        assert_eq!(sizes("mlkem-pub"), [800, 1184, 1568]);
        assert_eq!(sizes("mlkem-priv"), [64, 1632, 2400, 3168]);
        assert_eq!(sizes("slhdsa-pub"), [32, 48, 64]);
        assert_eq!(sizes("slhdsa-priv"), [64, 96, 128]);
    }

    /// Keys long enough to be told by their length have a length of
    /// their own.
    #[test]
    fn long_keys_are_unambiguous() {
        let mut seen = std::collections::HashSet::new();
        for layout in TABLES.families.iter().flat_map(|f| &f.layouts) {
            let total = layout.total();
            assert!(total <= AMBIGUOUS || seen.insert(total), "{total} twice");
        }
    }

    #[test]
    fn object_identifiers() {
        let oid = |name: &str| sets().iter().find(|s| s.name == name).unwrap().oid;
        assert_eq!(oid("ML-DSA-44"), "2.16.840.1.101.3.4.3.17");
        assert_eq!(oid("ML-DSA-87"), "2.16.840.1.101.3.4.3.19");
        assert_eq!(oid("ML-KEM-768"), "2.16.840.1.101.3.4.4.2");
        assert_eq!(oid("SLH-DSA-SHA2-128s"), "2.16.840.1.101.3.4.3.20");
        assert_eq!(oid("SLH-DSA-SHA2-128f"), "2.16.840.1.101.3.4.3.21");
        assert_eq!(oid("SLH-DSA-SHA2-256f"), "2.16.840.1.101.3.4.3.25");
        assert_eq!(oid("SLH-DSA-SHAKE-128s"), "2.16.840.1.101.3.4.3.26");
        assert_eq!(oid("SLH-DSA-SHAKE-192f"), "2.16.840.1.101.3.4.3.29");
        assert_eq!(oid("SLH-DSA-SHAKE-256f"), "2.16.840.1.101.3.4.3.31");
        assert_eq!(sets().len(), 18);
    }

    #[test]
    fn packed_numbers() {
        let twelve = Packed {
            bits: 12,
            limit: 3329,
        };
        // 3328 and 0, low bits first: 0x00, 0x0D, 0x00.
        assert_eq!(twelve.excess(&[0x00, 0x0d, 0x00]), None);
        // 3329 and 0.
        assert_eq!(twelve.excess(&[0x01, 0x0d, 0x00]), Some(3329));
        // 0 and 4095.
        assert_eq!(twelve.excess(&[0x00, 0xf0, 0xff]), Some(4095));
        let three = Packed { bits: 3, limit: 5 };
        assert_eq!(three.excess(&[0b00_100_100]), None);
        assert_eq!(three.excess(&[0b00_101_100]), Some(5));
    }

    #[test]
    fn keys_are_even_and_encodings_are_not() {
        for key in [
            &include_bytes!("../../tests/data/mldsa65.pk")[..],
            include_bytes!("../../tests/data/mldsa65.sk"),
            include_bytes!("../../tests/data/mlkem768.ek"),
            include_bytes!("../../tests/data/mlkem768.dk"),
        ] {
            assert!(even(key));
        }
        assert!(!even(include_bytes!("../../tests/data/cert.der")));
        assert!(!even(include_bytes!("../../tests/data/signed-ber.p7m")));
        assert!(!even(include_bytes!("../../tests/data/mldsa65-pub.pem")));
    }

    #[test]
    fn sites() {
        let id = |site: Option<(FormatId, &'static str)>| site.map(|(format, set)| (format.0, set));
        assert_eq!(
            id(site("ML-DSA-65-PublicKey", 1952)),
            Some(("mldsa-pub", "ML-DSA-65"))
        );
        assert_eq!(
            id(site("ML-DSA-65-ExpandedKey", 4032)),
            Some(("mldsa-priv", "ML-DSA-65"))
        );
        // The CHOICE is ASN.1, unless the bytes are the bare key.
        assert_eq!(id(site("ML-DSA-65-PrivateKey", 34)), None);
        assert_eq!(
            id(site("ML-DSA-65-PrivateKey", 32)),
            Some(("mldsa-priv", "ML-DSA-65"))
        );
        assert_eq!(id(site("ML-DSA-65-PrivateKey", 2560)), None);
        assert_eq!(
            id(site("SLH-DSA-SHAKE-192f-PrivateKey", 96)),
            Some(("slhdsa-priv", "SLH-DSA-SHAKE-192f"))
        );
        assert_eq!(id(site("RSAPublicKey", 270)), None);
    }
}
