# enctree: a TUI inspector and editor for encoded cryptographic structures

`enctree` ("encoding tree") is a full-screen terminal application, written in Rust, for viewing, navigating, editing and creating
structured binary and text encodings. It starts with ASN.1 BER/DER and is built so that further formats
(CBOR, JSON/JOSE, KMIP TTLV, ...) plug into the same tree, hex view and editors.

## 1. Goals and non-goals

**Goals**

- Open several files at once and switch between them.
- Show each file as a tree, navigated with the arrow keys, next to a hex view that highlights the
  bytes of the selected node.
- Edit in place: change values, add, delete, move, copy and paste nodes. The editor adapts to the
  field (number, text, hex, OID, time, boolean, ...).
- Create a structure from nothing: new file, pick a format, add a first element such as a SEQUENCE.
- Lossless: an unmodified file saves back byte for byte, including non-canonical encodings.
- Layered meaning: a generic decoder shows the structure (SEQUENCE, INTEGER, OBJECT IDENTIFIER); an
  interpreter adds names (serialNumber, issuer, signatureAlgorithm).
- Nested decoding across formats: a DER certificate inside a COSE `x5chain` header expands with the
  ASN.1 decoder.
- Decoding, validation and cryptographic verification are three separate results.

**Non-goals (for now)**

- Being a CA. Editing a signed structure invalidates the signature and the tool reports that.
  Signing again with a key the user gives (`s`) was added later, see `src/sign/`; it can also
  write another algorithm into the structure first, for a key of another type.
- A full ASN.1 compiler. Built-in interpreters come first; user-supplied schemas come later.
- Streaming files larger than memory.

## 2. Core principles

1. **Original bytes are kept.** Every node records where it came from: offset, header length, content
   length. Nothing is normalised on load.
2. **Three layers, kept apart.**
   - *Wrapper/container*: PEM, Base64, Base64url, hex, ASCII armor. How the bytes were carried.
   - *Format*: BER/DER, CBOR, JSON, TTLV. The generic structure.
   - *Interpretation*: X.509, CMS, COSE, JWT. Names, meaning and rules.
3. **Three separate verdicts** per document and per node: *decoded* (parsed, possibly with errors),
   *valid* (conforms to the rules of DER / X.509 / COSE ...), *verified* (signature or MAC checked
   against a key). The UI never merges them into one "OK".
4. **Detection suggests, the user decides.** Auto-detection ranks candidate formats and
   interpretations; any of them can be overridden per document or per node ("decode as...").
5. **Malformed input still opens.** The parser produces a partial tree with error nodes and
   diagnostics instead of refusing the file. This is a debugging tool.

## 3. Architecture

Start as one package (library + binary) with strict module boundaries; split into a workspace only
when a second consumer appears. Formats and interpreters are registered at compile time behind Cargo
features. No dynamic plugins.

```
src/
  main.rs            argument parsing, terminal setup
  core/              document model, spans, diagnostics, edit operations, undo
  registry.rs        lists of wrappers, formats, interpreters; detection ranking
  wrap/              pem, base64, base64url, hex
  format/
    ber/             decode, encode, DER rules, OID registry
    cbor/            decode, encode, deterministic-encoding rules
    json/            span-preserving parser and writer
    jose_compact/    dot-separated base64url segments
    ttlv/            decode, encode, tag and enumeration tables
  interpret/
    x509/ pkcs/ cms/ cose/ cwt/ jose/ kmip
    schema.rs        declarative schema tables shared by interpreters
  verify/            signature and MAC checks
  crypto/            Signer and Verifier traits; RustCrypto checks, PKCS#8 keys,
                     r2/ (client of r2's HTTP API)
  sign/              signing again
  tui/               app state, panes, editors, key map, clipboard
```

### 3.1 Document model

```rust
struct Document {
    source: Source,            // path or "untitled", original file bytes
    buffer: Vec<u8>,           // bytes of this layer (after any transform)
    format: FormatId,
    roots: Vec<NodeId>,        // several roots: PEM bundles, concatenated DER, CBOR sequences
    nodes: Arena<Node>,
    dirty: bool,
}

struct Node {
    parent: Option<NodeId>,
    children: Vec<NodeId>,
    span: Span,                // offset, header_len, content_len in `buffer`
    header: Header,            // format-specific: BER tag + length form, CBOR major type + argument form, ...
    value: Value,              // Int(BigInt) | Bytes | Text | Oid | Bool | Null | Time | Float | Container | ...
    label: Option<Label>,      // set by an interpreter: field name, type name, description
    embedded: Option<Embedded>,// nested document decoded from this node's content
    diagnostics: Vec<Diagnostic>,
    modified: bool,
}

struct Embedded { transform: Vec<Transform>, doc: Box<Document>, origin: Suggested | Interpreter | User }
```

Nodes live in an arena and are addressed by `NodeId`, which keeps the TUI state (selection, expanded
set, search hits) simple and makes undo cheap.

**Wrappers and nested decoding are the same mechanism.** A PEM file is a document in the `pem` format
whose block nodes each carry an `Embedded` document reached through a Base64 transform. An OCTET
STRING holding DER, a COSE protected header (bstr-wrapped CBOR), a JWS segment (base64url JSON) and an
`x5c` entry (Base64 DER) work the same way. Offsets in an embedded document refer to its own decoded
buffer; the hex pane shows the buffer of the layer the cursor is in, with a breadcrumb of the layers
above it.

### 3.2 Traits

```rust
trait Format {
    fn id(&self) -> FormatId;
    fn detect(&self, bytes: &[u8]) -> Confidence;
    fn decode(&self, bytes: &[u8], opts: &DecodeOpts) -> Document;      // never fails outright
    fn encode(&self, doc: &Document, node: NodeId, out: &mut Vec<u8>);  // records new spans
    fn templates(&self, parent: Option<&Node>) -> Vec<Template>;        // what can be created here
    fn editors(&self, node: &Node) -> Vec<EditorKind>;                  // first one is the default
    fn rules(&self) -> &[&dyn Rule];                                     // e.g. DER, deterministic CBOR
}

trait Transform { fn decode(&self, text: &[u8]) -> Result<Vec<u8>>; fn encode(&self, bytes: &[u8], style: &Style) -> Vec<u8>; }

trait Interpreter {
    fn applies_to(&self) -> FormatId;
    fn detect(&self, doc: &Document, root: NodeId) -> Confidence;
    fn annotate(&self, doc: &mut Document, root: NodeId);  // labels, embedded-content hints, value renderings
    fn rules(&self) -> &[&dyn Rule];
}

trait Verifier { fn verify(&self, doc: &Document, root: NodeId, keys: &KeySource) -> VerifyResult; }
```

Adding a format means implementing `Format` and registering it; the tree, hex pane, search, clipboard
and undo need no changes.

### 3.3 Editing and re-encoding

- Edits are operations on the tree: `SetValue`, `SetHeader` (retag), `Insert`, `Delete`, `Move`,
  `ReplaceSubtree`. Each has an inverse; undo and redo are a stack of operations.
- After an edit, the document is re-encoded. **Unmodified nodes are emitted from their original
  bytes.** Modified nodes are encoded fresh; their ancestors get new length fields but keep their
  original form where it still fits (an indefinite-length parent stays indefinite, a long-form length
  stays long-form). When the original form cannot hold the new length, the shortest form that fits
  is used. Spans are rewritten during the same pass.
- A "canonicalise subtree" command rewrites a node and everything under it in canonical form (DER /
  deterministic CBOR) as one undoable edit.
- A change inside an embedded document propagates outwards: re-encode the inner document, apply the
  transform in reverse (keeping the original line width, padding and PEM label), set the result as the
  content of the host node, and continue up.
- A per-document setting chooses the encoding of new and modified nodes: preserve style, or canonical
  (DER / deterministic CBOR).
- Signed content and signature values are freely editable (decided). Editing anything under a signed
  region, or the signature itself, raises a diagnostic on the signature node: "content changed,
  signature no longer matches". There is no read-only lock.

### 3.4 Schemas and interpreters

A generic BER parser cannot name fields or resolve IMPLICIT tags without a schema. Built-in
interpreters are written as declarative tables in Rust rather than hand-coded tree walks:

```rust
seq("TBSCertificate", [
    field("version", explicit(0, INTEGER)).default(0),
    field("serialNumber", INTEGER),
    field("signature", ref_("AlgorithmIdentifier")),
    ...
    field("extensions", explicit(3, seq_of(ref_("Extension")))).optional(),
])
```

One matcher walks a tree against a table, attaches labels, resolves implicit tags, marks which
OCTET/BIT STRINGs hold nested encodings (chosen by OID where needed, e.g. `extnValue`), and reports
mismatches as diagnostics. The same table drives "add field" suggestions in the editor.

User-supplied schemas come after the second release and compile to the same table representation.
For ASN.1 this means loading real module files (the notation used in RFCs), limited to the basic
notation: type assignments, SEQUENCE / SET / CHOICE, OPTIONAL and DEFAULT, tagging (including module
tagging defaults), simple constraints and imports between modules. Information object classes and
parameterised types are out of scope; fields whose type depends on an OID fall back to heuristic
nested decoding. CDDL and `.proto` files follow the same route.

As built (M7): schemas are given with `--schema FILE` (repeatable) or put in `schemas/` in the
configuration directory, and compiled at start; `--check-schemas` prints what they define and what
was skipped. Their types are offered under `f` beside the built-in kinds and are proposed for a
document that fits one.

- *ASN.1.* The module parser is written in the project (`src/interpret/user/asn1.rs`).
  `rasn-compiler` was tried: it reads the 1988 notation, but it rejects a whole module at the first
  construct it does not know (an information object class was enough), where a debugging tool
  should skip one definition and say so; and its parsed form is only reachable by implementing a
  code-generation backend against a 0.x API. The parser here passes over the text around a
  module, so an RFC can be loaded as it is. Types are held as `Module.Type`; a reference no loaded
  module defines resolves to the built-in table of that name (a user module can use the built-in
  `AlgorithmIdentifier` or `Certificate`). The tables gained tags of every class, SET with fields,
  and value and size constraints. Values of object identifiers add names to the OID registry.
- *CDDL.* CBOR has no schema tables, so CDDL has its own matcher (`src/interpret/user/cddl.rs`): it
  names nodes after rules and member keys, opens byte strings marked `.cbor`, and reports what does
  not fit. The first rule of a file is what the file describes. `.regexp`, `.bits` and other
  controls beyond size and comparison are accepted without being checked.

Without an interpreter, the generic decoder still offers nested decoding heuristically: if the
content of an OCTET STRING or BIT STRING parses cleanly, the node is marked expandable as a
*suggestion*.

## 4. Formats

### 4.1 Input wrappers

PEM (multiple blocks, text between blocks preserved, RFC 7468 labels used as interpretation hints),
Base64, Base64url (with or without padding), hex (tolerating spaces, colons, `0x`, line breaks,
offset columns from hex dumps). Applied on file open and on paste; re-applied on save unless the user
chooses "save as raw".

### 4.2 ASN.1 BER/DER

- BER parser written for this project (existing crates normalise and drop offsets): all tag classes,
  high tag numbers, short/long/indefinite lengths, constructed strings, end-of-contents.
- DER is a rule set on top of BER, reported as diagnostics: minimal lengths, minimal INTEGERs, BOOLEAN
  `FF`, no indefinite lengths, no constructed strings, SET OF ordering, BIT STRING padding bits,
  UTCTime/GeneralizedTime forms. CMS may legitimately be BER, so the cms interpreter applies DER rules
  only to the parts that require it (signed attributes).
- OID registry with names and descriptions, searchable, user-extendable from a file.
- Interpreters: X.509 certificates, CSRs (PKCS#10), CRLs, SubjectPublicKeyInfo, PKCS#1, PKCS#8, SEC1
  EC keys, CMS/PKCS#7; later PKCS#12, OCSP, timestamp tokens.

### 4.3 CBOR

- Decoder keeping the argument form (non-minimal lengths), indefinite-length items, tags, simple
  values, half/single/double floats, and CBOR sequences.
- Rule set: deterministic encoding (RFC 8949 section 4.2), duplicate map keys, well-formed UTF-8.
- Diagnostic notation shown in the detail pane.
- Interpreters: COSE (Sign1, Sign, Mac0, Mac, Encrypt0, Encrypt; tagged or selected explicitly when
  untagged), with protected headers expanded as nested CBOR, header and algorithm names, `x5chain`
  expanded through the BER decoder; COSE_Key / COSE_KeySet; CWT claims.

### 4.4 JSON and JOSE

- JSON parser that keeps spans, whitespace, key order, duplicate keys, number lexemes and escapes, so
  that unmodified text round-trips exactly.
- `jose_compact` format: dot-separated base64url segments, each an embedded document or opaque bytes.
- Interpreters: JWS and JWE (compact, flattened and general JSON serialisations), JWK / JWKS, JWT
  claims (with times rendered), `x5c` expanded through the BER decoder.

### 4.5 KMIP TTLV

- Items of tag (three bytes), type (one), length (four) and value, padded with zeros to a multiple
  of eight bytes. The decoder keeps the padding as the trailer of a node; rule set `ttlv`: lengths
  that fit the type, zero padding, Booleans of 0 or 1, tags that start with `42` or `54`.
- Tags, enumeration values and mask bits are named from tables that follow the KMIP specification
  (1.0 to 2.1). The names show without any interpretation, and the editors take them: a value as
  `Get`, a mask as `Encrypt | Decrypt`, a tag as `Operation` or `42005C`, optionally with a type.
- Interpreter: request and response messages (header, batch count, what each batch item needs and
  how it ended), attributes whose value is read by their name, key blocks, and certificate values
  and key material in DER expanded through the BER decoder. Rule set `kmip`.
- Out of scope: the JSON and XML encodings of KMIP, and per-operation payload schemas.

### 4.6 Later formats

| Format | Notes |
|---|---|
| OpenSSH keys | Public key lines, `openssh-key-v1` private keys, certificates. |
| OpenPGP | Packets and ASCII armor (armor is another wrapper, with CRC24). |
| MessagePack | Close to CBOR in shape; reuses most of the value editors. |
| Protocol Buffers | Wire-format view without a schema (field numbers and wire types only); names need a `.proto` or descriptor set. |

## 5. User interface

Built with `ratatui` and `crossterm`.

```
┌ cert.pem │ token.jwt* │ msg.cose │ untitled-1 ────────────────────────────────────────┐
│ Tree                                 │ Detail                                         │
│ ▾ PEM CERTIFICATE                    │ serialNumber  INTEGER                          │
│   ▾ Certificate  SEQUENCE (3)        │ value   0x04A1...  (decimal ...)               │
│     ▾ tbsCertificate  SEQUENCE (8)   │ offset  15  header 2  length 16                │
│       ▸ version  [0]                 │ decoded ✓   valid ✓ DER   verified –           │
│       • serialNumber  INTEGER  04A1… ├────────────────────────────────────────────────┤
│       ▸ signature  SEQUENCE (2)      │ Hex                                            │
│       ▸ issuer  SEQUENCE (4)         │ 00000000 30 82 03 4A 30 82 02 32 A0 03 02 01 … │
│                                      │ 00000010 02 10[04 A1 … ]30 0D 06 09 2A 86 48 … │
├──────────────────────────────────────┴────────────────────────────────────────────────┤
│ X.509 Certificate · DER · 846 bytes · 2 warnings        ? help  / search  : command   │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

The hex pane colours header bytes and content bytes of the selected node differently. Moving the
cursor in the hex pane selects the deepest node covering that byte.

### 5.1 Keys (defaults, remappable from a config file)

| Key | Action |
|---|---|
| `↑` `↓` | Previous / next visible node |
| `←` | Collapse, or go to parent |
| `→` | Expand, or go to first child |
| `PgUp` `PgDn` `Home` `End` | Scroll, first, last |
| `Shift+→` / `Shift+←` | Expand / collapse the whole subtree |
| `Tab` | Cycle focus: tree, detail, hex |
| `Alt+←` `Alt+→`, or `,` `.` | Previous / next file |
| `Alt+1`..`9` | Switch to that file |
| `Ctrl+O` `Ctrl+N` `Ctrl+S` `Ctrl+W` | Open, new, save, close |
| `S` | Save as: choose a name and an encoding (binary, PEM, Base64, hex) |
| `Enter` / `e` | Edit with the default editor for this node |
| `E` | Choose editor (hex, text, number, ...) |
| `a` / `i` / `o` | Add child / insert sibling before / insert sibling after |
| `d` | Delete node |
| `t` | Change tag or type |
| `c` | Canonicalise subtree (DER / deterministic CBOR) |
| `C` | Write new and changed nodes in canonical form, or in the style of the file (per document) |
| `Alt+↑` `Alt+↓`, or `K` `J` | Move node among its siblings |
| `y` / `Y` | Copy node / copy as... (hex, Base64, PEM, value text, path) |
| `p` / `P` | Paste after / paste as child |
| `l` | Load node content from a file |
| `w` | Write node (or its content) to a file |
| `x` | Decode content as... (nested decoding, or remove it) |
| `f` | Choose format and interpretation for the document |
| `/` `n` `N` | Search, next, previous |
| `g` | Go to offset |
| `v` | Validate: list the problems and jump to one; `V` verify signature |
| `u` / `Ctrl+R` | Undo / redo |
| `:` | Command palette (every action, fuzzy-matched) |
| `?` | Help |
| `q` | Quit (asks about unsaved files) |

### 5.2 Editors

The format proposes editors for a node; the first is the default and raw hex is always available.

| Value | Editor |
|---|---|
| INTEGER, CBOR ints, JSON numbers, ENUMERATED | Number: decimal or `0x` hex, arbitrary size; named values where an interpreter supplies them |
| Strings (UTF8String, PrintableString, tstr, JSON strings) | Text, checked against the type's character set |
| OCTET STRING, bstr, unknown content | Hex editor with ASCII column; load from file |
| BIT STRING | Hex plus unused-bits count; named-bit checklist when known (keyUsage) |
| OBJECT IDENTIFIER | Dotted form or name, with completion from the registry |
| UTCTime, GeneralizedTime, epoch times | Date-time text, validated |
| BOOLEAN, NULL, simple values | Toggle / pick |
| Tag or header | Class, number, constructed flag; CBOR tag number |
| Any node | Raw hex of the whole encoding, re-parsed on commit |

Invalid input is rejected in the editor with a message; "commit anyway" is offered where the bytes
can still be encoded, since producing malformed test inputs is a legitimate use.

### 5.3 Create, copy, paste, load

- **New file**: choose a format, get an empty document; `a` opens the template list (SEQUENCE, SET,
  INTEGER, ..., or map/array for CBOR and object/array for JSON). Interpreter templates (an empty
  AlgorithmIdentifier, a COSE_Sign1 skeleton) come with the semantic milestone.
- **Clipboard**: an internal clipboard holds subtrees with their format. The system clipboard
  (`arboard`) carries text: copy produces hex, Base64, PEM or value text; paste runs through wrapper
  detection, so hex or Base64 from a log or API response becomes nodes.
- **Pasting across formats** embeds the pasted bytes as a byte-string value and marks it as an
  embedded document, rather than attempting a conversion.
- **Load from file**: replace a node's content, or insert the file's content as new nodes, with the
  same wrapper detection as open.

### 5.4 Search

Incremental, over field names, type names, text values, numbers, OIDs (dotted or by name) and hex
byte patterns. Scope is the current document including embedded documents; hits are marked in the
tree and stepped through with `n` / `N`.

## 6. Validation and verification

- `Diagnostic { severity, rule_id, message, node, byte_range }`, shown inline in the tree (a marker),
  in the detail pane, and in a per-document problems list.
- Rule sets are named and reported separately: `ber` (well-formedness), `der`, `x509`, `cose`,
  `jws`, ...
- Verification is opt-in (`V`) and needs a key: from another open file, a file on disk, or the
  structure itself (self-signed certificate, embedded `x5chain` / `jwk`). The result states exactly
  what was checked ("signature over tbsCertificate verifies with key from issuer.pem") and never
  implies trust in a chain. Uses RustCrypto crates behind a `verify` feature.

## 7. Robustness

- No panics on any input. Limits on nesting depth, declared lengths (checked against remaining
  bytes) and total node count; lengths never drive allocation directly.
- Property tests: for every format, `encode(decode(bytes)) == bytes` on unmodified input, and
  decode-edit-encode-decode yields the edited tree.
- Fuzz targets (`cargo-fuzz`) for each decoder and wrapper.
- Corpus tests with real-world samples: certificates and CRLs, BER-encoded CMS with indefinite
  lengths, RFC 8152/9052 COSE examples, RFC 7515/7516/7520 JOSE examples, the RFC 8949 appendix A
  vectors.
- UI tests using ratatui's `TestBackend` with key-sequence scripts and buffer snapshots (`insta`).
- Private keys: never written to logs or crash output; saving is atomic (temporary file, then
  rename).

## 8. Dependencies

| Purpose | Crate |
|---|---|
| TUI | `ratatui`, `crossterm` |
| Big integers | `num-bigint` |
| Base64 | `base64` |
| Clipboard | `arboard` |
| Arguments, errors | `clap`, `thiserror`, `anyhow` |
| Tests | `proptest`, `insta`, `cargo-fuzz` |
| Verification (optional) | RustCrypto: `rsa`, `p256`, `p384`, `ed25519-dalek`, `sha2`, `hmac` |

BER, CBOR and JSON parsing are written in the project: the requirement to keep offsets, original
encodings and partial results rules out the usual decoding crates.

## 9. Milestones

**M1 - Skeleton.** Core model (document, arena, spans, diagnostics), registry, hex wrapper, BER
decoder. TUI with tabs, tree, detail and hex panes, navigation, multiple files from the command line.
*Done when* a DER certificate opens and can be browsed with correct hex highlighting.

**M2 - Wrappers and detection.** PEM, Base64, Base64url; embedded-document mechanism; detection
ranking and the "decode as" dialogs; heuristic nested decoding of OCTET/BIT STRINGs; search; go to
offset. *Done when* a PEM bundle opens as several certificates and `encode(decode(x)) == x` holds
over the corpus.

**M3 - Editing.** Edit operations with undo/redo, re-encoding with preserved styles, value editors,
add/delete/move, new file, templates, clipboard, load and write node content, save and save-as.
*Done when* a certificate-shaped structure can be built from an empty file and saved as PEM.

**M4 - CBOR and JSON.** Both generic formats with their editors and rule sets; `jose_compact`.
Structural COSE and JOSE recognition (message parts, protected headers and segments expanded,
`x5chain` / `x5c` into BER). OID registry and DER rule set. **First release.**

**M5 - Semantic views.** Schema tables and matcher; X.509, CSR, CRL, key formats, CMS; COSE headers
and algorithms, COSE_Key, CWT; JWK, JWT claims. Interpreter-specific rules and templates. Signature
and MAC verification. **Second release.**

**M6 - KMIP TTLV.** Format, tag and enumeration tables, message interpretation.

**M7 - User schemas.** ASN.1 module files in the basic notation (see 3.4), compiled to schema
tables; then CDDL.

**Later.** OpenSSH, OpenPGP, MessagePack, Protocol Buffers (with `.proto` schemas); diff
between two documents; key map and theme configuration; mouse support.

## 10. Decisions

1. **Name.** The package and binary are called `enctree`.
2. **Length forms on edit.** Ancestors of an edited node keep their original length form where it
   still fits; canonical form is applied only on request (section 3.3).
3. **Signed content.** Editable without a lock; the signature node is flagged as no longer matching
   (section 3.3).
4. **User schemas.** Real ASN.1 module files, basic notation only, and CDDL; parsed in the project,
   not with `rasn-compiler` (section 3.4).
