# enctree

`enctree` ("encoding tree") is a full-screen terminal application for viewing, navigating, editing
and creating encoded cryptographic structures. It shows a file as a tree next to a hex view, names
the fields of the structures it knows (certificates, keys, CMS, COSE, JOSE, KMIP), and writes an
unmodified file back byte for byte.

![The main screen: tree, detail and hex panes with a certificate open](docs/screenshots/overview.png)

*The main screen. The tree is on the left, the detail of the selected node and the hex view of its
bytes are on the right.*

## What it reads

| Layer | Supported |
|---|---|
| Text wrappers | PEM (bundles included), Base64, Base64url, hex text and hex dumps (`xxd`, `hexdump -C`) |
| Formats | ASN.1 BER and DER, CBOR, JSON, compact JOSE (`a.b.c` tokens), KMIP TTLV |
| ASN.1 meanings | X.509 certificates, certificate requests, CRLs, public and private key formats (PKCS), CMS / PKCS#7 |
| CBOR meanings | COSE messages and headers, COSE_Key, CWT claims |
| JSON meanings | JWS, JWT claims, JWK and JWK sets |
| KMIP | Request and response messages, with tag and enumeration names |
| Raw keys | ML-DSA, ML-KEM, SLH-DSA, EC, Ed25519/Ed448, X25519/X448, HSS/LMS and XMSS keys, split into their parts (see [Keys without an encoding](#keys-without-an-encoding)) |
| Your own | ASN.1 modules for BER/DER and CDDL files for CBOR (see [Schemas](#schemas-of-your-own)) |

The format is detected when a file is opened, and you can always choose another reading with `f`.

## Features

- **Several files at once**, each in its own tab.
- **Tree, detail and hex panes.** The hex pane highlights the bytes of the selected node, and moving
  the cursor in the hex pane selects the deepest node that covers that byte.
- **Nested decoding across formats.** A DER certificate inside a COSE `x5chain` header, a JWS
  segment, or an OCTET STRING that holds DER opens in place with the right decoder. Use `x` to
  decode the content of any node as something else.
- **Editing.** Change values with an editor that fits the field (number, text, hex, OID, time,
  boolean), change tags, add, delete, move, copy and paste nodes, with undo and redo. Lengths of the
  enclosing structures are rewritten for you.
- **Creating from nothing.** Start a new file, choose a format, and add elements from templates.
- **Lossless.** Nothing is normalised on load. A file that you did not change saves back exactly as
  it was, including non-canonical encodings. Canonical form (DER, deterministic CBOR) is applied only
  when you ask for it.
- **Malformed input still opens.** You get a partial tree with the problems marked, not a refusal.
- **Three separate verdicts.** *Decoded* (it parsed), *valid* (it follows the rules of DER, X.509,
  COSE and so on) and *verified* (a signature or MAC was checked against a key) are reported
  separately and never merged into one "OK".
- **Search** over names, types, values, OID names and hex bytes.
- **OID names**, built in and from your own file.

`enctree` is not a CA. Editing a signed structure invalidates its signature, and the tool tells you
so. `s` signs it again with a key you give ([Signing again](#signing-again)); it issues nothing and
decides nothing about names, validity or extensions.

## Install

### Download a binary

Release builds are attached to the [GitHub releases](https://github.com/adipata/enctree/releases)
of this repository when a `v*` tag is pushed. Each archive holds a single self-contained executable.

| Platform | Archive |
|---|---|
| Linux x86_64 (static) | `enctree-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (static) | `enctree-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `enctree-<version>-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `enctree-<version>-x86_64-apple-darwin.tar.gz` |
| macOS universal | `enctree-<version>-universal-apple-darwin.tar.gz` |
| Windows x86_64 | `enctree-<version>-x86_64-pc-windows-msvc.zip` |

Check the download against `SHA256SUMS` from the same release, unpack it, and put `enctree` on your
`PATH`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf enctree-<version>-x86_64-unknown-linux-musl.tar.gz
install enctree-<version>-x86_64-unknown-linux-musl/enctree ~/.local/bin/
```

The binaries are not code signed or notarized, so macOS and Windows may ask for confirmation the
first time you run one.

### Build from source

You need a recent stable Rust toolchain (the package uses the 2024 edition).

```sh
git clone https://github.com/adipata/enctree
cd enctree
cargo install --path .
```

Formats and optional parts are Cargo features, all on by default: `ber`, `pem`, `cbor`, `json`,
`jose`, `ttlv`, `clipboard` (system clipboard), `verify` (signature and MAC checks), `sign`
(signing again) and `r2` (keys held by r2). For example, a build without the cryptography and clipboard dependencies:

```sh
cargo install --path . --no-default-features --features ber,pem,cbor,json,jose,ttlv
```

## Usage

```
enctree [OPTIONS] [FILES]...
```

Each file opens in its own tab. A file can be binary, PEM, Base64 or hex text. Without any file,
`enctree` starts an empty one.

```sh
enctree cert.pem                       # a certificate
enctree chain.pem token.jws msg.cose   # several files, one tab each
enctree response.ttlv                  # a KMIP message
enctree                                # start a new, empty file
```

| Option | Meaning |
|---|---|
| `--oids <FILE>` | A file of OID names to add to the built-in ones. Without it, `oids.txt` in the configuration directory is read when it exists. |
| `--schema <FILE>` | A schema of your own: an ASN.1 module file for BER/DER, or a `.cddl` file for CBOR. May be given several times. |
| `--check-schemas` | Print what the loaded schemas define and what in them could not be read, then exit. |
| `-h`, `--help` | Print help. |
| `-V`, `--version` | Print the version. |

### A first session

1. Open a file: `enctree cert.pem`.
2. Move through the tree with the arrow keys. `→` expands a node or goes to its first child, `←`
   collapses it or goes to its parent. `Shift+→` expands a whole subtree.
3. Press `Tab` to move the focus between the tree, the detail pane and the hex pane.
4. Press `/` and type a name, a value, an OID name or hex bytes to search. `n` and `N` step through
   the hits.
5. Press `v` to list every problem found in the file, and `V` to check signatures with the keys at
   hand.
6. Press `Enter` on a value to edit it, `u` to undo, `Ctrl+S` to save.
7. Press `?` at any time for the list of keys, and `q` to quit.

## Keys

### Moving around

| Key | Action |
|---|---|
| `↑` `↓` | Previous / next visible node |
| `←` | Collapse, or go to the parent |
| `→` | Expand, or go to the first child |
| `PgUp` `PgDn` `Home` `End` | Page up and down, first, last |
| `Shift+→` / `Shift+←` | Expand / collapse the whole subtree |
| `Tab` / `Shift+Tab` | Cycle the focus: tree, detail, hex |
| `/` | Search names, types, values, OID names, hex bytes |
| `n` / `N` | Next / previous search hit |
| `Esc` | Clear the search hits |
| `g` | Go to an offset (decimal or `0x` hex) |
| `?` | Help |
| `q` | Quit |

In the hex pane the arrow keys move the byte cursor, and the deepest node covering that byte is
selected.

### Files

| Key | Action |
|---|---|
| `Alt+←` `Alt+→`, or `,` `.` | Previous / next file |
| `Alt+1`..`9` | Switch to that file |
| `Ctrl+O` | Open a file |
| `Ctrl+N` | New file |
| `Ctrl+S` | Save |
| `S` | Save as: choose a name and an encoding (binary, PEM, Base64, hex) |
| `Ctrl+W` | Close the file |
| `f` | Choose how the file is read (format), and what as (interpretation) |

### Editing

| Key | Action |
|---|---|
| `Enter` or `e` | Edit the value with the default editor for the node |
| `E` | Choose an editor (hex, text, number, ...) |
| `t` | Change the tag, key or label |
| `a` / `i` / `o` | Add inside / before / after the node, from a list of templates |
| `d` or `Delete` | Delete the node |
| `Alt+↑` `Alt+↓`, or `K` `J` | Move the node among its siblings |
| `y` / `Y` | Copy the node / copy as hex, PEM, ... |
| `p` / `P` | Paste after / inside |
| `l` / `w` | Load the node's content from a file / write the node to a file: its bytes, or a text dump of it and everything under it |
| `x` | Decode the content as... (nested decoding), or remove that decoding |
| `c` | Canonicalise the node and everything under it (DER, deterministic CBOR) |
| `C` | Switch between writing new and changed nodes in canonical form or in the style of the file |
| `u` / `Ctrl+R` | Undo / redo |

### Exporting a node as text

`w` on a node, a file name, then **A text dump of the node and what is under it** writes the subtree
as a table: where each node starts, the length of its content, the bytes its length is written in,
and its name, type and value. Long values are wrapped under their node.

```
Offset|Length|LenByte|
======+======+=======+==========================================================================================
   125|    89|      1|   subjectPublicKeyInfo SEQUENCE :
   127|    19|      1|      algorithm SEQUENCE : (id-ecPublicKey)
   129|     7|      1|         algorithm OBJECT IDENTIFIER : 'id-ecPublicKey (1.2.840.10045.2.1)'
   138|     8|      1|         parameters OBJECT IDENTIFIER : 'prime256v1 (1.2.840.10045.3.1.7)'
   148|    66|      1|      subjectPublicKey BIT STRING :
      |      |       |         Unused bits: 0 : 041b7e4f4e497defca7af60af5c26ee6bd2522b967eb7b5
      |      |       |         aac7bae6f4755cfbcbd1bde5a908e40a53d1fef6ed741d748aed04516111daaa
      |      |       |         ce85057c0da1c9b6f75
```

Offsets count from the start of the file, also inside content that is decoded in place (an
extension value, the parts of a key). What is carried as Base64 or hex text has offsets of its own,
and a line in the table says where they start. Content that is only a guess (`→ BER?`) is included
when it is open in the tree.

### Checking

| Key | Action |
|---|---|
| `v` | Validate: list every problem in the file and jump to one |
| `V` | Verify signatures and MACs with the keys at hand, or in r2 |
| `s` | Sign again (X.509, JWS, COSE): key file or r2 |

![Editing a value in place](docs/screenshots/editing.png)

*Editing a value. The editor fits the field, and the lengths of the enclosing structures follow.*

## Validation and verification

`v` runs the rules that apply to the file: DER for ASN.1, deterministic encoding for CBOR, duplicate
keys for JSON, and the rules of the structure itself (X.509, CMS, COSE, JOSE, KMIP). The result is a
list of problems that you can jump to.

`V` checks signatures and MACs. A key that the structure itself names is tried first (a self-signed
certificate, a COSE `x5chain`, a JOSE `jwk`), then the public keys found in the other open files. To
verify a certificate against its issuer, open both:

```sh
enctree leaf.pem issuer.pem
```

The result says exactly what was checked. It does not judge whether a key should be trusted.
Supported algorithms are RSA PKCS#1 v1.5 and PSS, ECDSA on P-256, P-384 and P-521, Ed25519 and HMAC;
Ed448 with a key in r2.
Structures that need decryption (JWE, COSE_Encrypt, CMS EnvelopedData) are not verified.
![The result of verifying a signature, with the three verdicts](docs/screenshots/verify.png)

*Verification. Decoded, valid and verified are reported separately.*

### Signing again

After a change, `s` makes a new signature or MAC over what the structure protects as it is now,
with the algorithm the structure names, and puts it in place of the old one. It works on:

- X.509: a certificate, a certification request, a CRL (`signatureAlgorithm`),
- JWS, compact (a JWT) or JSON (`alg` in the header), signatures and `HS256`-style MACs,
- COSE_Sign1, COSE_Sign and COSE_Mac0 (`alg` in the headers), unless the payload is detached.

The dialog asks where the key comes from:

- a key in a file open in another tab,
- a key file given by its path,
- a key held by [r2](https://github.com/adipata/r2), see below.

A key file is a PKCS#8 private key (PEM `PRIVATE KEY` or DER) for a signature, or a JWK (`oct`) or
symmetric COSE_Key for a MAC.

```sh
enctree leaf.pem issuer.pem issuer-key.pem
```

The keys that can make the signature as it is come first. The key the structure expects is marked
`✓`: the issuer's, when its certificate is open, or the certificate's own when it is self-signed. A
key known to be another one is marked `!`. The new signature is verified at once, and `u` takes it
back. RSA (PKCS#1 v1.5 and PSS), ECDSA on P-256, P-384 and P-521, and Ed25519 keys can sign, with
SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512; secret keys make HMACs. Where the algorithm names a
curve (JOSE `ES256`), only keys on that curve are listed. Encrypted PKCS#8 files are not read:
decrypt them first (`openssl pkcs8 -in key.pem -out plain.pem`). CMS signatures are not made again.

#### Another key type, another algorithm

A key of another type than the one that signed can sign too, for example the RSA key of a CA for a
certificate that was self-signed with an EC key. Such keys are listed after the others, ending in
`…`. Choosing one opens the list of the algorithms it can make, the usual one first: RSA with
PKCS#1 v1.5 padding and the hash the structure uses now, ECDSA with the hash that goes with the
curve of the key. **Sign … under another algorithm…** opens the same list for a key that fits
already, to change only the hash or the padding.

enctree then writes the algorithm into the structure and signs the result:

| Format | What is rewritten |
| --- | --- |
| Certificate, CRL | `signature` in the signed body and `signatureAlgorithm` beside it, then `signatureValue` |
| Certification request | `signatureAlgorithm`, then `signature` |
| JWS | `alg`, in the protected header if it is there, else in `header`; then the signature |
| COSE | `alg` (label 1), in the protected header if it is there, else in the unprotected one; then the signature or tag |

Nothing else changes. `issuer`, the authority key identifier, and header fields that name the old
key (`kid`, `jwk`, `x5c`, `x5chain`) stay as they are: edit them yourself where they should follow.
That is why a certificate that was self-signed is reported as signed with a key that is not the
expected one. One `u` takes the algorithm and the signature back together.

A JWS can move between any two algorithms, MACs included. In COSE a signature stays a signature and
a MAC a MAC, because COSE_Sign1 and COSE_Mac0 are different structures. A structure whose algorithm
enctree does not know (a certificate signed with ML-DSA, say) can be signed this way under one it
does.

### Keys in r2

[r2](https://github.com/adipata/r2) is an operator console for keys in HSMs and other providers.
Its local HTTP API lets enctree sign and verify with keys that never leave r2. In r2, log in to the
provider and start the API:

```
r2> login prodhsm
r2> api start
```

In enctree:

- `s`, then **Sign with a key in r2…** lists the keys in r2 that fit the algorithm (private keys,
  or secret keys for a MAC such as a JWT with `HS256`), the expected one first, then the keys of
  another type, ending in `…`: those open the list of algorithms they can make, as above. Type to
  filter the list. **Sign with a key in r2, under another algorithm…** opens that list for every key.
- `V`, then **Check with a key in r2…** checks what enctree could not verify by itself with a key
  r2 holds: a public key, a certificate, or a secret key for a MAC (JWS `HS256`, COSE_Mac0). Ed448
  is verified this way too.

The first time, enctree asks for the address of the API (`http://localhost:7272` unless r2 was
started on another one) and keeps it until it ends. It asks for the API key only when r2 wants one
(started with `--key` or on an address other than loopback); the key is new at every `api start`
and is kept in memory only.

What to expect:

- r2 answers while it waits at its prompt. Until then the status line says `waiting for r2…`, for
  30 seconds at most. A request is never sent twice: if no answer comes, r2 may still make the
  signature when it is back at its prompt, and its console says so.
- For RSA and ECDSA only the digest goes to r2 (`prehashed`), so the size of the certificate or CRL
  does not matter. Ed25519 and Ed448 sign the message itself, which must fit in r2's limit of 1 MiB.
- Errors show r2's own message and hint, for example that the provider is logged out.
- The API is plain HTTP. On an address other than loopback, the API key, the data and the
  signatures cross the network unencrypted.

### One layer for cryptographic services

Signing and verifying go through two traits in `enctree::crypto`: `Signer` (name, public key,
supported algorithms, sign) and `Verifier` (name, supported algorithm and key, verify). The built-in
implementations are a PKCS#8 key, in-process checks with the RustCrypto crates, and r2
(`crypto::r2`: `R2Key`, `R2Verifier`). Another service (PKCS#11 directly, a PKI's REST API) is
another implementation: `App::verifier` takes its verifier, and `App::signers` lists its signers
beside the keys in files.

`scripts/r2-live-test.sh /path/to/r2` runs the r2 client against a real r2; the other tests use a
stand-in for its API.

## Configuration

`enctree` reads its configuration from `$XDG_CONFIG_HOME/enctree/`, or `~/.config/enctree/` when
`XDG_CONFIG_HOME` is not set. Everything in it is optional.

| Path | Purpose |
|---|---|
| `~/.config/enctree/oids.txt` | Your OID names, read at start unless `--oids` is given |
| `~/.config/enctree/schemas/` | Your schemas: every `.asn`, `.asn1` and `.cddl` file is loaded at start |

The directory is found through the `HOME` variable, on Windows as well. Where `HOME` is not set,
use `--oids` and `--schema`.

### OID names

One entry per line: the dotted identifier, a name without spaces, and optionally a description.
Blank lines and lines that start with `#` are skipped. Your entries win over the built-in ones.

```
# ~/.config/enctree/oids.txt
1.3.6.1.4.1.99999.1    acmeDeviceId       ACME device identifier
1.3.6.1.4.1.99999.2    acmePolicy
```

The names appear in the tree, can be searched for, and can be typed in the OID editor in place of
the numbers.

### Schemas of your own

A schema names the fields of structures that `enctree` does not know.

- **ASN.1** modules in the basic notation, as printed in the RFCs, for BER and DER. Prose around a
  module is passed over, so the text of an RFC can often be used as it is. Modules can import from
  each other. Types are named `Module.Type`.
- **CDDL** files (`.cddl`) for CBOR. Kinds are named `file#rule`.

Put the files in `~/.config/enctree/schemas/`, or name them on the command line:

```sh
enctree --schema acme.asn --schema acme-token.cddl message.der
```

The types appear in the list under `f`, and a document that fits one is read as it automatically.
To see what your schemas define and what could not be read:

```sh
enctree --schema acme.asn --check-schemas
```

## Keys without an encoding

Many keys are byte strings with no encoding of their own: the parts lie at fixed offsets, and the
length says which parameter set a key belongs to. `enctree` shows each part as a node, so selecting
it highlights its bytes, and the detail pane of the key lists every part with its offset, size and
purpose.

| Key | Parts |
|---|---|
| ML-DSA public | `rho`, `t1` |
| ML-DSA private | `seed` (32 bytes), or expanded: `rho`, `K`, `tr`, `s1`, `s2`, `t0` |
| ML-KEM public | `t`, `rho` |
| ML-KEM private | seed: `d`, `z`, or expanded: `s`, `ek` (the public key, with its own parts), `h`, `z` |
| SLH-DSA public | `PK.seed`, `PK.root` |
| SLH-DSA private | `SK.seed`, `SK.prf`, `PK.seed`, `PK.root` |
| EC public point | `form`, `X`, `Y` (uncompressed or hybrid), or `form`, `X` (compressed) |
| Ed25519, Ed448 | public: `A`; private: `seed` |
| X25519, X448 | public: `u`; private: `k` |
| HSS/LMS public | `L`, `lms`, `lmots` (type codes, shown with their names), `I`, `T[1]` |
| XMSS, XMSS^MT public | `OID` (the parameter set, shown with its name), `root`, `SEED` |

RSA keys need none of this: PKCS#1 is ASN.1 and is read as such. HSS/LMS and XMSS private keys have
no standard encoding and are not read.

Keys are found in three places:

- **In a SubjectPublicKeyInfo**, also inside a certificate or a request, by the algorithm
  identifier. An EC point is named after the curve in the parameters.
- **In a private key.** For ML-DSA and ML-KEM the seed, the expanded key or both (RFC 9881,
  RFC 9935) are read from PKCS#8, and so is the older form with the bare key in the OCTET STRING.
  Ed25519 and its relatives are read from PKCS#8, and the public point from a SEC 1 EC private key.
- **In a file of their own**, such as the `key.pk` and `key.sk` some tools write. An ML-DSA or
  ML-KEM key is recognised by its exact size when the bytes also look like a key. Other keys are
  not recognised on their own, because too much else has their sizes: choose the reading with `f`.

A key whose size does not fit the algorithm that is named for it, or that holds a number out of
range, is shown with a warning. The parts can be edited as hex; after an edit the key is read
again as a whole, so a part that changes its size leaves a key of no known layout.

## Limits

- Files are read into memory. There is no streaming of very large files.
- KMIP is supported in the TTLV encoding only, not in its JSON or XML encodings.
- Verification does not cover anything that needs decryption. Ed448 is verified only with a key in r2.
- The packed polynomials inside post-quantum keys are shown as bytes, not as coefficients.
- An EC point inside a PKCS#8 private key is not named after its curve, which is given outside the
  structure that holds the point.
- Keys cannot be remapped yet, and there is no command palette.

## Development

```sh
cargo test                                           # the test suite
cargo run -- tests/data/rsa-leaf.pem                 # run from the source tree
cargo run --example dump -- tests/data/ec-pubkey.pem # print a tree without the TUI
```

The `dump` example prints the tree of each file, which is handy for scripts and bug reports:

```
tests/data/ec-pubkey.pem
  PEM PUBLIC KEY    -> BER via Base64
    SubjectPublicKeyInfo  SEQUENCE    [public key (SubjectPublicKeyInfo)]
      algorithm  SEQUENCE    (id-ecPublicKey)
        algorithm  OBJECT IDENTIFIER  1.2.840.10045.2.1  id-ecPublicKey
        parameters  OBJECT IDENTIFIER  1.2.840.10045.3.1.7  prime256v1
      subjectPublicKey  BIT STRING  04BCDA049E7F3F20FFA63450B9C9CF6B…
```

The design, the architecture and the milestones are described in [plan.md](plan.md). Sample files of
every supported kind are in [tests/data](tests/data).

To publish a release, set the version in `Cargo.toml` and push the matching `v<version>` tag. The
[release workflow](.github/workflows/release.yml) builds, tests and attaches the binaries.
