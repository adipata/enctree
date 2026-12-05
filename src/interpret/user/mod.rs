//! Schemas the user supplies: ASN.1 modules for BER documents and CDDL
//! for CBOR ones. Both are compiled when the program starts and then
//! read documents the way the built-in interpreters do: their types are
//! offered beside the built-in kinds, detection proposes the ones a
//! document fits, and a string said to hold an encoding of a type opens
//! as that type.
//!
//! A schema lives as long as the program, so its names are leaked
//! instead of counted.

#[cfg(feature = "ber")]
pub mod asn1;
#[cfg(feature = "cbor")]
pub mod cddl;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::Interpreter;

/// A string that lives as long as the program. The same text is kept
/// once.
pub fn intern(text: &str) -> &'static str {
    static POOL: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    match pool.get(text) {
        Some(known) => known,
        None => {
            let leaked: &'static str = String::from(text).leak();
            pool.insert(leaked);
            leaked
        }
    }
}

/// What loading schema files gave.
#[derive(Default)]
pub struct Schemas {
    pub interpreters: Vec<Box<dyn Interpreter>>,
    /// What was read, a line per module or file.
    pub summary: Vec<String>,
    /// What was skipped or could not be resolved.
    pub warnings: Vec<String>,
}

/// The kind of schema a file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notation {
    Asn1,
    Cddl,
}

/// What a file is, by its name and failing that by its text.
pub fn notation(path: &Path, text: &str) -> Notation {
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("cddl") => Notation::Cddl,
        Some("asn" | "asn1" | "asn1c" | "mib") => Notation::Asn1,
        _ if text.contains("DEFINITIONS") && text.contains("::=") => Notation::Asn1,
        _ => Notation::Cddl,
    }
}

/// The directory whose schema files are loaded without being asked for.
pub fn default_dir() -> Option<PathBuf> {
    Some(crate::oid::default_path()?.with_file_name("schemas"))
}

/// The schema files of a directory, in the order of their names.
pub fn files_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            let extension = path.extension().and_then(|e| e.to_str());
            path.is_file() && matches!(extension, Some("asn" | "asn1" | "cddl"))
        })
        .collect();
    files.sort();
    files
}

/// Reads and compiles schema files. All the ASN.1 modules are compiled
/// together, so that they can import from each other; each CDDL file
/// stands alone.
pub fn load(paths: &[PathBuf]) -> Result<Schemas, String> {
    let mut asn1 = Vec::new();
    let mut cddl = Vec::new();
    for path in paths {
        let bytes =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        match notation(path, &text) {
            Notation::Asn1 => asn1.push((name, text)),
            Notation::Cddl => cddl.push((name, text)),
        }
    }
    compile(&asn1, &cddl)
}

/// Compiles schemas given as (file name, text).
#[cfg_attr(
    not(all(feature = "ber", feature = "cbor")),
    allow(unused_variables, unused_mut)
)]
pub fn compile(asn1: &[(String, String)], cddl: &[(String, String)]) -> Result<Schemas, String> {
    let mut schemas = Schemas::default();
    #[cfg(feature = "ber")]
    if !asn1.is_empty() {
        super::asn1::user(asn1, &mut schemas);
    }
    #[cfg(not(feature = "ber"))]
    if !asn1.is_empty() {
        return Err("this build has no BER format to read with an ASN.1 schema".to_string());
    }
    #[cfg(feature = "cbor")]
    for (file, text) in cddl {
        cddl::user(file, text, &mut schemas)?;
    }
    #[cfg(not(feature = "cbor"))]
    if !cddl.is_empty() {
        return Err("this build has no CBOR format to read with a CDDL schema".to_string());
    }
    Ok(schemas)
}
