use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use enctree::core::Source;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::{self, App};

/// Inspect and edit encoded cryptographic structures (ASN.1 BER/DER, PEM, CBOR and COSE, JSON
/// and JOSE, KMIP TTLV) in the terminal.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Files to open, each in its own tab: binary, PEM, Base64 or hex text.
    /// Without any, an empty file is started.
    files: Vec<PathBuf>,

    /// A file of object identifier names to add to the built-in ones: one
    /// per line, the dotted identifier, a name, and optionally a
    /// description. Without this option, `oids.txt` in the `enctree`
    /// configuration directory is read when it exists.
    #[arg(long, value_name = "FILE")]
    oids: Option<PathBuf>,

    /// A schema of your own to read documents with: an ASN.1 module file
    /// (basic notation, as in the RFCs) for BER and DER, or a CDDL file
    /// (`.cddl`) for CBOR. May be given several times; ASN.1 modules can
    /// import from each other. The types appear under `f`, and a document
    /// that fits one is read as it. The `.asn`, `.asn1` and `.cddl` files
    /// in `schemas` in the `enctree` configuration directory are loaded
    /// as well.
    #[arg(long, value_name = "FILE")]
    schema: Vec<PathBuf>,

    /// Print what the schemas define and what in them could not be read,
    /// and exit.
    #[arg(long)]
    check_schemas: bool,
}

/// Compiles the user's schemas: those of the configuration directory,
/// then those named on the command line.
fn load_schemas(chosen: &[PathBuf]) -> Result<enctree::interpret::user::Schemas> {
    use enctree::interpret::user;
    let mut paths = user::default_dir().map_or_else(Vec::new, |dir| user::files_in(&dir));
    paths.extend(chosen.iter().cloned());
    user::load(&paths).map_err(anyhow::Error::msg)
}

/// Adds the user's object identifier names to the registry.
fn load_oids(chosen: Option<&PathBuf>) -> Result<()> {
    let path = match chosen {
        Some(path) => path.clone(),
        // The default file is optional.
        None => match enctree::oid::default_path().filter(|p| p.exists()) {
            Some(path) => path,
            None => return Ok(()),
        },
    };
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    enctree::oid::load(&text)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("in {}", path.display()))?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    load_oids(args.oids.as_ref())?;
    let schemas = load_schemas(&args.schema)?;
    if args.check_schemas {
        if schemas.summary.is_empty() {
            println!("no schemas");
        }
        schemas.summary.iter().for_each(|line| println!("{line}"));
        for interpreter in &schemas.interpreters {
            for kind in interpreter.kinds() {
                println!("  {}", kind.name);
            }
        }
        schemas
            .warnings
            .iter()
            .for_each(|line| println!("warning: {line}"));
        return Ok(());
    }
    let schema_warnings = schemas.warnings.len();
    let mut registry = Registry::builtin();
    registry.add_interpreters(schemas.interpreters);
    let opts = DecodeOpts::default();

    let mut docs = Vec::new();
    for path in args.files {
        let bytes =
            std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let source = Source {
            path: Some(path),
            bytes,
        };
        docs.push(registry.open(source, &opts));
    }

    if docs.is_empty() {
        let format = registry.creatable().first().map(|f| f.id());
        let format = format.context("no format in this build can start a new file")?;
        docs.push(registry.new_document(format));
    }

    let mut app = App::new(registry, docs);
    if schema_warnings > 0 {
        app.message = Some(format!(
            "schemas: {schema_warnings} warnings; run with --check-schemas to see them"
        ));
    }
    #[cfg(feature = "clipboard")]
    {
        app.clipboard = Box::new(tui::clipboard::SystemClipboard::default());
    }
    tui::run(app).context("terminal error")?;
    Ok(())
}
