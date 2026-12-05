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
    let registry = Registry::builtin();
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

    #[cfg_attr(not(feature = "clipboard"), allow(unused_mut))]
    let mut app = App::new(registry, docs);
    #[cfg(feature = "clipboard")]
    {
        app.clipboard = Box::new(tui::clipboard::SystemClipboard::default());
    }
    tui::run(app).context("terminal error")?;
    Ok(())
}
