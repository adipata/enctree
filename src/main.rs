use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use enctree::core::Source;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::{self, App};

/// Inspect and edit encoded cryptographic structures (ASN.1 BER/DER, PEM) in the terminal.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Files to open, each in its own tab: binary, PEM, Base64 or hex text.
    /// Without any, an empty file is started.
    files: Vec<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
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
