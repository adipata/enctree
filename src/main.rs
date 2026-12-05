use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use enctree::core::Source;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;
use enctree::tui::{self, App};

/// Inspect encoded cryptographic structures (ASN.1 BER/DER, PEM) in the terminal.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Files to open, each in its own tab: binary, PEM, Base64 or hex text.
    #[arg(required = true)]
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

    tui::run(App::new(registry, docs)).context("terminal error")?;
    Ok(())
}
