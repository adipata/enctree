//! Prints the tree of each file given, nested documents included.
//! `cargo run --example dump -- file...`

use enctree::core::Source;
use enctree::format::DecodeOpts;
use enctree::registry::Registry;

fn main() {
    let registry = Registry::builtin();
    for path in std::env::args().skip(1) {
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("{path}: {e}");
                continue;
            }
        };
        let doc = registry.open(Source::from_bytes(bytes), &DecodeOpts::default());
        println!("{path}");
        doc.walk(|p, layer, node| {
            let mut depth = 0;
            let mut above = doc.parent_of(p);
            while let Some(a) = above {
                depth += 1;
                above = doc.parent_of(&a);
            }
            let nested = match &node.embedded {
                Some(e) => format!("  -> {}", registry.describe_embedded(e)),
                None => String::new(),
            };
            let name = node
                .label
                .as_ref()
                .map_or(String::new(), |l| format!("{}  ", l.name));
            let meaning = node
                .label
                .as_ref()
                .and_then(|l| l.meaning.as_ref())
                .map_or(String::new(), |m| format!("  ({m})"));
            let kind = layer
                .interp
                .active
                .iter()
                .find(|(root, _)| *root == p.id)
                .and_then(|(_, kind)| registry.kind_name(layer.format, kind))
                .map_or(String::new(), |k| format!("  [{k}]"));
            println!(
                "{}{name}{}  {}{meaning}{nested}{kind}",
                "  ".repeat(depth + 1),
                registry.type_name(layer, p.id),
                layer.value_summary(p.id)
            );
            for d in &node.diagnostics {
                println!("{}! {}: {}", "  ".repeat(depth + 2), d.rule_id, d.message);
            }
        });
    }
}
