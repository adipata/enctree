//! What the interpretation adds to the interface: choosing what a
//! document is read as, checklists of named bits, named values, and
//! verification.

use std::sync::Arc;

use super::app::{App, Mode, PickItem, Picker};
use super::editing::{Input, PickAction, Purpose, op_for};
use crate::core::{InterpChoice, NodeId, NodePath};
use crate::edit::{self, EditOp, TreePath};
use crate::format::EditorKind;

impl App {
    /// The readings of the layer the cursor is in, for the `f` dialog:
    /// what detection proposes, every kind its format can be, and none.
    pub(super) fn interpretation_items(&self) -> Vec<PickItem> {
        let Some(view) = self.view() else {
            return Vec::new();
        };
        let layer = view.layer();
        let kinds = self.registry.kinds(layer.format);
        if kinds.is_empty() {
            return Vec::new();
        }
        let hosts: Arc<[NodeId]> = view
            .selected
            .as_ref()
            .map_or_else(|| Arc::from([]), |path| path.hosts.clone());
        let format = self.registry.format(layer.format).map_or("?", |f| f.name());
        let current = view
            .selected
            .as_ref()
            .and_then(|path| layer.kind_of(path.id))
            .or(layer.interp.active.first().map(|(_, kind)| *kind));
        let chosen = layer.interp.choice;
        let item = |label: String, note: &'static str, choice: InterpChoice| PickItem {
            label,
            note,
            action: PickAction::Interpret(hosts.clone(), choice),
        };
        let mut items = vec![item(
            format!("Interpret {format}: as detected"),
            if matches!(chosen, InterpChoice::Auto | InterpChoice::Host(_)) {
                "current"
            } else {
                ""
            },
            InterpChoice::Auto,
        )];
        items.extend(kinds.into_iter().map(|kind| {
            item(
                format!("Interpret {format} as {}", kind.name),
                if current == Some(kind.id) {
                    "current"
                } else {
                    ""
                },
                InterpChoice::User(kind.id),
            )
        }));
        items.push(item(
            format!("Interpret {format}: not at all, structure only"),
            if chosen == InterpChoice::Off {
                "current"
            } else {
                ""
            },
            InterpChoice::Off,
        ));
        items
    }

    pub(super) fn interpret(&mut self, hosts: &[NodeId], choice: InterpChoice) {
        let App {
            registry,
            views,
            active,
            opts,
            ..
        } = self;
        let Some(view) = views.get_mut(*active) else {
            return;
        };
        let Some(layer) = view.doc.layer_mut(hosts) else {
            return;
        };
        // What is read differently may nest differently, and undo
        // addresses nodes by position.
        view.history.clear();
        registry.set_interpretation(layer, choice);
        registry.expand_missing(layer, opts, hosts.len());
        let read = layer
            .interp
            .active
            .first()
            .and_then(|(_, kind)| registry.kind_name(layer.format, kind));
        view.doc.refinish(hosts);
        view.rebuild_rows();
        self.message = Some(match (choice, read) {
            (InterpChoice::Off, _) => "not interpreted: structure only".to_string(),
            (_, Some(name)) => format!("read as {name}"),
            (_, None) => "nothing recognised: structure only".to_string(),
        });
    }

    /// The checklist of a BIT STRING whose bits have names. Returns
    /// whether the node is one.
    pub(super) fn bit_picker(&mut self, at: &TreePath, selected: usize) -> bool {
        let Some(view) = self.view() else {
            return false;
        };
        let Some(node) = edit::node_at(&view.doc, at) else {
            return false;
        };
        let Some((layer, found)) = view.doc.resolve(&node) else {
            return false;
        };
        let reading = self.registry.read(layer);
        let Some((_, names)) = reading.notes.bits.iter().find(|(id, _)| *id == node.id) else {
            return false;
        };
        let octets = layer.content(node.id).get(1..).unwrap_or(&[]);
        let items = names
            .iter()
            .enumerate()
            .map(|(bit, name)| {
                let set = octets
                    .get(bit / 8)
                    .is_some_and(|octet| octet & (0x80 >> (bit % 8)) != 0);
                PickItem::new(
                    format!("[{}] {name}", if set { 'x' } else { ' ' }),
                    PickAction::ToggleBit {
                        at: at.clone(),
                        bit,
                    },
                )
            })
            .collect();
        let name = found.label.as_ref().map_or("bits", |l| l.name.as_str());
        self.mode = Mode::Picker(Picker {
            title: format!("{name} · Enter switches a bit, Esc closes"),
            items,
            selected,
            filter: None,
        });
        true
    }

    /// Switches one named bit and shows the checklist again. The string
    /// is written the way DER wants named bits: without trailing zeros.
    pub(super) fn toggle_bit(&mut self, at: TreePath, bit: usize) {
        let Some(view) = self.view() else { return };
        let Some(node) = edit::node_at(&view.doc, &at) else {
            return;
        };
        let Some((layer, _)) = view.doc.resolve(&node) else {
            return;
        };
        let mut octets = layer.content(node.id).get(1..).unwrap_or(&[]).to_vec();
        if octets.len() <= bit / 8 {
            octets.resize(bit / 8 + 1, 0);
        }
        octets[bit / 8] ^= 0x80 >> (bit % 8);
        while octets.last() == Some(&0) {
            octets.pop();
        }
        let unused = octets.last().map_or(0, |last| last.trailing_zeros() as u8);
        let content = [&[unused][..], &octets].concat();
        if self.run_edit(EditOp::SetValue {
            at: at.clone(),
            content,
        }) {
            self.bit_picker(&at, bit);
        }
    }

    /// The values an interpretation has names for, as choices in the
    /// editor dialog.
    pub(super) fn named_value_items(&self, at: &TreePath, node: &NodePath) -> Vec<PickItem> {
        let Some(view) = self.view() else {
            return Vec::new();
        };
        let Some(layer) = view.doc.layer(&node.hosts) else {
            return Vec::new();
        };
        let reading = self.registry.read(layer);
        let mut items = Vec::new();
        if reading.notes.bits.iter().any(|(id, _)| *id == node.id) {
            items.push(PickItem::new("named bits", PickAction::Bits(at.clone())));
        }
        if let Some((_, names)) = reading.notes.values.iter().find(|(id, _)| *id == node.id) {
            items.extend(names.iter().map(|&(value, name)| {
                PickItem::new(
                    format!("value: {name} ({value})"),
                    PickAction::NamedValue {
                        at: at.clone(),
                        value,
                    },
                )
            }));
        }
        items
    }

    pub(super) fn set_named_value(&mut self, at: TreePath, value: i64) {
        let Some(view) = self.view() else { return };
        let Some(node) = edit::node_at(&view.doc, &at) else {
            return;
        };
        let Some((layer, _)) = view.doc.resolve(&node) else {
            return;
        };
        let Some(format) = self.registry.format(layer.format) else {
            return;
        };
        match format.parse_edit(layer, node.id, EditorKind::Number, &value.to_string()) {
            Ok(edit) => {
                if let Some(op) = op_for(edit, &at) {
                    self.run_edit(op);
                }
            }
            Err(error) => self.message = Some(error.message),
        }
    }

    /// `V`: checks every signature and MAC in the file with the keys the
    /// file itself names, those in the other open files, and those in
    /// key files given earlier. Lists what was checked, with what.
    #[cfg(feature = "verify")]
    pub(super) fn verify(&mut self) {
        let outcomes = self.verify_outcomes();
        self.show_outcomes(outcomes);
    }

    /// What the program's verifier finds for the active file.
    #[cfg(feature = "verify")]
    pub(super) fn verify_outcomes(&self) -> Vec<crate::verify::Outcome> {
        use crate::core::Document;
        use crate::verify;

        let Some(view) = self.view() else {
            return Vec::new();
        };
        let name = view.doc.source.name();
        let others: Vec<(String, &Document)> = self
            .views
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != self.active)
            .map(|(_, other)| (other.doc.source.name(), &other.doc))
            .chain(self.key_files.iter().map(|(name, doc)| (name.clone(), doc)))
            .collect();
        verify::verify_with(self.verifier.as_ref(), &view.doc, &name, &others)
    }

    /// Records outcomes on the active file and lists them.
    #[cfg(feature = "verify")]
    pub(super) fn show_outcomes(&mut self, outcomes: Vec<crate::verify::Outcome>) {
        use crate::verify;

        if outcomes.is_empty() {
            self.message = Some(
                "nothing here carries a signature or MAC that this program can check".to_string(),
            );
            return;
        }
        let App {
            registry,
            views,
            active,
            ..
        } = self;
        verify::record(registry, &mut views[*active].doc, &outcomes);
        let verified = outcomes.iter().filter(|o| o.ok == Some(true)).count();
        let mut items: Vec<PickItem> = outcomes
            .iter()
            .map(|outcome| {
                let mark = match outcome.ok {
                    Some(true) => '✓',
                    Some(false) => '✗',
                    None => '?',
                };
                PickItem::new(
                    format!("{mark} {}", outcome.message),
                    PickAction::Goto(NodePath {
                        hosts: Arc::from(outcome.hosts.as_slice()),
                        id: outcome.node,
                    }),
                )
            })
            .collect();
        items.push(PickItem::new(
            "Check again with the keys in a file…",
            PickAction::KeyFile,
        ));
        #[cfg(feature = "r2")]
        items.push(PickItem::new(
            "Check with a key in r2…",
            PickAction::R2VerifyKeys,
        ));
        self.mode = Mode::Picker(Picker {
            title: format!("Verification: {verified} of {} verified", outcomes.len()),
            items,
            selected: 0,
            filter: None,
        });
    }

    #[cfg(not(feature = "verify"))]
    pub(super) fn verify(&mut self) {
        self.message = Some(
            "this build cannot verify: it was compiled without the verify feature".to_string(),
        );
    }

    pub(super) fn ask_key_file(&mut self) {
        self.mode = Mode::Input(Input::new(
            "Key file",
            "a certificate, public key, JWK, JWK set or COSE_Key; any encoding",
            String::new(),
            Purpose::KeyFile,
        ));
    }

    /// Takes the keys of a file on disk into account and verifies again.
    /// The reason when the file holds no key.
    #[cfg(feature = "verify")]
    pub(super) fn add_key_file(&mut self, path: &std::path::Path) -> Result<(), String> {
        let bytes = std::fs::read(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let source = crate::core::Source {
            path: Some(path.to_path_buf()),
            bytes,
        };
        let name = source.name();
        let doc = self.registry.open(source, &self.opts);
        if crate::verify::keys(&doc, &name).is_empty() {
            return Err(format!(
                "no certificate, public key, JWK or COSE_Key found in {}",
                path.display()
            ));
        }
        self.key_files.retain(|(known, _)| *known != name);
        self.key_files.push((name, doc));
        self.verify();
        Ok(())
    }

    #[cfg(not(feature = "verify"))]
    pub(super) fn add_key_file(&mut self, _path: &std::path::Path) -> Result<(), String> {
        Err("this build cannot verify".to_string())
    }
}
