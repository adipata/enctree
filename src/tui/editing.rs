//! Editing from the keyboard: value editors, adding, removing and moving
//! nodes, the clipboard, and files. The operations themselves are in
//! [`crate::edit`]; this module decides which one a key means and keeps the
//! view in step.

use std::path::{Path, PathBuf};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::app::{App, DocView, Mode, PickItem, Picker};
use super::r2::R2Job;
use crate::core::{
    Document, FormatId, InterpChoice, NodeId, NodePath, Origin, Severity, Source, Value,
};
use crate::edit::{self, Applied, EditOp, Editor, TreePath};
use crate::format::{Edit, EditorKind, hex_text, parse_hex};
use crate::registry::Candidate;
use crate::wrap::Transform;
use crate::wrap::base64::{pem_block, pem_label_problem};

/// Values larger than this are not offered as text to edit.
const MAX_EDIT_BYTES: usize = 64 * 1024;

/// What a choice in a dialog does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PickAction {
    /// Read the whole file again in this way.
    Reopen(Candidate),
    /// Decode the content of a node in this way.
    Embed(NodePath, Candidate),
    /// Remove the nested document of a node.
    Unembed(NodePath),
    /// Open an editor of this kind on a node.
    Editor(TreePath, EditorKind),
    /// Select a node: from the list of problems.
    Goto(NodePath),
    /// Create something from a template.
    Template {
        parent: TreePath,
        index: usize,
        bytes: Vec<u8>,
    },
    NewFile(FormatId),
    CopyAs(CopyAs),
    Save(PathBuf, SaveAs),
    /// Apply an operation built from a file that was loaded.
    Load(EditOp),
    /// Insert bytes of some format read from a file.
    LoadNodes {
        parent: TreePath,
        index: usize,
        format: FormatId,
        bytes: Vec<u8>,
    },
    Write(PathBuf, Vec<u8>),
    /// Read the layer reached through these hosts as something else.
    Interpret(std::sync::Arc<[NodeId]>, InterpChoice),
    /// Open the checklist of a BIT STRING with named bits.
    Bits(TreePath),
    /// Switch one named bit.
    ToggleBit {
        at: TreePath,
        bit: usize,
    },
    /// Give a number one of its named values.
    NamedValue {
        at: TreePath,
        value: i64,
    },
    /// Ask for a file with keys to verify with.
    #[cfg_attr(not(feature = "verify"), allow(dead_code))]
    KeyFile,
    /// Sign the signature target at this index with the signer at that
    /// one, both in the order `App::sign` lists them.
    /// `switch` names another algorithm for the structure to carry.
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    Sign {
        target: usize,
        signer: usize,
        switch: Option<String>,
    },
    /// List the algorithms this signer can make for this target.
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    SignAlgs {
        target: usize,
        signer: usize,
    },
    /// List the keys at hand that can sign this target under some
    /// algorithm, each leading on to the list of its algorithms.
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    SignOther {
        target: usize,
    },
    /// Ask for a file with a private key to sign with.
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    SignKeyFile,
    /// A line that only says something.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    Note,
    /// List the keys in r2 that can make the signature of this target.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    /// With `other`, every key leads on to the list of its algorithms.
    R2SignKeys {
        target: usize,
        other: bool,
    },
    /// List the algorithms this key in r2 can make for this target.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    R2SignAlgs {
        target: usize,
        reference: String,
    },
    /// Sign this target with the key r2 knows by this reference;
    /// `switch` names another algorithm for the structure to carry.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    R2Sign {
        target: usize,
        reference: String,
        switch: Option<String>,
    },
    /// List the keys in r2 that can check the signatures of the file.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    R2VerifyKeys,
    /// Check the signatures of the file with this key in r2.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    R2Verify {
        reference: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CopyAs {
    Hex,
    Base64,
    Pem,
    Value,
    Path,
}

/// How a file is written by "save as".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SaveAs {
    /// The file as it is shown: its bytes.
    Unchanged,
    /// The document inside the wrapper, as binary.
    Binary,
    Pem,
    Base64,
    Hex,
}

/// The last node copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Clip {
    format: FormatId,
    bytes: Vec<u8>,
    /// What went to the clipboard with it. When the clipboard holds
    /// something else, that was copied later and is what paste means.
    text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Purpose {
    Edit {
        at: TreePath,
        kind: EditorKind,
    },
    Open,
    KeyFile,
    SignKeyFile,
    /// Where r2's API listens.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    R2Url,
    /// The API key r2 printed when its API was started.
    #[cfg_attr(not(feature = "r2"), allow(dead_code))]
    R2ApiKey,
    SaveAs,
    PemLabel {
        path: PathBuf,
    },
    Load,
    Write,
}

/// A line of text being typed, shown in a box over the panes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub title: String,
    pub hint: String,
    pub text: String,
    /// Cursor position, in characters.
    pub cursor: usize,
    pub error: Option<String>,
    /// Text that was refused but can be written as it is: `Enter` on the
    /// same text again commits it.
    forcible: Option<String>,
    purpose: Purpose,
}

impl Input {
    pub(super) fn new(
        title: impl Into<String>,
        hint: impl Into<String>,
        text: String,
        purpose: Purpose,
    ) -> Self {
        Input {
            title: title.into(),
            hint: hint.into(),
            cursor: text.chars().count(),
            text,
            error: None,
            forcible: None,
            purpose,
        }
    }

    fn byte_at(&self, cursor: usize) -> usize {
        self.text
            .char_indices()
            .nth(cursor)
            .map_or(self.text.len(), |(i, _)| i)
    }

    fn insert(&mut self, text: &str) {
        let at = self.byte_at(self.cursor);
        self.text.insert_str(at, text);
        self.cursor += text.chars().count();
    }

    /// `Tab` in the OID editor: completes what was typed to a name from
    /// the registry, as far as the matches agree, and lists them.
    fn complete_oid(&mut self) {
        let matches = crate::oid::complete(&self.text);
        let Some(first) = matches.first() else {
            self.error = Some("no name in the registry matches".to_string());
            return;
        };
        let typed = self.text.trim().to_ascii_lowercase();
        let dotted = typed.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        // Only names that start with what was typed can extend it.
        let starting: Vec<&str> = matches
            .iter()
            .map(|e| if dotted { e.oid } else { e.name })
            .filter(|n| n.to_ascii_lowercase().starts_with(&typed))
            .collect();
        let completed = match starting.as_slice() {
            [] => first.name.to_string(),
            [only] => only.to_string(),
            [head, rest @ ..] => {
                let common = rest.iter().fold(head.len(), |len, other| {
                    head.bytes()
                        .zip(other.bytes())
                        .take(len)
                        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
                        .count()
                });
                head[..common].to_string()
            }
        };
        if matches.len() == 1 || starting.len() == 1 {
            self.error = None;
            self.hint = format!("{}  {}", first.oid, first.description);
        } else {
            let shown: Vec<String> = matches
                .iter()
                .take(6)
                .map(|e| {
                    if dotted {
                        format!("{} {}", e.oid, e.name)
                    } else {
                        e.name.to_string()
                    }
                })
                .collect();
            let more = if matches.len() > shown.len() {
                ", …"
            } else {
                ""
            };
            self.error = None;
            self.hint = format!("{}{more}", shown.join(", "));
        }
        self.cursor = completed.chars().count();
        self.text = completed;
    }

    /// Handles a key that changes the text or moves the cursor.
    fn edit(&mut self, key: KeyEvent) {
        let len = self.text.chars().count();
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if ctrl => {
                self.text.clear();
                self.cursor = 0;
            }
            KeyCode::Char('a') if ctrl => self.cursor = 0,
            KeyCode::Char('e') if ctrl => self.cursor = len,
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.insert(c.encode_utf8(&mut [0; 4]));
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                let at = self.byte_at(self.cursor);
                self.text.remove(at);
            }
            KeyCode::Delete if self.cursor < len => {
                let at = self.byte_at(self.cursor);
                self.text.remove(at);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(len),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = len,
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmAction {
    Quit,
    Close,
}

/// A question answered with `y`; any other key leaves things as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirm {
    pub question: String,
    action: ConfirmAction,
}

/// Writes a file so that it is either the old or the new content, never
/// part of each: a temporary file beside it, then a rename. An existing
/// file keeps its permissions, so a private key stays private.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("not a file name"))?
        .to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| {
        std::fs::write(&temporary, bytes)?;
        if let Ok(existing) = std::fs::metadata(path) {
            std::fs::set_permissions(&temporary, existing.permissions())?;
        }
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// A path as typed: `~/` is the home directory.
fn typed_path(text: &str) -> Option<PathBuf> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    match (text.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => Some(PathBuf::from(home).join(rest)),
        _ => Some(PathBuf::from(text)),
    }
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn child(parent: &[usize], index: usize) -> TreePath {
    parent.iter().copied().chain([index]).collect()
}

/// The operation that carries out what an editor produced for the node at
/// `at`.
pub(super) fn op_for(edit: Edit, at: &[usize]) -> Option<EditOp> {
    let (index, parent) = at.split_last()?;
    Some(match edit {
        Edit::Content(content) => EditOp::SetValue {
            at: at.to_vec(),
            content,
        },
        Edit::Header(header) => EditOp::SetHeader {
            at: at.to_vec(),
            header,
        },
        Edit::Node(bytes) => EditOp::ReplaceSubtree {
            parent: parent.to_vec(),
            index: *index,
            count: 1,
            bytes,
        },
    })
}

/// The node an operation rewrites in place, if it does.
fn in_place_target(op: &EditOp) -> Option<TreePath> {
    match op {
        EditOp::SetValue { at, .. } | EditOp::SetHeader { at, .. } => Some(at.clone()),
        EditOp::ReplaceSubtree {
            parent,
            index,
            count: 1,
            ..
        } => Some(child(parent, *index)),
        _ => None,
    }
}

/// The document a wrapper file is about: the file itself unless it is hex
/// or Base64 text or a PEM file with a single block, then what that
/// carries.
fn payload(doc: &Document) -> &Document {
    let mut current = doc;
    loop {
        let carried = match current.roots.as_slice() {
            [root] => current.node(*root).embedded.as_ref(),
            _ => None,
        };
        match carried {
            Some(embedded) if embedded.origin == Origin::Wrapper => current = &embedded.doc,
            _ => return current,
        }
    }
}

/// The label of the PEM block a file consists of, if it is one.
fn pem_label(doc: &Document) -> Option<String> {
    #[cfg(feature = "pem")]
    if let [root] = doc.roots.as_slice() {
        return crate::format::pem::block_label(doc, *root).map(str::to_string);
    }
    let _ = doc;
    None
}

impl App {
    /// Applies an operation to the active document and records it for
    /// undo. Returns whether it applied; the reason it did not is shown.
    pub(super) fn run_edit(&mut self, op: EditOp) -> bool {
        self.run_edits(std::slice::from_ref(&op))
    }

    /// Applies operations that make one action: an undo takes them back
    /// together. Stops at the first that fails.
    pub(super) fn run_edits(&mut self, ops: &[EditOp]) -> bool {
        ops.iter().enumerate().all(|(index, op)| {
            self.edit_with(in_place_target(op), |editor, view| {
                let applied = editor.apply(&mut view.doc, op)?;
                if index == 0 {
                    view.history.record(applied.inverse.clone());
                } else {
                    view.history.record_linked(applied.inverse.clone());
                }
                Ok(Some(applied))
            })
            .is_some()
        })
    }

    /// Runs something that changes the document and brings the view up to
    /// date. `target` is a node that is rewritten in place: what is open
    /// under it stays open.
    fn edit_with(
        &mut self,
        target: Option<TreePath>,
        change: impl FnOnce(&Editor, &mut DocView) -> Result<Option<Applied>, String>,
    ) -> Option<Applied> {
        let App {
            registry,
            opts,
            views,
            active,
            ..
        } = self;
        let view = views.get_mut(*active)?;
        let expansion = target.map(|t| {
            let open = view.expansion_under(&t);
            (t, open)
        });
        let editor = Editor { registry, opts };
        match change(&editor, view) {
            Ok(Some(applied)) => {
                view.after_edit(
                    registry,
                    applied.select.as_deref(),
                    expansion
                        .as_ref()
                        .map(|(t, open)| (t.as_slice(), open.clone())),
                );
                Some(applied)
            }
            Ok(None) => None,
            Err(message) => {
                // A failed undo may have left the view behind the tree.
                view.after_edit(registry, view.selected_path().as_deref(), None);
                self.message = Some(message);
                None
            }
        }
    }

    /// `u` and `U`: takes back the last action, or applies it again.
    /// An action made of several operations, such as signing under
    /// another algorithm, goes as one.
    fn undo(&mut self, redo: bool) {
        loop {
            self.undo_step(redo);
            if !self.view().is_some_and(|view| view.history.more()) {
                break;
            }
        }
    }

    fn undo_step(&mut self, redo: bool) {
        let Some(view) = self.view() else { return };
        let next = if redo {
            view.history.next_redo()
        } else {
            view.history.next_undo()
        };
        let Some(target) = next.map(in_place_target) else {
            self.message = Some(
                if redo {
                    "nothing to redo"
                } else {
                    "nothing to undo"
                }
                .to_string(),
            );
            return;
        };
        let done = self.edit_with(target, |editor, view| {
            if redo {
                view.history.redo(editor, &mut view.doc)
            } else {
                view.history.undo(editor, &mut view.doc)
            }
        });
        if done.is_some() {
            self.message = Some(if redo { "redone" } else { "undone" }.to_string());
        } else if let Some(message) = &self.message {
            self.message = Some(format!(
                "cannot {}: {message}",
                if redo { "redo" } else { "undo" }
            ));
        }
    }

    /// The selected node: its position, and its path by id.
    fn selection(&self) -> Option<(TreePath, NodePath)> {
        let view = self.view()?;
        let node = view.selected.clone()?;
        Some((view.selected_path()?, node))
    }

    /// Keys that edit. Returns whether the key was one.
    pub(super) fn edit_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('s') if ctrl => self.save(),
            KeyCode::Char('n') if ctrl => self.new_file_picker(),
            KeyCode::Char('o') if ctrl => {
                self.mode = Mode::Input(Input::new(
                    "Open file",
                    "path of the file",
                    String::new(),
                    Purpose::Open,
                ));
            }
            KeyCode::Char('r') if ctrl => self.undo(true),
            KeyCode::Up if alt => self.move_selected(false),
            KeyCode::Down if alt => self.move_selected(true),
            _ if ctrl || alt => return false,
            KeyCode::Enter | KeyCode::Char('e') => self.edit_selected(),
            KeyCode::Char('E') => self.editor_picker(),
            // The same as Alt+↑ and Alt+↓, which not every terminal sends.
            KeyCode::Char('K') => self.move_selected(false),
            KeyCode::Char('J') => self.move_selected(true),
            KeyCode::Char('t') => self.edit_tag(),
            KeyCode::Char('a') => self.template_picker('a'),
            KeyCode::Char('i') => self.template_picker('i'),
            KeyCode::Char('o') => self.template_picker('o'),
            KeyCode::Char('d') | KeyCode::Delete => self.delete_selected(),
            KeyCode::Char('u') => self.undo(false),
            KeyCode::Char('y') => self.copy(),
            KeyCode::Char('Y') => self.copy_as_picker(),
            KeyCode::Char('p') => self.paste(false),
            KeyCode::Char('P') => self.paste(true),
            KeyCode::Char('l') => self.ask_path("Load from file", Purpose::Load),
            KeyCode::Char('w') => self.ask_path("Write node to file", Purpose::Write),
            KeyCode::Char('S') => self.save_as(),
            KeyCode::Char('c') => self.canonicalise(),
            KeyCode::Char('C') => self.toggle_canonical(),
            KeyCode::Char('v') => self.problems(),
            KeyCode::Char('V') => self.verify(),
            KeyCode::Char('s') => self.sign(),
            _ => return false,
        }
        true
    }

    /// `c`: rewrites the selected node and everything under it in the
    /// canonical form of its format, as one edit.
    fn canonicalise(&mut self) {
        let Some((at, node)) = self.selection() else {
            return;
        };
        let Some(view) = self.view() else { return };
        let Some((layer, found)) = view.doc.resolve(&node) else {
            return;
        };
        let Some(format) = self.registry.format(layer.format) else {
            return;
        };
        let Some(bytes) = format.canonical(layer, node.id) else {
            self.message = Some(format!("{} has no canonical form", format.name()));
            return;
        };
        let form = format.rule_set().map_or("canonical form", |set| set.name);
        let what = format.type_name(layer, node.id);
        if bytes == layer.buffer[found.span.range()] {
            self.message = Some(format!("{what} is already in {form}"));
            return;
        }
        let Some(op) = op_for(Edit::Node(bytes), &at) else {
            return;
        };
        if self.run_edit(op) {
            self.message = Some(format!("{what} rewritten in {form}"));
        }
    }

    /// `C`: whether new and changed nodes are written in canonical form
    /// or keep the style they had.
    fn toggle_canonical(&mut self) {
        let Some(view) = self.view_mut() else { return };
        view.doc.canonical = !view.doc.canonical;
        self.message = Some(
            if view.doc.canonical {
                "new and changed nodes are written in canonical form (DER, deterministic CBOR)"
            } else {
                "new and changed nodes keep the style of the file"
            }
            .to_string(),
        );
    }

    /// `v`: every diagnostic in the file as a list; choosing one selects
    /// its node.
    fn problems(&mut self) {
        let Some(view) = self.view() else { return };
        let mut items = Vec::new();
        view.doc.walk(|path, layer, node| {
            for d in &node.diagnostics {
                let mut item = PickItem::new(
                    format!("{} {}: {}", d.severity.label(), d.rule_id, d.message),
                    PickAction::Goto(path.clone()),
                );
                item.note = self
                    .registry
                    .format(layer.format)
                    .map_or("", |format| format.name());
                items.push(item);
            }
        });
        if items.is_empty() {
            let checked = self
                .registry
                .rule_set_name(payload(&view.doc))
                .map_or(String::new(), |name| format!("; checked against {name}"));
            self.message = Some(format!("no problems found{checked}"));
            return;
        }
        self.mode = Mode::Picker(Picker {
            title: format!("Problems ({})", items.len()),
            items,
            selected: 0,
            filter: None,
        });
    }

    fn ask_path(&mut self, title: &str, purpose: Purpose) {
        if self.selection().is_none() && purpose == Purpose::Write {
            self.message = Some("nothing is selected".to_string());
            return;
        }
        if self.view().is_some() {
            self.mode = Mode::Input(Input::new(
                title,
                "path of the file",
                String::new(),
                purpose,
            ));
        }
    }

    /// `Enter`, `e`: the default editor of the selected node.
    fn edit_selected(&mut self) {
        let Some((at, node)) = self.selection() else {
            return;
        };
        // Bits with names are switched from a checklist.
        if self.bit_picker(&at, 0) {
            return;
        }
        let Some(view) = self.view() else { return };
        let Some((layer, found)) = view.doc.resolve(&node) else {
            return;
        };
        let Some(format) = self.registry.format(layer.format) else {
            return;
        };
        let kind = format.editors(layer, node.id).first().copied();
        let holds_others = !found.children.is_empty()
            || found.value == Value::Container
            || found.embedded.is_some();
        match kind {
            Some(EditorKind::Toggle) => {
                match format.parse_edit(layer, node.id, EditorKind::Toggle, "") {
                    Ok(edit) => {
                        if let Some(op) = op_for(edit, &at) {
                            self.run_edit(op);
                        }
                    }
                    Err(error) => self.message = Some(error.message),
                }
            }
            // A carrier of a nested document is edited through that
            // document; its own bytes only on request.
            Some(kind) if found.embedded.is_none() => self.open_editor(at, kind),
            _ if holds_others => {
                self.message = Some(format!(
                    "{} holds other elements: edit those, or press E for its raw encoding",
                    format.type_name(layer, node.id)
                ));
            }
            _ => self.open_editor(at, EditorKind::Raw),
        }
    }

    /// `E`: every editor that applies to the selected node.
    fn editor_picker(&mut self) {
        let Some((at, node)) = self.selection() else {
            return;
        };
        let Some(view) = self.view() else { return };
        let Some((layer, _)) = view.doc.resolve(&node) else {
            return;
        };
        let Some(format) = self.registry.format(layer.format) else {
            return;
        };
        if !format.structural() {
            self.message = Some(format!(
                "{} text has nothing to edit; edit the document inside it",
                format.name()
            ));
            return;
        }
        let mut kinds = format.editors(layer, node.id);
        if format.has_tag_editor(layer, node.id) {
            kinds.push(EditorKind::Tag);
        }
        if format.notation().is_some() && !kinds.contains(&EditorKind::Notation) {
            kinds.push(EditorKind::Notation);
        }
        kinds.push(EditorKind::Raw);
        // What the interpretation has names for comes first.
        let mut items = self.named_value_items(&at, &node);
        items.extend(kinds.into_iter().map(|kind| {
            let label = match kind {
                EditorKind::Notation => format.notation().unwrap_or(kind.label()),
                _ => kind.label(),
            };
            PickItem::new(label, PickAction::Editor(at.clone(), kind))
        }));
        self.mode = Mode::Picker(Picker {
            title: format!("Edit {} as", format.type_name(layer, node.id)),
            items,
            selected: 0,
            filter: None,
        });
    }

    /// `t`: the tag of the selected node.
    fn edit_tag(&mut self) {
        let Some((at, node)) = self.selection() else {
            return;
        };
        let has = self
            .view()
            .and_then(|v| v.doc.resolve(&node))
            .is_some_and(|(layer, _)| {
                self.registry
                    .format(layer.format)
                    .is_some_and(|f| f.has_tag_editor(layer, node.id))
            });
        if has {
            self.open_editor(at, EditorKind::Tag);
        } else {
            self.message = Some("this node has no tag to change".to_string());
        }
    }

    fn open_editor(&mut self, at: TreePath, kind: EditorKind) {
        let Some(view) = self.view() else { return };
        let Some(node) = edit::node_at(&view.doc, &at) else {
            return;
        };
        let Some((layer, found)) = view.doc.resolve(&node) else {
            return;
        };
        let Some(format) = self.registry.format(layer.format) else {
            return;
        };
        if kind == EditorKind::Toggle {
            self.edit_selected();
            return;
        }
        if kind != EditorKind::Tag && found.span.total_len() > MAX_EDIT_BYTES {
            self.message = Some(format!(
                "{} bytes are too many to type; press l to load the content from a file",
                found.span.total_len()
            ));
            return;
        }
        let text = match kind {
            EditorKind::Hex => hex_text(layer.content(node.id)),
            EditorKind::Raw => hex_text(&layer.buffer[found.span.range()]),
            _ => format.edit_text(layer, node.id, kind),
        };
        let label = match kind {
            EditorKind::Notation => format.notation().unwrap_or(kind.label()),
            _ => kind.label(),
        };
        let title = format!("{} · {label}", format.type_name(layer, node.id));
        let hint = format.edit_hint(kind);
        self.mode = Mode::Input(Input::new(title, hint, text, Purpose::Edit { at, kind }));
    }

    /// `a`, `i`, `o`: what can be created as a child, before or after the
    /// selected node.
    fn template_picker(&mut self, key: char) {
        let Some(view) = self.view() else { return };
        let selected = view.selected_path();
        let (parent, index, title) = match (&selected, key) {
            (None, _) => (TreePath::new(), 0, "Add"),
            (Some(at), 'a') => (at.clone(), edit::child_count(&view.doc, at), "Add inside"),
            (Some(at), key) => {
                let (index, parent) = at.split_last().expect("paths are not empty");
                let after = usize::from(key == 'o');
                let title = if after == 1 {
                    "Add after"
                } else {
                    "Add before"
                };
                (parent.to_vec(), index + after, title)
            }
        };
        let (layer, holder) = match edit::resolve_site(&view.doc, &parent) {
            Ok(site) => site,
            Err(message) => {
                self.message = Some(message);
                return;
            }
        };
        let Some(format) = self.registry.format(layer.format) else {
            return;
        };
        if let Some(holder) = holder
            && layer.node(holder).value != Value::Container
        {
            self.message = Some(format!(
                "{} cannot hold other elements; i and o add beside it",
                format.type_name(layer, holder)
            ));
            return;
        }
        let templates = self.registry.templates(layer, holder);
        if templates.is_empty() {
            self.message = Some(format!("nothing can be created in {} here", format.name()));
            return;
        }
        // The fields the schema still allows here go first, each to its
        // place.
        let mut items: Vec<PickItem> = Vec::new();
        if key == 'a'
            && let Some(holder) = holder
        {
            let reading = self.registry.read(layer);
            let missing = reading.notes.missing.into_iter();
            items.extend(missing.filter(|m| m.parent == holder).map(|m| {
                let action = PickAction::Template {
                    parent: parent.clone(),
                    index: m.index,
                    bytes: m.bytes,
                };
                PickItem::new(format!("field: {}", m.name), action)
            }));
        }
        items.extend(templates.into_iter().map(|t| {
            let action = PickAction::Template {
                parent: parent.clone(),
                index,
                bytes: t.bytes,
            };
            PickItem::new(t.name, action)
        }));
        let title = match (selected.is_some(), holder) {
            (true, Some(holder)) if key == 'a' => {
                format!("{title} {}", format.type_name(layer, holder))
            }
            _ => title.to_string(),
        };
        self.mode = Mode::Picker(Picker {
            title,
            items,
            selected: 0,
            filter: None,
        });
    }

    fn delete_selected(&mut self) {
        let Some((at, _)) = self.selection() else {
            return;
        };
        let (index, parent) = at.split_last().expect("paths are not empty");
        self.run_edit(EditOp::Delete {
            parent: parent.to_vec(),
            index: *index,
            count: 1,
        });
    }

    /// `Alt+↑`, `Alt+↓` (or `K`, `J`): the selected node among its siblings.
    fn move_selected(&mut self, down: bool) {
        let Some((at, _)) = self.selection() else {
            return;
        };
        let Some(view) = self.view() else { return };
        let (index, parent) = at.split_last().expect("paths are not empty");
        let last = edit::child_count(&view.doc, parent).saturating_sub(1);
        let target = match (down, *index) {
            (true, i) if i < last => i + 1,
            (false, i) if i > 0 => i - 1,
            _ => return,
        };
        self.run_edit(EditOp::Move {
            from: at.clone(),
            parent: parent.to_vec(),
            index: target,
        });
    }

    /// `y`: the selected node, for pasting here or as hex elsewhere.
    fn copy(&mut self) {
        let Some((_, node)) = self.selection() else {
            return;
        };
        let Some(view) = self.view() else { return };
        let Some((layer, _)) = view.doc.resolve(&node) else {
            return;
        };
        let Some(bytes) = edit::encoding(&view.doc, &node) else {
            return;
        };
        let clip = Clip {
            format: layer.format,
            bytes: bytes.to_vec(),
            text: hex_text(bytes),
        };
        let what = self.registry.type_name(layer, node.id);
        self.message = Some(format!(
            "copied {what} ({})",
            plural(clip.bytes.len(), "byte")
        ));
        self.clipboard.set(&clip.text);
        self.clip = Some(clip);
    }

    fn copy_as_picker(&mut self) {
        if self.selection().is_none() {
            return;
        }
        let items = [
            ("Hex", CopyAs::Hex),
            ("Base64", CopyAs::Base64),
            ("PEM", CopyAs::Pem),
            ("Value as text", CopyAs::Value),
            ("Path in the tree", CopyAs::Path),
        ]
        .into_iter()
        .map(|(label, kind)| PickItem::new(label, PickAction::CopyAs(kind)))
        .collect();
        self.mode = Mode::Picker(Picker {
            title: "Copy as".to_string(),
            items,
            selected: 0,
            filter: None,
        });
    }

    fn copy_as(&mut self, kind: CopyAs) {
        let Some((at, node)) = self.selection() else {
            return;
        };
        let Some(view) = self.view() else { return };
        let Some((layer, _)) = view.doc.resolve(&node) else {
            return;
        };
        let bytes = edit::encoding(&view.doc, &node).unwrap_or(&[]);
        let base64 = |bytes: &[u8]| {
            let style = crate::core::TextStyle {
                padding: true,
                ..Default::default()
            };
            String::from_utf8_lossy(&crate::wrap::base64::Base64.encode(bytes, &style)).into_owned()
        };
        let (text, what) = match kind {
            CopyAs::Hex => (hex_text(bytes), "hex"),
            CopyAs::Base64 => (base64(bytes), "Base64"),
            CopyAs::Pem => {
                // The label of the block the node is in, where it is in one.
                let label = pem_label(&view.doc)
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| "DATA".to_string());
                let block = pem_block(&label, bytes);
                (String::from_utf8_lossy(&block).into_owned(), "PEM")
            }
            CopyAs::Value => {
                let summary = match layer.value_details(node.id).into_iter().next() {
                    Some((_, value)) => value,
                    None => String::new(),
                };
                (summary, "value")
            }
            CopyAs::Path => {
                let mut parts = Vec::new();
                for len in 1..=at.len() {
                    if let Some(step) = edit::node_at(&view.doc, &at[..len])
                        && let Some((layer, _)) = view.doc.resolve(&step)
                    {
                        let name = self.registry.type_name(layer, step.id);
                        parts.push(format!("{name}[{}]", at[len - 1]));
                    }
                }
                (format!("/{}", parts.join("/")), "path")
            }
        };
        self.clipboard.set(&text);
        // What is on the clipboard now is text, not a node of this tree.
        self.clip = None;
        self.message = Some(format!("copied as {what}"));
    }

    /// Bytes read from text or a file as nodes for a layer of `target`
    /// format: the wrappers around them are taken off (hex, Base64, a PEM
    /// block) down to a document of that format. Text that holds another
    /// format comes back as that format.
    fn peel(&self, bytes: &[u8], target: FormatId) -> Result<(FormatId, Vec<u8>), String> {
        // Anything decodes as something; only a reading that mostly makes
        // sense is taken.
        let best = self.registry.detect(bytes).first().map(|c| c.confidence);
        if best < Some(crate::core::Confidence::Medium) {
            return Err("that is not hex, Base64, PEM or an encoding this build reads".to_string());
        }
        let doc = self
            .registry
            .open(Source::from_bytes(bytes.to_vec()), &self.opts);
        let mut current = &doc;
        loop {
            if current.format == target {
                return Ok((target, current.buffer.clone()));
            }
            let carried = match current.roots.as_slice() {
                [root] => current.node(*root).embedded.as_ref(),
                _ => None,
            };
            match carried {
                Some(embedded) if embedded.origin == Origin::Wrapper => current = &embedded.doc,
                _ => break,
            }
        }
        Ok((doc.format, doc.buffer.clone()))
    }

    /// Inserts bytes of `format` under `parent`. Bytes of another format
    /// than the layer's go in as a byte string that carries them, decoded
    /// as what they are.
    fn insert_nodes(
        &mut self,
        parent: TreePath,
        index: usize,
        format: FormatId,
        bytes: Vec<u8>,
    ) -> bool {
        let Some(view) = self.view() else {
            return false;
        };
        let target = match edit::resolve_site(&view.doc, &parent) {
            Ok((layer, _)) => layer.format,
            Err(message) => {
                self.message = Some(message);
                return false;
            }
        };
        if format == target {
            return self.run_edit(EditOp::Insert {
                parent,
                index,
                bytes,
            });
        }
        let name = |id: FormatId| self.registry.format(id).map_or(id.0, |f| f.name());
        let carrier = self.registry.format(target).and_then(|f| f.carrier(&bytes));
        let Some(carrier) = carrier else {
            self.message = Some(format!(
                "{} cannot be put into {} here",
                name(format),
                name(target)
            ));
            return false;
        };
        let (from, to) = (name(format).to_string(), name(target).to_string());
        if !self.run_edit(EditOp::Insert {
            parent: parent.clone(),
            index,
            bytes: carrier,
        }) {
            return false;
        }
        // Mark what the byte string holds, as the user's choice.
        let selectable = self.registry.format(format).is_some_and(|f| f.selectable());
        let App {
            registry,
            opts,
            views,
            active,
            ..
        } = self;
        if selectable
            && let Some(view) = views.get_mut(*active)
            && let Some(node) = edit::node_at(&view.doc, &child(&parent, index))
            && let Some(layer) = view.doc.layer_mut(&node.hosts)
        {
            let candidate = Candidate {
                wrapper: None,
                format,
                confidence: crate::core::Confidence::None,
            };
            if registry
                .embed(layer, node.id, &candidate, Origin::User, opts)
                .is_ok()
            {
                view.doc.refinish(&node.hosts);
                view.after_edit(registry, Some(&child(&parent, index)), None);
            }
        }
        self.message = Some(format!("{from} put into a byte string of {to}"));
        true
    }

    /// Where a paste or an insertion goes: after the selected node, or as
    /// its last child.
    fn insertion_point(&self, as_child: bool) -> Option<(TreePath, usize)> {
        let view = self.view()?;
        Some(match view.selected_path() {
            None => (TreePath::new(), 0),
            Some(at) if as_child => {
                let count = edit::child_count(&view.doc, &at);
                (at, count)
            }
            Some(at) => {
                let (index, parent) = at.split_last()?;
                (parent.to_vec(), index + 1)
            }
        })
    }

    /// `p`, `P`: the copied node, or text from another program.
    fn paste(&mut self, as_child: bool) {
        let Some((parent, index)) = self.insertion_point(as_child) else {
            return;
        };
        let Some(view) = self.view() else { return };
        let target = match edit::resolve_site(&view.doc, &parent) {
            Ok((layer, _)) => layer.format,
            Err(message) => {
                self.message = Some(message);
                return;
            }
        };
        let text = self.clipboard.get();
        let own = self
            .clip
            .as_ref()
            .filter(|clip| text.as_ref().is_none_or(|t| *t == clip.text));
        let (format, bytes) = match (own, text) {
            (Some(clip), _) => (clip.format, clip.bytes.clone()),
            (None, Some(text)) => match self.peel(text.as_bytes(), target) {
                Ok(found) => found,
                Err(message) => {
                    self.message = Some(format!("cannot paste: {message}"));
                    return;
                }
            },
            (None, None) => {
                self.message = Some("nothing to paste; y copies a node".to_string());
                return;
            }
        };
        self.insert_nodes(parent, index, format, bytes);
    }

    fn new_file_picker(&mut self) {
        let items: Vec<PickItem> = self
            .registry
            .creatable()
            .into_iter()
            .map(|f| PickItem::new(f.name(), PickAction::NewFile(f.id())))
            .collect();
        if items.is_empty() {
            self.message = Some("no format in this build can start a new file".to_string());
            return;
        }
        self.mode = Mode::Picker(Picker {
            title: "New file".to_string(),
            items,
            selected: 0,
            filter: None,
        });
    }

    fn add_view(&mut self, doc: Document) {
        self.views.push(DocView::new(doc));
        self.active = self.views.len() - 1;
    }

    /// `Ctrl+S`: writes the file where it came from.
    fn save(&mut self) {
        let Some(view) = self.view() else { return };
        match view.doc.source.path.clone() {
            Some(path) => self.write_document(path, SaveAs::Unchanged, None),
            None => self.save_as(),
        }
    }

    /// `S`: asks for a name, then for the encoding.
    fn save_as(&mut self) {
        let Some(view) = self.view() else { return };
        let current = view
            .doc
            .source
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        self.mode = Mode::Input(Input::new(
            "Save as",
            "path of the file",
            current,
            Purpose::SaveAs,
        ));
    }

    /// The encodings a file can be saved in, the likely one first.
    fn save_picker(&mut self, path: PathBuf) {
        let Some(view) = self.view() else { return };
        let doc = &view.doc;
        let inner = payload(doc);
        let name = |d: &Document| self.registry.format(d.format).map_or("?", |f| f.name());
        let wrapped = !std::ptr::eq(inner, doc);
        let mut options = vec![(
            if wrapped {
                "As it is".to_string()
            } else {
                format!("Binary ({})", name(doc))
            },
            SaveAs::Unchanged,
        )];
        // Other encodings apply to one document: not to a bundle.
        let single = self
            .registry
            .format(inner.format)
            .is_some_and(|f| f.selectable() && f.id().0 != "pem");
        if single {
            if wrapped {
                options.push((format!("Binary ({})", name(inner)), SaveAs::Binary));
            }
            options.push(("PEM".to_string(), SaveAs::Pem));
            options.push(("Base64".to_string(), SaveAs::Base64));
            options.push(("Hex".to_string(), SaveAs::Hex));
        }
        if options.len() == 1 {
            self.write_document(path, SaveAs::Unchanged, None);
            return;
        }
        // The extension suggests an encoding for a file that has none yet.
        let extension = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase());
        let suggested = match extension.as_deref() {
            Some("pem" | "crt" | "key" | "csr") => Some(SaveAs::Pem),
            Some("b64") => Some(SaveAs::Base64),
            Some("hex") => Some(SaveAs::Hex),
            _ => None,
        };
        let selected = suggested
            .filter(|_| !wrapped)
            .and_then(|s| options.iter().position(|(_, o)| *o == s))
            .unwrap_or(0);
        let items = options
            .into_iter()
            .map(|(label, encoding)| PickItem::new(label, PickAction::Save(path.clone(), encoding)))
            .collect();
        self.mode = Mode::Picker(Picker {
            title: format!("Save {} as", path.display()),
            items,
            selected,
            filter: None,
        });
    }

    fn write_document(&mut self, path: PathBuf, encoding: SaveAs, label: Option<&str>) {
        let App {
            registry,
            opts,
            views,
            active,
            ..
        } = self;
        let Some(view) = views.get_mut(*active) else {
            return;
        };
        let inner = &payload(&view.doc).buffer;
        let (bytes, how) = match encoding {
            SaveAs::Unchanged => (view.doc.buffer.clone(), ""),
            SaveAs::Binary => (inner.clone(), ", binary"),
            SaveAs::Pem => (pem_block(label.unwrap_or("DATA"), inner), ", PEM"),
            SaveAs::Base64 => {
                let style = crate::wrap::base64::PEM_STYLE;
                (
                    crate::wrap::base64::Base64.encode(inner, &style),
                    ", Base64",
                )
            }
            SaveAs::Hex => {
                let style = crate::wrap::hex::DEFAULT_STYLE;
                (crate::wrap::hex::Hex.encode(inner, &style), ", hex")
            }
        };
        if let Err(error) = write_atomic(&path, &bytes) {
            self.message = Some(format!("cannot write {}: {error}", path.display()));
            return;
        }
        let name = path.display().to_string();
        let size = plural(bytes.len(), "byte");
        if encoding == SaveAs::Unchanged {
            view.doc.source.path = Some(path);
            edit::mark_saved(&mut view.doc);
        } else {
            // The file is now something else than what is shown: read it
            // as it was written.
            let source = Source {
                path: Some(path),
                bytes,
            };
            *view = DocView::new(registry.open(source, opts));
        }
        self.message = Some(format!("saved {name} ({size}{how})"));
    }

    /// Choices for a file that was read with `l`.
    fn load_picker(&mut self, path: &Path, bytes: Vec<u8>) {
        let Some(view) = self.view() else { return };
        let mut items = Vec::new();
        let selected = view.selected_path();
        if let Some(at) = &selected
            && let Some(node) = edit::node_at(&view.doc, at)
            && let Some((layer, found)) = view.doc.resolve(&node)
            && found.children.is_empty()
            && found.value != Value::Container
        {
            let what = self.registry.type_name(layer, node.id);
            // A BIT STRING keeps its unused-bits octet in front.
            let lead =
                layer.content(node.id)[..found.payload_skip().min(found.span.content_len)].to_vec();
            let with = |data: &[u8]| EditOp::SetValue {
                at: at.clone(),
                content: [lead.as_slice(), data].concat(),
            };
            items.push(PickItem::new(
                format!(
                    "Content of {what}: the file ({})",
                    plural(bytes.len(), "byte")
                ),
                PickAction::Load(with(&bytes)),
            ));
            for wrapper in self.registry.wrappers() {
                if let Ok(decoded) = wrapper.decode(&bytes) {
                    items.push(PickItem::new(
                        format!(
                            "Content of {what}: the file decoded from {} ({})",
                            wrapper.name(),
                            plural(decoded.len(), "byte")
                        ),
                        PickAction::Load(with(&decoded)),
                    ));
                    break;
                }
            }
        }
        for (as_child, label) in [
            (false, "New nodes after the selected one"),
            (true, "New nodes inside the selected one"),
        ] {
            if as_child && selected.is_none() {
                continue;
            }
            let Some((parent, index)) = self.insertion_point(as_child) else {
                continue;
            };
            let Ok((layer, holder)) = edit::resolve_site(&view.doc, &parent) else {
                continue;
            };
            if holder.is_some_and(|h| layer.node(h).value != Value::Container) {
                continue;
            }
            if let Ok((format, bytes)) = self.peel(&bytes, layer.format) {
                items.push(PickItem::new(
                    if selected.is_none() {
                        "New nodes"
                    } else {
                        label
                    },
                    PickAction::LoadNodes {
                        parent,
                        index,
                        format,
                        bytes,
                    },
                ));
            }
        }
        if items.is_empty() {
            self.message = Some(format!("{} holds nothing that fits here", path.display()));
            return;
        }
        self.mode = Mode::Picker(Picker {
            title: format!("Load {}", path.display()),
            items,
            selected: 0,
            filter: None,
        });
    }

    /// Choices for writing the selected node with `w`.
    fn write_picker(&mut self, path: PathBuf) {
        let Some((_, node)) = self.selection() else {
            return;
        };
        let Some(view) = self.view() else { return };
        let Some((layer, found)) = view.doc.resolve(&node) else {
            return;
        };
        let whole = layer.buffer[found.span.range()].to_vec();
        let content = layer.content(node.id).to_vec();
        let mut items = vec![PickItem::new(
            format!("The whole node ({})", plural(whole.len(), "byte")),
            PickAction::Write(path.clone(), whole),
        )];
        if found.span.header_len + found.span.trailer_len > 0 {
            items.push(PickItem::new(
                format!("Its content ({})", plural(content.len(), "byte")),
                PickAction::Write(path.clone(), content),
            ));
        }
        if let Some(embedded) = &found.embedded {
            let bytes = embedded.doc.buffer.clone();
            items.push(PickItem::new(
                format!(
                    "The document in it, decoded ({})",
                    plural(bytes.len(), "byte")
                ),
                PickAction::Write(path.clone(), bytes),
            ));
        }
        // Guessed content is in the text when it is open in the tree.
        let text = crate::dump::dump(&self.registry, &view.doc, &node, &|host| {
            view.is_expanded(host)
        });
        items.push(PickItem::new(
            format!(
                "A text dump of the node and what is under it ({})",
                plural(text.lines().count().saturating_sub(2), "line")
            ),
            PickAction::Write(path.clone(), text.into_bytes()),
        ));
        self.mode = Mode::Picker(Picker {
            title: format!("Write to {}", path.display()),
            items,
            selected: 0,
            filter: None,
        });
    }

    /// Dialog choices that edit. Returns the action if it is not one.
    pub(super) fn apply_edit_action(&mut self, action: PickAction) -> Option<PickAction> {
        match action {
            PickAction::Editor(at, kind) => self.open_editor(at, kind),
            PickAction::Goto(path) => {
                if let Some(view) = self.view_mut() {
                    view.reveal(path);
                }
            }
            PickAction::Template {
                parent,
                index,
                bytes,
            } => {
                if self.run_edit(EditOp::Insert {
                    parent: parent.clone(),
                    index,
                    bytes,
                }) {
                    self.edit_new_node(child(&parent, index));
                }
            }
            PickAction::NewFile(format) => {
                let doc = self.registry.new_document(format);
                self.add_view(doc);
                self.message = Some("new file; press a to add an element".to_string());
            }
            PickAction::CopyAs(kind) => self.copy_as(kind),
            PickAction::Save(path, SaveAs::Pem) => {
                let label = self
                    .view()
                    .and_then(|v| pem_label(&v.doc))
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| "CERTIFICATE".to_string());
                self.mode = Mode::Input(Input::new(
                    "PEM label",
                    "the label of the block, e.g. CERTIFICATE",
                    label,
                    Purpose::PemLabel { path },
                ));
            }
            PickAction::Save(path, encoding) => self.write_document(path, encoding, None),
            PickAction::Load(op) => {
                self.run_edit(op);
            }
            PickAction::LoadNodes {
                parent,
                index,
                format,
                bytes,
            } => {
                self.insert_nodes(parent, index, format, bytes);
            }
            PickAction::Interpret(hosts, choice) => self.interpret(&hosts, choice),
            PickAction::Bits(at) => {
                self.bit_picker(&at, 0);
            }
            PickAction::ToggleBit { at, bit } => self.toggle_bit(at, bit),
            PickAction::NamedValue { at, value } => self.set_named_value(at, value),
            PickAction::KeyFile => self.ask_key_file(),
            PickAction::Sign {
                target,
                signer,
                switch,
            } => self.sign_with(target, signer, switch.as_deref()),
            PickAction::SignAlgs { target, signer } => self.sign_algs(target, signer),
            PickAction::SignOther { target } => self.sign_other(target),
            PickAction::SignKeyFile => self.ask_sign_key_file(),
            PickAction::Note => {}
            PickAction::R2SignKeys { target, other } => {
                self.r2_start(R2Job::SignKeys { target, other });
            }
            PickAction::R2SignAlgs { target, reference } => self.r2_sign_algs(target, &reference),
            PickAction::R2Sign {
                target,
                reference,
                switch,
            } => {
                self.r2_start(R2Job::Sign {
                    target,
                    reference,
                    switch,
                });
            }
            PickAction::R2VerifyKeys => self.r2_start(R2Job::VerifyKeys),
            PickAction::R2Verify { reference } => self.r2_start(R2Job::Verify { reference }),
            PickAction::Write(path, bytes) => {
                self.message = Some(match write_atomic(&path, &bytes) {
                    Ok(()) => format!("wrote {} ({})", path.display(), plural(bytes.len(), "byte")),
                    Err(error) => format!("cannot write {}: {error}", path.display()),
                });
            }
            other => return Some(other),
        }
        None
    }

    /// After a template: the value of a new primitive is typed right away.
    fn edit_new_node(&mut self, at: TreePath) {
        let Some(view) = self.view() else { return };
        let Some(node) = edit::node_at(&view.doc, &at) else {
            return;
        };
        let Some((layer, _)) = view.doc.resolve(&node) else {
            return;
        };
        let kind = self
            .registry
            .format(layer.format)
            .and_then(|f| f.editors(layer, node.id).first().copied());
        match kind {
            Some(EditorKind::Toggle) | None => {}
            // An empty byte string or NULL has nothing to type yet.
            Some(EditorKind::Hex) if layer.content(node.id).is_empty() => {}
            Some(kind) => self.open_editor(at, kind),
        }
    }

    pub(super) fn input_key(&mut self, key: KeyEvent, mut input: Input) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => {}
            KeyCode::Enter => {
                if let Some(input) = self.commit_input(input) {
                    self.mode = Mode::Input(input);
                }
            }
            KeyCode::Tab
                if matches!(
                    input.purpose,
                    Purpose::Edit {
                        kind: EditorKind::Oid,
                        ..
                    }
                ) =>
            {
                input.complete_oid();
                self.mode = Mode::Input(input);
            }
            KeyCode::Char('v') if ctrl => {
                if let Some(text) = self.clipboard.get() {
                    let line: String = text.chars().filter(|c| !c.is_control()).collect();
                    input.insert(&line);
                }
                self.mode = Mode::Input(input);
            }
            _ => {
                input.edit(key);
                input.error = None;
                self.mode = Mode::Input(input);
            }
        }
    }

    /// Acts on what was typed. Returns the input to keep it open: with a
    /// message when the text was not accepted.
    fn commit_input(&mut self, mut input: Input) -> Option<Input> {
        let refuse = |mut input: Input, message: String| {
            input.error = Some(message);
            Some(input)
        };
        match input.purpose.clone() {
            Purpose::Edit { at, kind } => {
                let view = self.view()?;
                let node = edit::node_at(&view.doc, &at)?;
                let (layer, _) = view.doc.resolve(&node)?;
                let format = self.registry.format(layer.format)?;
                let parsed = match kind {
                    EditorKind::Hex => parse_hex(&input.text)
                        .map(Edit::Content)
                        .map_err(crate::format::EditError::new),
                    EditorKind::Raw => match parse_hex(&input.text) {
                        Ok(bytes) if bytes.is_empty() => Err(crate::format::EditError::new(
                            "no bytes; press Esc and d to remove the node",
                        )),
                        Ok(bytes) => Ok(Edit::Node(bytes)),
                        Err(message) => Err(crate::format::EditError::new(message)),
                    },
                    _ => format.parse_edit(layer, node.id, kind, &input.text),
                };
                let edit = match parsed {
                    Ok(edit) => edit,
                    Err(error) => match error.forced {
                        // The same text a second time: commit it anyway.
                        Some(edit) if input.forcible.as_deref() == Some(&input.text) => edit,
                        Some(_) => {
                            input.forcible = Some(input.text.clone());
                            let message =
                                format!("{}; Enter again writes it anyway", error.message);
                            return refuse(input, message);
                        }
                        None => return refuse(input, error.message),
                    },
                };
                let op = op_for(edit, &at)?;
                if self.run_edit(op) {
                    None
                } else {
                    let message = self.message.take().unwrap_or_default();
                    refuse(input, message)
                }
            }
            Purpose::Open => {
                let path = typed_path(&input.text)?;
                match std::fs::read(&path) {
                    Ok(bytes) => {
                        let source = Source {
                            path: Some(path),
                            bytes,
                        };
                        let doc = self.registry.open(source, &self.opts);
                        let errors = doc.count(Severity::Error);
                        self.add_view(doc);
                        if errors > 0 {
                            self.message = Some(format!("opened with {}", plural(errors, "error")));
                        }
                        None
                    }
                    Err(error) => refuse(input, format!("cannot read {}: {error}", path.display())),
                }
            }
            Purpose::KeyFile => {
                let path = typed_path(&input.text)?;
                match self.add_key_file(&path) {
                    Ok(()) => None,
                    Err(message) => refuse(input, message),
                }
            }
            Purpose::SignKeyFile => {
                let path = typed_path(&input.text)?;
                match self.add_sign_key_file(&path) {
                    Ok(()) => None,
                    Err(message) => refuse(input, message),
                }
            }
            Purpose::R2Url => match self.r2_set_url(&input.text) {
                Ok(()) => None,
                Err(message) => refuse(input, message),
            },
            Purpose::R2ApiKey => {
                self.r2_set_api_key(&input.text);
                None
            }
            Purpose::SaveAs => {
                let path = typed_path(&input.text)?;
                if path.is_dir() {
                    return refuse(input, format!("{} is a directory", path.display()));
                }
                self.save_picker(path);
                None
            }
            Purpose::PemLabel { path } => {
                let label = input.text.trim().to_string();
                if label.is_empty() {
                    return refuse(input, "type a label, e.g. CERTIFICATE".to_string());
                }
                if let Some(problem) = pem_label_problem(&label) {
                    return refuse(input, problem.to_string());
                }
                self.write_document(path, SaveAs::Pem, Some(&label));
                None
            }
            Purpose::Load => {
                let path = typed_path(&input.text)?;
                match std::fs::read(&path) {
                    Ok(bytes) if bytes.is_empty() => {
                        refuse(input, format!("{} is empty", path.display()))
                    }
                    Ok(bytes) => {
                        self.load_picker(&path, bytes);
                        None
                    }
                    Err(error) => refuse(input, format!("cannot read {}: {error}", path.display())),
                }
            }
            Purpose::Write => {
                let path = typed_path(&input.text)?;
                if path.is_dir() {
                    return refuse(input, format!("{} is a directory", path.display()));
                }
                self.write_picker(path);
                None
            }
        }
    }

    /// `q`: asks first when changes would be lost.
    pub(super) fn ask_quit(&mut self) {
        let unsaved = self.views.iter().filter(|v| v.doc.dirty).count();
        if unsaved == 0 {
            self.quit = true;
            return;
        }
        self.mode = Mode::Confirm(Confirm {
            question: format!(
                "{} unsaved; quit without saving? (y/n)",
                plural(unsaved, "file")
            ),
            action: ConfirmAction::Quit,
        });
    }

    /// `Ctrl+W`: asks first when changes would be lost.
    pub(super) fn ask_close(&mut self) {
        match self.view() {
            Some(view) if view.doc.dirty => {
                self.mode = Mode::Confirm(Confirm {
                    question: format!(
                        "{} has unsaved changes; close without saving? (y/n)",
                        view.doc.source.name()
                    ),
                    action: ConfirmAction::Close,
                });
            }
            _ => self.close_active(),
        }
    }

    pub(super) fn confirm_key(&mut self, key: KeyEvent, confirm: Confirm) {
        if !matches!(key.code, KeyCode::Char('y' | 'Y')) {
            return;
        }
        match confirm.action {
            ConfirmAction::Quit => self.quit = true,
            ConfirmAction::Close => self.close_active(),
        }
    }
}
