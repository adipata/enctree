//! Interface state and key handling. Nothing here draws, so key sequences
//! can be tested without a terminal.

use std::collections::HashSet;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::clipboard::{Clipboard, MemoryClipboard};
use super::editing::{Clip, Confirm, Input, PickAction};
use crate::core::{Confidence, Document, Node, NodePath, Origin, Severity};
use crate::edit::{self, History, TreePath};
use crate::format::DecodeOpts;
use crate::registry::{Candidate, Registry};
use crate::search;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Tree,
    Detail,
    Hex,
}

/// A visible line of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub path: NodePath,
    pub depth: usize,
}

/// One open document and its view state.
pub struct DocView {
    pub doc: Document,
    pub selected: Option<NodePath>,
    /// What can be undone and redone.
    pub history: History,
    pub(super) expanded: HashSet<NodePath>,
    rows: Vec<Row>,
    /// Index of the first visible tree row.
    pub tree_scroll: usize,
    /// Byte under the hex cursor, in the layer of the selected node.
    pub hex_cursor: usize,
    /// Index of the first visible hex row.
    pub hex_scroll: usize,
    pub detail_scroll: u16,
    /// Set when the selection moved in the tree: the next frame brings the
    /// start of the node into the hex pane with a row of context above it.
    reveal_in_hex: bool,
    // Geometry of the last frame, used for paging and cursor movement.
    pub tree_height: usize,
    pub hex_height: usize,
    pub bytes_per_row: usize,
    /// The search the hits belong to.
    pub query: String,
    /// Search hits in tree order.
    hits: Vec<NodePath>,
    hit_set: HashSet<NodePath>,
}

impl DocView {
    pub fn new(doc: Document) -> Self {
        let mut view = DocView {
            selected: doc.root_paths().into_iter().next(),
            doc,
            history: History::default(),
            expanded: HashSet::new(),
            rows: Vec::new(),
            tree_scroll: 0,
            hex_cursor: 0,
            hex_scroll: 0,
            detail_scroll: 0,
            reveal_in_hex: false,
            tree_height: 10,
            hex_height: 10,
            bytes_per_row: 16,
            query: String::new(),
            hits: Vec::new(),
            hit_set: HashSet::new(),
        };
        // Start with two levels open: enough to see the shape of a file.
        // Wrappers (a PEM block, hex text) do not count as levels.
        for root in view.doc.root_paths() {
            view.open_levels(root, 2);
        }
        view.rebuild_rows();
        view
    }

    pub(super) fn open_levels(&mut self, path: NodePath, levels: usize) {
        let Some((_, node)) = self.doc.resolve(&path) else {
            return;
        };
        let origin = node.embedded.as_ref().map(|e| e.origin);
        let levels = match origin {
            // A guess stays closed until the user opens it.
            Some(Origin::Suggested) => return,
            Some(Origin::Wrapper) => levels,
            _ if levels == 0 => return,
            _ => levels - 1,
        };
        let children = self.doc.children_of(&path);
        if children.is_empty() {
            return;
        }
        self.expanded.insert(path);
        for child in children {
            self.open_levels(child, levels);
        }
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn is_expanded(&self, path: &NodePath) -> bool {
        self.expanded.contains(path)
    }

    pub fn hits(&self) -> &[NodePath] {
        &self.hits
    }

    pub fn is_hit(&self, path: &NodePath) -> bool {
        self.hit_set.contains(path)
    }

    /// The layer the selected node is in; the hex pane shows its buffer.
    pub fn layer(&self) -> &Document {
        self.selected
            .as_ref()
            .and_then(|p| self.doc.layer(&p.hosts))
            .unwrap_or(&self.doc)
    }

    pub fn selected_node(&self) -> Option<(&Document, &Node)> {
        self.doc.resolve(self.selected.as_ref()?)
    }

    pub(super) fn rebuild_rows(&mut self) {
        self.rows.clear();
        let mut stack: Vec<Row> = self
            .doc
            .root_paths()
            .into_iter()
            .rev()
            .map(|path| Row { path, depth: 0 })
            .collect();
        while let Some(row) = stack.pop() {
            if self.expanded.contains(&row.path) {
                let children = self.doc.children_of(&row.path);
                stack.extend(children.into_iter().rev().map(|path| Row {
                    path,
                    depth: row.depth + 1,
                }));
            }
            self.rows.push(row);
        }
    }

    fn selected_row(&self) -> Option<usize> {
        let selected = self.selected.as_ref()?;
        self.rows.iter().position(|r| &r.path == selected)
    }

    /// Selects a node from the tree and moves the hex cursor to its start.
    pub(super) fn select(&mut self, path: NodePath) {
        if let Some((_, node)) = self.doc.resolve(&path) {
            self.hex_cursor = node.span.offset;
            self.selected = Some(path);
            self.detail_scroll = 0;
            self.reveal_in_hex = true;
        }
    }

    /// Selects a node wherever it is, opening the tree down to it.
    pub(super) fn reveal(&mut self, path: NodePath) {
        let mut changed = false;
        let mut above = self.doc.parent_of(&path);
        while let Some(p) = above {
            above = self.doc.parent_of(&p);
            changed |= self.expanded.insert(p);
        }
        if changed {
            self.rebuild_rows();
        }
        self.select(path);
    }

    fn select_row(&mut self, index: usize) {
        if let Some(row) = self.rows.get(index) {
            self.select(row.path.clone());
        }
    }

    fn move_rows(&mut self, delta: isize) {
        if self.rows.is_empty() {
            return;
        }
        let current = self.selected_row().unwrap_or(0);
        let target = current
            .saturating_add_signed(delta)
            .min(self.rows.len() - 1);
        self.select_row(target);
    }

    fn expand(&mut self, path: &NodePath) {
        if self.doc.has_children(path) && self.expanded.insert(path.clone()) {
            self.rebuild_rows();
        }
    }

    fn collapse(&mut self, path: &NodePath) {
        if self.expanded.remove(path) {
            self.rebuild_rows();
        }
    }

    fn set_subtree_expanded(&mut self, path: &NodePath, expanded: bool) {
        let mut stack = vec![path.clone()];
        while let Some(p) = stack.pop() {
            let children = self.doc.children_of(&p);
            if expanded && !children.is_empty() {
                self.expanded.insert(p);
            } else {
                self.expanded.remove(&p);
            }
            stack.extend(children);
        }
        self.rebuild_rows();
    }

    /// `→`: expand, or go to the first child.
    fn right(&mut self) {
        let Some(path) = self.selected.clone() else {
            return;
        };
        if self.is_expanded(&path) {
            if let Some(child) = self.doc.children_of(&path).into_iter().next() {
                self.select(child);
            }
        } else {
            self.expand(&path);
        }
    }

    /// `←`: collapse, or go to the parent.
    fn left(&mut self) {
        let Some(path) = self.selected.clone() else {
            return;
        };
        if self.is_expanded(&path) {
            self.collapse(&path);
        } else if let Some(parent) = self.doc.parent_of(&path) {
            self.select(parent);
        }
    }

    /// Moves the hex cursor within the current layer and selects the
    /// deepest node covering it, opening the tree down to that node.
    fn set_hex_cursor(&mut self, offset: usize) {
        let hosts = match &self.selected {
            Some(path) => path.hosts.clone(),
            None => [].into(),
        };
        let Some(layer) = self.doc.layer(&hosts) else {
            return;
        };
        let Some(last) = layer.buffer.len().checked_sub(1) else {
            return;
        };
        let offset = offset.min(last);
        let found = layer.deepest_node_at(offset);
        self.hex_cursor = offset;
        if let Some(id) = found {
            let path = NodePath { hosts, id };
            if self.selected.as_ref() != Some(&path) {
                self.reveal(path);
                // `reveal` put the cursor on the node's first byte.
                self.hex_cursor = offset;
                self.reveal_in_hex = false;
            }
        }
    }

    fn move_hex_cursor(&mut self, delta: isize) {
        self.set_hex_cursor(self.hex_cursor.saturating_add_signed(delta));
    }

    pub(super) fn set_hits(&mut self, query: &str, hits: Vec<NodePath>) {
        self.query = query.to_string();
        self.hit_set = hits.iter().cloned().collect();
        self.hits = hits;
    }

    pub(super) fn clear_hits(&mut self) {
        self.set_hits("", Vec::new());
    }

    /// Position of the selected node among the hits, if it is one.
    pub fn current_hit(&self) -> Option<usize> {
        let selected = self.selected.as_ref()?;
        if !self.hit_set.contains(selected) {
            return None;
        }
        self.hits.iter().position(|h| h == selected)
    }

    /// The first hit at or after `from` in tree order (after it with
    /// `skip_from`), wrapping to the first hit.
    fn hit_from(&self, from: Option<&NodePath>, skip_from: bool) -> Option<NodePath> {
        let first = self.hits.first()?;
        let Some(from) = from else {
            return Some(first.clone());
        };
        let mut passed = false;
        let mut found = None;
        self.doc.walk(|path, _, _| {
            if found.is_some() {
                return;
            }
            if path == from {
                passed = true;
                if skip_from {
                    return;
                }
            }
            if passed && self.hit_set.contains(path) {
                found = Some(path.clone());
            }
        });
        found.or_else(|| Some(first.clone()))
    }

    /// The last hit before `from` in tree order, wrapping to the last hit.
    fn hit_before(&self, from: Option<&NodePath>) -> Option<NodePath> {
        let last = self.hits.last()?;
        let Some(from) = from else {
            return Some(last.clone());
        };
        let mut passed = false;
        let mut found = None;
        self.doc.walk(|path, _, _| {
            passed |= path == from;
            if !passed && self.hit_set.contains(path) {
                found = Some(path.clone());
            }
        });
        found.or_else(|| Some(last.clone()))
    }

    fn step_hit(&mut self, forward: bool) -> bool {
        let selected = self.selected.clone();
        let target = match (self.current_hit(), forward) {
            // On a hit, the neighbours are known without walking the tree.
            (Some(i), true) => Some(self.hits[(i + 1) % self.hits.len()].clone()),
            (Some(i), false) => {
                Some(self.hits[(i + self.hits.len() - 1) % self.hits.len()].clone())
            }
            (None, true) => self.hit_from(selected.as_ref(), true),
            (None, false) => self.hit_before(selected.as_ref()),
        };
        match target {
            Some(path) => {
                self.reveal(path);
                true
            }
            None => false,
        }
    }

    /// Forgets view state that refers into the document nested in `host`,
    /// after that document was replaced or removed.
    pub(super) fn forget_below(&mut self, host: &NodePath) {
        let prefix: Vec<_> = host.hosts.iter().copied().chain([host.id]).collect();
        self.expanded.retain(|p| !p.hosts.starts_with(&prefix));
        self.clear_hits();
        self.rebuild_rows();
    }

    /// The positions, relative to `target`, of the expanded nodes at and
    /// under it. An edit may replace the nodes there by new ones; with
    /// this the tree stays open the way it was.
    pub(super) fn expansion_under(&self, target: &[usize]) -> Vec<TreePath> {
        let mut found = Vec::new();
        let Some(root) = edit::node_at(&self.doc, target) else {
            return found;
        };
        let mut stack = vec![(root, TreePath::new())];
        while let Some((node, relative)) = stack.pop() {
            if !self.expanded.contains(&node) {
                continue;
            }
            for (i, child) in self.doc.children_of(&node).into_iter().enumerate() {
                stack.push((child, relative.iter().copied().chain([i]).collect()));
            }
            found.push(relative);
        }
        found
    }

    /// Brings the view up to date after the document changed: the rows,
    /// the search hits, and the selection.
    pub(super) fn after_edit(
        &mut self,
        registry: &Registry,
        select: Option<&[usize]>,
        expansion: Option<(&[usize], Vec<TreePath>)>,
    ) {
        if let Some((target, relative)) = expansion {
            for rel in relative {
                let path: TreePath = target.iter().copied().chain(rel).collect();
                if let Some(node) = edit::node_at(&self.doc, &path)
                    && self.doc.has_children(&node)
                {
                    self.expanded.insert(node);
                }
            }
        }
        if !self.query.is_empty() {
            let query = self.query.clone();
            let hits = search::find(registry, &self.doc, &query);
            self.set_hits(&query, hits);
        }
        self.rebuild_rows();
        let target = select
            .and_then(|path| edit::node_at(&self.doc, path))
            .or_else(|| self.doc.root_paths().into_iter().next());
        match target {
            Some(node) => self.reveal(node),
            None => {
                self.selected = None;
                self.hex_cursor = 0;
            }
        }
    }

    /// Position of the selected node.
    pub(super) fn selected_path(&self) -> Option<TreePath> {
        edit::path_of(&self.doc, self.selected.as_ref()?)
    }

    /// Adjusts both scroll positions so that the selection and the hex
    /// cursor are on screen. Called with the pane sizes of each frame.
    pub fn sync_scroll(&mut self, tree_height: usize, hex_height: usize, bytes_per_row: usize) {
        self.tree_height = tree_height.max(1);
        self.hex_height = hex_height.max(1);
        self.bytes_per_row = bytes_per_row.max(1);
        if let Some(row) = self.selected_row() {
            self.tree_scroll = keep_visible(self.tree_scroll, row, self.tree_height);
        }
        // A pane that grew, or a tree that shrank, leaves no empty rows
        // below the last line while there are lines above the first.
        let last_page = self.rows.len().saturating_sub(self.tree_height);
        self.tree_scroll = self.tree_scroll.min(last_page);
        let cursor_row = self.hex_cursor / self.bytes_per_row;
        let visible = self.hex_scroll..self.hex_scroll + self.hex_height;
        let rows = self.layer().buffer.len().div_ceil(self.bytes_per_row);
        let last_page = rows.saturating_sub(self.hex_height);
        if std::mem::take(&mut self.reveal_in_hex) && !visible.contains(&cursor_row) {
            self.hex_scroll = cursor_row.saturating_sub(1).min(last_page);
        }
        self.hex_scroll = keep_visible(self.hex_scroll, cursor_row, self.hex_height).min(last_page);
    }
}

fn keep_visible(scroll: usize, target: usize, height: usize) -> usize {
    if target < scroll {
        target
    } else if target >= scroll + height {
        target + 1 - height
    } else {
        scroll
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickItem {
    pub label: String,
    /// Shown dimmed beside the label: how sure detection is.
    pub note: &'static str,
    pub(super) action: PickAction,
}

impl PickItem {
    pub(super) fn new(label: impl Into<String>, action: PickAction) -> Self {
        PickItem {
            label: label.into(),
            note: "",
            action,
        }
    }
}

/// A list dialog: "decode as" for a node or for the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picker {
    pub title: String,
    pub items: Vec<PickItem>,
    /// The chosen item, counted among those the filter leaves.
    pub selected: usize,
    /// For a long list: text typed in the dialog, which keeps the items
    /// whose label contains it. `None` for a list without a filter.
    pub filter: Option<String>,
}

impl Picker {
    /// The items the filter leaves, by their place in `items`.
    pub fn shown(&self) -> Vec<usize> {
        let wanted = self.filter.as_deref().unwrap_or("").to_lowercase();
        self.items
            .iter()
            .enumerate()
            .filter(|(_, item)| wanted.is_empty() || item.label.to_lowercase().contains(&wanted))
            .map(|(index, _)| index)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// The key list. `scroll` is the first line shown; `max_scroll` is how
    /// far it can go, set when it is drawn (0 when everything fits).
    Help {
        scroll: u16,
        max_scroll: u16,
    },
    /// The About box: logo, name and version.
    About,
    /// Typing a search; the selection before it started is restored on
    /// `Esc`.
    Search {
        input: String,
        origin: Option<NodePath>,
    },
    /// Typing an offset to go to.
    Goto {
        input: String,
    },
    Picker(Picker),
    /// Typing a value, a file name or a label.
    Input(Input),
    /// A yes-or-no question in the status line.
    Confirm(Confirm),
    /// A message too long for the status line; any key closes it.
    Notice {
        title: String,
        lines: Vec<String>,
    },
}

pub struct App {
    pub registry: Registry,
    pub opts: DecodeOpts,
    pub views: Vec<DocView>,
    pub active: usize,
    pub focus: Focus,
    pub mode: Mode,
    /// Result of the last action, shown in the status line until the next
    /// key.
    pub message: Option<String>,
    pub quit: bool,
    /// Carries copied text to other programs. In memory unless the binary
    /// installs the system clipboard.
    pub clipboard: Box<dyn Clipboard>,
    /// The last node copied, with its format.
    pub(super) clip: Option<Clip>,
    /// Files given to verify with, by name: their keys are tried along
    /// with those of the open files.
    #[cfg_attr(not(feature = "verify"), allow(dead_code))]
    pub(super) key_files: Vec<(String, Document)>,
    /// What checks signatures and MACs (`V`, and a signature just made).
    /// In process by default; another service can take its place.
    #[cfg(feature = "verify")]
    pub verifier: Box<dyn crate::crypto::Verifier>,
    /// Signers offered by `s` besides the private keys in open and given
    /// files: keys held by a service, such as a token or a PKI.
    #[cfg(feature = "sign")]
    pub signers: Vec<std::rc::Rc<dyn crate::crypto::Signer>>,
    /// The connection to r2, once its address was given.
    #[cfg(feature = "r2")]
    pub r2: super::r2::Session,
}

fn confidence_note(registry: &Registry, candidate: &Candidate) -> &'static str {
    let exacting = registry
        .format(candidate.format)
        .is_some_and(|f| f.exacting());
    match candidate.confidence {
        // There is nothing to parse: the size is what fits, and where
        // detection did not propose it, that is all that does.
        Confidence::None if exacting => "same size only",
        _ if exacting => "fits by its size",

        Confidence::High => "parses cleanly",
        Confidence::Medium => "parses with errors",
        Confidence::Low => "mostly errors",
        Confidence::None => "not detected",
    }
}

/// `12`, `0x1F` or `1Fh`.
fn parse_offset(text: &str) -> Option<usize> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else if let Some(hex) = text.strip_suffix(['h', 'H']) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

impl App {
    pub fn new(registry: Registry, docs: Vec<Document>) -> Self {
        App {
            registry,
            opts: DecodeOpts::default(),
            views: docs.into_iter().map(DocView::new).collect(),
            active: 0,
            focus: Focus::Tree,
            mode: Mode::Normal,
            message: None,
            quit: false,
            clipboard: Box::new(MemoryClipboard::default()),
            clip: None,
            key_files: Vec::new(),
            #[cfg(feature = "verify")]
            verifier: Box::new(crate::crypto::software::Software),
            #[cfg(feature = "sign")]
            signers: Vec::new(),
            #[cfg(feature = "r2")]
            r2: super::r2::Session::default(),
        }
    }

    pub fn view(&self) -> Option<&DocView> {
        self.views.get(self.active)
    }

    pub fn view_mut(&mut self) -> Option<&mut DocView> {
        self.views.get_mut(self.active)
    }

    fn switch_file(&mut self, index: usize) {
        if index < self.views.len() {
            self.active = index;
        }
    }

    pub(super) fn close_active(&mut self) {
        if self.active < self.views.len() {
            self.views.remove(self.active);
        }
        if self.views.is_empty() {
            self.quit = true;
        } else {
            self.active = self.active.min(self.views.len() - 1);
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        self.message = None;
        match std::mem::replace(&mut self.mode, Mode::Normal) {
            Mode::Normal => self.normal_key(key),
            // Any key closes help, except the scroll keys when the list is
            // taller than the screen; quitting still works from there.
            Mode::Help { scroll, max_scroll } => {
                let scroll = match key.code {
                    _ if max_scroll == 0 => None,
                    KeyCode::Up | KeyCode::Char('k') => Some(scroll.saturating_sub(1)),
                    KeyCode::Down | KeyCode::Char('j') => Some(scroll.saturating_add(1)),
                    KeyCode::PageUp => Some(scroll.saturating_sub(10)),
                    KeyCode::PageDown | KeyCode::Char(' ') => Some(scroll.saturating_add(10)),
                    KeyCode::Home => Some(0),
                    KeyCode::End => Some(max_scroll),
                    _ => None,
                };
                match scroll {
                    Some(scroll) => {
                        self.mode = Mode::Help {
                            scroll: scroll.min(max_scroll),
                            max_scroll,
                        }
                    }
                    None if key.code == KeyCode::Char('q') => self.quit = true,
                    None => {}
                }
            }
            // Any key closes About; quitting still works from there.
            Mode::About => {
                if key.code == KeyCode::Char('q') {
                    self.quit = true;
                }
            }
            Mode::Search { input, origin } => self.search_key(key, input, origin),
            Mode::Goto { input } => self.goto_key(key, input),
            Mode::Picker(picker) => self.picker_key(key, picker),
            Mode::Input(input) => self.input_key(key, input),
            Mode::Confirm(confirm) => self.confirm_key(key, confirm),
            Mode::Notice { .. } => {}
        }
    }

    fn normal_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        // Keys that do not depend on the focused pane.
        let count = self.views.len();
        if self.edit_key(key) {
            return;
        }
        match key.code {
            KeyCode::Char('w') if ctrl => self.ask_close(),
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char('q') if !alt => self.ask_quit(),
            KeyCode::Char('?') => {
                self.mode = Mode::Help {
                    scroll: 0,
                    max_scroll: 0,
                }
            }
            KeyCode::Char('A') => self.mode = Mode::About,
            KeyCode::Left if alt && count > 0 => {
                self.switch_file((self.active + count - 1) % count)
            }
            KeyCode::Right if alt && count > 0 => self.switch_file((self.active + 1) % count),
            KeyCode::Char(c @ '1'..='9') if alt => self.switch_file(c as usize - '1' as usize),
            // Terminal.app on macOS sends Option+← and Option+→ as Esc b and
            // Esc f, which arrive here as Alt+b and Alt+f.
            KeyCode::Char('b') if alt && count > 0 => {
                self.switch_file((self.active + count - 1) % count)
            }
            KeyCode::Char('f') if alt && count > 0 => self.switch_file((self.active + 1) % count),
            KeyCode::Char(_) if alt => {}
            KeyCode::Tab => {
                self.focus = match self.focus {
                    Focus::Tree => Focus::Detail,
                    Focus::Detail => Focus::Hex,
                    Focus::Hex => Focus::Tree,
                }
            }
            KeyCode::BackTab => {
                self.focus = match self.focus {
                    Focus::Tree => Focus::Hex,
                    Focus::Detail => Focus::Tree,
                    Focus::Hex => Focus::Detail,
                }
            }
            KeyCode::Char('/') => {
                if let Some(view) = self.view() {
                    self.mode = Mode::Search {
                        input: String::new(),
                        origin: view.selected.clone(),
                    };
                }
            }
            KeyCode::Char('n') => self.step_hit(true),
            KeyCode::Char('N') => self.step_hit(false),
            KeyCode::Char('g') => {
                if self.view().is_some() {
                    self.mode = Mode::Goto {
                        input: String::new(),
                    };
                }
            }
            KeyCode::Char('x') => self.open_node_picker(),
            KeyCode::Char('f') => self.open_file_picker(),
            // The same as Alt+← and Alt+→, for terminals that keep Alt or
            // Option to themselves.
            KeyCode::Char(',') if count > 0 => self.switch_file((self.active + count - 1) % count),
            KeyCode::Char('.') if count > 0 => self.switch_file((self.active + 1) % count),
            KeyCode::Esc => {
                if let Some(view) = self.view_mut() {
                    view.clear_hits();
                }
            }
            _ => {
                let focus = self.focus;
                if let Some(view) = self.view_mut() {
                    match focus {
                        Focus::Tree => tree_key(view, key.code, shift),
                        Focus::Detail => detail_key(view, key.code),
                        Focus::Hex => hex_key(view, key.code),
                    }
                }
            }
        }
    }

    fn step_hit(&mut self, forward: bool) {
        let Some(view) = self.view_mut() else { return };
        if !view.step_hit(forward) {
            self.message = Some("no search hits; press / to search".to_string());
        }
    }

    /// Runs the search for what has been typed and moves to the first hit
    /// at or after the node the search started from.
    fn search(&mut self, input: &str, origin: Option<&NodePath>) {
        let App {
            registry,
            views,
            active,
            ..
        } = self;
        let Some(view) = views.get_mut(*active) else {
            return;
        };
        let hits = search::find(registry, &view.doc, input);
        view.set_hits(input, hits);
        match view.hit_from(origin, false) {
            Some(path) => view.reveal(path),
            None => {
                if let Some(origin) = origin {
                    view.reveal(origin.clone());
                }
            }
        }
    }

    fn search_key(&mut self, key: KeyEvent, mut input: String, origin: Option<NodePath>) {
        match key.code {
            KeyCode::Esc => {
                if let Some(view) = self.view_mut() {
                    view.clear_hits();
                    if let Some(origin) = origin {
                        view.reveal(origin);
                    }
                }
                return;
            }
            KeyCode::Enter => {
                let none = self.view().is_some_and(|v| v.hits().is_empty());
                if none && !input.trim().is_empty() {
                    self.message = Some(format!("nothing matches \"{input}\""));
                }
                return;
            }
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                input.push(c);
            }
            _ => {
                self.mode = Mode::Search { input, origin };
                return;
            }
        }
        self.search(&input, origin.as_ref());
        self.mode = Mode::Search { input, origin };
    }

    fn goto_key(&mut self, key: KeyEvent, mut input: String) {
        match key.code {
            KeyCode::Esc => return,
            KeyCode::Enter => {
                let Some(view) = self.view_mut() else { return };
                let len = view.layer().buffer.len();
                match parse_offset(&input) {
                    Some(offset) if offset < len => {
                        view.set_hex_cursor(offset);
                        view.reveal_in_hex = true;
                    }
                    Some(offset) => {
                        self.message =
                            Some(format!("offset {offset} is beyond the {len} bytes shown"));
                    }
                    None if input.trim().is_empty() => {}
                    None => {
                        self.message = Some(format!(
                            "\"{input}\" is not an offset; use decimal or 0x hex"
                        ));
                    }
                }
                return;
            }
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Char(c) if c.is_ascii_alphanumeric() => input.push(c),
            _ => {}
        }
        self.mode = Mode::Goto { input };
    }

    /// `f`: the readings of the whole file.
    pub(super) fn open_file_picker(&mut self) {
        let Some(view) = self.view() else { return };
        let mut items: Vec<PickItem> = self
            .registry
            .readings(&view.doc.source.bytes)
            .into_iter()
            .map(|candidate| PickItem {
                label: self.registry.describe(&candidate),
                note: confidence_note(&self.registry, &candidate),
                action: PickAction::Reopen(candidate),
            })
            .collect();
        // Then what the layer under the cursor is interpreted as.
        items.extend(self.interpretation_items());
        self.mode = Mode::Picker(Picker {
            title: "Read file as".to_string(),
            items,
            selected: 0,
            filter: None,
        });
    }

    /// `x`: the readings of the selected node's content.
    fn open_node_picker(&mut self) {
        let Some(view) = self.view() else { return };
        let Some(path) = view.selected.clone() else {
            return;
        };
        let Some((layer, node)) = view.doc.resolve(&path) else {
            return;
        };
        if !node.children.is_empty() {
            self.message = Some("the node has children; decode one of them instead".to_string());
            return;
        }
        let payload = layer.content(path.id).get(node.payload_skip()..);
        let Some(payload) = payload.filter(|p| !p.is_empty()) else {
            self.message = Some("the node has no content to decode".to_string());
            return;
        };
        let mut items: Vec<PickItem> = self
            .registry
            .readings(payload)
            .into_iter()
            .map(|candidate| PickItem {
                label: self.registry.describe(&candidate),
                note: confidence_note(&self.registry, &candidate),
                action: PickAction::Embed(path.clone(), candidate),
            })
            .collect();
        if node.embedded.is_some() {
            items.push(PickItem {
                label: "Remove nested decoding".to_string(),
                note: "",
                action: PickAction::Unembed(path.clone()),
            });
        }
        let title = format!(
            "Decode content of {} as",
            self.registry.type_name(layer, path.id)
        );
        self.mode = Mode::Picker(Picker {
            title,
            items,
            selected: 0,
            filter: None,
        });
    }

    fn picker_key(&mut self, key: KeyEvent, mut picker: Picker) {
        let shown = picker.shown();
        let last = shown.len().saturating_sub(1);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => return,
            // In a list with a filter, letters are typed into it.
            KeyCode::Char('q') if picker.filter.is_none() => return,
            KeyCode::Enter => {
                let chosen = shown
                    .get(picker.selected)
                    .map(|&i| picker.items[i].action.clone());
                match chosen {
                    // A line that only says something: the list stays.
                    Some(PickAction::Note) | None if picker.filter.is_some() => {}
                    Some(action) => {
                        self.apply(action);
                        return;
                    }
                    None => return,
                }
            }
            KeyCode::Up => picker.selected = picker.selected.saturating_sub(1),
            KeyCode::Down => picker.selected = (picker.selected + 1).min(last),
            KeyCode::Home | KeyCode::PageUp => picker.selected = 0,
            KeyCode::End | KeyCode::PageDown => picker.selected = last,
            KeyCode::Backspace => {
                if let Some(filter) = &mut picker.filter {
                    filter.pop();
                    picker.selected = 0;
                }
            }
            KeyCode::Char('u') if ctrl => {
                if let Some(filter) = &mut picker.filter {
                    filter.clear();
                    picker.selected = 0;
                }
            }
            KeyCode::Char(c) if !ctrl => {
                if let Some(filter) = &mut picker.filter {
                    filter.push(c);
                    picker.selected = 0;
                }
            }
            _ => {}
        }
        self.mode = Mode::Picker(picker);
    }

    fn apply(&mut self, action: PickAction) {
        // Reading the file again starts from what is on disk.
        if matches!(action, PickAction::Reopen(_)) && self.view().is_some_and(|v| v.doc.dirty) {
            self.message =
                Some("the file has unsaved changes; save or undo them first".to_string());
            return;
        }
        let action = match self.apply_edit_action(action) {
            Some(action) => action,
            None => return,
        };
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
        match action {
            PickAction::Reopen(candidate) => {
                let source = std::mem::take(&mut view.doc.source);
                let doc = registry.open_as(source, &candidate, opts);
                let errors = doc.count(Severity::Error);
                *view = DocView::new(doc);
                self.message = Some(format!(
                    "file read as {}{}",
                    registry.describe(&candidate),
                    error_note(errors)
                ));
            }
            PickAction::Embed(path, candidate) => {
                // Undo addresses nodes by position, and this changes what
                // is where.
                view.history.clear();
                let result = match view.doc.layer_mut(&path.hosts) {
                    Some(layer) => registry.embed(layer, path.id, &candidate, Origin::User, opts),
                    None => Err("the node no longer exists".to_string()),
                };
                match result {
                    Ok(()) => {
                        view.doc.refinish(&path.hosts);
                        view.forget_below(&path);
                        // Show what was asked for: two levels, as on open.
                        view.expanded.insert(path.clone());
                        for child in view.doc.children_of(&path) {
                            view.open_levels(child, 2);
                        }
                        view.rebuild_rows();
                        let errors = view
                            .doc
                            .resolve(&path)
                            .and_then(|(_, n)| n.embedded.as_ref())
                            .map_or(0, |e| e.doc.count(Severity::Error));
                        self.message = Some(format!(
                            "content decoded as {}{}",
                            registry.describe(&candidate),
                            error_note(errors)
                        ));
                    }
                    Err(message) => self.message = Some(message),
                }
            }
            PickAction::Unembed(path) => {
                view.history.clear();
                if let Some(layer) = view.doc.layer_mut(&path.hosts) {
                    registry.unembed(layer, path.id);
                }
                view.doc.refinish(&path.hosts);
                view.expanded.remove(&path);
                view.forget_below(&path);
                self.message = Some("nested decoding removed".to_string());
            }
            _ => {}
        }
    }
}

fn error_note(errors: usize) -> String {
    match errors {
        0 => String::new(),
        1 => ", with 1 error".to_string(),
        n => format!(", with {n} errors"),
    }
}

fn tree_key(view: &mut DocView, code: KeyCode, shift: bool) {
    let page = view.tree_height.saturating_sub(1).max(1) as isize;
    match code {
        KeyCode::Up => view.move_rows(-1),
        KeyCode::Down => view.move_rows(1),
        KeyCode::PageUp => view.move_rows(-page),
        KeyCode::PageDown => view.move_rows(page),
        KeyCode::Home => view.select_row(0),
        KeyCode::End => view.select_row(view.rows.len().saturating_sub(1)),
        KeyCode::Right if shift => {
            if let Some(path) = view.selected.clone() {
                view.set_subtree_expanded(&path, true);
            }
        }
        KeyCode::Left if shift => {
            if let Some(path) = view.selected.clone() {
                view.set_subtree_expanded(&path, false);
            }
        }
        KeyCode::Right => view.right(),
        KeyCode::Left => view.left(),
        _ => {}
    }
}

fn detail_key(view: &mut DocView, code: KeyCode) {
    match code {
        KeyCode::Up => view.detail_scroll = view.detail_scroll.saturating_sub(1),
        KeyCode::Down => view.detail_scroll = view.detail_scroll.saturating_add(1),
        KeyCode::PageUp => view.detail_scroll = view.detail_scroll.saturating_sub(5),
        KeyCode::PageDown => view.detail_scroll = view.detail_scroll.saturating_add(5),
        KeyCode::Home => view.detail_scroll = 0,
        _ => {}
    }
}

fn hex_key(view: &mut DocView, code: KeyCode) {
    let row = view.bytes_per_row as isize;
    let page = row * view.hex_height.saturating_sub(1).max(1) as isize;
    let len = view.layer().buffer.len();
    match code {
        KeyCode::Left => view.move_hex_cursor(-1),
        KeyCode::Right => view.move_hex_cursor(1),
        // At the first and last row, vertical movement stays put instead
        // of jumping to the ends of the buffer.
        KeyCode::Up if view.hex_cursor >= view.bytes_per_row => view.move_hex_cursor(-row),
        KeyCode::Down if view.hex_cursor + view.bytes_per_row < len => view.move_hex_cursor(row),
        KeyCode::Up | KeyCode::Down => {}
        KeyCode::PageUp => view.move_hex_cursor(-page),
        KeyCode::PageDown => view.move_hex_cursor(page),
        KeyCode::Home => view.set_hex_cursor(0),
        KeyCode::End => view.set_hex_cursor(usize::MAX),
        _ => {}
    }
}
