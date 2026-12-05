//! Interface state and key handling. Nothing here draws, so key sequences
//! can be tested without a terminal.

use std::collections::HashSet;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::core::{Document, NodeId};
use crate::registry::Registry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Tree,
    Detail,
    Hex,
}

/// A visible line of the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub id: NodeId,
    pub depth: usize,
}

/// One open document and its view state.
pub struct DocView {
    pub doc: Document,
    pub selected: Option<NodeId>,
    expanded: HashSet<NodeId>,
    rows: Vec<Row>,
    /// Index of the first visible tree row.
    pub tree_scroll: usize,
    /// Byte under the hex cursor.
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
}

impl DocView {
    pub fn new(doc: Document) -> Self {
        let mut view = DocView {
            selected: doc.roots.first().copied(),
            doc,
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
        };
        // Start with two levels open: enough to see the shape of a file.
        for &root in &view.doc.roots {
            view.expanded.insert(root);
            view.expanded.extend(&view.doc.node(root).children);
        }
        view.rebuild_rows();
        view
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn is_expanded(&self, id: NodeId) -> bool {
        self.expanded.contains(&id)
    }

    fn rebuild_rows(&mut self) {
        self.rows.clear();
        let mut stack: Vec<Row> = self
            .doc
            .roots
            .iter()
            .rev()
            .map(|&id| Row { id, depth: 0 })
            .collect();
        while let Some(row) = stack.pop() {
            self.rows.push(row);
            if self.expanded.contains(&row.id) {
                let children = &self.doc.node(row.id).children;
                stack.extend(children.iter().rev().map(|&id| Row {
                    id,
                    depth: row.depth + 1,
                }));
            }
        }
    }

    fn selected_row(&self) -> Option<usize> {
        let selected = self.selected?;
        self.rows.iter().position(|r| r.id == selected)
    }

    /// Selects a node from the tree and moves the hex cursor to its start.
    fn select(&mut self, id: NodeId) {
        self.selected = Some(id);
        self.hex_cursor = self.doc.node(id).span.offset;
        self.detail_scroll = 0;
        self.reveal_in_hex = true;
    }

    fn select_row(&mut self, index: usize) {
        if let Some(row) = self.rows.get(index) {
            self.select(row.id);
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

    fn expand(&mut self, id: NodeId) {
        if !self.doc.node(id).children.is_empty() && self.expanded.insert(id) {
            self.rebuild_rows();
        }
    }

    fn collapse(&mut self, id: NodeId) {
        if self.expanded.remove(&id) {
            self.rebuild_rows();
        }
    }

    fn set_subtree_expanded(&mut self, id: NodeId, expanded: bool) {
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            let children = &self.doc.node(n).children;
            if expanded && !children.is_empty() {
                self.expanded.insert(n);
            } else {
                self.expanded.remove(&n);
            }
            stack.extend(children);
        }
        self.rebuild_rows();
    }

    /// `→`: expand, or go to the first child.
    fn right(&mut self) {
        let Some(id) = self.selected else { return };
        let first_child = self.doc.node(id).children.first().copied();
        match first_child {
            Some(child) if self.is_expanded(id) => self.select(child),
            Some(_) => self.expand(id),
            None => {}
        }
    }

    /// `←`: collapse, or go to the parent.
    fn left(&mut self) {
        let Some(id) = self.selected else { return };
        if self.is_expanded(id) {
            self.collapse(id);
        } else if let Some(parent) = self.doc.node(id).parent {
            self.select(parent);
        }
    }

    /// Moves the hex cursor and selects the deepest node covering it,
    /// opening the tree down to that node.
    fn set_hex_cursor(&mut self, offset: usize) {
        let Some(last) = self.doc.buffer.len().checked_sub(1) else {
            return;
        };
        self.hex_cursor = offset.min(last);
        if let Some(id) = self.doc.deepest_node_at(self.hex_cursor) {
            if self.selected != Some(id) {
                self.selected = Some(id);
                self.detail_scroll = 0;
            }
            let ancestors: Vec<NodeId> = self.doc.ancestors(id).collect();
            let before = self.expanded.len();
            self.expanded.extend(ancestors);
            if self.expanded.len() != before {
                self.rebuild_rows();
            }
        }
    }

    fn move_hex_cursor(&mut self, delta: isize) {
        self.set_hex_cursor(self.hex_cursor.saturating_add_signed(delta));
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
        let cursor_row = self.hex_cursor / self.bytes_per_row;
        let visible = self.hex_scroll..self.hex_scroll + self.hex_height;
        if std::mem::take(&mut self.reveal_in_hex) && !visible.contains(&cursor_row) {
            let rows = self.doc.buffer.len().div_ceil(self.bytes_per_row);
            let last_page = rows.saturating_sub(self.hex_height);
            self.hex_scroll = cursor_row.saturating_sub(1).min(last_page);
        }
        self.hex_scroll = keep_visible(self.hex_scroll, cursor_row, self.hex_height);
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

pub struct App {
    pub registry: Registry,
    pub views: Vec<DocView>,
    pub active: usize,
    pub focus: Focus,
    pub show_help: bool,
    pub quit: bool,
}

impl App {
    pub fn new(registry: Registry, docs: Vec<Document>) -> Self {
        App {
            registry,
            views: docs.into_iter().map(DocView::new).collect(),
            active: 0,
            focus: Focus::Tree,
            show_help: false,
            quit: false,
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

    fn close_active(&mut self) {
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
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        if self.show_help {
            // Any key closes help; quitting still works from there.
            self.show_help = false;
            if !(key.code == KeyCode::Char('q') || (ctrl && key.code == KeyCode::Char('c'))) {
                return;
            }
        }

        // Keys that do not depend on the focused pane.
        let count = self.views.len();
        match key.code {
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Char('w') if ctrl => self.close_active(),
            KeyCode::Char('q') if !ctrl && !alt => self.quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Left if alt && count > 0 => {
                self.switch_file((self.active + count - 1) % count)
            }
            KeyCode::Right if alt && count > 0 => self.switch_file((self.active + 1) % count),
            KeyCode::Char(c @ '1'..='9') if alt => self.switch_file(c as usize - '1' as usize),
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
            if let Some(id) = view.selected {
                view.set_subtree_expanded(id, true);
            }
        }
        KeyCode::Left if shift => {
            if let Some(id) = view.selected {
                view.set_subtree_expanded(id, false);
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
    match code {
        KeyCode::Left => view.move_hex_cursor(-1),
        KeyCode::Right => view.move_hex_cursor(1),
        // At the first and last row, vertical movement stays put instead
        // of jumping to the ends of the buffer.
        KeyCode::Up if view.hex_cursor >= view.bytes_per_row => view.move_hex_cursor(-row),
        KeyCode::Down if view.hex_cursor + view.bytes_per_row < view.doc.buffer.len() => {
            view.move_hex_cursor(row)
        }
        KeyCode::Up | KeyCode::Down => {}
        KeyCode::PageUp => view.move_hex_cursor(-page),
        KeyCode::PageDown => view.move_hex_cursor(page),
        KeyCode::Home => view.set_hex_cursor(0),
        KeyCode::End => view.set_hex_cursor(usize::MAX),
        _ => {}
    }
}
