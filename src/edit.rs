//! Edit operations on a document and the documents nested in it, with undo.
//!
//! Every edit is an [`EditOp`] applied by an [`Editor`], which returns the
//! operation that takes it back. After an operation the layer it touched is
//! written out again: nodes that were not touched keep their bytes, their
//! ancestors get new lengths in the form they had, and every span is
//! brought up to date. The change then travels outwards: the layer's bytes
//! are wrapped again the way they were (Base64 line width, hex layout) and
//! become the content of the node that carries the layer, and so on up to
//! the file.
//!
//! Nodes are addressed by position ([`TreePath`]), not by id, so that an
//! operation and its inverse can be replayed in any order undo and redo
//! allow: the same edits always give the same tree.

use std::collections::HashMap;

use crate::core::{
    Confidence, Document, Embedded, FormatId, Header, Node, NodeId, NodePath, Origin, Span, Step,
    Value,
};
use crate::format::{DecodeOpts, Format};
use crate::registry::{Candidate, Registry};

/// Position of a node in the tree as it is shown: the index of a root, then
/// of a child at each level. A step from a node that carries a nested
/// document leads to the roots of that document.
pub type TreePath = Vec<usize>;

/// The node at a position.
pub fn node_at(doc: &Document, path: &[usize]) -> Option<NodePath> {
    let (&first, rest) = path.split_first()?;
    let mut node = doc.root_paths().into_iter().nth(first)?;
    for &index in rest {
        node = doc.children_of(&node).into_iter().nth(index)?;
    }
    Some(node)
}

/// The position of a node; `None` if it is no longer part of the tree.
pub fn path_of(doc: &Document, node: &NodePath) -> Option<TreePath> {
    let mut path = Vec::new();
    let mut current = node.clone();
    loop {
        let parent = doc.parent_of(&current);
        let siblings = match &parent {
            Some(parent) => doc.children_of(parent),
            None => doc.root_paths(),
        };
        path.push(siblings.iter().position(|s| *s == current)?);
        match parent {
            Some(parent) => current = parent,
            None => break,
        }
    }
    path.reverse();
    Some(path)
}

/// The encoding of a node: header, content and trailer.
pub fn encoding<'a>(doc: &'a Document, node: &NodePath) -> Option<&'a [u8]> {
    let (layer, found) = doc.resolve(node)?;
    layer.buffer.get(found.span.range())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditOp {
    /// New content for a node without children.
    SetValue { at: TreePath, content: Vec<u8> },
    /// A new header (tag) for a node; its content stays.
    SetHeader { at: TreePath, header: Header },
    /// Adds the elements encoded in `bytes` under `parent` (the top of the
    /// document when empty), in front of the child at `index`.
    Insert {
        parent: TreePath,
        index: usize,
        bytes: Vec<u8>,
    },
    /// Removes `count` children of `parent`, from `index` on.
    Delete {
        parent: TreePath,
        index: usize,
        count: usize,
    },
    /// Moves a node within its layer. `parent` and `index` say where it
    /// goes in the tree as it is once the node has been taken out.
    Move {
        from: TreePath,
        parent: TreePath,
        index: usize,
    },
    /// Replaces `count` children of `parent`, from `index` on, by the
    /// elements encoded in `bytes`.
    ReplaceSubtree {
        parent: TreePath,
        index: usize,
        count: usize,
        bytes: Vec<u8>,
    },
}

/// What takes an operation back: the inverse operation and what bytes
/// alone do not say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    pub op: EditOp,
    restore: Restore,
    /// Part of one action with the operation taken back after it: the
    /// two are taken back together.
    linked: bool,
}

/// State put back along with an inverse operation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Restore {
    /// The headers that the nodes above the change had. Lengths are
    /// written in the form a header records, so with these an undo gives
    /// back the exact bytes, padded length forms included.
    headers: Vec<(TreePath, Header)>,
    /// Which of the removed nodes carried a nested document, and how it
    /// was read. Decoding the bytes again would only guess, and positions
    /// recorded for undo depend on the tree being as it was.
    embeds: HashMap<TreePath, Reading>,
    /// How the node whose children change carried a nested document,
    /// where the change is at the top of that document. A document that
    /// an edit emptied is not there when its bytes are read again (no
    /// bytes decode to nothing), so an undo puts it back before adding
    /// to it.
    host: Option<Reading>,
}

/// How the content of a node was read as a nested document: through which
/// text encodings in which layout, as what, and on whose word. The layout
/// cannot always be told from the text (Base64 of a length that needs no
/// padding does not say whether padding is written).
type Reading = (Vec<Step>, FormatId, Origin);

fn reading(node: &Node) -> Option<Reading> {
    let embedded = node.embedded.as_ref()?;
    Some((embedded.steps.clone(), embedded.doc.format, embedded.origin))
}

/// The nested documents in the subtrees at `roots`, by position.
fn embeds_under(doc: &Document, roots: Vec<TreePath>) -> HashMap<TreePath, Reading> {
    let mut found = HashMap::new();
    let mut stack = roots;
    while let Some(path) = stack.pop() {
        let Some(node) = node_at(doc, &path) else {
            continue;
        };
        if let Some((_, n)) = doc.resolve(&node)
            && let Some(reading) = reading(n)
        {
            found.insert(path.clone(), reading);
        }
        let children = doc.children_of(&node).len();
        stack.extend((0..children).map(|i| path.iter().copied().chain([i]).collect()));
    }
    found
}

/// Result of an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// What takes this operation back.
    pub inverse: Undo,
    /// The node to look at afterwards: what was written, or the neighbour
    /// of what was removed. `None` when the document is empty.
    pub select: Option<TreePath>,
}

/// Where children are added or removed: a layer, and a node in it or the
/// top of the layer.
struct Site {
    hosts: Vec<NodeId>,
    parent: Option<NodeId>,
}

fn site(doc: &Document, parent: &[usize]) -> Result<Site, String> {
    if parent.is_empty() {
        return Ok(Site {
            hosts: Vec::new(),
            parent: None,
        });
    }
    let path = node_at(doc, parent).ok_or("no such node")?;
    let (_, node) = doc.resolve(&path).ok_or("no such node")?;
    // Under a node that carries a document are the roots of that document.
    if node.children.is_empty() && node.embedded.is_some() {
        let hosts = path.hosts.iter().copied().chain([path.id]).collect();
        Ok(Site {
            hosts,
            parent: None,
        })
    } else {
        Ok(Site {
            hosts: path.hosts.to_vec(),
            parent: Some(path.id),
        })
    }
}

/// Where children of `parent` live: the layer, and the node in it that
/// holds them (`None` for the top of the layer).
pub fn resolve_site<'a>(
    doc: &'a Document,
    parent: &[usize],
) -> Result<(&'a Document, Option<NodeId>), String> {
    let site = site(doc, parent)?;
    let layer = doc.layer(&site.hosts).ok_or("no such node")?;
    Ok((layer, site.parent))
}

/// Number of children under `parent`.
pub fn child_count(doc: &Document, parent: &[usize]) -> usize {
    match node_at(doc, parent) {
        Some(path) => doc.children_of(&path).len(),
        None if parent.is_empty() => doc.roots.len(),
        None => 0,
    }
}

/// The headers of the nodes at `path` and above it.
fn headers_above(doc: &Document, path: &[usize], out: &mut Vec<(TreePath, Header)>) {
    for len in 1..=path.len() {
        let prefix = &path[..len];
        if let Some(node) = node_at(doc, prefix)
            && let Some((_, found)) = doc.resolve(&node)
            && !out.iter().any(|(p, _)| p == prefix)
        {
            out.push((prefix.to_vec(), found.header));
        }
    }
}

/// Puts recorded headers back, so that what is written next takes its
/// length forms from them.
fn restore_headers(doc: &mut Document, headers: &[(TreePath, Header)]) {
    for (path, header) in headers {
        let Some(node) = node_at(doc, path) else {
            continue;
        };
        if let Some(layer) = doc.layer_mut(&node.hosts) {
            let current = &mut layer.nodes[node.id].header;
            if std::mem::discriminant(current) == std::mem::discriminant(header) {
                *current = *header;
            }
        }
    }
}

fn siblings(layer: &Document, parent: Option<NodeId>) -> &Vec<NodeId> {
    match parent {
        Some(parent) => &layer.nodes[parent].children,
        None => &layer.roots,
    }
}

fn siblings_mut(layer: &mut Document, parent: Option<NodeId>) -> &mut Vec<NodeId> {
    match parent {
        Some(parent) => &mut layer.nodes[parent].children,
        None => &mut layer.roots,
    }
}

/// Makes the roots cover the whole buffer, so that they can be reordered
/// and removed as units. Formats such as PEM leave blank lines between
/// their nodes: each node takes what follows it, and the first also what
/// is in front of it.
fn tile_roots(doc: &mut Document) {
    let len = doc.buffer.len();
    let roots = doc.roots.clone();
    for (i, &id) in roots.iter().enumerate() {
        let next = match roots.get(i + 1) {
            Some(&next) => doc.nodes[next].span.offset,
            None => len,
        };
        let span = &mut doc.nodes[id].span;
        if i == 0 && span.offset > 0 {
            span.header_len += span.offset;
            span.offset = 0;
        }
        if span.end() < next {
            span.trailer_len += next - span.end();
        }
    }
}

/// Takes a subtree out of the tree for good.
fn detach(layer: &mut Document, id: NodeId) {
    let mut stack = vec![id];
    while let Some(id) = stack.pop() {
        let node = &mut layer.nodes[id];
        node.detached = true;
        node.parent = None;
        node.embedded = None;
        stack.extend(std::mem::take(&mut node.children));
    }
}

/// Levels of nodes in the subtrees of `roots`.
fn height(layer: &Document, roots: &[NodeId]) -> usize {
    let mut deepest = 0;
    let mut stack: Vec<(NodeId, usize)> = roots.iter().map(|&id| (id, 1)).collect();
    while let Some((id, level)) = stack.pop() {
        deepest = deepest.max(level);
        stack.extend(layer.nodes[id].children.iter().map(|&c| (c, level + 1)));
    }
    deepest
}

/// Adds the nodes of a decoded fragment to a layer. Their bytes go to the
/// end of the layer's buffer, where they stay until the layer is written
/// out. Returns the roots of the fragment; the caller puts them in place.
fn graft(layer: &mut Document, fragment: Document, parent: Option<NodeId>) -> Vec<NodeId> {
    let base = layer.buffer.len();
    layer.buffer.extend_from_slice(&fragment.buffer);
    let roots = fragment.roots;
    let ids: Vec<NodeId> = fragment
        .nodes
        .into_items()
        .into_iter()
        .map(|node| layer.nodes.alloc(node))
        .collect();
    let map = |id: NodeId| ids[id.index()];
    for &id in &ids {
        let node = &mut layer.nodes[id];
        node.span.offset += base;
        // The roots are what the edit wrote; below them nothing changed
        // when a node was only given another tag.
        node.modified = node.parent.is_none();
        node.parent = node.parent.map(map).or(parent);
        for child in &mut node.children {
            *child = map(*child);
        }
        for d in &mut node.diagnostics {
            d.node = d.node.map(map);
            d.byte_range = d.byte_range.start + base..d.byte_range.end + base;
        }
    }
    roots.into_iter().map(map).collect()
}

/// Writes a layer out after a change: a new buffer, and spans that refer
/// to it. Nodes without children are copied as they are; a node with
/// children gets a new header when the length of its content changed, or
/// when the format says the header no longer fits what the node holds. The
/// format may also give a node other closing bytes.
fn commit(format: &dyn Format, doc: &mut Document) {
    let order = doc.tree_order();
    let mut content_len: HashMap<NodeId, usize> = HashMap::new();
    let mut headers: HashMap<NodeId, Vec<u8>> = HashMap::new();
    let mut trailers: HashMap<NodeId, Vec<u8>> = HashMap::new();
    for &id in order.iter().rev() {
        let node = &doc.nodes[id];
        // A container is written from its children even when it has none
        // left; anything else is copied.
        if node.value == Value::Container {
            let len: usize = node
                .children
                .iter()
                .map(|c| {
                    let span = doc.nodes[*c].span;
                    headers.get(c).map_or(span.header_len, |h| h.len())
                        + content_len.get(c).copied().unwrap_or(span.content_len)
                        + trailers.get(c).map_or(span.trailer_len, |t| t.len())
                })
                .sum();
            if len != node.span.content_len || format.header_stale(doc, id) {
                let mut bytes = Vec::new();
                let header = format.write_header(doc, id, len, &mut bytes);
                // Set at once: the closing bytes depend on it.
                doc.nodes[id].header = header;
                headers.insert(id, bytes);
            }
            content_len.insert(id, len);
        }
        if let Some(trailer) = format.trailer(doc, id) {
            trailers.insert(id, trailer);
        }
    }

    enum Step {
        Open(NodeId),
        /// The trailer of a node with children: the node whose new closing
        /// bytes to write, or a range of the old buffer.
        Close(Option<NodeId>, std::ops::Range<usize>),
    }
    let old = std::mem::take(&mut doc.buffer);
    let mut out = Vec::with_capacity(old.len());
    let mut stack: Vec<Step> = doc.roots.iter().rev().map(|&id| Step::Open(id)).collect();
    while let Some(step) = stack.pop() {
        let id = match step {
            Step::Open(id) => id,
            Step::Close(node, range) => {
                match node.and_then(|id| trailers.get(&id)) {
                    Some(bytes) => out.extend_from_slice(bytes),
                    None => out.extend_from_slice(&old[range]),
                }
                continue;
            }
        };
        let start = out.len();
        let node = &mut doc.nodes[id];
        let before = node.span;
        let trailer = trailers.get(&id);
        if let Some(trailer) = trailer {
            node.span.trailer_len = trailer.len();
        }
        match content_len.get(&id) {
            None => match trailer {
                Some(trailer) => {
                    out.extend_from_slice(&old[before.offset..before.content().end]);
                    out.extend_from_slice(trailer);
                }
                None => out.extend_from_slice(&old[before.range()]),
            },
            Some(&len) => {
                match headers.get(&id) {
                    Some(bytes) => out.extend_from_slice(bytes),
                    None => out.extend_from_slice(&old[before.header()]),
                }
                node.span.header_len = out.len() - start;
                node.span.content_len = len;
                stack.push(Step::Close(trailer.map(|_| id), before.trailer()));
                stack.extend(node.children.iter().rev().map(|&c| Step::Open(c)));
            }
        }
        node.span.offset = start;
        // Diagnostics point at bytes: move them along with the node.
        let after = node.span;
        for d in &mut node.diagnostics {
            let moved = |at: usize| {
                (start + at.saturating_sub(before.offset)).clamp(after.offset, after.end())
            };
            d.byte_range = moved(d.byte_range.start)..moved(d.byte_range.end);
        }
    }
    doc.buffer = out;
    doc.finish();
}

/// Carries the setting of the outermost document to the documents nested
/// in it.
fn spread_canonical(doc: &mut Document, canonical: bool) {
    doc.canonical = canonical;
    for node in doc.nodes.items_mut() {
        if let Some(embedded) = &mut node.embedded {
            spread_canonical(&mut embedded.doc, canonical);
        }
    }
}

/// Gives a node without children new content. The new encoding goes to the
/// end of the buffer until the layer is written out.
fn set_content(format: &dyn Format, layer: &mut Document, id: NodeId, content: &[u8]) {
    let (bytes, header, trailer_len) = with_content(format, layer, id, content);
    layer.nodes[id].header = header;
    let header_len = bytes.len() - content.len() - trailer_len;
    let offset = layer.buffer.len();
    layer.buffer.extend_from_slice(&bytes);
    layer.nodes[id].span = Span {
        offset,
        header_len,
        content_len: content.len(),
        trailer_len,
    };
}

/// The encoding of a node with other content, its header as it is then,
/// and the number of bytes that close it.
fn with_content(
    format: &dyn Format,
    layer: &Document,
    id: NodeId,
    content: &[u8],
) -> (Vec<u8>, Header, usize) {
    let span = layer.nodes[id].span;
    let mut bytes = Vec::with_capacity(span.header_len + content.len() + span.trailer_len);
    let header = format.write_header(layer, id, content.len(), &mut bytes);
    bytes.extend_from_slice(content);
    let before = bytes.len();
    match format.closing(layer, id, content.len()) {
        Some(closing) => bytes.extend_from_slice(&closing),
        None => bytes.extend_from_slice(&layer.buffer[span.trailer()]),
    }
    let trailer_len = bytes.len() - before;
    (bytes, header, trailer_len)
}

fn clear_modified(doc: &mut Document) {
    for node in doc.nodes.items_mut() {
        node.modified = false;
        if let Some(embedded) = &mut node.embedded {
            clear_modified(&mut embedded.doc);
        }
    }
}

/// Records that the document is as it is on disk: after a save.
pub fn mark_saved(doc: &mut Document) {
    doc.source.bytes = doc.buffer.clone();
    doc.dirty = false;
    clear_modified(doc);
}

/// Applies edit operations.
pub struct Editor<'a> {
    pub registry: &'a Registry,
    pub opts: &'a DecodeOpts,
}

impl Editor<'_> {
    fn format(&self, layer: &Document) -> Result<&dyn Format, String> {
        self.registry
            .format(layer.format)
            .ok_or_else(|| format!("no `{}` format in this build", layer.format.0))
    }

    /// Applies an operation to `doc`, the outermost document. On failure
    /// the document is unchanged.
    pub fn apply(&self, doc: &mut Document, op: &EditOp) -> Result<Applied, String> {
        self.run(doc, op, None)
    }

    /// Takes an operation back.
    pub fn revert(&self, doc: &mut Document, undo: &Undo) -> Result<Applied, String> {
        self.run(doc, &undo.op, Some(&undo.restore))
    }

    /// Makes the nested documents in the subtrees at `roots` what was
    /// recorded: read as they were, and none where there was none.
    fn reconcile(
        &self,
        doc: &mut Document,
        roots: Vec<TreePath>,
        embeds: &HashMap<TreePath, Reading>,
    ) {
        let mut stack = roots;
        while let Some(path) = stack.pop() {
            let Some(node) = node_at(doc, &path) else {
                continue;
            };
            let current = doc.resolve(&node).and_then(|(_, n)| reading(n));
            let wanted = embeds.get(&path);
            if current.as_ref() != wanted
                && let Some(layer) = doc.layer_mut(&node.hosts)
            {
                let wrapper = |steps: &[Step]| steps.first().map(|step| step.wrapper);
                let same_reading = |(steps, format, origin): &Reading| {
                    current.as_ref().is_some_and(|(s, f, o)| {
                        wrapper(s) == wrapper(steps) && f == format && o == origin
                    })
                };
                match wanted {
                    Some(reading @ (steps, format, origin)) => {
                        let candidate = Candidate {
                            wrapper: wrapper(steps),
                            format: *format,
                            confidence: Confidence::None,
                        };
                        // Content the reading no longer applies to stays
                        // as decoding left it.
                        let read = same_reading(reading)
                            || self
                                .registry
                                .embed(layer, node.id, &candidate, *origin, self.opts)
                                .is_ok();
                        if read && let Some(embedded) = &mut layer.nodes[node.id].embedded {
                            embedded.steps = steps.clone();
                        } else if !read {
                            // No text decodes to nothing, so a document
                            // that was emptied is put back as such.
                            let skip = layer.nodes[node.id].payload_skip();
                            let blank = layer
                                .content(node.id)
                                .get(skip..)
                                .is_none_or(|p| p.trim_ascii().is_empty());
                            if blank && layer.nodes[node.id].children.is_empty() {
                                layer.nodes[node.id].embedded = Some(Embedded {
                                    skip,
                                    steps: steps.clone(),
                                    doc: Box::new(self.registry.new_document(*format)),
                                    origin: *origin,
                                });
                                layer.finish();
                            }
                        }
                    }
                    None => {
                        self.registry.unembed(layer, node.id);
                    }
                }
            }
            let children = doc.children_of(&node).len();
            stack.extend((0..children).map(|i| path.iter().copied().chain([i]).collect()));
        }
    }

    /// Gives the node at `parent` back the nested document it carried,
    /// where it has none now: an emptied one, lost when the bytes around
    /// it were read again.
    fn restore_host(&self, doc: &mut Document, parent: &[usize], reading: &Reading) {
        let Some(path) = node_at(doc, parent) else {
            return;
        };
        let bare = doc
            .resolve(&path)
            .is_some_and(|(_, n)| n.embedded.is_none() && n.children.is_empty());
        if bare {
            let wanted = HashMap::from([(parent.to_vec(), reading.clone())]);
            self.reconcile(doc, vec![parent.to_vec()], &wanted);
        }
    }

    fn run(
        &self,
        doc: &mut Document,
        op: &EditOp,
        restore: Option<&Restore>,
    ) -> Result<Applied, String> {
        let canonical = doc.canonical;
        spread_canonical(doc, canonical);
        match op {
            EditOp::SetValue { at, content } => {
                let path = node_at(doc, at).ok_or("no such node")?;
                let (layer, node) = doc.resolve(&path).ok_or("no such node")?;
                // Also when it has none yet: a container has no content of
                // its own.
                if node.value == Value::Container {
                    return Err("the node holds elements, not a value; edit those".to_string());
                }
                let (bytes, ..) = with_content(self.format(layer)?, layer, path.id, content);
                let (index, parent) = at.split_last().ok_or("no such node")?;
                self.splice(doc, parent, *index, 1, &bytes, restore)
            }
            EditOp::SetHeader { at, header } => {
                let path = node_at(doc, at).ok_or("no such node")?;
                let (layer, _) = doc.resolve(&path).ok_or("no such node")?;
                let bytes = self
                    .format(layer)?
                    .retag(layer, path.id, header)
                    .ok_or("the header of this node cannot be changed")?;
                let (index, parent) = at.split_last().ok_or("no such node")?;
                self.splice(doc, parent, *index, 1, &bytes, restore)
            }
            EditOp::Insert {
                parent,
                index,
                bytes,
            } => {
                if bytes.is_empty() {
                    return Err("nothing to insert".to_string());
                }
                self.splice(doc, parent, *index, 0, bytes, restore)
            }
            EditOp::Delete {
                parent,
                index,
                count,
            } => self.splice(doc, parent, *index, *count, &[], restore),
            EditOp::ReplaceSubtree {
                parent,
                index,
                count,
                bytes,
            } => self.splice(doc, parent, *index, *count, bytes, restore),
            EditOp::Move {
                from,
                parent,
                index,
            } => self.move_node(doc, from, parent, *index, restore),
        }
    }

    /// A change inside a layer whose format reads its documents as a
    /// whole, as a change of the whole layer: where its roots hang in
    /// the tree, how many there are, and the bytes of the layer after
    /// the change. `None` for any other change.
    fn whole_layer(
        &self,
        doc: &Document,
        parent: &[usize],
        index: usize,
        count: usize,
        bytes: &[u8],
    ) -> Result<Option<(TreePath, usize, Vec<u8>)>, String> {
        let site = site(doc, parent)?;
        let layer = doc.layer(&site.hosts).ok_or("no such node")?;
        if !self.format(layer)?.rigid() {
            return Ok(None);
        }
        let current = siblings(layer, site.parent);
        let end = index.checked_add(count).filter(|&end| end <= current.len());
        let end = end.ok_or("no such node")?;
        if site.parent.is_none() && index == 0 && end == current.len() {
            return Ok(None);
        }
        // Where in the bytes of the layer the children in question lie.
        let close = match site.parent {
            Some(parent) => layer.nodes[parent].span.content().end,
            None => layer.buffer.len(),
        };
        let from = current
            .get(index)
            .map_or(close, |&id| layer.nodes[id].span.offset);
        let to = match end.checked_sub(1).filter(|_| count > 0) {
            Some(last) => layer.nodes[current[last]].span.end(),
            None => from,
        };
        let buffer = &layer.buffer;
        let whole = [&buffer[..from], bytes, &buffer[to..]].concat();
        let depth = site
            .parent
            .map_or(0, |parent| 1 + layer.ancestors(parent).count());
        let host = parent[..parent.len() - depth].to_vec();
        Ok(Some((host, layer.roots.len(), whole)))
    }

    /// Replaces `count` children of `parent`, from `index` on, by the
    /// elements in `bytes`. One node replaced by one node keeps its id.
    fn splice(
        &self,
        doc: &mut Document,
        parent: &[usize],
        index: usize,
        count: usize,
        bytes: &[u8],
        restore: Option<&Restore>,
    ) -> Result<Applied, String> {
        if let Some(Restore {
            host: Some(reading),
            ..
        }) = restore
        {
            self.restore_host(doc, parent, reading);
        }
        let host =
            node_at(doc, parent).and_then(|path| doc.resolve(&path).and_then(|(_, n)| reading(n)));
        let child = |i: usize| parent.iter().copied().chain([i]).collect::<TreePath>();
        if let Some((host, roots, whole)) = self.whole_layer(doc, parent, index, count, bytes)? {
            let mut applied = self.splice(doc, &host, 0, roots, &whole, restore)?;
            // Where the tree still has the place that was changed, that
            // is the node to look at, not the whole key.
            let target = child(index);
            if node_at(doc, &target).is_some() {
                applied.select = Some(target);
            }
            return Ok(applied);
        }
        let mut headers = Vec::new();
        headers_above(doc, parent, &mut headers);
        let embeds = embeds_under(
            doc,
            (index..index.saturating_add(count)).map(child).collect(),
        );
        let site = site(doc, parent)?;
        let layer = doc.layer_mut(&site.hosts).ok_or("no such node")?;
        let format = self.format(layer)?;
        if !format.structural() {
            return Err(format!(
                "{} text has nothing to edit; edit the document inside it",
                format.name()
            ));
        }
        let current = siblings(layer, site.parent).clone();
        let end = index.checked_add(count).filter(|&end| end <= current.len());
        let end = end.ok_or("no such node")?;
        if count == 0 && bytes.is_empty() {
            return Err("nothing to change".to_string());
        }
        if let Some(parent) = site.parent
            && !bytes.is_empty()
            && layer.nodes[parent].value != Value::Container
        {
            return Err(format!(
                "{} cannot hold other elements",
                format.type_name(layer, parent)
            ));
        }
        let fixed = site.parent.and_then(|parent| {
            let n = format.arity(layer, parent)?;
            Some((n, format.type_name(layer, parent)))
        });
        let arity = |added: usize| match &fixed {
            Some((n, name)) if current.len() - count + added != *n => Err(format!(
                "{name} holds exactly {n} element{}",
                if *n == 1 { "" } else { "s" }
            )),
            _ => Ok(()),
        };
        // An undo puts back what was there, whatever it was.
        let guarded = restore.is_none();
        if bytes.is_empty() && guarded {
            arity(0)?;
        }
        tile_roots(layer);
        let removed = &current[index..end];
        let old = match (removed.first(), removed.last()) {
            (Some(&first), Some(&last)) => {
                let range = layer.nodes[first].span.offset..layer.nodes[last].span.end();
                layer.buffer.get(range).unwrap_or(&[]).to_vec()
            }
            _ => Vec::new(),
        };

        let mut added = Vec::new();
        if !bytes.is_empty() {
            let mut fragment = self
                .registry
                .decode_under(layer, site.parent, bytes, self.opts, site.hosts.len())
                .ok_or("no such format")?;
            if guarded {
                arity(fragment.roots.len())?;
                for &root in &fragment.roots {
                    format.accepts(layer, site.parent, &fragment.nodes[root])?;
                }
            }
            // Bytes that hold nothing (blank text) remove what they
            // replace; on their own they are nothing to insert.
            if fragment.roots.is_empty() && count == 0 {
                return Err("nothing to insert: the bytes hold no element".to_string());
            }
            if site.parent.is_none() {
                tile_roots(&mut fragment);
            }
            let above = site
                .parent
                .map_or(0, |parent| 1 + layer.ancestors(parent).count());
            if above + height(&fragment, &fragment.roots) > self.opts.max_depth + 1 {
                return Err(format!(
                    "that would nest deeper than {} levels",
                    self.opts.max_depth
                ));
            }
            if !fragment.roots.is_empty() {
                added = graft(layer, fragment, site.parent);
            }
        }

        if let ([kept], [new]) = (removed, added.as_slice()) {
            // In place: the node keeps its id, and with it whatever the
            // interface remembers about it.
            let placeholder = Node::new(None, Span::default(), Header::None, Value::Invalid);
            let mut node = std::mem::replace(&mut layer.nodes[*new], placeholder);
            node.parent = site.parent;
            for d in &mut node.diagnostics {
                d.node = Some(*kept);
            }
            for child in std::mem::take(&mut layer.nodes[*kept].children) {
                detach(layer, child);
            }
            for &child in &node.children {
                layer.nodes[child].parent = Some(*kept);
            }
            layer.nodes[*new].detached = true;
            layer.nodes[*kept] = node;
        } else {
            for &id in removed {
                detach(layer, id);
            }
            siblings_mut(layer, site.parent).splice(index..end, added.iter().copied());
        }
        let inserted = added.len();
        if let Some(restore) = restore {
            restore_headers(doc, &restore.headers);
            let roots = (index..index + inserted).map(child).collect();
            self.reconcile(doc, roots, &restore.embeds);
        }
        self.commit_chain(doc, &site.hosts, restore.is_none());

        let op = match (inserted, old.is_empty()) {
            (0, _) => EditOp::Insert {
                parent: parent.to_vec(),
                index,
                bytes: old,
            },
            (_, true) => EditOp::Delete {
                parent: parent.to_vec(),
                index,
                count: inserted,
            },
            _ => EditOp::ReplaceSubtree {
                parent: parent.to_vec(),
                index,
                count: inserted,
                bytes: old,
            },
        };
        let remaining = child_count(doc, parent);
        let select = if inserted > 0 || index < remaining {
            Some(child(index))
        } else if remaining > 0 {
            Some(child(remaining - 1))
        } else if parent.is_empty() {
            None
        } else {
            Some(parent.to_vec())
        };
        Ok(Applied {
            inverse: Undo {
                linked: false,
                op,
                restore: Restore {
                    headers,
                    embeds,
                    host,
                },
            },
            select,
        })
    }

    fn move_node(
        &self,
        doc: &mut Document,
        from: &[usize],
        parent: &[usize],
        index: usize,
        restore: Option<&Restore>,
    ) -> Result<Applied, String> {
        let path = node_at(doc, from).ok_or("no such node")?;
        let (old_index, old_parent) = from.split_last().ok_or("no such node")?;
        // Headers above both places, at the positions they have now: the
        // new parent is given as it will be once the node is out.
        let mut headers = Vec::new();
        headers_above(doc, old_parent, &mut headers);
        let mut new_parent = parent.to_vec();
        if let Some(step) = new_parent.get_mut(old_parent.len())
            && parent.starts_with(old_parent)
            && *step >= *old_index
        {
            *step += 1;
        }
        headers_above(doc, &new_parent, &mut headers);
        let source = site(doc, old_parent)?;
        {
            let layer = doc.layer_mut(&source.hosts).ok_or("no such node")?;
            if !self.format(layer)?.structural() {
                return Err("there is nothing to move here".to_string());
            }
            if self.format(layer)?.rigid() {
                return Err(format!(
                    "the parts of {} have their places",
                    self.format(layer)?.name()
                ));
            }
            tile_roots(layer);
            siblings_mut(layer, source.parent).remove(*old_index);
        }
        // From here on the node is out of the tree; put it back on failure.
        let target = site(doc, parent).and_then(|target| {
            let layer = doc.layer(&target.hosts).ok_or("no such node")?;
            if target.hosts != source.hosts {
                return Err("a node moves within its own document; copy and paste it".to_string());
            }
            if index > siblings(layer, target.parent).len() {
                return Err("no such position".to_string());
            }
            let format = self.format(layer)?;
            if let Some(p) = target.parent
                && layer.nodes[p].value != Value::Container
            {
                return Err(format!(
                    "{} cannot hold other elements",
                    format.type_name(layer, p)
                ));
            }
            if target.parent != source.parent {
                for holder in [source.parent, target.parent].into_iter().flatten() {
                    if let Some(n) = format.arity(layer, holder) {
                        return Err(format!(
                            "{} holds exactly {n} element{}",
                            format.type_name(layer, holder),
                            if n == 1 { "" } else { "s" }
                        ));
                    }
                }
                format.accepts(layer, target.parent, &layer.nodes[path.id])?;
            }
            Ok(target)
        });
        let layer = doc.layer_mut(&source.hosts).ok_or("no such node")?;
        let target = match target {
            Ok(target) => target,
            Err(message) => {
                siblings_mut(layer, source.parent).insert(*old_index, path.id);
                return Err(message);
            }
        };
        siblings_mut(layer, target.parent).insert(index, path.id);
        layer.nodes[path.id].parent = target.parent;
        layer.nodes[path.id].modified = true;
        if let Some(restore) = restore {
            restore_headers(doc, &restore.headers);
        }
        self.commit_chain(doc, &source.hosts, restore.is_none());

        let now_at: TreePath = parent.iter().copied().chain([index]).collect();
        Ok(Applied {
            inverse: Undo {
                linked: false,
                op: EditOp::Move {
                    from: now_at.clone(),
                    parent: old_parent.to_vec(),
                    index: *old_index,
                },
                restore: Restore {
                    headers,
                    embeds: HashMap::new(),
                    host: None,
                },
            },
            select: Some(now_at),
        })
    }

    /// Writes out the layer reached through `hosts` and carries its bytes
    /// outwards, layer by layer, to the outermost document. With `expand`,
    /// nodes that now are ones the format knows to carry a document get
    /// that document; an undo puts back what was recorded instead.
    fn commit_chain(&self, doc: &mut Document, hosts: &[NodeId], expand: bool) {
        for depth in (0..=hosts.len()).rev() {
            let Some(layer) = doc.layer_mut(&hosts[..depth]) else {
                continue;
            };
            let Some(format) = self.registry.format(layer.format) else {
                continue;
            };
            commit(format, layer);
            self.registry.refresh(layer);
            self.registry.resync(layer, self.opts, depth);
            if expand {
                self.registry.expand_missing(layer, self.opts, depth);
            }

            if depth == 0 {
                break;
            }
            let mut bytes = layer.buffer.clone();
            let host = hosts[depth - 1];
            let Some(outer) = doc.layer_mut(&hosts[..depth - 1]) else {
                continue;
            };
            let Some(embedded) = &outer.nodes[host].embedded else {
                continue;
            };
            for step in embedded.steps.iter().rev() {
                if let Some(wrapper) = self.registry.wrapper(step.wrapper) {
                    bytes = wrapper.encode(&bytes, &step.style);
                }
            }
            let before = outer.content(host);
            let mut content = before[..embedded.skip.min(before.len())].to_vec();
            content.append(&mut bytes);
            if let Some(format) = self.registry.format(outer.format) {
                tile_roots(outer);
                set_content(format, outer, host, &content);
            }
        }
        // Refreshing a layer tells the documents nested in it what they
        // are, and that can change what they are read as after their own
        // nested documents were brought in line with them: a document
        // that was emptied is read for what it looks like until its host
        // names it again, and a change beside a key can make what holds
        // it look like nothing, or like something again. So every layer,
        // outermost first, is brought in line once more, as reading the
        // bytes afresh would.
        self.resync_all(doc, 0, expand);
        doc.dirty = doc.buffer != doc.source.bytes;
        if !doc.dirty {
            clear_modified(doc);
        }
    }
}

impl Editor<'_> {
    /// Brings the nested documents of a layer, and of every layer in it,
    /// in line with what each is read as.
    fn resync_all(&self, layer: &mut Document, depth: usize, expand: bool) {
        self.registry.resync(layer, self.opts, depth);
        if expand {
            self.registry.expand_missing(layer, self.opts, depth);
        }
        let hosts: Vec<NodeId> = layer
            .live()
            .filter(|(_, n)| n.embedded.is_some())
            .map(|(id, _)| id)
            .collect();
        for host in hosts {
            if let Some(embedded) = &mut layer.nodes[host].embedded {
                self.resync_all(&mut embedded.doc, depth + 1, expand);
            }
        }
    }
}

/// Undo and redo: the inverses of what was done, and of what was undone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct History {
    undo: Vec<Undo>,
    redo: Vec<Undo>,
    /// The operation just taken back or applied again is part of an
    /// action that has more.
    more: bool,
}

/// Operations kept for undo; older ones are forgotten.
const HISTORY_LIMIT: usize = 1000;

impl History {
    /// Records an operation that was applied, by its inverse.
    pub fn record(&mut self, inverse: Undo) {
        self.redo.clear();
        self.undo.push(inverse);
        if self.undo.len() > HISTORY_LIMIT {
            self.undo.remove(0);
        }
    }

    /// Records an operation that was applied as part of one action
    /// with the operation recorded before it: an undo takes both back.
    pub fn record_linked(&mut self, mut inverse: Undo) {
        inverse.linked = !self.undo.is_empty();
        self.record(inverse);
    }

    /// Whether the last undo or redo was a part of an action that has
    /// more parts: the caller goes on until this is false.
    pub fn more(&self) -> bool {
        self.more
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// The operation an undo would apply.
    pub fn next_undo(&self) -> Option<&EditOp> {
        self.undo.last().map(|undo| &undo.op)
    }

    /// The operation a redo would apply.
    pub fn next_redo(&self) -> Option<&EditOp> {
        self.redo.last().map(|undo| &undo.op)
    }

    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
        self.more = false;
    }

    /// Takes back the last operation. `Ok(None)` when there is none.
    pub fn undo(&mut self, editor: &Editor, doc: &mut Document) -> Result<Option<Applied>, String> {
        let Some(op) = self.undo.pop() else {
            self.more = false;
            return Ok(None);
        };
        match editor.revert(doc, &op) {
            Ok(mut applied) => {
                // The parts of an action come back in the other order:
                // each but the first met leads on to the one before it.
                applied.inverse.linked = self.more;
                self.more = op.linked;
                self.redo.push(applied.inverse.clone());
                Ok(Some(applied))
            }
            // The tree is not what it was when this was recorded; nothing
            // older can be trusted either.
            Err(message) => {
                self.clear();
                Err(message)
            }
        }
    }

    /// Applies again what was last undone.
    pub fn redo(&mut self, editor: &Editor, doc: &mut Document) -> Result<Option<Applied>, String> {
        let Some(op) = self.redo.pop() else {
            self.more = false;
            return Ok(None);
        };
        match editor.revert(doc, &op) {
            Ok(mut applied) => {
                // The parts of an action come back in the other order:
                // each but the first met leads on to the one before it.
                applied.inverse.linked = self.more;
                self.more = op.linked;
                self.undo.push(applied.inverse.clone());
                Ok(Some(applied))
            }
            Err(message) => {
                self.clear();
                Err(message)
            }
        }
    }
}
