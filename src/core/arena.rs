//! A minimal append-only arena addressed by [`NodeId`].

use std::ops::{Index, IndexMut};

/// Index of a node inside a document's arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(u32);

impl NodeId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone)]
pub struct Arena<T> {
    items: Vec<T>,
}

impl<T> Default for Arena<T> {
    fn default() -> Self {
        Arena { items: Vec::new() }
    }
}

impl<T> Arena<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an item and returns its id. Panics only if more than `u32::MAX`
    /// items are allocated; decoders enforce a far lower node limit.
    pub fn alloc(&mut self, item: T) -> NodeId {
        let id = NodeId(u32::try_from(self.items.len()).expect("arena overflow"));
        self.items.push(item);
        id
    }

    /// The items in allocation order.
    pub fn into_items(self) -> Vec<T> {
        self.items
    }

    pub fn get(&self, id: NodeId) -> Option<&T> {
        self.items.get(id.index())
    }

    pub(crate) fn items_mut(&mut self) -> &mut [T] {
        &mut self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Ids in allocation order. Parents are always allocated before their
    /// children.
    pub fn ids(&self) -> impl DoubleEndedIterator<Item = NodeId> + use<T> {
        (0..self.items.len() as u32).map(NodeId)
    }

    pub fn iter(&self) -> impl Iterator<Item = (NodeId, &T)> {
        self.items
            .iter()
            .enumerate()
            .map(|(i, item)| (NodeId(i as u32), item))
    }
}

impl<T> Index<NodeId> for Arena<T> {
    type Output = T;
    fn index(&self, id: NodeId) -> &T {
        &self.items[id.index()]
    }
}

impl<T> IndexMut<NodeId> for Arena<T> {
    fn index_mut(&mut self, id: NodeId) -> &mut T {
        &mut self.items[id.index()]
    }
}
