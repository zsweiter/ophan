#![allow(clippy::collapsible_if)]

use std::cell::UnsafeCell;
use std::cmp::min;
use std::collections::VecDeque;
use std::ops::Range;
use std::{fmt, mem};

use super::bytes::{self, AsciiSet};
use super::error::InsertError;
use super::escape::{UnescapedRef, UnescapedRoute};
use super::params::{ParamNames, Spans};

/// A radix tree used for URL path matching.
///
/// See [the crate documentation](crate) for details.
pub struct Node<T> {
    // This node's prefix.
    pub(crate) prefix: UnescapedRoute,

    // Whether this node contains a wildcard child.
    pub(crate) wild_child: bool,

    // The first bytes of the static children, which are sorted by them. The rank of an
    // ASCII path byte is the index of its child, so dispatching does not scan.
    index: AsciiSet,

    // The type of this node.
    pub(crate) node_type: NodeType,

    // The children of this node.
    pub(crate) children: Vec<Node<T>>,

    // The value stored at this node.
    //
    // See `Node::at` for why an `UnsafeCell` is necessary.
    pub(crate) value: Option<UnsafeCell<T>>,

    // A parameter name remapping, stored only at nodes that hold values with parameters.
    pub(crate) remapping: Option<Box<ParamNames>>,
}

// Packs a parameter remapping, avoiding an allocation when a route has no parameters.
#[inline]
fn pack_remapping(remapping: ParamNames) -> Option<Box<ParamNames>> {
    (!remapping.is_empty()).then(|| Box::new(remapping))
}

/// The types of nodes a tree can hold.
#[derive(PartialEq, Eq, PartialOrd, Ord, Debug, Clone)]
pub(crate) enum NodeType {
    /// The root path.
    Root,

    /// A route parameter, e.g. '/{id}'.
    ///
    /// If `suffix` is `false`, the only child of this node is
    /// a static '/', allowing for a fast path when searching.
    /// Otherwise, the route may have static suffixes, e.g. '/{id}.png'.
    ///
    /// The leaves of a parameter node are the static suffixes
    /// sorted by length. This allows for a reverse linear search
    /// to determine the correct leaf. It would also be possible to
    /// use a reverse prefix-tree here, but is likely not worth the
    /// complexity.
    Param { suffix: bool },

    /// A catch-all parameter, e.g. '/{*file}'.
    CatchAll,

    /// A static prefix, e.g. '/foo'.
    Static,
}

/// Safety: We expose `value` per Rust's usual borrowing rules, so we can just
/// delegate these traits.
unsafe impl<T: Send> Send for Node<T> {}
unsafe impl<T: Sync> Sync for Node<T> {}

/// Tracks the current node and its parent during insertion.
struct InsertState<'node, T> {
    parent: &'node mut Node<T>,
    child: Option<usize>,
}

impl<'node, T> InsertState<'node, T> {
    /// Returns a reference to the parent node for the traversal.
    fn parent(&self) -> Option<&Node<T>> {
        match self.child {
            None => None,
            Some(_) => Some(self.parent),
        }
    }

    /// Returns a reference to the current node in the traversal.
    fn node(&self) -> &Node<T> {
        match self.child {
            None => self.parent,
            Some(i) => &self.parent.children[i],
        }
    }

    /// Returns a mutable reference to the current node in the traversal.
    fn node_mut(&mut self) -> &mut Node<T> {
        match self.child {
            None => self.parent,
            Some(i) => &mut self.parent.children[i],
        }
    }

    /// Move the current node to its i'th child.
    fn set_child(self, i: usize) -> InsertState<'node, T> {
        match self.child {
            None => InsertState { parent: self.parent, child: Some(i) },
            Some(prev) => InsertState { parent: &mut self.parent.children[prev], child: Some(i) },
        }
    }
}

// Behavior when inserting a route that already exists with the same parameter remapping.
trait ExistingHandler<T> {
    fn handle(self, node: &mut Node<T>, route: &UnescapedRoute, remaining: UnescapedRef<'_>, val: T) -> Result<(), InsertError>;
}

// Plain insertion rejects duplicate routes with a conflict error.
struct ConflictOnExisting;

impl<T> ExistingHandler<T> for ConflictOnExisting {
    fn handle(self, node: &mut Node<T>, route: &UnescapedRoute, remaining: UnescapedRef<'_>, _val: T) -> Result<(), InsertError> {
        Err(InsertError::conflict(route, remaining, node))
    }
}

// Route-slot insertion updates the existing value in place.
struct UpdateOnExisting<F>(F);

impl<T, F> ExistingHandler<T> for UpdateOnExisting<F>
where
    F: FnOnce(&mut T, T) -> Result<(), InsertError>,
{
    fn handle(
        self,
        node: &mut Node<T>,
        _route: &UnescapedRoute,
        _remaining: UnescapedRef<'_>,
        val: T,
    ) -> Result<(), InsertError> {
        let existing = node.value.as_mut().expect("existing route node must hold a value");
        (self.0)(existing.get_mut(), val)
    }
}

impl<T> Node<T> {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.value.is_none() && self.children.is_empty()
    }

    #[inline]
    pub(crate) fn remapping(&self) -> &[Vec<u8>] {
        self.remapping.as_deref().map(Vec::as_slice).unwrap_or(&[])
    }

    // Insert a route into the tree.
    pub fn insert(&mut self, route: String, val: T) -> Result<(), InsertError> {
        self.insert_impl(route, val, ConflictOnExisting)
    }

    // Inserts a route, or updates the existing value when the route already exists
    // with the same parameter names. This traverses the tree only once.
    pub(crate) fn insert_or_update<F>(&mut self, route: String, val: T, on_existing: F) -> Result<(), InsertError>
    where
        F: FnOnce(&mut T, T) -> Result<(), InsertError>,
    {
        self.insert_impl(route, val, UpdateOnExisting(on_existing))
    }

    fn insert_impl<H>(&mut self, route: String, val: T, on_existing: H) -> Result<(), InsertError>
    where
        H: ExistingHandler<T>,
    {
        let route = UnescapedRoute::new(route.into_bytes());
        let (route, remapping) = normalize_params(route)?;
        let mut remaining = route.as_ref();

        // If the tree is empty, insert the root node.
        if self.value.is_none() && self.children.is_empty() {
            let last = self.insert_route(remaining, val)?;
            last.remapping = pack_remapping(remapping);
            self.node_type = NodeType::Root;
            return Ok(());
        }

        let mut state = InsertState { parent: self, child: None };
        let mut on_existing = Some(on_existing);

        'walk: loop {
            // Find the common prefix between the route and the current node.
            let len = min(remaining.len(), state.node().prefix.len());
            let common_prefix = (0..len)
                .find(|&i| {
                    remaining[i] != state.node().prefix[i]
                    // Make sure not confuse the start of a wildcard with an escaped `{`.
                        || remaining.is_escaped(i) != state.node().prefix.is_escaped(i)
                })
                .unwrap_or(len);

            // If this node has a longer prefix than we need, we have to fork and extract the
            // common prefix into a shared parent.
            if state.node().prefix.len() > common_prefix {
                let node = state.node_mut();

                // Move the non-matching suffix into a child node.
                let suffix = node.prefix.as_ref().slice_off(common_prefix).to_owned();
                let child = Node {
                    prefix: suffix,
                    value: node.value.take(),
                    index: mem::take(&mut node.index),
                    wild_child: node.wild_child,
                    children: mem::take(&mut node.children),
                    remapping: mem::take(&mut node.remapping),
                    node_type: NodeType::Static,
                };

                // The current node now only holds the common prefix.
                node.children = vec![child];
                let byte = node.prefix[common_prefix];
                node.index.insert(byte);
                node.prefix = node.prefix.as_ref().slice_until(common_prefix).to_owned();
                node.wild_child = false;
                continue;
            }

            if remaining.len() == common_prefix {
                let node = state.node_mut();

                // This node may already contain a value.
                if node.value.is_some() {
                    if node.remapping() == remapping {
                        return on_existing.take().unwrap().handle(node, &route, remaining, val);
                    }
                    return Err(InsertError::conflict(&route, remaining, node));
                }

                // Insert the value.
                node.value = Some(UnsafeCell::new(val));
                node.remapping = pack_remapping(remapping);
                return Ok(());
            }

            let common_remaining = remaining;

            // Otherwise, the route has a remaining non-matching suffix.
            //
            // We have to search deeper.
            remaining = remaining.slice_off(common_prefix);
            let next = remaining[0];

            // For parameters with a suffix, we have to find the matching suffix or create a new child node.
            if let NodeType::Param { suffix: has_suffix } = state.node().node_type {
                let terminator = remaining.iter().position(|&b| b == b'/').map(|b| b + 1).unwrap_or(remaining.len());

                let suffix = remaining.slice_until(terminator);

                let mut extra_trailing_slash = false;
                for (i, child) in state.node().children.iter().enumerate() {
                    // Find a matching suffix.
                    if *child.prefix == **suffix {
                        state = state.set_child(i);
                        continue 'walk;
                    }

                    // The suffix matches except for an extra trailing slash.
                    if child.prefix.len() <= suffix.len() {
                        let (common, remaining) = suffix.split_at(child.prefix.len());
                        if *common == *child.prefix && remaining == *b"/" {
                            extra_trailing_slash = true;
                        }
                    } else {
                        let (common, remaining) = child.prefix.split_at(suffix.len());
                        if *common == **suffix && remaining == *b"/" {
                            extra_trailing_slash = true;
                        }
                    }
                }

                // If we are inserting a conflicting suffix, and there is a static prefix that
                // already leads to this route parameter, we have a prefix-suffix conflict.
                if !extra_trailing_slash && !matches!(*suffix, b"" | b"/") {
                    if let Some(parent) = state.parent() {
                        if parent.prefix_wild_child_in_segment() {
                            return Err(InsertError::conflict(&route, common_remaining, parent));
                        }
                    }
                }

                // Multiple parameters within the same segment, e.g. `/{foo}{bar}`.
                if matches!(find_wildcard(suffix), Ok(Some(_))) {
                    return Err(InsertError::InvalidParamSegment);
                }

                // If there is no matching suffix, create a new suffix node.
                let child = state.node_mut().add_suffix_child(Node {
                    prefix: suffix.to_owned(),
                    node_type: NodeType::Static,
                    ..Node::default()
                });

                let has_suffix = has_suffix || !matches!(*suffix, b"" | b"/");
                state.node_mut().node_type = NodeType::Param { suffix: has_suffix };

                state = state.set_child(child);

                // If this is the final route segment, insert the value.
                if terminator == remaining.len() {
                    state.node_mut().value = Some(UnsafeCell::new(val));
                    state.node_mut().remapping = pack_remapping(remapping);
                    return Ok(());
                }

                // Otherwise, the previous node will hold only the suffix and we
                // need to create a new child for the remaining route.
                remaining = remaining.slice_off(terminator);

                // Create a static node unless we are inserting a parameter.
                if remaining[0] != b'{' || remaining.is_escaped(0) {
                    let child = state
                        .node_mut()
                        .add_static_child(remaining[0], Node { node_type: NodeType::Static, ..Node::default() });
                    state = state.set_child(child);
                }

                // Insert the remaining route.
                let last = state.node_mut().insert_route(remaining, val)?;
                last.remapping = pack_remapping(remapping);
                return Ok(());
            }

            // Find a child node that matches the next character in the route.
            if let Some(i) = state.node().find_child(next) {
                // Make sure not confuse the start of a wildcard with an escaped `{` or `}`.
                if !matches!(next, b'{' | b'}') || remaining.is_escaped(0) {
                    // Continue searching in the child.
                    state = state.set_child(i);
                    continue 'walk;
                }
            }

            // We couldn't find a matching child.
            //
            // If we're not inserting a wildcard we have to create a static child.
            if (next != b'{' || remaining.is_escaped(0)) && state.node().node_type != NodeType::CatchAll {
                let node = state.node_mut();

                let terminator = remaining.iter().position(|&b| b == b'/').unwrap_or(remaining.len());

                if let Ok(Some(wildcard)) = find_wildcard(remaining.slice_until(terminator)) {
                    // If we are inserting a parameter prefix and this node already has a parameter suffix,
                    // we have a prefix-suffix conflict.
                    if wildcard.start > 0 && node.suffix_wild_child_in_segment() {
                        return Err(InsertError::conflict(&route, remaining, node));
                    }

                    // Similarly, we are inserting a parameter suffix and this node already has a parameter
                    // prefix, we have a prefix-suffix conflict.
                    let suffix = remaining.slice_until(terminator).slice_off(wildcard.end);
                    if !matches!(*suffix, b"" | b"/") && node.prefix_wild_child_in_segment() {
                        return Err(InsertError::conflict(&route, remaining, node));
                    }
                }

                let child = node.add_static_child(next, Node::default());

                // Insert into the newly created node.
                let last = node.children[child].insert_route(remaining, val)?;
                last.remapping = pack_remapping(remapping);
                return Ok(());
            }

            // We're trying to insert a wildcard.
            //
            // If this node already has a wildcard child, we have to make sure it matches.
            if state.node().wild_child {
                // Wildcards are always the last child.
                let wild_child = state.node().children.len() - 1;
                state = state.set_child(wild_child);

                // Make sure the route parameter matches.
                if let Some(wildcard) = remaining.get(..state.node().prefix.len()) {
                    if *wildcard != *state.node().prefix {
                        return Err(InsertError::conflict(&route, remaining, state.node()));
                    }
                }

                // Catch-all routes cannot have children.
                if state.node().node_type == NodeType::CatchAll {
                    let node = state.node_mut();
                    if remaining.len() == node.prefix.len() && node.value.is_some() && node.remapping() == remapping {
                        return on_existing.take().unwrap().handle(node, &route, remaining, val);
                    }
                    return Err(InsertError::conflict(&route, remaining, state.node()));
                }

                if let Some(parent) = state.parent() {
                    // If there is a route with both a prefix and a suffix, and we are inserting a route with
                    // a matching prefix but _without_ a suffix, we have a prefix-suffix conflict.
                    if !parent.prefix.ends_with(b"/") && matches!(state.node().node_type, NodeType::Param { suffix: true }) {
                        let terminator = remaining.iter().position(|&b| b == b'/').map(|b| b + 1).unwrap_or(remaining.len());

                        if let Ok(Some(wildcard)) = find_wildcard(remaining.slice_until(terminator)) {
                            let suffix = remaining.slice_off(wildcard.end);
                            if matches!(*suffix, b"" | b"/") {
                                return Err(InsertError::conflict(&route, remaining, parent));
                            }
                        }
                    }
                }

                // Continue with the wildcard node.
                continue 'walk;
            }

            if let Ok(Some(wildcard)) = find_wildcard(remaining) {
                let node = state.node();
                let suffix = remaining.slice_off(wildcard.end);

                // If we are inserting a suffix and there is a static prefix that already leads to this
                // route parameter, we have a prefix-suffix conflict.
                if !matches!(*suffix, b"" | b"/") && node.prefix_wild_child_in_segment() {
                    return Err(InsertError::conflict(&route, remaining, node));
                }

                // Similarly, if we are inserting a longer prefix, and there is a route that leads to this
                // parameter that includes a suffix, we have a prefix-suffix conflict.
                if let Some(i) = common_prefix.checked_sub(1) {
                    if common_remaining[i] != b'/' && node.suffix_wild_child_in_segment() {
                        return Err(InsertError::conflict(&route, remaining, node));
                    }
                }
            }

            // Otherwise, create a new node for the wildcard and insert the route.
            let last = state.node_mut().insert_route(remaining, val)?;
            last.remapping = pack_remapping(remapping);
            return Ok(());
        }
    }

    /// Returns `true` if there is a wildcard node that contains a prefix within the current route segment,
    /// i.e. before the next trailing slash
    fn prefix_wild_child_in_segment(&self) -> bool {
        if matches!(self.node_type, NodeType::Root) && self.prefix.is_empty() {
            return false;
        }

        if self.prefix.ends_with(b"/") {
            self.children.iter().any(Node::prefix_wild_child_in_segment)
        } else {
            self.children.iter().any(Node::wild_child_in_segment)
        }
    }

    /// Returns `true` if there is a wildcard node within the current route segment, i.e. before the
    /// next trailing slash.
    fn wild_child_in_segment(&self) -> bool {
        if self.prefix.contains(&b'/') {
            return false;
        }

        if matches!(self.node_type, NodeType::Param { .. }) {
            return true;
        }

        self.children.iter().any(Node::wild_child_in_segment)
    }

    /// Returns `true` if there is a wildcard parameter node that contains a suffix within the current route
    /// segment, i.e. before a trailing slash.
    fn suffix_wild_child_in_segment(&self) -> bool {
        if matches!(self.node_type, NodeType::Param { suffix: true }) {
            return true;
        }

        self.children.iter().any(|child| {
            if child.prefix.contains(&b'/') {
                return false;
            }

            child.suffix_wild_child_in_segment()
        })
    }

    // Insert a route at this node.
    //
    // If the route starts with a wildcard, a child node will be created for the parameter
    // and `wild_child` will be set on the parent.
    fn insert_route(&mut self, mut prefix: UnescapedRef<'_>, val: T) -> Result<&mut Node<T>, InsertError> {
        let mut node = self;

        loop {
            // Search for a wildcard segment.
            let Some(wildcard) = find_wildcard(prefix)? else {
                // There is no wildcard, simply insert into the current node.
                node.value = Some(UnsafeCell::new(val));
                node.prefix = prefix.to_owned();
                return Ok(node);
            };

            // Inserting a catch-all route.
            if prefix[wildcard.clone()][1] == b'*' {
                // Ensure there is no suffix after the parameter, e.g. `/foo/{*x}/bar`.
                if wildcard.end != prefix.len() {
                    return Err(InsertError::InvalidCatchAll);
                }

                // Add the prefix before the wildcard into the current node.
                if wildcard.start > 0 {
                    node.prefix = prefix.slice_until(wildcard.start).to_owned();
                    prefix = prefix.slice_off(wildcard.start);
                }

                // Add the catch-all as a child node.
                let child = node.add_child(Node {
                    prefix: prefix.to_owned(),
                    node_type: NodeType::CatchAll,
                    value: Some(UnsafeCell::new(val)),
                    ..Node::default()
                });
                node.wild_child = true;
                return Ok(&mut node.children[child]);
            }

            // Otherwise, we're inserting a regular route parameter.
            //
            // Add the prefix before the wildcard into the current node.
            if wildcard.start > 0 {
                node.prefix = prefix.slice_until(wildcard.start).to_owned();
                prefix = prefix.slice_off(wildcard.start);
            }

            // Find the end of this route segment.
            let terminator = prefix.iter().position(|&b| b == b'/').map(|b| b + 1).unwrap_or(prefix.len());

            let wildcard = prefix.slice_until(wildcard.len());
            let suffix = prefix.slice_until(terminator).slice_off(wildcard.len());
            prefix = prefix.slice_off(terminator);

            // Multiple parameters within the same segment, e.g. `/{foo}{bar}`.
            if matches!(find_wildcard(suffix), Ok(Some(_))) {
                return Err(InsertError::InvalidParamSegment);
            }

            // Add the parameter as a child node.
            let has_suffix = !matches!(*suffix, b"" | b"/");
            let child = node.add_child(Node {
                node_type: NodeType::Param { suffix: has_suffix },
                prefix: wildcard.to_owned(),
                ..Node::default()
            });

            node.wild_child = true;
            node = &mut node.children[child];

            // Add the static suffix until the '/', if there is one.
            //
            // Note that for '/' suffixes where `suffix: false`, this
            // unconditionally introduces an extra node for the '/'
            // without attempting to merge with the remaining route.
            // This makes converting a non-suffix parameter node into
            // a suffix one easier during insertion, but slightly hurts
            // performance.
            if !suffix.is_empty() {
                let child = node.add_suffix_child(Node {
                    node_type: NodeType::Static,
                    prefix: suffix.to_owned(),
                    ..Node::default()
                });

                node = &mut node.children[child];
            }

            // If the route ends here, insert the value.
            if prefix.is_empty() {
                node.value = Some(UnsafeCell::new(val));
                return Ok(node);
            }

            // If there is a static segment after the '/', setup the node
            // for the rest of the route.
            if prefix[0] != b'{' || prefix.is_escaped(0) {
                let child = node.add_static_child(prefix[0], Node::default());
                node = &mut node.children[child];
            }
        }
    }

    // Adds a child to this node, keeping wildcards at the end.
    fn add_child(&mut self, child: Node<T>) -> usize {
        let len = self.children.len();

        if self.wild_child && len > 0 {
            self.children.insert(len - 1, child);
            len - 1
        } else {
            self.children.push(child);
            len
        }
    }

    // Adds a static child, keeping static children sorted by their first byte
    // and the presence bitmap in sync. Wildcards remain the last child.
    fn add_static_child(&mut self, next: u8, child: Node<T>) -> usize {
        let static_len = self.children.len() - usize::from(self.wild_child);
        let pos = self.children[..static_len].partition_point(|node| node.prefix.unescaped()[0] < next);
        self.children.insert(pos, child);
        self.index.insert(next);
        pos
    }

    // Finds the index of the static child starting with the given byte.
    #[inline(always)]
    fn find_child(&self, next: u8) -> Option<usize> {
        debug_assert!(!matches!(self.node_type, NodeType::Param { .. }));
        if next < 128 {
            self.index.rank(next)
        } else {
            self.children.iter().position(|node| node.prefix.unescaped().first() == Some(&next))
        }
    }

    // Adds a suffix child to this node, keeping suffixes sorted by ascending length.
    fn add_suffix_child(&mut self, child: Node<T>) -> usize {
        let i = self.children.partition_point(|node| node.prefix.len() >= child.prefix.len());
        self.children.insert(i, child);
        i
    }

    /// Removes a route from the tree, returning the value if the route already existed.
    ///
    /// The provided path should be the same as the one used to insert the route, including
    /// wildcards.
    pub fn remove(&mut self, route: String) -> Option<T> {
        let route = UnescapedRoute::new(route.into_bytes());
        let (route, remapping) = normalize_params(route).ok()?;
        let remapping = pack_remapping(remapping);
        let mut remaining = route.unescaped();

        // Check if we are removing the root node.
        if remaining == self.prefix.unescaped() {
            let value = self.value.take().map(UnsafeCell::into_inner);

            // If the root node has no children, we can reset it.
            if self.children.is_empty() {
                *self = Node::default();
            }

            return value;
        }

        let mut node = self;
        'walk: loop {
            // Could not find a match.
            if remaining.len() <= node.prefix.len() {
                return None;
            }

            // Otherwise, the path is longer than this node's prefix, search deeper.
            let (prefix, rest) = remaining.split_at(node.prefix.len());

            // The prefix does not match.
            if prefix != node.prefix.unescaped() {
                return None;
            }

            let next = rest[0];
            remaining = rest;

            // If this is a parameter node, we have to find the matching suffix.
            if matches!(node.node_type, NodeType::Param { .. }) {
                let terminator = remaining.iter().position(|&b| b == b'/').map_or(remaining.len(), |b| b + 1);

                let suffix = &remaining[..terminator];

                for (i, child) in node.children.iter().enumerate() {
                    // Find the matching suffix.
                    if *child.prefix == *suffix {
                        // If this is the end of the path, remove the suffix node.
                        if terminator == remaining.len() {
                            return node.remove_child(i, &remapping);
                        }

                        // Otherwise, continue searching.
                        remaining = &remaining[terminator - child.prefix.len()..];
                        node = &mut node.children[i];
                        continue 'walk;
                    }
                }

                return None;
            }

            // Find a child node that matches the next character in the route.
            if let Some(i) = node.find_child(next) {
                // The route matches, remove the node.
                if node.children[i].prefix.unescaped() == remaining {
                    return node.remove_child(i, &remapping);
                }

                // Otherwise, continue searching.
                node = &mut node.children[i];
                continue 'walk;
            }

            // If there is no matching wildcard child, there is no matching route.
            if !node.wild_child {
                return None;
            }

            // If the route does match, remove the node.
            if node.children.last_mut().unwrap().prefix.unescaped() == remaining {
                return node.remove_child(node.children.len() - 1, &remapping);
            }

            // Otherwise, keep searching deeper.
            node = node.children.last_mut().unwrap();
        }
    }

    /// Remove the child node at the given index, if the route parameters match.
    fn remove_child(&mut self, i: usize, remapping: &Option<Box<ParamNames>>) -> Option<T> {
        // Require an exact match to remove a route.
        //
        // For example, `/{a}` cannot be used to remove `/{b}`.
        if self.children[i].remapping != *remapping {
            return None;
        }

        // If the node does not have any children, we can remove it completely.
        let value = if self.children[i].children.is_empty() {
            // Remove the child node.
            let child = self.children.remove(i);

            match child.node_type {
                // Clear the dispatch bit if we removed a static prefix that is
                // not a suffix node.
                NodeType::Static if !matches!(self.node_type, NodeType::Param { .. }) => {
                    if let Some(&byte) = child.prefix.unescaped().first() {
                        self.index.remove(byte);
                    }
                },

                // Otherwise, we removed a wildcard.
                _ => self.wild_child = false,
            }

            child.value
        }
        // Otherwise, remove the value but preserve the node.
        else {
            self.children[i].value.take()
        };

        value.map(UnsafeCell::into_inner)
    }

    /// Iterates over the tree and calls the given visitor function
    /// with fully resolved path and its value.
    pub fn for_each<V: FnMut(String, T)>(self, mut visitor: V) {
        let mut queue = VecDeque::from([(self.prefix.clone(), self)]);

        // Perform a BFS on the routing tree.
        while let Some((mut prefix, mut node)) = queue.pop_front() {
            denormalize_params(&mut prefix, node.remapping());

            if let Some(value) = node.value.take() {
                let path = String::from_utf8(prefix.unescaped().to_vec()).unwrap();
                visitor(path, value.into_inner());
            }

            // Traverse the child nodes.
            for child in node.children {
                let mut prefix = prefix.clone();
                prefix.append(&child.prefix);
                queue.push_back((prefix, child));
            }
        }
    }
}

/// A matched value, and the names of its parameters when it has any.
pub(crate) type Found<'node, T> = (&'node UnsafeCell<T>, Option<&'node ParamNames>);

/// A node whose wildcard child was skipped during a tree search.
///
/// Contains the state necessary to backtrack to the given node.
struct Skipped<'node, T> {
    // The parent of the wildcard.
    node: &'node Node<T>,

    // The length of the path left to match after the prefix of the node.
    remaining: u32,

    // The number of parameters that were present.
    params: u32,
}

impl<T> Node<T> {
    // Returns the value matching the given path and the names of its parameters, whose
    // positions are stored in `spans`, an empty list. They are unspecified when nothing
    // matches.
    //
    // Returning an `UnsafeCell` allows us to avoid duplicating the logic between shared and
    // mutable lookups, as Rust doesn't have a great way of abstracting over mutability.
    #[inline]
    pub(crate) fn at(&self, path: &str, spans: &mut Spans) -> Option<Found<'_, T>> {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("popcnt") {
            // SAFETY: the processor supports the feature.
            return unsafe { self.search_popcnt(path, spans) };
        }

        self.search(path, spans)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "popcnt")]
    fn search_popcnt(&self, path: &str, spans: &mut Spans) -> Option<Found<'_, T>> {
        self.search(path, spans)
    }

    // Returns the value of this node, which ends a search.
    #[inline(always)]
    fn found(&self) -> Option<Found<'_, T>> {
        self.value.as_ref().map(|value| (value, self.remapping.as_deref()))
    }

    #[inline(always)]
    fn search(&self, full_path: &str, spans: &mut Spans) -> Option<Found<'_, T>> {
        if full_path.len() > Spans::MAX_PATH {
            return None;
        }

        // The part of the path left to match, always a suffix of the full path.
        let mut path = full_path.as_bytes();
        let mut node = self;
        // Whether the prefix of the node was already taken off the path.
        let mut prefix_matched = false;
        let mut skipped: smallvec::SmallVec<[Skipped<'_, T>; 4]> = smallvec::SmallVec::new();

        'walk: loop {
            // Follow the static children, which take precedence over wildcards.
            let mut wildcard_parent = 'search: {
                if !prefix_matched {
                    let prefix = node.prefix.unescaped();
                    let Some((start, rest)) = path.split_at_checked(prefix.len()) else {
                        break 'search None;
                    };
                    if !bytes::eq(start, prefix) {
                        break 'search None;
                    }
                    path = rest;
                }

                // Reached the end of the path.
                let Some(&next) = path.first() else {
                    if node.value.is_some() {
                        return node.found();
                    }
                    break 'search None;
                };

                // Find a child node that matches the next character in the path.
                if let Some(i) = node.find_child(next) {
                    // Keep track of the wildcards that we skip, as we may need to come back
                    // if we do not find a match.
                    if node.wild_child {
                        skipped.push(Skipped {
                            node,
                            remaining: path.len() as u32,
                            params: spans.len() as u32,
                        });
                    }

                    node = &node.children[i];
                    prefix_matched = false;
                    continue 'walk;
                }

                node.wild_child.then_some(node)
            };

            // Search in the wildcard child of this node, or else of the last one we skipped.
            loop {
                let parent = match wildcard_parent.take() {
                    Some(parent) => parent,
                    None => {
                        let last = skipped.pop()?;
                        path = &full_path.as_bytes()[full_path.len() - last.remaining as usize..];
                        spans.truncate(last.params as usize);
                        last.node
                    },
                };

                // The wildcard child is kept at the end of the list.
                let wildcard = parent.children.last()?;
                let start = full_path.len() - path.len();

                match wildcard.node_type {
                    NodeType::Param { suffix: false } => {
                        match bytes::find_slash(path) {
                            // Double `//` implying an empty parameter, no match.
                            Some(0) => continue,

                            // Found another path segment, continue in the static child. It
                            // only holds the slash.
                            Some(end) => {
                                let [child] = wildcard.children.as_slice() else {
                                    continue;
                                };
                                debug_assert_eq!(child.prefix.unescaped(), b"/");

                                spans.push(start, start + end);
                                path = &path[end + 1..];
                                node = child;
                                prefix_matched = true;
                                continue 'walk;
                            },

                            // This is the last path segment.
                            None => {
                                if wildcard.value.is_none() {
                                    continue;
                                }

                                spans.push(start, full_path.len());
                                return wildcard.found();
                            },
                        }
                    },

                    NodeType::Param { suffix: true } => {
                        let slash = bytes::find_slash(path);
                        let terminator = match slash {
                            // Double `//` implying an empty parameter, no match.
                            Some(0) => continue,

                            // Found another segment.
                            Some(i) => i + 1,

                            // This is the last path segment.
                            None => path.len(),
                        };

                        for child in &wildcard.children {
                            // Ensure there is a possible match with a non-zero suffix.
                            let suffix = child.prefix.unescaped();
                            if suffix.len() >= terminator {
                                continue;
                            }

                            // Continue searching if the suffix matches.
                            let end = terminator - suffix.len();
                            if bytes::eq(&path[end..terminator], suffix) {
                                spans.push(start, start + end);
                                path = &path[terminator..];
                                node = child;
                                prefix_matched = true;
                                continue 'walk;
                            }
                        }

                        // If this is the last path segment and there is a matching
                        // value without a suffix, we have a match.
                        if slash.is_none() && wildcard.value.is_some() {
                            spans.push(start, full_path.len());
                            return wildcard.found();
                        }
                    },

                    NodeType::CatchAll => {
                        // Catch-all segments are only allowed at the end of the route, meaning
                        // this node must contain the value.
                        spans.push(start, full_path.len());
                        return wildcard.found();
                    },

                    _ => unreachable!(),
                }
            }
        }
    }
}

/// Returns `path` with normalized route parameters, and a parameter remapping
/// to store at the node for this route.
///
/// To support conflicting routes like `/{a}/foo` and `/{b}/bar`, route parameters
/// are normalized before being inserted into the tree. The remapping holds the "true" names
/// of all the parameters of the route, in order, including the catch-all.
///
/// Note that the parameter remapping may contain unescaped characters.
fn normalize_params(mut path: UnescapedRoute) -> Result<(UnescapedRoute, ParamNames), InsertError> {
    let mut start = 0;
    let mut original = ParamNames::new();

    // Parameter names are normalized alphabetically.
    let mut next = b'a';

    loop {
        // Find a wildcard to normalize.
        let Some(mut wildcard) = find_wildcard(path.as_ref().slice_off(start))? else {
            return Ok((path, original));
        };

        wildcard.start += start;
        wildcard.end += start;

        // Ensure the parameter has a valid name.
        if wildcard.len() < 2 {
            return Err(InsertError::InvalidParam);
        }

        // We don't need to normalize catch-all parameters, as they are always
        // at the end of a route.
        if path[wildcard.clone()][1] == b'*' {
            original.push(path[wildcard.start + 2..wildcard.end - 1].to_vec());
            start = wildcard.end;
            continue;
        }

        // Normalize the parameter.
        let removed = path.splice(wildcard.clone(), &[b'{', next, b'}']);

        // Preserve the original name for remapping.
        original.push(removed[1..removed.len() - 1].to_vec());

        next += 1;
        assert!(next <= b'z', "Too many route parameters.");

        // Continue the search after the parameter we just normalized.
        start = wildcard.start + 3;
    }
}

/// Restores `route` to it's original, denormalized form.
pub(crate) fn denormalize_params(route: &mut UnescapedRoute, params: &[Vec<u8>]) {
    let mut start = 0;
    let mut i = 0;

    loop {
        // Find a wildcard to denormalize.
        let Some(mut wildcard) = find_wildcard(route.as_ref().slice_off(start)).unwrap() else {
            return;
        };

        wildcard.start += start;
        wildcard.end += start;

        // Catch-all parameters are not normalized.
        if route[wildcard.start + 1] == b'*' {
            return;
        }

        // Get the corresponding parameter remapping.
        let mut next = match params.get(i) {
            Some(param) => param.clone(),
            None => return,
        };

        // Denormalize this parameter.
        next.insert(0, b'{');
        next.push(b'}');
        route.splice(wildcard.clone(), &next);

        i += 1;
        start = wildcard.start + next.len();
    }
}

// Searches for a wildcard segment and checks the path for invalid characters.
fn find_wildcard(path: UnescapedRef<'_>) -> Result<Option<Range<usize>>, InsertError> {
    for (start, &c) in path.iter().enumerate() {
        // Found an unescaped closing brace without a corresponding opening brace.
        if c == b'}' && !path.is_escaped(start) {
            return Err(InsertError::InvalidParam);
        }

        // Keep going until we find an unescaped opening brace.
        if c != b'{' || path.is_escaped(start) {
            continue;
        }

        // Ensure there is a non-empty parameter name.
        if path.get(start + 1) == Some(&b'}') {
            return Err(InsertError::InvalidParam);
        }

        // Find the corresponding closing brace.
        for (i, &c) in path.iter().enumerate().skip(start + 2) {
            match c {
                b'}' => {
                    // This closing brace was escaped, keep searching.
                    if path.is_escaped(i) {
                        continue;
                    }

                    // Ensure catch-all parameters have a non-empty name.
                    if path.get(i - 1) == Some(&b'*') {
                        return Err(InsertError::InvalidParam);
                    }

                    return Ok(Some(start..i + 1));
                },
                // `*` and `/` are invalid in parameter names.
                b'*' | b'/' => return Err(InsertError::InvalidParam),
                _ => {},
            }
        }

        // Missing closing brace.
        return Err(InsertError::InvalidParam);
    }

    Ok(None)
}

impl<T> Clone for Node<T>
where
    T: Clone,
{
    fn clone(&self) -> Self {
        let value = self.value.as_ref().map(|value| {
            // Safety: We only expose `&mut T` through `&mut self`.
            let value = unsafe { &*value.get() };
            UnsafeCell::new(value.clone())
        });

        Self {
            value,
            prefix: self.prefix.clone(),
            wild_child: self.wild_child,
            node_type: self.node_type.clone(),
            index: self.index,
            children: self.children.clone(),
            remapping: self.remapping.clone(),
        }
    }
}

impl<T> Default for Node<T> {
    fn default() -> Self {
        Self {
            remapping: None,
            prefix: UnescapedRoute::default(),
            wild_child: false,
            node_type: NodeType::Static,
            index: AsciiSet::default(),
            children: Vec::new(),
            value: None,
        }
    }
}

impl<T> fmt::Debug for Node<T>
where
    T: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Safety: We only expose `&mut T` through `&mut self`.
        let value = unsafe { self.value.as_ref().map(|x| &*x.get()) };

        let mut f = f.debug_struct("Node");
        f.field("value", &value)
            .field("prefix", &self.prefix)
            .field("node_type", &self.node_type)
            .field("children", &self.children);

        // Extra information for debugging purposes.
        #[cfg(test)]
        {
            let params = self.remapping().iter().map(|x| std::str::from_utf8(x).unwrap()).collect::<Vec<_>>();

            f.field("params", &params);
        }

        f.finish()
    }
}
