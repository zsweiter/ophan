use ophan_net::http::{HttpMethod, HttpMethodSet};

use super::tree::Node;

/// A routed value together with the HTTP methods its route accepts.
#[derive(Clone, Debug)]
pub struct RouteEntry<T> {
    pub methods: HttpMethodSet,
    pub value: T,
    /// Registered on behalf of a `/x/*` route at `/x`; a route of `/x` itself replaces it.
    pub implicit: bool,
}

impl<T> RouteEntry<T> {
    #[inline(always)]
    pub fn allows(&self, method: &http::Method) -> bool {
        self.methods.is_any() || self.methods.contains_method(method)
    }
}

/// Additional routes registered for a path pattern without bloating the common
/// single-route slot.
#[derive(Clone, Debug)]
struct ExtraRoutes<T>(Vec<RouteEntry<T>>);

/// The routes registered for one path pattern, each with its own methods.
///
/// The method sets never overlap, so at most one entry serves a request. The first
/// entry is stored inline: most paths have a single route.
#[derive(Clone, Debug)]
pub struct RouteSlot<T> {
    first: RouteEntry<T>,
    // Only allocated when a pattern is registered for more than one method.
    rest: Option<Box<ExtraRoutes<T>>>,
}

impl<T> RouteSlot<T> {
    #[inline]
    pub fn new(entry: RouteEntry<T>) -> Self {
        Self { first: entry, rest: None }
    }

    #[inline]
    pub fn find(&self, method: &http::Method) -> Option<&RouteEntry<T>> {
        if self.first.allows(method) {
            return Some(&self.first);
        }
        self.rest.as_deref()?.0.iter().find(|entry| entry.allows(method))
    }

    #[inline]
    pub fn find_mut(&mut self, method: &http::Method) -> Option<&mut RouteEntry<T>> {
        if self.first.allows(method) {
            return Some(&mut self.first);
        }
        self.rest.as_deref_mut()?.0.iter_mut().find(|entry| entry.allows(method))
    }

    /// Adds `entry` to the routes of this pattern.
    ///
    /// An explicit entry takes its methods away from the implicit entries, and fails,
    /// giving the entry back, when it shares a method with an explicit entry. An implicit
    /// entry only keeps the methods nothing here routes yet.
    pub fn push(&mut self, mut entry: RouteEntry<T>) -> Result<(), RouteEntry<T>> {
        if entry.implicit {
            for existing in self.entries() {
                entry.methods = entry.methods.without(&existing.methods);
            }
            if !entry.methods.is_empty() {
                self.rest.get_or_insert_with(|| Box::new(ExtraRoutes(Vec::new()))).0.push(entry);
            }
            return Ok(());
        }

        if self.entries().any(|existing| !existing.implicit && existing.methods.intersects(&entry.methods)) {
            return Err(entry);
        }

        for existing in
            std::iter::once(&mut self.first).chain(self.rest.as_deref_mut().into_iter().flat_map(|entries| entries.0.iter_mut()))
        {
            if existing.implicit {
                existing.methods = existing.methods.without(&entry.methods);
            }
        }
        let mut clear_rest = false;
        if let Some(rest) = self.rest.as_deref_mut() {
            rest.0.retain(|existing| !existing.methods.is_empty());
            clear_rest = rest.0.is_empty();
        }
        if clear_rest {
            self.rest = None;
        }

        if self.first.methods.is_empty() {
            self.first = entry;
        } else {
            self.rest.get_or_insert_with(|| Box::new(ExtraRoutes(Vec::new()))).0.push(entry);
        }
        Ok(())
    }

    fn entries(&self) -> impl Iterator<Item = &RouteEntry<T>> {
        std::iter::once(&self.first).chain(self.rest.as_deref().into_iter().flat_map(|entries| entries.0.iter()))
    }

    pub fn into_first(self) -> T {
        self.first.value
    }

    pub(crate) fn into_entry(self) -> RouteEntry<T> {
        self.first
    }

    /// The methods this path accepts, as an `Allow` header value: `GET, HEAD, POST`.
    pub fn allow(&self) -> String {
        const METHODS: [(HttpMethod, &str); 9] = [
            (HttpMethod::GET, "GET"),
            (HttpMethod::HEAD, "HEAD"),
            (HttpMethod::POST, "POST"),
            (HttpMethod::PUT, "PUT"),
            (HttpMethod::DELETE, "DELETE"),
            (HttpMethod::PATCH, "PATCH"),
            (HttpMethod::OPTIONS, "OPTIONS"),
            (HttpMethod::TRACE, "TRACE"),
            (HttpMethod::CONNECT, "CONNECT"),
        ];

        let standard = self.entries().fold(HttpMethod::NONE, |all, entry| all | entry.methods.standard());
        let custom = self.entries().flat_map(|entry| entry.methods.custom()).filter_map(|m| std::str::from_utf8(m).ok());

        let names: Vec<&str> = METHODS
            .iter()
            .filter(|(flag, _)| standard.contains(*flag))
            .map(|(_, name)| *name)
            .chain(custom)
            .collect();
        names.join(", ")
    }
}

#[derive(Clone, Debug)]
pub struct VirtualHost<T> {
    pub name: String,
    /// Static and parameter routes, matched first.
    pub tree: Node<RouteSlot<T>>,
    /// Catch-all routes, matched when `tree` has no route for the path or the method. They
    /// live apart so `/users/{id}` and `/users/{*rest}` can both be routed.
    pub catch_all: Node<RouteSlot<T>>,
}

impl<T> VirtualHost<T> {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            tree: Node::default(),
            catch_all: Node::default(),
        }
    }

    /// The trees to search for a path, in order.
    #[inline]
    pub(crate) fn trees(&self) -> impl Iterator<Item = &Node<RouteSlot<T>>> {
        [&self.tree, &self.catch_all].into_iter().filter(|tree| !tree.is_empty())
    }
}
