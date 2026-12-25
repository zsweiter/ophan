use std::{fmt, ops::Range};

use smallvec::SmallVec;

// Short routes and prefixes are stored inline.
type Bytes = SmallVec<[u8; 16]>;

/// An unescaped route that keeps track of the position of
/// escaped characters, i.e. '{{' or '}}'.
///
/// Note that this type dereferences to `&[u8]`.
#[derive(Clone, Default)]
struct EscapedPositions(Vec<usize>);

#[derive(Clone, Default)]
pub struct UnescapedRoute {
    // The raw unescaped route.
    inner: Bytes,
    // Escape positions are rare, so keep the metadata behind a nullable pointer
    // instead of paying for an empty `Vec` in every node.
    escaped: Option<Box<EscapedPositions>>,
}

impl UnescapedRoute {
    /// Unescapes escaped brackets ('{{' or '}}') in a route.
    pub fn new(mut inner: Vec<u8>) -> Self {
        let mut escaped = Vec::new();
        let mut i = 0;

        while let Some(&c) = inner.get(i) {
            if (c == b'{' && inner.get(i + 1) == Some(&b'{')) || (c == b'}' && inner.get(i + 1) == Some(&b'}')) {
                inner.remove(i);
                escaped.push(i);
            }

            i += 1;
        }

        let escaped = (!escaped.is_empty()).then(|| Box::new(EscapedPositions(escaped)));
        Self { inner: Bytes::from_vec(inner), escaped }
    }

    /// Returns true if the character at the given index was escaped.
    #[inline]
    pub fn is_escaped(&self, i: usize) -> bool {
        self.escaped.as_deref().is_some_and(|escaped| escaped.0.contains(&i))
    }

    /// Replaces the characters in the given range, returning the replaced ones.
    pub fn splice(&mut self, range: Range<usize>, replace: &[u8]) -> Vec<u8> {
        // Ignore any escaped characters in the range being replaced.
        let mut clear_escaped = false;
        if let Some(escaped) = self.escaped.as_deref_mut() {
            escaped.0.retain(|x| !range.contains(x));

            // Update the escaped indices.
            let offset = replace.len().cast_signed() - range.len().cast_signed();
            for i in escaped.0.iter_mut() {
                if *i > range.end {
                    *i = i.checked_add_signed(offset).unwrap();
                }
            }

            clear_escaped = escaped.0.is_empty();
        }
        if clear_escaped {
            self.escaped = None;
        }

        let start = range.start;
        let removed = self.inner.drain(range).collect();
        self.inner.insert_from_slice(start, replace);
        removed
    }

    /// Appends another route to the end of this one.
    pub fn append(&mut self, other: &UnescapedRoute) {
        if let Some(other_escaped) = other.escaped.as_deref() {
            let escaped = self.escaped.get_or_insert_with(|| Box::new(EscapedPositions(Vec::new())));
            let len = self.inner.len();
            for &i in &other_escaped.0 {
                escaped.0.push(len + i);
            }
        }

        self.inner.extend_from_slice(&other.inner);
    }

    /// Truncates the route to the given length.
    pub fn truncate(&mut self, to: usize) {
        let mut clear_escaped = false;
        if let Some(escaped) = self.escaped.as_deref_mut() {
            escaped.0.retain(|&x| x < to);
            clear_escaped = escaped.0.is_empty();
        }
        if clear_escaped {
            self.escaped = None;
        }
        self.inner.truncate(to);
    }

    /// Returns a reference to this route.
    pub fn as_ref(&self) -> UnescapedRef<'_> {
        UnescapedRef {
            inner: &self.inner,
            escaped: self.escaped.as_deref().map(|escaped| escaped.0.as_slice()).unwrap_or(&[]),
            offset: 0,
        }
    }

    /// Returns a reference to the unescaped slice.
    #[inline]
    pub fn unescaped(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the unescaped route.
    pub fn into_unescaped(self) -> Vec<u8> {
        self.inner.into_vec()
    }
}

impl std::ops::Deref for UnescapedRoute {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl fmt::Debug for UnescapedRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(std::str::from_utf8(&self.inner).unwrap(), f)
    }
}

/// A reference to an `UnescapedRoute`.
#[derive(Copy, Clone)]
pub struct UnescapedRef<'a> {
    inner: &'a [u8],
    escaped: &'a [usize],
    // An offset applied to each escaped index.
    offset: isize,
}

impl<'a> UnescapedRef<'a> {
    /// Converts this reference into an owned route.
    pub fn to_owned(self) -> UnescapedRoute {
        let inner = Bytes::from_slice(self.inner);
        if self.escaped.is_empty() {
            return UnescapedRoute { inner, escaped: None };
        }

        let mut escaped = Vec::new();
        for &i in self.escaped {
            let i = i.checked_add_signed(self.offset);

            match i {
                Some(i) if i < self.inner.len() => escaped.push(i),
                _ => {},
            }
        }

        UnescapedRoute {
            escaped: (!escaped.is_empty()).then(|| Box::new(EscapedPositions(escaped))),
            inner,
        }
    }

    /// Returns `true` if the character at the given index was escaped.
    #[inline]
    pub fn is_escaped(&self, i: usize) -> bool {
        if self.escaped.is_empty() {
            return false;
        }

        if let Some(i) = i.checked_add_signed(-self.offset) {
            return self.escaped.contains(&i);
        }

        false
    }

    /// Slices the route with `start..`.
    #[inline]
    pub fn slice_off(&self, start: usize) -> UnescapedRef<'a> {
        UnescapedRef {
            inner: &self.inner[start..],
            escaped: self.escaped,
            offset: self.offset - start.cast_signed(),
        }
    }

    /// Slices the route with `..end`.
    #[inline]
    pub fn slice_until(&self, end: usize) -> UnescapedRef<'a> {
        UnescapedRef {
            inner: &self.inner[..end],
            escaped: self.escaped,
            offset: self.offset,
        }
    }

    /// Returns a reference to the unescaped slice.
    #[inline]
    pub fn unescaped(&self) -> &[u8] {
        self.inner
    }
}

impl<'a> std::ops::Deref for UnescapedRef<'a> {
    type Target = &'a [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl fmt::Debug for UnescapedRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnescapedRef")
            .field("inner", &std::str::from_utf8(self.inner))
            .field("escaped", &self.escaped)
            .field("offset", &self.offset)
            .finish()
    }
}
