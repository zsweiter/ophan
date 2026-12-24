use std::{fmt, slice};

use smallvec::SmallVec;

/// A single URL parameter, consisting of a key and a value.
#[derive(PartialEq, Eq, Ord, PartialOrd, Default, Copy, Clone)]
pub(crate) struct Param<'k, 'v> {
    // Keys and values are stored as byte slices internally by the router.
    // They always originate from valid UTF-8 route patterns or request paths.
    pub(crate) key: &'k [u8],
    pub(crate) value: &'v [u8],
}

impl<'k, 'v> Param<'k, 'v> {
    // Returns the parameter key as a string.
    #[inline]
    fn key_str(&self) -> &'k str {
        // SAFETY: keys come from route patterns (`&str`) or the crate's own UTF-8 empty key.
        unsafe { std::str::from_utf8_unchecked(self.key) }
    }

    // Returns the parameter value as a string.
    #[inline]
    fn value_str(&self) -> &'v str {
        // SAFETY: values are slices of the request path (`&str`) split on ASCII `/`.
        unsafe { std::str::from_utf8_unchecked(self.value) }
    }
}

impl<'k, 'v> fmt::Debug for Param<'k, 'v> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Param").field("key", &self.key_str()).field("value", &self.value_str()).finish()
    }
}

// Most routes have a small number of dynamic parameters, so we can avoid
// heap allocations in the common case.
const SMALL: usize = 3;

/// URL path parameters extracted from the matched route.
#[derive(PartialEq, Eq, Ord, PartialOrd, Clone)]
pub struct Params<'k, 'v> {
    params: SmallVec<[Param<'k, 'v>; SMALL]>,
}

impl Default for Params<'_, '_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'k, 'v> Params<'k, 'v> {
    /// Create an empty list of parameters.
    #[inline]
    pub fn new() -> Self {
        Self { params: SmallVec::new() }
    }

    /// Returns the number of parameters.
    #[inline]
    pub fn len(&self) -> usize {
        self.params.len()
    }

    // Truncates the parameter list to the given length.
    #[inline]
    pub(crate) fn truncate(&mut self, n: usize) {
        self.params.truncate(n);
    }

    /// Returns the value of the first parameter registered under the given key.
    #[inline]
    pub fn get(&self, key: impl AsRef<str>) -> Option<&'v str> {
        let key = key.as_ref().as_bytes();
        self.params.iter().find(|param| param.key == key).map(Param::value_str)
    }

    /// Returns an iterator over the parameters in the list.
    #[inline]
    pub fn iter(&self) -> ParamsIter<'_, 'k, 'v> {
        ParamsIter::new(self)
    }

    /// Returns `true` if there are no parameters in the list.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    /// Appends a key-value parameter to the list.
    #[inline]
    pub(crate) fn push(&mut self, key: &'k [u8], value: &'v [u8]) {
        self.params.push(Param { key, value });
    }

    // Applies a transformation function to each key.
    #[inline]
    pub(crate) fn for_each_key_mut(&mut self, f: impl Fn((usize, &mut Param<'k, 'v>))) {
        self.params.iter_mut().enumerate().for_each(f);
    }
}

impl fmt::Debug for Params<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// An iterator over the keys and values of a route's [parameters](crate::Params).
#[derive(Debug)]
pub struct ParamsIter<'ps, 'k, 'v> {
    iter: slice::Iter<'ps, Param<'k, 'v>>,
}

impl<'ps, 'k, 'v> ParamsIter<'ps, 'k, 'v> {
    #[inline]
    fn new(params: &'ps Params<'k, 'v>) -> Self {
        Self { iter: params.params.iter() }
    }
}

impl<'k, 'v> Iterator for ParamsIter<'_, 'k, 'v> {
    type Item = (&'k str, &'v str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|p| (p.key_str(), p.value_str()))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.iter.size_hint()
    }
}

impl ExactSizeIterator for ParamsIter<'_, '_, '_> {
    #[inline]
    fn len(&self) -> usize {
        self.iter.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_alloc() {
        let vec = vec![("hello", "hello"), ("world", "world"), ("foo", "foo"), ("bar", "bar"), ("baz", "baz")];

        let mut params = Params::new();
        for (key, value) in vec.clone() {
            params.push(key.as_bytes(), value.as_bytes());
            assert_eq!(params.get(key), Some(value));
        }

        assert!(params.params.spilled());
        assert!(params.iter().eq(vec.clone()));
    }

    #[test]
    fn stack_alloc() {
        let vec = vec![("hello", "hello"), ("world", "world"), ("baz", "baz")];

        let mut params = Params::new();
        for (key, value) in vec.clone() {
            params.push(key.as_bytes(), value.as_bytes());
            assert_eq!(params.get(key), Some(value));
        }

        assert!(!params.params.spilled());
        assert!(params.iter().eq(vec.clone()));
    }

    #[test]
    fn ignore_array_default() {
        let params = Params::new();
        assert!(params.get("").is_none());
        assert!(params.is_empty());
    }
}
