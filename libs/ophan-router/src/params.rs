use std::{cmp::Ordering, fmt, mem::MaybeUninit, slice};

// Most routes have a small number of dynamic parameters, so we can avoid
// heap allocations in the common case.
const SMALL: usize = 8;

/// The parameter names of a route, in order.
pub(crate) type ParamNames = Vec<Vec<u8>>;

// The position of a parameter value in the request path.
#[derive(Copy, Clone)]
struct Span {
    start: u32,
    end: u32,
}

/// The positions of the parameter values found by a search, optimized to avoid allocations
/// when possible.
pub(crate) struct Spans {
    // The number of initialized entries in `small`, unless `large` is in use.
    len: usize,
    small: [MaybeUninit<Span>; SMALL],
    // Every span, when there are more than fit in `small`.
    #[allow(clippy::box_collection)]
    large: Option<Box<Vec<Span>>>,
}

impl Spans {
    /// Longest path whose positions fit in a span.
    pub(crate) const MAX_PATH: usize = u32::MAX as usize;

    #[inline]
    pub(crate) fn new() -> Self {
        Self { len: 0, small: [MaybeUninit::uninit(); SMALL], large: None }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match &self.large {
            None => self.len,
            Some(spans) => spans.len(),
        }
    }

    // Truncates the list to the given length.
    #[inline]
    pub(crate) fn truncate(&mut self, n: usize) {
        match &mut self.large {
            None => self.len = self.len.min(n),
            Some(spans) => spans.truncate(n),
        }
    }

    /// Appends the value at `start..end` of the path.
    #[inline]
    pub(crate) fn push(&mut self, start: usize, end: usize) {
        #[cold]
        #[inline(never)]
        fn push_slow(spans: &mut Spans, span: Span) {
            let mut large = spans.large.take().unwrap_or_else(|| {
                let mut large = Vec::with_capacity(SMALL * 2);
                large.extend_from_slice(spans.as_slice());
                Box::new(large)
            });
            large.push(span);
            spans.large = Some(large);
        }

        debug_assert!(start <= end && end <= Self::MAX_PATH);
        let span = Span { start: start as u32, end: end as u32 };
        if self.large.is_none() && self.len < SMALL {
            self.small[self.len].write(span);
            self.len += 1;
        } else {
            push_slow(self, span);
        }
    }

    #[inline]
    fn as_slice(&self) -> &[Span] {
        match &self.large {
            // SAFETY: the first `len` entries are initialized, and `MaybeUninit<T>` has the
            // same layout as `T`.
            None => unsafe { std::slice::from_raw_parts(self.small.as_ptr().cast::<Span>(), self.len) },
            Some(spans) => spans,
        }
    }
}

impl Clone for Spans {
    fn clone(&self) -> Self {
        Self { large: self.large.clone(), ..*self }
    }
}

/// URL path parameters extracted from the matched route.
///
/// The route owns the names and the request path holds the values: a search only records
/// where each value lies, and names are looked up when they are asked for.
#[derive(Clone)]
pub struct Params<'k, 'v> {
    path: &'v str,
    names: Option<&'k ParamNames>,
    spans: Spans,
}

impl Default for Params<'_, '_> {
    fn default() -> Self {
        Self { path: "", names: None, spans: Spans::new() }
    }
}

impl<'k, 'v> Params<'k, 'v> {
    /// The parameters at the given positions of `path`.
    ///
    /// # Safety
    ///
    /// Every span must lie inside `path`, between character boundaries.
    #[inline]
    pub(crate) unsafe fn new(path: &'v str, names: Option<&'k ParamNames>, spans: Spans) -> Self {
        debug_assert!(spans.as_slice().iter().all(|s| path.get(s.start as usize..s.end as usize).is_some()));
        debug_assert_eq!(names.map_or(0, Vec::len), spans.len());
        Self { path, names, spans }
    }

    /// Returns the number of parameters.
    #[inline]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    /// Returns the value of the first parameter registered under the given key.
    #[inline]
    pub fn get(&self, key: impl AsRef<str>) -> Option<&'v str> {
        let key = key.as_ref();
        self.iter().find(|(name, _)| *name == key).map(|(_, value)| value)
    }

    /// Returns an iterator over the parameters in the list.
    #[inline]
    pub fn iter(&self) -> ParamsIter<'_, 'k, 'v> {
        ParamsIter {
            path: self.path,
            names: self.names.map_or(&[][..], Vec::as_slice).iter(),
            spans: self.spans.as_slice().iter(),
        }
    }

    /// Returns `true` if there are no parameters in the list.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl PartialEq for Params<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for Params<'_, '_> {}

impl PartialOrd for Params<'_, '_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Params<'_, '_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.iter().cmp(other.iter())
    }
}

impl fmt::Debug for Params<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// An iterator over the keys and values of a route's [parameters](crate::Params).
#[derive(Clone)]
pub struct ParamsIter<'ps, 'k, 'v> {
    path: &'v str,
    names: slice::Iter<'k, Vec<u8>>,
    spans: slice::Iter<'ps, Span>,
}

impl<'k, 'v> Iterator for ParamsIter<'_, 'k, 'v> {
    type Item = (&'k str, &'v str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let name = self.names.next()?;
        let span = self.spans.next()?;
        // SAFETY: names are parts of a route pattern (`&str`) split on ASCII braces.
        let name = unsafe { std::str::from_utf8_unchecked(name) };
        // SAFETY: guaranteed by the caller of `Params::new`.
        let value = unsafe { self.path.get_unchecked(span.start as usize..span.end as usize) };
        Some((name, value))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.spans.size_hint()
    }
}

impl ExactSizeIterator for ParamsIter<'_, '_, '_> {}

impl fmt::Debug for ParamsIter<'_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "0123456789abcdef";

    fn names(count: usize) -> ParamNames {
        (0..count).map(|i| format!("p{i}").into_bytes()).collect()
    }

    fn spans(count: usize) -> Spans {
        let mut spans = Spans::new();
        for i in 0..count {
            spans.push(i, i + 1);
            assert_eq!(spans.len(), i + 1);
        }
        spans
    }

    fn params(names: &ParamNames, spans: Spans) -> Params<'_, 'static> {
        // SAFETY: the spans of these tests lie inside the ASCII path.
        unsafe { Params::new(PATH, Some(names), spans) }
    }

    fn assert_values(params: &Params<'_, '_>, count: usize) {
        assert_eq!(params.iter().len(), count);
        for i in 0..count {
            assert_eq!(params.get(format!("p{i}")), Some(&PATH[i..i + 1]));
        }
        assert_eq!(params.get(format!("p{count}")), None);
    }

    #[test]
    fn heap_alloc() {
        let names = names(SMALL + 4);
        let params = params(&names, spans(SMALL + 4));

        assert!(params.spans.large.is_some());
        assert_values(&params, SMALL + 4);
        assert_values(&params.clone(), SMALL + 4);
    }

    #[test]
    fn stack_alloc() {
        let names = names(SMALL);
        let params = params(&names, spans(SMALL));

        assert!(params.spans.large.is_none());
        assert_values(&params, SMALL);
    }

    #[test]
    fn truncate_drops_the_last_values() {
        let names = names(3);
        for count in [SMALL, SMALL + 1] {
            let mut spans = spans(count);
            spans.truncate(2);
            spans.push(2, 3);
            assert_values(&params(&names, spans), 3);
        }
    }

    #[test]
    fn ignore_array_default() {
        let params = Params::default();
        assert!(params.get("").is_none());
        assert!(params.is_empty());
    }

    #[test]
    fn clone_and_compare() {
        let two = names(2);
        let one = names(1);
        let a = params(&two, spans(2));
        let b = params(&two, spans(2));
        assert_eq!(a, b);
        assert_eq!(a.clone(), a);
        assert_eq!(a.cmp(&b), Ordering::Equal);
        assert_eq!(params(&one, spans(1)).cmp(&a), Ordering::Less);
    }
}
