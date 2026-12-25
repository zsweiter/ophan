use ahash::AHashMap;

/// Maximum valid DNS hostname length.
pub const MAX_SNI_LEN: usize = 1024;

/// Maximum number of DNS labels accepted during lookup.
///
/// Example:
/// - `api.example.com` => 3 labels
///
/// This prevents pathological hostnames from forcing excessive
/// wildcard lookups.
pub const MAX_LABELS: usize = 32;

/// Fast SNI router with exact and wildcard matching.
///
/// Supported routes:
/// - `example.com`
/// - `*.example.com`
///
/// No allocations are performed during routing.
#[derive(Debug, Default)]
pub struct SniTableRouter {
    exact: AHashMap<Box<str>, u32>,
    wildcard: AHashMap<Box<str>, u32>,
    // Lengths of the exact hosts, modulo 64: most hosts without an exact route are not hashed.
    exact_lens: u64,
    // Distinct lengths of the wildcard suffixes, longest first. Only the suffixes of a
    // host with one of these lengths are hashed.
    wildcard_lens: Vec<usize>,
}

impl SniTableRouter {
    /// Creates an empty router.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no route has been registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty()
    }

    /// Registers an exact or wildcard route.
    ///
    /// Wildcard routes must use the `*.domain.tld` format.
    #[inline]
    pub fn add_route(&mut self, host: &str, target_id: u32) {
        let host = host.to_ascii_lowercase();
        if let Some(suffix) = host.strip_prefix("*.") {
            let len = suffix.len();
            if let Err(pos) = self.wildcard_lens.binary_search_by(|other| len.cmp(other)) {
                self.wildcard_lens.insert(pos, len);
            }
            self.wildcard.insert(suffix.into(), target_id);
        } else {
            self.exact_lens |= 1 << (host.len() % 64);
            self.exact.insert(host.into_boxed_str(), target_id);
        }
    }

    /// Resolves a target id from an SNI hostname.
    ///
    /// Returns `None` when:
    /// - the hostname is empty;
    /// - the hostname exceeds configured limits;
    /// - no route matches.
    ///
    /// Exact routes take precedence over wildcards. Matching is ASCII
    /// case-insensitive, as host names are.
    /// TODO: Handle error like MAX_SNI_LEN and MAX_LABELS
    #[inline]
    pub fn route(&self, sni: &str) -> Option<u32> {
        // A fully qualified name may end with the root label.
        let sni = sni.strip_suffix('.').unwrap_or(sni);
        let len = sni.len();

        if len == 0 || len > MAX_SNI_LEN {
            return None;
        }

        // Keys are stored lowercase, so a hit on the raw name is always correct.
        let maybe_exact = self.exact_lens & (1 << (len % 64)) != 0;
        if maybe_exact && let Some(id) = self.exact.get(sni) {
            return Some(*id);
        }

        if !maybe_exact && self.wildcard.is_empty() {
            return None;
        }

        if !sni.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.route_wildcard(sni);
        }

        // SAFETY: Only the first `len` bytes of the uninitialized buffer are initialized below.
        let mut buf = std::mem::MaybeUninit::<[u8; MAX_SNI_LEN]>::uninit();
        let lower = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), len) };
        lower.copy_from_slice(sni.as_bytes());
        lower.make_ascii_lowercase();

        // SAFETY: ASCII case mapping keeps the bytes valid UTF-8.
        let lower = unsafe { std::str::from_utf8_unchecked(lower) };

        match self.exact.get(lower) {
            Some(id) => Some(*id),
            None => self.route_wildcard(lower),
        }
    }

    #[inline]
    fn route_wildcard(&self, sni: &str) -> Option<u32> {
        let bytes = sni.as_bytes();

        for &len in &self.wildcard_lens {
            let Some(dot) = bytes.len().checked_sub(len + 1) else {
                continue;
            };
            if bytes[dot] != b'.' {
                continue;
            }

            if let Some(id) = self.wildcard.get(&sni[dot + 1..]) {
                let labels = 1 + bytes[..=dot].iter().filter(|&&b| b == b'.').count();
                return (labels <= MAX_LABELS).then_some(*id);
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matching_is_case_insensitive() {
        let mut router = SniTableRouter::new();

        router.add_route("Example.COM", 10);
        router.add_route("*.Api.example.com", 20);

        assert_eq!(router.route("example.com"), Some(10));
        assert_eq!(router.route("EXAMPLE.com"), Some(10));
        assert_eq!(router.route("v1.API.Example.com"), Some(20));
    }

    #[test]
    fn uppercase_host_matches_without_wildcards() {
        let mut router = SniTableRouter::new();

        router.add_route("example.com", 10);

        assert_eq!(router.route("EXAMPLE.com"), Some(10));
        assert_eq!(router.route("OTHER.com"), None);
    }

    #[test]
    fn uppercase_host_prefers_exact_over_wildcard() {
        let mut router = SniTableRouter::new();

        router.add_route("*.example.com", 1);
        router.add_route("api.example.com", 2);

        assert_eq!(router.route("API.example.com"), Some(2));
    }

    #[test]
    fn trailing_dot_is_ignored() {
        let mut router = SniTableRouter::new();

        router.add_route("example.com", 3);

        assert_eq!(router.route("example.com."), Some(3));
    }

    #[test]
    fn exact_match() {
        let mut router = SniTableRouter::new();

        router.add_route("example.com", 10);

        assert_eq!(router.route("example.com"), Some(10));
    }

    #[test]
    fn exact_has_priority_over_wildcard() {
        let mut router = SniTableRouter::new();

        router.add_route("*.example.com", 1);
        router.add_route("api.example.com", 2);

        assert_eq!(router.route("api.example.com"), Some(2));
    }

    #[test]
    fn wildcard_match() {
        let mut router = SniTableRouter::new();

        router.add_route("*.example.com", 1);

        assert_eq!(router.route("api.example.com"), Some(1));
        assert_eq!(router.route("test.example.com"), Some(1));
    }

    #[test]
    fn wildcard_matches_nested_subdomains() {
        let mut router = SniTableRouter::new();

        router.add_route("*.example.com", 1);

        assert_eq!(router.route("foo.bar.example.com"), Some(1));
    }

    #[test]
    fn wildcard_does_not_match_root_domain() {
        let mut router = SniTableRouter::new();

        router.add_route("*.example.com", 1);

        assert_eq!(router.route("example.com"), None);
    }

    #[test]
    fn unknown_host_returns_none() {
        let mut router = SniTableRouter::new();

        router.add_route("example.com", 1);

        assert_eq!(router.route("other.com"), None);
    }

    #[test]
    fn empty_sni_returns_none() {
        let router = SniTableRouter::new();

        assert_eq!(router.route(""), None);
    }

    #[test]
    fn multiple_wildcards() {
        let mut router = SniTableRouter::new();

        router.add_route("*.example.com", 1);
        router.add_route("*.internal.net", 2);

        assert_eq!(router.route("api.example.com"), Some(1));
        assert_eq!(router.route("db.internal.net"), Some(2));
    }

    #[test]
    fn oversized_sni_returns_none() {
        let router = SniTableRouter::new();

        let host = "a".repeat(MAX_SNI_LEN + 1);

        assert_eq!(router.route(&host), None);
    }

    #[test]
    fn too_many_labels_returns_none() {
        let router = SniTableRouter::new();

        let host = "a.".repeat(MAX_LABELS + 1) + "com";

        assert_eq!(router.route(&host), None);
    }

    #[test]
    fn longest_wildcard_wins_in_any_order() {
        for hosts in [["*.com", "*.example.com"], ["*.example.com", "*.com"]] {
            let mut router = SniTableRouter::new();
            for host in hosts {
                router.add_route(host, host.len() as u32);
            }

            assert_eq!(router.route("api.example.com"), Some(13));
            assert_eq!(router.route("example.com"), Some(5));
            assert_eq!(router.route("api.other.com"), Some(5));
        }
    }

    #[test]
    fn wildcard_beyond_the_label_limit_returns_none() {
        let mut router = SniTableRouter::new();
        router.add_route("*.com", 1);

        assert_eq!(router.route(&("a.".repeat(MAX_LABELS - 1) + "com")), Some(1));
        assert_eq!(router.route(&("a.".repeat(MAX_LABELS) + "com")), None);
    }

    #[test]
    fn wildcard_root_suffix_match() {
        let mut router = SniTableRouter::new();

        router.add_route("*.com", 42);

        assert_eq!(router.route("example.com"), Some(42));
        assert_eq!(router.route("api.example.com"), Some(42));
    }
}
