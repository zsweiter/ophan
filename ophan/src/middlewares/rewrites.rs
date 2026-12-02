//! Path rewriting engine.
//!
//! This module provides [`RewriteEngine`], a high-performance URL / path
//! rewriter
//!
//! ## Matching order & priority
//!
//! Rules are registered in the order they appear. Lower priority numbers win
//! (first rule has priority 0). The engine always selects the rule with the
//! *lowest* priority number among all matching candidates.
//!
//! Matching engines (evaluated in priority order, with early exit when
//! priority 0 is found):
//!
//! 1. **Exact match** – O hash lookup
//! 2. **Prefix trie** – longest matching prefix (byte-oriented)
//! 3. **Suffix trie** – longest matching suffix (byte-oriented, reversed)
//! 4. **Regex set** – first matching regex (order of registration)
//!
//! After a rewrite is chosen, trailing-slash policy is applied.

use ahash::AHashMap;
use regex::{Error as RegexError, Regex, RegexSet};
use std::{borrow::Cow, fmt, str::FromStr, sync::Arc};

use crate::routing::params::{ParamSpans, ParamTemplate};

/// A rewrite rule that cannot be built.
#[derive(Debug)]
pub enum RewriteError {
    Regex(RegexError),
    /// `$n` used where the rule has no such capture: exact rules have none, prefix and
    /// suffix rules only `$1`, the part of the path the `*` matched.
    Capture {
        from: String,
        to: String,
    },
    /// A target that is not a valid URI path, whatever the captured values.
    Target {
        to: String,
        reason: &'static str,
    },
}

impl fmt::Display for RewriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Regex(e) => write!(f, "invalid regex: {e}"),
            Self::Capture { from, to } => write!(f, "replace \"{from}\" -> \"{to}\": only \"*\" rules capture, as $1"),
            Self::Target { to, reason } => write!(f, "target \"{to}\" {reason}"),
        }
    }
}

impl std::error::Error for RewriteError {}

impl From<RegexError> for RewriteError {
    fn from(e: RegexError) -> Self {
        Self::Regex(e)
    }
}

/// Action to take regarding a trailing slash on the final rewritten path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrailingSlashAction {
    /// Leave the path unchanged.
    #[default]
    Ignore,
    /// Ensure the path ends with `/` (except the empty path is left as-is
    /// after other processing; only non-empty paths are forced).
    Always,
    /// Ensure the path does **not** end with `/`, except for the root path `"/"`.
    Never,
}

impl FromStr for TrailingSlashAction {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ensure" | "always" => Ok(Self::Always),
            "strip" | "never" => Ok(Self::Never),
            "keep" | "ignore" => Ok(Self::Ignore),
            _ => Err(()),
        }
    }
}

/// A single node in the flat trie.
#[derive(Debug, Clone, Default)]
struct CompactNode {
    /// Optional rewrite rule that ends at this node: `(priority, replacement)`.
    rule: Option<(u32, Replacement)>,
    /// Outgoing edges: `(byte, child_node_index)`.
    children: Vec<(u8, u32)>,
}

/// A piece of a replacement: literal text, with `$$` already read as `$`, or a group
/// referenced as `$n` or `${n}`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(Box<str>),
    Group(usize),
}

/// Splits a replacement into its pieces. A `$` not followed by `$`, a digit or `{digits}`
/// is literal text.
fn pieces(to: &str) -> Vec<Piece> {
    let bytes = to.as_bytes();
    let mut out = Vec::new();
    let mut text = String::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'$') {
                text.push('$');
                i += 2;
                continue;
            }

            let braced = bytes.get(i + 1) == Some(&b'{');
            let start = i + 1 + usize::from(braced);
            let end = start + bytes[start..].iter().take_while(|b| b.is_ascii_digit()).count();
            let closed = !braced || bytes.get(end) == Some(&b'}');
            if end > start
                && closed
                && let Ok(group) = to[start..end].parse()
            {
                if !text.is_empty() {
                    out.push(Piece::Text(std::mem::take(&mut text).into_boxed_str()));
                }
                out.push(Piece::Group(group));
                i = end + usize::from(braced);
                continue;
            }
        }

        let ch = to[i..].chars().next().unwrap_or_default();
        text.push(ch);
        i += ch.len_utf8();
    }

    if !text.is_empty() {
        out.push(Piece::Text(text.into_boxed_str()));
    }
    out
}

fn groups(pieces: &[Piece]) -> impl Iterator<Item = usize> + '_ {
    pieces.iter().filter_map(|piece| match piece {
        Piece::Group(group) => Some(*group),
        Piece::Text(_) => None,
    })
}

/// Checks that `target`, with its references filled by a sample value, is a URI path with
/// an optional query.
pub fn check_target(target: &str) -> Result<(), &'static str> {
    if target.contains('#') {
        return Err("cannot hold a fragment ('#')");
    }
    let rooted = if target.starts_with('/') {
        Cow::Borrowed(target)
    } else {
        Cow::Owned(format!("/{target}"))
    };
    http::uri::PathAndQuery::try_from(rooted.as_ref())
        .map(|_| ())
        .map_err(|_| "is not a valid URI path: encode spaces and other reserved characters")
}

/// The pieces with every group replaced by `value`.
fn sample(pieces: &[Piece], value: &str) -> String {
    pieces
        .iter()
        .map(|piece| match piece {
            Piece::Text(text) => text.as_ref(),
            Piece::Group(_) => value,
        })
        .collect()
}

/// Literal text of pieces without groups.
fn literal(pieces: &[Piece]) -> Box<str> {
    pieces
        .iter()
        .filter_map(|piece| match piece {
            Piece::Text(text) => Some(text.as_ref()),
            Piece::Group(_) => None,
        })
        .collect::<String>()
        .into_boxed_str()
}

/// The replacement in the syntax of the `regex` crate: groups as `${n}`, so a following
/// letter or digit is not read as part of the group name, and `$` escaped as `$$`.
fn regex_replacement(pieces: &[Piece]) -> Box<str> {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Text(text) => out.push_str(&text.replace('$', "$$")),
            Piece::Group(group) => {
                out.push_str("${");
                out.push_str(&group.to_string());
                out.push('}');
            },
        }
    }
    out.into_boxed_str()
}

/// Replacement of a `*` rule: each `$1` is the unmatched rest of the path.
#[derive(Debug, Clone)]
struct Replacement {
    pieces: Box<[Piece]>,
}

impl Default for Replacement {
    /// The rest of the path as is.
    fn default() -> Self {
        Self { pieces: Box::new([Piece::Group(1)]) }
    }
}

impl Replacement {
    /// `to` of a `*` rule. Without `$1` the rest follows `to` for prefix rules and precedes
    /// it for suffix rules.
    fn new(pieces: Vec<Piece>, prefix: bool) -> Self {
        let mut pieces = pieces;
        if !pieces.contains(&Piece::Group(1)) {
            if prefix {
                pieces.push(Piece::Group(1));
            } else {
                pieces.insert(0, Piece::Group(1));
            }
        }
        Self { pieces: pieces.into_boxed_slice() }
    }

    fn apply<'a>(&self, rest: &'a str) -> Cow<'a, str> {
        if let [Piece::Group(1)] = self.pieces.as_ref() {
            return Cow::Borrowed(rest);
        }

        let mut out = String::with_capacity(rest.len() + 16);
        for piece in self.pieces.iter() {
            match piece {
                Piece::Text(text) => out.push_str(text),
                Piece::Group(_) => out.push_str(rest),
            }
        }
        Cow::Owned(out)
    }
}

/// Flat (vector-backed) trie used for both prefix and suffix matching.
#[derive(Debug, Clone)]
struct FlatTrie {
    nodes: Vec<CompactNode>,
    /// Lowest priority present in this trie. Used as a fast rejection filter
    /// before walking the trie.
    min_prio: u32,
}

impl Default for FlatTrie {
    #[inline]
    fn default() -> Self {
        Self { nodes: vec![CompactNode::default()], min_prio: u32::MAX }
    }
}

impl FlatTrie {
    #[inline]
    fn new() -> Self {
        Self::default()
    }

    /// Insert a key (as an iterator of bytes) with the given replacement and priority.
    ///
    /// If a rule already exists at the terminal node it is **not** overwritten
    /// (first registration wins, consistent with global priority order).
    ///
    /// Children are kept sorted by byte so the hot-path lookup can binary-search.
    fn insert<I: Iterator<Item = u8>>(&mut self, iter: I, to: Replacement, priority: u32) {
        if priority < self.min_prio {
            self.min_prio = priority;
        }

        let mut current_idx: usize = 0;
        for b in iter {
            let children = &self.nodes[current_idx].children;
            let at = children.partition_point(|&(c, _)| c < b);
            let child_idx = children.get(at).filter(|&(c, _)| *c == b).map(|&(_, idx)| idx);

            match child_idx {
                Some(next_idx) => {
                    current_idx = next_idx as usize;
                },
                None => {
                    let new_node_idx = self.nodes.len() as u32;
                    self.nodes.push(CompactNode::default());
                    self.nodes[current_idx].children.insert(at, (b, new_node_idx));
                    current_idx = new_node_idx as usize;
                },
            }
        }

        // First rule at this node wins.
        if self.nodes[current_idx].rule.is_none() {
            self.nodes[current_idx].rule = Some((priority, to));
        }
    }

    /// Walk the trie and return the best (lowest-priority) rule found along
    /// the path, together with the number of bytes consumed.
    ///
    /// Returns `None` if no rule matched.
    #[inline]
    fn find_best<I: Iterator<Item = u8>>(&self, iter: I) -> Option<(usize, &Replacement, u32)> {
        let mut current_idx: usize = 0;
        let mut best: Option<(u32, usize, &Replacement)> = self.nodes[0].rule.as_ref().map(|(prio, to)| (*prio, 0, to));

        let mut consumed: usize = 0;

        for b in iter {
            // Hot path: binary search over the sorted children.
            let node = &self.nodes[current_idx];
            let at = node.children.partition_point(|&(c, _)| c < b);
            if let Some(&(_, next_idx)) = node.children.get(at).filter(|&(c, _)| *c == b) {
                current_idx = next_idx as usize;
                consumed += 1;
                if let Some((prio, to)) = self.nodes[current_idx].rule.as_ref() {
                    // Keep the lowest priority (earliest registration).
                    if best.is_none_or(|(bp, _, _)| *prio < bp) {
                        best = Some((*prio, consumed, to));
                    }
                }
            } else {
                // Cold path: mismatch – stop.
                break;
            }
        }

        best.map(|(prio, len, to)| (len, to, prio))
    }
}

/// Best candidate for a path.
struct Candidate<'a> {
    cow: Cow<'a, str>,
}

/// High-performance path rewrite engine.
#[derive(Debug, Clone, Default)]
pub struct RewriteEngine {
    exact: AHashMap<Box<str>, (u32, Box<str>)>,
    prefix_trie: FlatTrie,
    suffix_trie: FlatTrie,
    regex_set: Option<RegexSet>,
    /// Sorted by registration order (priority == index).
    regexes: Vec<(u32, Regex, Box<str>)>,
    trailing_slash: TrailingSlashAction,
}

impl RewriteEngine {
    /// Build a new engine from a list of rewrite rules.
    ///
    /// # Arguments
    ///
    /// * `raw_rules` – list of `(from, to)` pairs. Order determines priority
    ///   (first rule = priority 0, highest precedence).
    /// * `strip_prefix` – optional prefix that is always stripped (inserted
    ///   with the next available priority).
    /// * `strip_suffix` – optional suffix that is always stripped.
    /// * `trailing_slash` – policy applied after every rewrite.
    ///
    /// # Rule syntax
    ///
    /// * Exact path (no special characters) → exact match.
    /// * Ends with `*` → prefix match (the `*` is not part of the matched text).
    /// * Starts with `*` → suffix match.
    /// * Otherwise → treated as a regular expression.
    ///
    /// # Errors
    ///
    /// Returns [`RegexError`] if any regex pattern is invalid. The error is
    /// bubbled up so callers can surface configuration problems early.
    pub fn new(
        raw_rules: Vec<(String, String)>,
        strip_prefix: Option<&str>,
        strip_suffix: Option<&str>,
        trailing_slash: TrailingSlashAction,
    ) -> Result<Self, RewriteError> {
        let mut exact = AHashMap::default();
        let mut prefix_trie = FlatTrie::new();
        let mut suffix_trie = FlatTrie::new();
        let mut regexes = Vec::new();
        let mut regex_patterns = Vec::new();
        let mut priority: u32 = 0;

        // Optional global strip rules (highest priority if present).
        if let Some(prefix) = strip_prefix.filter(|s| !s.is_empty()) {
            prefix_trie.insert(prefix.bytes(), Replacement::default(), priority);
            priority += 1;
        }

        if let Some(suffix) = strip_suffix.filter(|s| !s.is_empty()) {
            // Store reversed so that find_best can walk path.bytes().rev().
            suffix_trie.insert(suffix.bytes().rev(), Replacement::default(), priority);
            priority += 1;
        }

        for (from, to) in raw_rules {
            let from_str = from.trim();
            let capture_error = || RewriteError::Capture { from: from_str.to_string(), to: to.clone() };
            let pieces = pieces(&to);
            check_target(&sample(&pieces, "x")).map_err(|reason| RewriteError::Target { to: to.clone(), reason })?;

            if let Some(prefix) = from_str.strip_suffix('*').filter(|p| is_plain_path(p)) {
                // Prefix rule: "foo*" matches anything starting with "foo".
                if groups(&pieces).any(|n| n != 1) {
                    return Err(capture_error());
                }
                prefix_trie.insert(prefix.bytes(), Replacement::new(pieces, true), priority);
            } else if let Some(suffix) = from_str.strip_prefix('*').filter(|s| is_plain_path(s)) {
                // Suffix rule: "*bar" matches anything ending with "bar".
                if groups(&pieces).any(|n| n != 1) {
                    return Err(capture_error());
                }
                suffix_trie.insert(suffix.bytes().rev(), Replacement::new(pieces, false), priority);
            } else if is_plain_path(from_str) {
                // No regex metacharacters → exact match.
                if groups(&pieces).next().is_some() {
                    return Err(capture_error());
                }
                exact.insert(from_str.into(), (priority, literal(&pieces)));
            } else {
                // Compile as regex. Failure bubbles up.
                let re = Regex::new(from_str)?;
                if groups(&pieces).any(|n| n >= re.captures_len()) {
                    return Err(capture_error());
                }
                regex_patterns.push(from_str.to_string());
                regexes.push((priority, re, regex_replacement(&pieces)));
            }
            priority += 1;
        }

        let regex_set = if regex_patterns.is_empty() {
            None
        } else {
            Some(RegexSet::new(&regex_patterns)?)
        };

        Ok(Self {
            exact,
            prefix_trie,
            suffix_trie,
            regex_set,
            regexes,
            trailing_slash,
        })
    }

    /// Apply rewrite rules with full priority evaluation (no early exit
    /// assumptions beyond the normal priority logic).
    #[inline]
    pub fn apply_hold<'a>(&'a self, path: &'a str) -> Cow<'a, str> {
        if path.is_empty() {
            return Cow::Borrowed(path);
        }

        let candidate = self.best_candidate(path, true);
        let rewritten = candidate.map_or_else(|| Cow::Borrowed(path), |c| c.cow);

        self.apply_trailing_slash(rewritten)
    }

    /// Apply rewrite rules with aggressive early exits for priority-0 rules
    /// and min-priority filters.
    #[inline]
    pub fn apply<'a>(&'a self, path: &'a str) -> Cow<'a, str> {
        // Cold / rare: empty path.
        if path.is_empty() {
            return Cow::Borrowed(path);
        }

        let candidate = self.best_candidate(path, false);
        let rewritten = candidate.map_or_else(|| Cow::Borrowed(path), |c| c.cow);

        self.apply_trailing_slash(rewritten)
    }

    /// Best (lowest priority number) candidate among all engines. The returned
    /// `Cow` may borrow from `self` (exact replacement) or from `path` (prefix
    /// and suffix remainders); a trailing-slash policy or a consumer that owns
    /// the value must not assume borrows of `path` alone.
    #[inline]
    fn best_candidate<'a>(&'a self, path: &'a str, full: bool) -> Option<Candidate<'a>> {
        enum MatchKind<'a> {
            Exact(&'a str),
            Prefix { len: usize, to: &'a Replacement },
            Suffix { len: usize, to: &'a Replacement },
            Regex(String),
        }

        let mut best_prio = u32::MAX;
        let mut best: Option<MatchKind<'a>> = None;

        if let Some((prio, to)) = self.exact.get(path) {
            if !full && *prio == 0 {
                return Some(Candidate { cow: Cow::Borrowed(to.as_ref()) });
            }

            best_prio = *prio;
            best = Some(MatchKind::Exact(to));
        }

        if (full || best_prio > self.prefix_trie.min_prio)
            && let Some((len, to, prio)) = self.prefix_trie.find_best(path.bytes())
            && prio < best_prio
        {
            if !full && prio == 0 {
                return Some(Candidate { cow: to.apply(&path[len..]) });
            }

            best_prio = prio;
            best = Some(MatchKind::Prefix { len, to });
        }

        if (full || best_prio > self.suffix_trie.min_prio)
            && let Some((len, to, prio)) = self.suffix_trie.find_best(path.bytes().rev())
            && prio < best_prio
        {
            if !full && prio == 0 {
                return Some(Candidate { cow: to.apply(&path[..path.len() - len]) });
            }

            best_prio = prio;
            best = Some(MatchKind::Suffix { len, to });
        }

        if let Some((min_regex_prio, _, _)) = self.regexes.first()
            && (full || best_prio > *min_regex_prio)
            && let Some((prio, rewritten)) = self.match_regex(path)
            && prio < best_prio
        {
            if !full && prio == 0 {
                return Some(Candidate { cow: Cow::Owned(rewritten) });
            }

            best = Some(MatchKind::Regex(rewritten));
        }

        let cow = match best {
            Some(MatchKind::Exact(to)) => Cow::Borrowed(to),
            Some(MatchKind::Prefix { len, to }) => to.apply(&path[len..]),
            Some(MatchKind::Suffix { len, to }) => to.apply(&path[..path.len() - len]),
            Some(MatchKind::Regex(rewritten)) => Cow::Owned(rewritten),
            None => Cow::Borrowed(path),
        };

        Some(Candidate { cow })
    }

    /// Returns the first matching regex (by registration order) together with
    /// its priority and the rewritten string.
    #[inline]
    fn match_regex(&self, path: &str) -> Option<(u32, String)> {
        let set = self.regex_set.as_ref()?;
        let matched = set.matches(path);
        // First match in the set follows registration order.
        let idx = matched.iter().next()?;
        let (prio, re, to) = &self.regexes[idx];
        Some((*prio, re.replace(path, to.as_ref()).into_owned()))
    }

    /// Applies the rules to the path of `uri`, keeping its query. Returns `None`
    /// when the resulting path is byte-identical to the input.
    pub fn rewrite_uri(&self, uri: &http::Uri) -> Result<Option<http::Uri>, http::uri::InvalidUri> {
        let path = uri.path();
        let rewritten = self.apply(path);

        // Content comparison instead of a borrowed/len heuristic: a rule that
        // rewrites a path onto itself (e.g. an exact rule with an identical
        // replacement, or a borrowed remainder) is a no-op.
        if rewritten.as_ref() == path {
            return Ok(None);
        }

        with_query(rewritten, uri.query()).map(Some)
    }

    #[inline]
    fn apply_trailing_slash<'a>(&self, path: Cow<'a, str>) -> Cow<'a, str> {
        self.trailing_slash.apply(path)
    }
}

/// URI of the upstream request: `path` followed by the request `query`. A query already in
/// `path`, from the rewrite target, comes first.
fn with_query(path: Cow<'_, str>, query: Option<&str>) -> Result<http::Uri, http::uri::InvalidUri> {
    let query = query.filter(|q| !q.is_empty());
    let rooted = path.starts_with('/');
    let mut path_and_query = match path {
        Cow::Owned(owned) if rooted => owned,
        path => {
            let mut buffer = String::with_capacity(path.len() + 2 + query.map_or(0, str::len));
            if !rooted {
                buffer.push('/');
            }
            buffer.push_str(&path);
            buffer
        },
    };

    if let Some(query) = query {
        path_and_query.push(if path_and_query.contains('?') { '&' } else { '?' });
        path_and_query.push_str(query);
    }

    Ok(http::Uri::from(http::uri::PathAndQuery::try_from(path_and_query)?))
}

/// How a route changes the path sent to its upstream.
#[derive(Debug, Clone)]
pub enum UriRewrite {
    Rules(Arc<RewriteEngine>),
    /// `rewrite { path = "..." }`: the whole path, built from the route parameters.
    Path {
        template: ParamTemplate,
        trailing_slash: TrailingSlashAction,
    },
}

impl UriRewrite {
    /// The rewritten URI of `uri`, or `None` when the path does not change. `path` is the
    /// client request path the route `params` were matched in.
    pub fn rewrite_uri(
        &self,
        uri: &http::Uri,
        path: &str,
        params: &ParamSpans,
    ) -> Result<Option<http::Uri>, http::uri::InvalidUri> {
        match self {
            Self::Rules(engine) => engine.rewrite_uri(uri),
            Self::Path { template, trailing_slash } => {
                let rendered = trailing_slash.apply(Cow::Owned(template.render(path, params)));
                with_query(rendered, uri.query()).map(Some)
            },
        }
    }

    pub fn uses_params(&self) -> bool {
        matches!(self, Self::Path { template, .. } if template.has_params())
    }
}

impl TrailingSlashAction {
    /// Applies the policy to the path part of `target`, before any `?query` a rewrite put
    /// in it, borrowing when nothing changes.
    #[inline]
    pub fn apply<'a>(self, target: Cow<'a, str>) -> Cow<'a, str> {
        let path_len = target.find('?').unwrap_or(target.len());
        let path = &target[..path_len];

        let edit = match self {
            TrailingSlashAction::Ignore => None,
            TrailingSlashAction::Always if path.ends_with('/') => None,
            TrailingSlashAction::Always => Some(true),
            // Root "/" must stay as-is; everything else loses a trailing slash.
            TrailingSlashAction::Never if path == "/" || !path.ends_with('/') => None,
            TrailingSlashAction::Never => Some(false),
        };

        match (edit, target) {
            (None, target) => target,
            (Some(false), Cow::Borrowed(s)) if path_len == s.len() => Cow::Borrowed(&s[..path_len - 1]),
            (Some(add), target) => {
                let mut owned = target.into_owned();
                if add {
                    owned.insert(path_len, '/');
                } else {
                    owned.remove(path_len - 1);
                }
                Cow::Owned(owned)
            },
        }
    }
}

/// Returns true when the string contains none of the regex metacharacters we
/// care about. Used to decide between exact-match and regex engines.
///
/// Operates only on ASCII; multi-byte UTF-8 sequences cannot contain these
/// characters, so a byte-level check would be equivalent but is unnecessary
/// because we already have a valid `&str`.
#[inline]
fn is_plain_path(path: &str) -> bool {
    !path.contains(['^', '$', '[', ']', '(', ')', '+', '?', '|', '\\', '*', '{', '}'])
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(
        rules: Vec<(&str, &str)>,
        strip_prefix: Option<&str>,
        strip_suffix: Option<&str>,
        trailing: TrailingSlashAction,
    ) -> RewriteEngine {
        let raw: Vec<(String, String)> = rules.into_iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        RewriteEngine::new(raw, strip_prefix, strip_suffix, trailing).unwrap()
    }

    // ----- Construction / error bubbling -----

    #[test]
    fn invalid_regex_bubbles_error() {
        let rules = vec![("[".to_string(), "x".to_string())]; // invalid
        let err = RewriteEngine::new(rules, None, None, TrailingSlashAction::Ignore);
        assert!(err.is_err());
    }

    #[test]
    fn valid_regex_ok() {
        let rules = vec![("^/api/.*".to_string(), "/v2$0".to_string())];
        let e = RewriteEngine::new(rules, None, None, TrailingSlashAction::Ignore).unwrap();
        assert_eq!(e.apply("/api/users"), "/v2/api/users");
    }

    #[test]
    fn replacements_read_every_group_and_escape() {
        let e = engine(
            vec![
                ("/a/*", "/b/${1}/$1"),
                ("/cost/*", "/price/$$1/$1"),
                ("/exact", "/total$$"),
                (r"^/r/(\d+)$", "/x/${1}$$"),
            ],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/a/rest"), "/b/rest/rest");
        assert_eq!(e.apply("/cost/9"), "/price/$1/9");
        assert_eq!(e.apply("/exact"), "/total$");
        assert_eq!(e.apply("/r/42"), "/x/42$");
    }

    #[test]
    fn trailing_slash_applies_to_the_path_before_the_query() {
        let ensure = engine(
            vec![(r"^/users/(\d+)/posts$", "/posts?user=$1")],
            None,
            None,
            TrailingSlashAction::Always,
        );
        assert_eq!(ensure.apply("/users/7/posts"), "/posts/?user=7");

        let strip = engine(vec![("/x", "/y/?a=/")], None, None, TrailingSlashAction::Never);
        assert_eq!(strip.apply("/x"), "/y?a=/");

        assert_eq!(TrailingSlashAction::Never.apply(Cow::Borrowed("/d/")), "/d");
        assert_eq!(TrailingSlashAction::Never.apply(Cow::Borrowed("/?q=/")), "/?q=/");
        assert_eq!(TrailingSlashAction::Always.apply(Cow::Borrowed("/d?q")), "/d/?q");
    }

    #[test]
    fn star_rules_place_the_rest_at_dollar_one() {
        let e = engine(
            vec![("/v1/*", "/v2/$1"), ("*.json", "$1.v2.json")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/v1/users/7"), "/v2/users/7");
        assert_eq!(e.apply("/data/a.json"), "/data/a.v2.json");

        let e = engine(vec![("/old/*", "/new/$1/latest")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/old/docs"), "/new/docs/latest");
    }

    #[test]
    fn regex_groups_followed_by_text() {
        let e = engine(vec![(r"^/u/(\d+)$", "/users/$1abc")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/u/42"), "/users/42abc");

        let e = engine(vec![(r"^/p/(\d+)$", "/cost/$$$1")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/p/5"), "/cost/$5");
    }

    #[test]
    fn captures_without_a_group_are_rejected() {
        for (from, to) in [("/exact", "/x/$1"), ("/a/*", "/b/$2"), ("*.json", "${2}"), (r"^/u/(\d+)$", "/u/$2")] {
            let rules = vec![(from.to_string(), to.to_string())];
            let err = RewriteEngine::new(rules, None, None, TrailingSlashAction::Ignore);
            assert!(matches!(err, Err(RewriteError::Capture { .. })), "{from} -> {to}");
        }
    }

    #[test]
    fn trailing_slash_names() {
        assert_eq!("ensure".parse(), Ok(TrailingSlashAction::Always));
        assert_eq!("strip".parse(), Ok(TrailingSlashAction::Never));
        assert_eq!("keep".parse(), Ok(TrailingSlashAction::Ignore));
        assert_eq!("always".parse(), Ok(TrailingSlashAction::Always));
        assert!("sometimes".parse::<TrailingSlashAction>().is_err());
    }

    #[test]
    fn query_of_the_target_joins_the_request_query() {
        let e = engine(
            vec![(r"^/users/(\d+)/posts$", "/posts?user=$1")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );

        let uri: http::Uri = "/users/7/posts?page=2".parse().unwrap();
        assert_eq!(e.rewrite_uri(&uri).unwrap().unwrap(), "/posts?user=7&page=2");

        let uri: http::Uri = "/users/7/posts".parse().unwrap();
        assert_eq!(e.rewrite_uri(&uri).unwrap().unwrap(), "/posts?user=7");
    }

    // ----- Exact match -----

    #[test]
    fn exact_match_basic() {
        let e = engine(vec![("/foo", "/bar")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/foo"), "/bar");
        assert_eq!(e.apply("/foo/"), "/foo/"); // no match
        assert_eq!(e.apply("/other"), "/other");
    }

    #[test]
    fn exact_match_priority_0_short_circuit() {
        let e = engine(
            vec![("/first", "/A"), ("/second", "/B")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        // /first has prio 0 → should short-circuit
        assert_eq!(e.apply("/first"), "/A");
        assert_eq!(e.apply("/second"), "/B");
    }

    // ----- Prefix -----

    #[test]
    fn prefix_match() {
        let e = engine(vec![("/api/*", "/v2")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/api/users"), "/v2users");
        assert_eq!(e.apply("/api/"), "/v2");
        assert_eq!(e.apply("/api"), "/api"); // no match for exact "/api" without *
    }

    #[test]
    fn prefix_empty_replacement() {
        // strip-style prefix
        let e = engine(vec![("/static/*", "")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/static/css/app.css"), "css/app.css");
    }

    #[test]
    fn strip_prefix_option() {
        let e = engine(vec![], Some("/legacy"), None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/legacy/foo"), "/foo");
        assert_eq!(e.apply("/other"), "/other");
    }

    // ----- Suffix -----

    #[test]
    fn suffix_match() {
        let e = engine(vec![("*.html", ".htm")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/page.html"), "/page.htm");
        assert_eq!(e.apply("/dir/page.html"), "/dir/page.htm");
        assert_eq!(e.apply("/page.htm"), "/page.htm");
    }

    #[test]
    fn strip_suffix_option() {
        let e = engine(vec![], None, Some(".php"), TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/index.php"), "/index");
        assert_eq!(e.apply("/index"), "/index");
    }

    // ----- Regex -----

    #[test]
    fn regex_capture_replace() {
        let e = engine(
            vec![(r"^/user/(\d+)$", "/profile/$1")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/user/42"), "/profile/42");
        assert_eq!(e.apply("/user/abc"), "/user/abc");
    }

    #[test]
    fn regex_first_match_wins_by_registration() {
        // Two overlapping regexes; first registered must win.
        let e = engine(
            vec![(r"^/a", "/FIRST"), (r"^/a", "/SECOND")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/abc"), "/FIRSTbc");
    }

    // ----- Priority across engines -----

    #[test]
    fn lower_priority_number_wins_across_engines() {
        // Exact has prio 0, prefix has prio 1 → exact wins even if both match.
        let e = engine(
            vec![("/api/users", "/exact"), ("/api/*", "/prefix")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/api/users"), "/exact");
        assert_eq!(e.apply("/api/other"), "/prefixother");
    }

    #[test]
    fn prefix_beats_later_exact() {
        let e = engine(
            vec![("/api/*", "/P"), ("/api/users", "/E")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        // Prefix registered first → wins.
        assert_eq!(e.apply("/api/users"), "/Pusers");
    }

    // ----- Trailing slash policies -----

    #[test]
    fn trailing_slash_always() {
        let e = engine(vec![("/foo", "/bar")], None, None, TrailingSlashAction::Always);
        assert_eq!(e.apply("/foo"), "/bar/");
        assert_eq!(e.apply("/other"), "/other/");
        assert_eq!(e.apply("/already/"), "/already/");
    }

    #[test]
    fn trailing_slash_never() {
        let e = engine(vec![("/foo", "/bar/")], None, None, TrailingSlashAction::Never);
        assert_eq!(e.apply("/foo"), "/bar");
        assert_eq!(e.apply("/keep/"), "/keep");
        assert_eq!(e.apply("/"), "/"); // root preserved
    }

    #[test]
    fn trailing_slash_ignore() {
        let e = engine(vec![("/foo", "/bar/")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/foo"), "/bar/");
        assert_eq!(e.apply("/keep/"), "/keep/");
    }

    // ----- Zero-allocation / Cow behaviour -----

    #[test]
    fn no_match_returns_borrowed() {
        let e = engine(vec![], None, None, TrailingSlashAction::Ignore);
        let path = "/untouched";
        match e.apply(path) {
            Cow::Borrowed(s) => assert_eq!(s, path),
            Cow::Owned(_) => panic!("expected borrowed"),
        }
    }

    #[test]
    fn never_trailing_on_borrowed_stays_borrowed() {
        let e = engine(vec![], None, None, TrailingSlashAction::Never);
        let path = "/foo/";
        match e.apply(path) {
            Cow::Borrowed(s) => assert_eq!(s, "/foo"),
            Cow::Owned(_) => panic!("expected borrowed after strip"),
        }
    }

    // ----- Edge cases -----

    #[test]
    fn empty_path() {
        let e = engine(vec![("", "/root")], None, None, TrailingSlashAction::Ignore);
        // Empty path is returned early before any matching.
        assert_eq!(e.apply(""), "");
    }

    #[test]
    fn root_path() {
        let e = engine(vec![("/", "/home")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/"), "/home");
    }

    #[test]
    fn prefix_that_is_whole_path() {
        let e = engine(vec![("/api*", "/v2")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/api"), "/v2");
        assert_eq!(e.apply("/api/users"), "/v2/users");
    }

    #[test]
    fn suffix_that_is_whole_path() {
        let e = engine(vec![("*.html", "index")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply(".html"), "index");
    }

    #[test]
    fn multiple_prefix_candidates_longest_lowest_prio() {
        // Longer prefix registered later still loses to earlier shorter one
        // only if priorities dictate; here earlier wins regardless of length.
        let e = engine(
            vec![("/a*", "/FIRST"), ("/ab*", "/SECOND")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/abc"), "/FIRSTbc");
    }

    #[test]
    fn unicode_path_bytes_safe() {
        // Engine works on bytes; valid UTF-8 paths with non-ASCII are fine.
        let e = engine(vec![("/café/*", "/coffee")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/café/latte"), "/coffeelatte");
    }

    #[test]
    fn apply_and_apply_hold_agree_on_simple_cases() {
        let e = engine(
            vec![("/exact", "/E"), ("/pre*", "/P"), ("*suf", "/S"), (r"^/re", "/R")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        for path in ["/exact", "/prefix", "/endsuf", "/regex", "/none"] {
            assert_eq!(e.apply(path), e.apply_hold(path), "disagree on {}", path);
        }
    }

    #[test]
    fn earlier_exact_rule_beats_later_regex() {
        let e = engine(
            vec![("/zzz", "/z"), ("/foo", "/exact"), (r"^/f[a-z]+$", "/regex")],
            None,
            None,
            TrailingSlashAction::Ignore,
        );
        assert_eq!(e.apply("/foo"), "/exact");
        assert_eq!(e.apply_hold("/foo"), "/exact");
        assert_eq!(e.apply_hold("/fab"), "/regex");
    }

    #[test]
    fn min_prio_filter_skips_empty_trie() {
        // No prefix rules → min_prio stays MAX → filter never walks.
        let e = engine(vec![("/only-exact", "/x")], None, None, TrailingSlashAction::Ignore);
        assert_eq!(e.apply("/only-exact"), "/x");
        assert_eq!(e.apply("/other"), "/other");
    }

    #[test]
    fn cow_borrowed_when_unchanged_owned_when_rewritten() {
        let e = engine(vec![("/foo", "/bar")], None, None, TrailingSlashAction::Ignore);

        // No match → must stay Borrowed (zero allocation)
        let path = "/untouched";
        match e.apply(path) {
            Cow::Borrowed(s) => assert_eq!(s, path),
            Cow::Owned(_) => panic!("expected Cow::Borrowed when nothing changed"),
        }

        // Exact match → zero allocation: the replacement is borrowed from the engine.
        match e.apply("/foo") {
            Cow::Borrowed(s) => assert_eq!(s, "/bar"),
            Cow::Owned(_) => panic!("expected Cow::Borrowed for an exact replacement"),
        }

        // TrailingSlash::Never on an already-borrowed path that only loses the slash
        // still returns Borrowed (no allocation)
        let e_never = engine(vec![], None, None, TrailingSlashAction::Never);
        let path_slash = "/keep/";
        match e_never.apply(path_slash) {
            Cow::Borrowed(s) => assert_eq!(s, "/keep"),
            Cow::Owned(_) => panic!("expected Cow::Borrowed after trailing-slash strip"),
        }
    }
}

#[cfg(test)]
mod uri_tests {
    use super::*;

    fn engine(strip_prefix: Option<&str>, trailing_slash: TrailingSlashAction) -> RewriteEngine {
        RewriteEngine::new(Vec::new(), strip_prefix, None, trailing_slash).unwrap()
    }

    fn rewrite(engine: &RewriteEngine, uri: &str) -> Option<String> {
        engine.rewrite_uri(&uri.parse().unwrap()).unwrap().map(|u| u.to_string())
    }

    #[test]
    fn rewrite_strip_prefix_keeps_query() {
        let e = engine(Some("/api"), TrailingSlashAction::Ignore);
        assert_eq!(rewrite(&e, "/api/users?id=1").as_deref(), Some("/users?id=1"));
    }

    #[test]
    fn rewrite_strip_prefix_to_root() {
        let e = engine(Some("/api"), TrailingSlashAction::Ignore);
        assert_eq!(rewrite(&e, "/api").as_deref(), Some("/"));
    }

    #[test]
    fn rewrite_trailing_slash_never_is_applied() {
        let e = engine(None, TrailingSlashAction::Never);
        assert_eq!(rewrite(&e, "/users/").as_deref(), Some("/users"));
    }

    #[test]
    fn rewrite_unchanged_path_returns_none() {
        let e = engine(Some("/api"), TrailingSlashAction::Ignore);
        assert_eq!(rewrite(&e, "/other?x=1"), None);
    }

    #[test]
    fn rewrite_same_length_different_value_is_applied() {
        // An exact replacement of equal length must not be mistaken for an
        // unchanged path.
        let e = RewriteEngine::new(
            vec![("/foo".to_string(), "/bar".to_string())],
            None,
            None,
            TrailingSlashAction::Ignore,
        )
        .unwrap();
        assert_eq!(rewrite(&e, "/foo?q=1").as_deref(), Some("/bar?q=1"));
    }

    #[test]
    fn rewrite_identical_replacement_is_a_no_op() {
        let e = RewriteEngine::new(
            vec![("/foo".to_string(), "/foo".to_string())],
            None,
            None,
            TrailingSlashAction::Ignore,
        )
        .unwrap();
        assert_eq!(rewrite(&e, "/foo?q=1"), None);
    }
}
