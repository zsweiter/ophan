use std::fmt;

/// `http` or `https`: the scheme a client reached the gateway with, or the one of an `Origin`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Scheme {
    #[default]
    Http,
    Https,
}

impl Scheme {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// The port a URL of this scheme means when it names none.
    #[inline]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    /// Reads a scheme name such as the value of `X-Forwarded-Proto`, ignoring ASCII case.
    #[inline]
    pub fn from_name(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"https") {
            Some(Self::Https)
        } else if name.eq_ignore_ascii_case(b"http") {
            Some(Self::Http)
        } else {
            None
        }
    }

    /// Splits a serialized origin (`https://host[:port]`) into its scheme and what follows `://`.
    /// Origins are serialized with a lowercase scheme (RFC 6454 §6.2), so only that form matches.
    #[inline]
    pub fn split_origin(origin: &[u8]) -> Option<(Self, &[u8])> {
        if let Some(rest) = origin.strip_prefix(b"https://") {
            Some((Self::Https, rest))
        } else {
            origin.strip_prefix(b"http://").map(|rest| (Self::Http, rest))
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_ports() {
        assert_eq!(Scheme::from_name(b"HTTPS"), Some(Scheme::Https));
        assert_eq!(Scheme::from_name(b"http"), Some(Scheme::Http));
        assert_eq!(Scheme::from_name(b"gopher"), None);
        assert_eq!(Scheme::Https.default_port(), 443);
        assert_eq!(Scheme::Http.default_port(), 80);
        assert_eq!(Scheme::Https.to_string(), "https");
    }

    #[test]
    fn splits_origins() {
        assert_eq!(
            Scheme::split_origin(b"https://app.test:8443"),
            Some((Scheme::Https, b"app.test:8443".as_slice()))
        );
        assert_eq!(
            Scheme::split_origin(b"http://[::1]"),
            Some((Scheme::Http, b"[::1]".as_slice()))
        );
        assert_eq!(Scheme::split_origin(b"ws://app.test"), None);
        assert_eq!(Scheme::split_origin(b"null"), None);
    }
}
