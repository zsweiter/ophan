use http::{HeaderName, HeaderValue, header};
use ophan_auth::PROOF_ALGORITHM_NAMES;
use ophan_net::proxy::ResponseParts;

/// RFC 9449 §8: header carrying the nonce a DPoP proof must include.
const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

/// The `WWW-Authenticate` challenge of a request the auth policy refused with `401`
/// (RFC 6750 §3, RFC 9449 §7.1), and the `DPoP-Nonce` the identity provider asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    www_authenticate: HeaderValue,
    dpop_nonce: Option<HeaderValue>,
}

impl AuthChallenge {
    /// `Bearer`, with `error` when the request carried a token.
    pub fn bearer(error: Option<&str>) -> Self {
        let mut value = String::from("Bearer");
        if let Some(error) = error {
            push_param(&mut value, "error", error);
        }
        
        Self::new(&value, None)
    }

    /// `DPoP` with the accepted proof algorithms. `refresh_htu` is the token endpoint a client
    /// signs a `DPoP-Refresh` proof for, and `nonce` the nonce that proof must carry.
    pub fn dpop(error: Option<&str>, refresh_htu: Option<&str>, nonce: Option<&str>) -> Self {
        let mut value = String::from("DPoP");
        if let Some(error) = error {
            push_param(&mut value, "error", error);
        }

        push_param(&mut value, "algs", PROOF_ALGORITHM_NAMES);
        if let Some(htu) = refresh_htu {
            push_param(&mut value, "refresh_htu", htu);
        }
        
        Self::new(&value, nonce)
    }

    fn new(value: &str, nonce: Option<&str>) -> Self {
        Self {
            www_authenticate: HeaderValue::from_str(value).unwrap_or_else(|_| HeaderValue::from_static("Bearer")),
            dpop_nonce: nonce.and_then(|nonce| HeaderValue::from_str(nonce).ok()),
        }
    }

    pub fn apply(&self, response: &mut ResponseParts) {
        let _ = response.insert_header(header::WWW_AUTHENTICATE, self.www_authenticate.clone());
        if let Some(nonce) = &self.dpop_nonce {
            let _ = response.insert_header(DPOP_NONCE, nonce.clone());
        }
    }
}

/// Appends `name="value"` as an auth-param (RFC 9110 §11.2), quoting the value.
fn push_param(challenge: &mut String, name: &str, value: &str) {
    let separator = if challenge.contains('=') { ", " } else { " " };
    challenge.push_str(separator);
    challenge.push_str(name);
    challenge.push_str("=\"");
    for c in value.chars().filter(|c| !c.is_control()) {
        if matches!(c, '"' | '\\') {
            challenge.push('\\');
        }
        challenge.push(c);
    }
    challenge.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(challenge: &AuthChallenge) -> &str {
        challenge.www_authenticate.to_str().unwrap()
    }

    #[test]
    fn bearer_names_the_error_only_when_a_token_was_sent() {
        assert_eq!(value(&AuthChallenge::bearer(None)), "Bearer");
        assert_eq!(
            value(&AuthChallenge::bearer(Some("invalid_token"))),
            r#"Bearer error="invalid_token""#
        );
    }

    #[test]
    fn dpop_lists_the_algorithms_and_the_refresh_endpoint() {
        let challenge = AuthChallenge::dpop(Some("invalid_token"), Some("https://idp.example.com/token"), Some("n-1"));
        assert_eq!(
            value(&challenge),
            format!(r#"DPoP error="invalid_token", algs="{PROOF_ALGORITHM_NAMES}", refresh_htu="https://idp.example.com/token""#)
        );
        assert_eq!(challenge.dpop_nonce, Some(HeaderValue::from_static("n-1")));

        assert_eq!(
            value(&AuthChallenge::dpop(None, None, None)),
            format!(r#"DPoP algs="{PROOF_ALGORITHM_NAMES}""#)
        );
    }

    #[test]
    fn values_are_quoted() {
        let challenge = AuthChallenge::dpop(None, Some("https://idp/\"x\\"), None);
        assert!(value(&challenge).ends_with(r#"refresh_htu="https://idp/\"x\\""#));
    }
}
