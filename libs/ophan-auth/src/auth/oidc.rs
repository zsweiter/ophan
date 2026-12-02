use serde::Deserialize;

use crate::crypto::SignatureAlg;

#[derive(Deserialize, Debug, Clone)]
pub struct OidcConfiguration {
    pub issuer: String,
    pub jwks_uri: String,

    #[serde(default)]
    pub token_endpoint: Option<String>,

    #[serde(default)]
    pub response_types_supported: Vec<String>,

    #[serde(default)]
    pub subject_types_supported: Vec<String>,

    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<SignatureAlg>,

    #[serde(default)]
    pub authorization_endpoint: Option<String>,

    /// RFC 9449: Demonstration of Proof-of-Possession (DPoP)
    #[serde(default)]
    pub dpop_signing_alg_values_supported: Option<Vec<SignatureAlg>>,

    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,

    #[serde(default)]
    pub grant_types_supported: Option<Vec<String>>,

    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_only_discovery_needs_issuer_and_jwks_uri() {
        let doc = r#"{"issuer":"https://idp.example","jwks_uri":"https://idp.example/jwks"}"#;
        let config: OidcConfiguration = serde_json::from_str(doc).unwrap();
        assert_eq!(config.jwks_uri, "https://idp.example/jwks");
        assert!(config.token_endpoint.is_none());
        assert!(config.response_types_supported.is_empty());
    }

    #[test]
    fn discovery_without_jwks_uri_is_rejected() {
        let doc = r#"{"issuer":"https://idp.example","token_endpoint":"https://idp.example/token"}"#;
        assert!(serde_json::from_str::<OidcConfiguration>(doc).is_err());
    }
}
