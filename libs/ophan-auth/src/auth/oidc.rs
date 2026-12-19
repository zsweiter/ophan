use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer};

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

    /// The asymmetric algorithms listed; the others (`HS256`, `none`, …) are left out.
    #[serde(default, deserialize_with = "signature_algs")]
    pub id_token_signing_alg_values_supported: Vec<SignatureAlg>,

    #[serde(default)]
    pub authorization_endpoint: Option<String>,

    /// RFC 9449: Demonstration of Proof-of-Possession (DPoP)
    #[serde(default, deserialize_with = "optional_signature_algs")]
    pub dpop_signing_alg_values_supported: Option<Vec<SignatureAlg>>,

    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,

    #[serde(default)]
    pub grant_types_supported: Option<Vec<String>>,

    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

impl OidcConfiguration {
    /// Algorithms a token of this provider may be signed with: the asymmetric ones of
    /// `id_token_signing_alg_values_supported`, or `RS256`, which every provider must support
    /// (OpenID Connect Discovery 1.0 §3), when it lists none of them.
    pub fn signing_algorithms(&self) -> &[SignatureAlg] {
        match self.id_token_signing_alg_values_supported.as_slice() {
            [] => &[SignatureAlg::RS256],
            listed => listed,
        }
    }
}

fn signature_algs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<SignatureAlg>, D::Error> {
    let names = Vec::<String>::deserialize(deserializer)?;
    Ok(names
        .iter()
        .filter_map(|name| {
            let name: serde::de::value::StrDeserializer<'_, serde::de::value::Error> = name.as_str().into_deserializer();
            SignatureAlg::deserialize(name).ok()
        })
        .collect())
}

fn optional_signature_algs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<SignatureAlg>>, D::Error> {
    signature_algs(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_algorithms_keep_the_asymmetric_ones_listed() {
        let doc = r#"{"issuer":"https://idp.example","jwks_uri":"https://idp.example/jwks",
            "id_token_signing_alg_values_supported":["HS256","none","ES512","ES256","RS256"],
            "dpop_signing_alg_values_supported":["ES256K","ES256"]}"#;
        let config: OidcConfiguration = serde_json::from_str(doc).unwrap();
        assert_eq!(config.signing_algorithms(), [SignatureAlg::ES256, SignatureAlg::RS256]);
        assert_eq!(config.dpop_signing_alg_values_supported, Some(vec![SignatureAlg::ES256]));
    }

    #[test]
    fn signing_algorithms_default_to_rs256() {
        let doc = r#"{"issuer":"https://idp.example","jwks_uri":"https://idp.example/jwks",
            "id_token_signing_alg_values_supported":["HS256"]}"#;
        let config: OidcConfiguration = serde_json::from_str(doc).unwrap();
        assert_eq!(config.signing_algorithms(), [SignatureAlg::RS256]);
    }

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
