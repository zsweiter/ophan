mod auth;
mod config;
pub mod crypto;
mod error;
mod serialization;

use dashmap::DashMap;
use jsonwebtoken::{AlgorithmFamily, DecodingKey, decode_header};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

use cache::MemoryCache;
use flatkit::str::ImmerStr;

pub use auth::oauth::{GrantType, KEY_REFETCH_COOLDOWN, OAuthClient};
pub use auth::validator::{JwtValidator, PROOF_ALGORITHM_NAMES, ReplayCache, ReplayStore, replay_key};
pub use auth::{
    CnfClaim, DPoPRequestContext, OidcConfiguration, RawToken, Refreshed, TokenRequest, TokenResponse, TokenType, claims::Claims,
    generate_dpop_nonce,
};
pub use config::{AuthConfig, AuthMode, DpopPolicy, JwtValidatorConfig, OAuthClientConfig};
pub use error::{DpopError, Error, Result};

use crate::auth::validator::DpopValidator;

/// How long the outcome of a token refresh is shared with later requests
/// presenting the same refresh token. This also absorbs bursts of parallel
/// requests that would otherwise replay a rotated refresh token.
const REFRESH_SHARE_TTL: Duration = Duration::from_secs(5);

/// Maximum number of refresh requests in flight to identity providers.
const MAX_CONCURRENT_REFRESHES: usize = 32;
/// Refresh permits one client address may hold at once, out of the
/// [`MAX_CONCURRENT_REFRESHES`] process-wide pool. Junk refresh cookies from a
/// single address can therefore never drain the pool of the other clients.
const REFRESH_PER_CLIENT: usize = 2;
/// Distinct client addresses tracked for per-client refresh admission. Beyond
/// this, new addresses fall back to the global pool only (a sweep reclaims
/// fully idle entries first).
const MAX_TRACKED_REFRESH_CLIENTS: usize = 4096;

/// Maximum number of refresh outcomes kept for sharing.
const REFRESH_CACHE_CAPACITY: usize = 4096;

/// How long after it expired the access token of a DPoP session can still ask for a refresh
/// with [`AuthService::refresh_dpop_session`].
pub const DPOP_REFRESH_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

type RefreshKey = [u8; 32];

#[derive(Clone)]
enum RefreshOutcome {
    Issued(Arc<TokenResponse<'static>>),
    /// The provider refused the DPoP proof or asked for a nonce: the client retries.
    Retry(Arc<Error>),
}

/// What [`AuthService::refresh_dpop_session`] needs from the request of the client.
pub struct DpopRefresh<'a> {
    /// The expired access token of the session.
    pub access_token: &'a str,
    /// The request, with the proof the client signed for it over `access_token`.
    pub request: DPoPRequestContext<'a>,
    /// The proof the client signed for `POST` to the token endpoint.
    pub refresh_proof: &'a str,
    pub refresh_token: &'a str,
}

pub struct AuthService {
    oauth_client: Arc<OAuthClient>,
    jwt_validator: JwtValidator,
    dpop_validator: DpopValidator,
    refreshes: MemoryCache<RefreshKey, RefreshOutcome>,
    refresh_permits: Arc<Semaphore>,
    refresh_client_permits: DashMap<IpAddr, Arc<Semaphore>>,
}

impl AuthService {
    pub fn new(oauth_client: OAuthClient, jwt_validator: JwtValidator) -> Self {
        Self {
            oauth_client: Arc::new(oauth_client),
            jwt_validator,
            dpop_validator: DpopValidator::new(),
            refreshes: MemoryCache::new(REFRESH_CACHE_CAPACITY).with_negative_ttl(REFRESH_SHARE_TTL),
            refresh_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REFRESHES)),
            refresh_client_permits: DashMap::new(),
        }
    }

    /// Records DPoP proofs in `replay` instead of this process's memory, so a proof replayed
    /// against another replica sharing the store is detected.
    pub fn with_dpop_replay_store(mut self, replay: Box<dyn ReplayStore>) -> Self {
        self.dpop_validator = DpopValidator::with_replay_store(replay);
        self
    }

    pub async fn authenticate(
        &self,
        config: &AuthConfig,
        raw_token: RawToken<'_>,
        dpop: DPoPRequestContext<'_>,
    ) -> Result<Claims> {
        match config.dpop_policy {
            DpopPolicy::Auto => {
                if raw_token.ttype == TokenType::DPoP && dpop.dpop_proof.is_none() {
                    return Err(Error::Dpop(DpopError::ProofRequired));
                }
            },
            DpopPolicy::Required => {
                if raw_token.ttype != TokenType::DPoP {
                    return Err(Error::Dpop(DpopError::Required));
                }

                if dpop.dpop_proof.is_none() {
                    return Err(Error::Dpop(DpopError::ProofRequired));
                }
            },
            DpopPolicy::Disabled => {
                if raw_token.ttype == TokenType::DPoP {
                    return Err(Error::Dpop(DpopError::Disabled));
                }
            },
        }

        let claims = self.validate_token(config, raw_token.token, &config.validator).await?;

        match raw_token.ttype {
            TokenType::DPoP => {
                let proof = dpop.dpop_proof.ok_or(Error::Dpop(DpopError::ProofRequired))?;
                let cnf = claims.cnf.as_ref().ok_or(Error::Dpop(DpopError::BindingMissing))?;

                self.dpop_validator.validate(proof, raw_token.token, cnf, dpop)?;
            },
            // RFC 9449 §7.1: a DPoP-bound token must not be accepted as a bearer token.
            TokenType::Bearer if claims.cnf.is_some() => {
                return Err(Error::Dpop(DpopError::BoundTokenAsBearer));
            },
            TokenType::Bearer => {},
        }

        Ok(claims)
    }

    /// Verifies the signature and claims of `token` against the key source of
    /// `config` and the claim rules of `validator`.
    async fn validate_token(&self, config: &AuthConfig, token: &str, validator: &JwtValidatorConfig) -> Result<Claims> {
        let header = decode_header(token)?;
        let key = self.resolve_key(config, header.alg, header.kid.as_deref()).await?;

        Ok(self.jwt_validator.validate(token, &key, header.alg, validator)?)
    }

    /// Resolves the key for a token signed with `alg`, enforcing the
    /// algorithm allowlist of the configured key source:
    ///
    /// - static: exactly the configured algorithm;
    /// - JWKS: the configured algorithms, restricted to those of the JWK;
    /// - OIDC: the asymmetric algorithms the discovery document lists (see
    ///   [`OidcConfiguration::signing_algorithms`]), restricted to those of the JWK. The
    ///   discovery document's `issuer` must be one of the configured issuers.
    async fn resolve_key(
        &self,
        config: &AuthConfig,
        alg: jsonwebtoken::Algorithm,
        kid: Option<&str>,
    ) -> Result<Arc<DecodingKey>> {
        let missing_kid = || {
            Error::InvalidToken(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidToken,
            ))
        };

        match &config.auth_mode {
            AuthMode::Static { algorithm, key } => {
                if alg != **algorithm {
                    return Err(Error::UnsupportedAlgorithm(alg));
                }

                Ok(Arc::clone(key))
            },
            AuthMode::Jwks { expected_algorithms, uri } => {
                if !expected_algorithms.iter().any(|algorithm| **algorithm == alg) {
                    return Err(Error::UnsupportedAlgorithm(alg));
                }

                let kid = kid.ok_or_else(missing_kid)?;
                let key = self.oauth_client.get_verification_key(uri, kid, config.key_cache_ttl).await?;
                if !key.allows(alg) {
                    return Err(Error::UnsupportedAlgorithm(alg));
                }

                Ok(Arc::clone(&key.key))
            },
            AuthMode::Oidc { discovery_url } => {
                if matches!(alg.family(), AlgorithmFamily::Hmac) {
                    return Err(Error::UnsupportedAlgorithm(alg));
                }

                let kid = kid.ok_or_else(missing_kid)?;
                let discovery = self.oauth_client.discover(discovery_url, config.key_cache_ttl).await?;

                let issuers = config.validator.issuers();
                if !issuers.is_empty() && !config.validator.is_valid_issuer(&discovery.issuer) {
                    return Err(Error::InvalidDiscovery(format!(
                        "issuer '{}' does not match the configured issuer",
                        discovery.issuer
                    )));
                }

                if !discovery.signing_algorithms().iter().any(|algorithm| **algorithm == alg) {
                    return Err(Error::UnsupportedAlgorithm(alg));
                }

                let key = self.oauth_client.get_verification_key(&discovery.jwks_uri, kid, config.key_cache_ttl).await?;
                if !key.allows(alg) {
                    return Err(Error::UnsupportedAlgorithm(alg));
                }

                Ok(Arc::clone(&key.key))
            },
        }
    }

    fn refresh_key(client_id: &str, refresh_token: &str, jkt: Option<&str>) -> RefreshKey {
        let mut hasher = Sha256::new().chain_update(client_id).chain_update([0]).chain_update(refresh_token);
        if let Some(jkt) = jkt {
            hasher = hasher.chain_update([0]).chain_update(jkt);
        }
        hasher.finalize().into()
    }

    /// The token endpoint refreshes are sent to: the configured one, or the one of the
    /// provider's discovery document.
    pub async fn token_endpoint(&self, config: &AuthConfig) -> Result<String> {
        Ok(self.oauth_client.resolve_token_endpoint(config).await?.into_owned())
    }

    /// Exchanges `refresh_token` for new tokens and validates the result.
    ///
    /// Concurrent refreshes with the same refresh token send a single request
    /// to the identity provider and share its outcome, which stays shared
    /// for a few seconds. At most a fixed number of refreshes are in flight
    /// at once; beyond that, [`Error::RefreshBusy`] is returned.
    ///
    /// The new access token is validated like any presented token
    /// (signature, `iss`, `aud`). If it is opaque (not a JWT), the claims are
    /// taken from the `id_token` of the response instead, validated with the
    /// client ID as audience; without a valid `id_token` the refresh fails.
    pub async fn refresh_session(&self, config: &AuthConfig, refresh_token: &str) -> Result<Refreshed<'static, Claims>> {
        self.refresh_session_for(config, refresh_token, None).await
    }

    /// Same as [`Self::refresh_session`], with per-client admission: a client address may
    /// hold at most [`REFRESH_PER_CLIENT`] of the process-wide refresh permits, so one
    /// address cannot exhaust the pool for the others. `principal` is the client address
    /// resolved by the caller; `None` (and untracked addresses) fall back to the global
    /// pool only.
    pub async fn refresh_session_for(
        &self,
        config: &AuthConfig,
        refresh_token: &str,
        principal: Option<IpAddr>,
    ) -> Result<Refreshed<'static, Claims>> {
        let client_id = Self::refresh_client(config)?;
        let response = self.shared_refresh(config, refresh_token, None, principal).await?;
        let claims = self.validate_refreshed(config, client_id, &response).await?;

        Ok(Refreshed { claims, response: TokenResponse::clone(&response) })
    }

    /// Refreshes a DPoP session whose access token expired (RFC 9449 §5), with the two proofs
    /// of the client, both signed with the key the session is bound to:
    ///
    /// - the proof of the request, checked against the expired access token: its signature,
    ///   `iss` and `aud` are verified, it expired at most [`DPOP_REFRESH_GRACE`] ago, and the
    ///   proof matches the request, its `ath` and the token's `cnf.jkt`;
    /// - the proof for `POST` to the token endpoint, passed on unchanged to the provider.
    ///
    /// The new access token must be a DPoP token bound to the same key. Concurrent refreshes
    /// of the same session and key share one request to the provider, as in
    /// [`Self::refresh_session`]. A provider that asks for a nonce answers
    /// [`Error::DpopNonce`], and the client signs a new proof for the token endpoint.
    pub async fn refresh_dpop_session(
        &self,
        config: &AuthConfig,
        refresh: DpopRefresh<'_>,
    ) -> Result<Refreshed<'static, Claims>> {
        self.refresh_dpop_session_for(config, refresh, None).await
    }

    /// Same as [`Self::refresh_dpop_session`] with per-client admission (see
    /// [`Self::refresh_session_for`]): the DPoP refresh path already requires a locally
    /// validated expired access token, and the client permit additionally bounds how many
    /// provider round-trips one address may drive concurrently.
    pub async fn refresh_dpop_session_for(
        &self,
        config: &AuthConfig,
        refresh: DpopRefresh<'_>,
        principal: Option<IpAddr>,
    ) -> Result<Refreshed<'static, Claims>> {
        let client_id = Self::refresh_client(config)?;

        let header = decode_header(refresh.access_token)?;
        let key = self.resolve_key(config, header.alg, header.kid.as_deref()).await?;
        let grace = DPOP_REFRESH_GRACE.as_secs();
        let expired = self
            .jwt_validator
            .validate_expired(refresh.access_token, &key, header.alg, &config.validator, grace)?;

        let cnf = expired.cnf.as_ref().ok_or(Error::Dpop(DpopError::BindingMissing))?;
        let proof = refresh.request.dpop_proof.ok_or(Error::Dpop(DpopError::ProofRequired))?;
        self.dpop_validator.validate(proof, refresh.access_token, cnf, refresh.request)?;

        let endpoint = self.oauth_client.resolve_token_endpoint(config).await?;
        self.dpop_validator.validate_token_request(refresh.refresh_proof, &cnf.jkt, &endpoint)?;

        let response = self
            .shared_refresh(
                config,
                refresh.refresh_token,
                Some((&cnf.jkt, refresh.refresh_proof)),
                principal,
            )
            .await?;
        if response.token_type != TokenType::DPoP {
            return Err(Error::Dpop(DpopError::RefreshedTokenUnbound));
        }

        let claims = self.validate_refreshed(config, client_id, &response).await?;
        let is_jwt = decode_header(response.access_token.as_ref()).is_ok();
        if is_jwt && claims.cnf.as_ref().is_none_or(|bound| bound.jkt != cnf.jkt) {
            return Err(Error::Dpop(DpopError::RefreshedTokenUnbound));
        }

        Ok(Refreshed { claims, response: TokenResponse::clone(&response) })
    }

    fn refresh_client(config: &AuthConfig) -> Result<&str> {
        let oauth_config = config.oauth_client.as_ref().ok_or(Error::ClientNotConfigured)?;
        if !oauth_config.refresh_flow_enabled {
            return Err(Error::RefreshFlowDisabled);
        }
        Ok(&oauth_config.client_id)
    }

    /// The per-client refresh semaphore for `ip`, created on demand and swept when the
    /// tracking table is full. `None` means the address is untracked and this request
    /// falls back to the global pool only.
    fn client_refresh_permit(&self, ip: IpAddr) -> Option<Arc<Semaphore>> {
        if let Some(existing) = self.refresh_client_permits.get(&ip) {
            return Some(Arc::clone(existing.value()));
        }
        if self.refresh_client_permits.len() >= MAX_TRACKED_REFRESH_CLIENTS {
            // Reclaim fully idle entries: an in-flight refresh holds a permit, so a
            // semaphore with all its permits available has no live refresh.
            self.refresh_client_permits.retain(|_, sem| sem.available_permits() >= REFRESH_PER_CLIENT);
        }
        if self.refresh_client_permits.len() >= MAX_TRACKED_REFRESH_CLIENTS {
            return None;
        }
        let sem = Arc::new(Semaphore::new(REFRESH_PER_CLIENT));
        self.refresh_client_permits.insert(ip, Arc::clone(&sem));
        Some(sem)
    }

    /// Sends the refresh to the provider once for concurrent callers with the same refresh
    /// token, and the same DPoP key when `dpop` carries the key thumbprint and the proof for
    /// the token endpoint. A refused DPoP proof or a nonce request is shared with the callers
    /// waiting for it but not remembered, so the client can retry with a new proof.
    async fn shared_refresh(
        &self,
        config: &AuthConfig,
        refresh_token: &str,
        dpop: Option<(&str, &str)>,
        principal: Option<IpAddr>,
    ) -> Result<Arc<TokenResponse<'static>>> {
        let client_id = Self::refresh_client(config)?;
        let key = Self::refresh_key(client_id, refresh_token, dpop.map(|(jkt, _)| jkt));

        let oauth_client = Arc::clone(&self.oauth_client);
        let permits = Arc::clone(&self.refresh_permits);
        // `and_then` flattens: None (no principal / untracked) falls back to the
        // global pool only; Some(semaphore) gates this address first.
        let client_permits = principal.and_then(|ip| self.client_refresh_permit(ip));
        let config = config.clone();
        let refresh_token = refresh_token.to_owned();
        let proof = dpop.map(|(_, proof)| proof.to_owned());

        let outcome = self
            .refreshes
            .get_or_fetch_with_ttl(key, move || async move {
                // Per-client admission first: one address can hold at most
                // REFRESH_PER_CLIENT of the process-wide permits, so junk refresh
                // cookies from a single address cannot drain the pool of the
                // other clients. The global pool stays the hard process bound.
                let _client_permit = match client_permits {
                    Some(permit) => Some(permit.try_acquire_owned().map_err(|_| Error::RefreshBusy)?),
                    None => None,
                };
                let _permit = permits.try_acquire_owned().map_err(|_| Error::RefreshBusy)?;
                let oauth_config = config.oauth_client.as_ref().ok_or(Error::ClientNotConfigured)?;

                let token_request = TokenRequest {
                    grant_type: GrantType::RefreshToken,
                    client_id: &oauth_config.client_id,
                    client_secret: oauth_config.client_secret.as_deref(),
                    code: None,
                    refresh_token: Some(&refresh_token),
                    token_type_hint: Some("refresh_token"),
                    code_verifier: None,
                };

                match oauth_client.request_token(&config, token_request, proof.as_deref()).await {
                    Ok(response) => Ok((RefreshOutcome::Issued(Arc::new(response)), Some(REFRESH_SHARE_TTL))),
                    Err(error @ (Error::DpopNonce(_) | Error::Dpop(DpopError::ProviderRejectedProof))) => {
                        Ok((RefreshOutcome::Retry(Arc::new(error)), Some(Duration::ZERO)))
                    },
                    Err(error) => Err(error),
                }
            })
            .await
            .map_err(Error::Shared)?;

        match outcome {
            RefreshOutcome::Issued(response) => Ok(response),
            RefreshOutcome::Retry(error) => Err(Error::Shared(error)),
        }
    }

    async fn validate_refreshed(&self, config: &AuthConfig, client_id: &str, response: &TokenResponse<'_>) -> Result<Claims> {
        let access_token = response.access_token.as_ref();
        if decode_header(access_token).is_ok() {
            return self.validate_token(config, access_token, &config.validator).await;
        }

        let id_token = response.id_token.as_deref().ok_or_else(|| {
            Error::InvalidToken(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::InvalidToken,
            ))
        })?;

        let id_token_validator = config.validator.clone().with_audiences(vec![ImmerStr::from(client_id)]);
        self.validate_token(config, id_token, &id_token_validator).await
    }
}
