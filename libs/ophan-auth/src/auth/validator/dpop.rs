use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use ahash::AHashMap;
use dashmap::{DashMap, mapref::entry::Entry};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, Validation, decode, decode_header, jwk::ThumbprintHash};
use sha2::{Digest, Sha256};

use crate::{
    auth::{CnfClaim, DPoPRequestContext, DpopProofClaims},
    error::{DpopError, Error},
    serialization::{b64_encode, get_current_timestamp},
};

const MAX_PROOF_AGE_SECS: u64 = 300;

/// Default number of proof identifiers remembered for replay detection.
const DEFAULT_REPLAY_CAPACITY: usize = 1 << 20;

/// Interval between sweeps of expired proof identifiers.
const REPLAY_SWEEP_INTERVAL_SECS: u64 = 10;

const PROOF_ALGORITHMS: [Algorithm; 9] = [
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::EdDSA,
];

/// The proof algorithms accepted, as the `algs` parameter of a `DPoP` challenge (RFC 9449 §7.1).
pub const PROOF_ALGORITHM_NAMES: &str = "ES256 ES384 RS256 RS384 RS512 PS256 PS384 PS512 EdDSA";

#[inline]
fn is_fresh(iat: usize, now: u64) -> bool {
    let issued_at = u64::try_from(iat).unwrap_or(u64::MAX);
    issued_at <= now.saturating_add(MAX_PROOF_AGE_SECS) && now.saturating_sub(issued_at) <= MAX_PROOF_AGE_SECS
}

#[inline]
fn constant_time_eq(left: &str, right: &str) -> bool {
    let mut difference = left.len() ^ right.len();
    for (a, b) in left.bytes().zip(right.bytes()) {
        difference |= usize::from(a ^ b);
    }
    difference == 0
}

/// Splits an authority into host and optional port. Userinfo is rejected.
fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        match rest {
            "" => (host, None),
            rest => (host, Some(rest.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };

    let port = match port {
        None | Some("") => None,
        Some(port) => Some(port.parse().ok()?),
    };

    (!host.is_empty()).then_some((host, port))
}

fn effective_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    port.or_else(|| {
        if scheme.eq_ignore_ascii_case("https") {
            Some(443)
        } else if scheme.eq_ignore_ascii_case("http") {
            Some(80)
        } else {
            None
        }
    })
}

#[inline]
fn strip_query_and_fragment(value: &str) -> &str {
    value.find(['?', '#']).map_or(value, |end| &value[..end])
}

#[inline]
fn normalize_path(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

/// RFC 9449 §4.3: compares the proof's `htu` with the request URI, ignoring
/// query and fragment, with the scheme and host compared case-insensitively
/// and default ports elided (RFC 3986 §6.2.2-6.2.3).
fn htu_matches(htu: &str, ctx: &DPoPRequestContext) -> bool {
    let htu = strip_query_and_fragment(htu);
    let Some((scheme, rest)) = htu.split_once("://") else {
        return false;
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |start| rest.split_at(start));

    let (Some((proof_host, proof_port)), Some((request_host, request_port))) =
        (split_authority(authority), split_authority(ctx.authority))
    else {
        return false;
    };

    scheme.eq_ignore_ascii_case(ctx.scheme)
        && proof_host.eq_ignore_ascii_case(request_host)
        && effective_port(scheme, proof_port) == effective_port(ctx.scheme, request_port)
        && normalize_path(path) == normalize_path(strip_query_and_fragment(ctx.path))
}

/// Where accepted proof identifiers are recorded until their proof is too old to pass.
///
/// The key is the first 128 bits of `SHA-256(jkt, 0, jti)` ([`replay_key`]) and times are
/// seconds since the UNIX epoch, so a store shared between replicas sees the same key and
/// times for the same proof. A shared store must record atomically ("set if absent"):
/// an eventually consistent one leaves a window in which a proof replayed against another
/// replica is accepted.
pub trait ReplayStore: Send + Sync {
    /// Records the proof identified by (`jkt`, `jti`) until `expires_at`. Fails with
    /// [`DpopError::Replayed`] when it is already recorded and still live.
    fn insert(&self, jkt: &str, jti: &str, expires_at: u64, now: u64) -> Result<(), DpopError>;
}

/// Key of a proof in a [`ReplayStore`].
pub fn replay_key(jkt: &str, jti: &str) -> u128 {
    let digest = Sha256::new().chain_update(jkt).chain_update([0]).chain_update(jti).finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    u128::from_le_bytes(key)
}

/// Bounded in-memory record of recently accepted proof identifiers, the default
/// [`ReplayStore`] of a single process.
///
/// Entries live until their proof can no longer pass the `iat` freshness
/// check. When the record is full of live entries new proofs are refused
/// rather than risking an undetected replay.
///
/// Admission is per principal: each key thumbprint (`jkt`) may hold at most
/// [`PER_JKT_SHARE`] live records. When the cache is full, a principal that
/// holds recorded proofs evicts its OWN oldest record to make room — a flooding
/// client therefore only weakens replay protection for its own proofs (it
/// already knows them), never for other clients, whose records are never
/// touched. Only genuine cross-principal pressure fails closed with
/// [`DpopError::ReplayCacheFull`].
pub struct ReplayCache {
    seen: DashMap<u128, u64>,
    /// Per-principal ring of that principal's live proof keys, oldest first.
    owners: DashMap<u64, VecDeque<u128>>,
    capacity: usize,
    last_sweep: AtomicU64,
}

/// Live proof records one key thumbprint may hold in a [`ReplayCache`].
const PER_JKT_SHARE: usize = 256;
/// Distinct key thumbprints tracked for own-record eviction. Beyond this, new
/// principals are untracked and hit the fail-closed full-cache path.
const MAX_TRACKED_JKTS: usize = 4096;

/// Stable per-principal tag: the first 64 bits of `SHA-256(jkt)`.
fn jkt_tag(jkt: &str) -> u64 {
    let digest = Sha256::new().chain_update(jkt).finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(tag)
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: DashMap::new(),
            owners: DashMap::new(),
            capacity,
            last_sweep: AtomicU64::new(0),
        }
    }

    fn sweep(&self, now: u64, full: bool) {
        let last = self.last_sweep.load(Ordering::Relaxed);
        let due = now >= last.saturating_add(REPLAY_SWEEP_INTERVAL_SECS) || (full && now > last);
        if due && self.last_sweep.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            self.seen.retain(|_, expires_at| *expires_at > now);
        }
    }

    /// Removes the calling principal's own oldest live record to make room for a
    /// new one. Returns `false` when the principal holds no recorded key.
    fn evict_own_oldest(&self, tag: u64) -> bool {
        let Some(mut deque) = self.owners.get_mut(&tag) else {
            return false;
        };
        // Entries expired by the sweep leave stale keys in the ring; skip them.
        while let Some(key) = deque.pop_front() {
            if self.seen.remove(&key).is_some() {
                return true;
            }
        }
        false
    }
}

impl ReplayStore for ReplayCache {
    fn insert(&self, jkt: &str, jti: &str, expires_at: u64, now: u64) -> Result<(), DpopError> {
        let key = replay_key(jkt, jti);
        let tag = jkt_tag(jkt);
        let full = self.seen.len() >= self.capacity;
        self.sweep(now, full);
        if full && self.seen.len() >= self.capacity {
            // Full of live records: only a principal that holds recorded proofs
            // may proceed, by evicting its own oldest record. Everyone else is
            // refused — genuine cross-principal pressure stays fail-closed.
            if !self.evict_own_oldest(tag) {
                return Err(DpopError::ReplayCacheFull);
            }
        }

        let mut fresh_key = false;
        let result = match self.seen.entry(key) {
            Entry::Occupied(entry) if *entry.get() > now => Err(DpopError::Replayed),
            Entry::Occupied(mut entry) => {
                // Expired record being refreshed: it stays in the ring already.
                entry.insert(expires_at);
                Ok(())
            },
            Entry::Vacant(entry) => {
                entry.insert(expires_at);
                fresh_key = true;
                Ok(())
            },
        };
        if fresh_key && result.is_ok() {
            // Track the record under its principal's ring and keep that ring
            // within the per-principal share by evicting the principal's own
            // oldest records. Other principals' records are never touched. The
            // share always leaves headroom below the total capacity so a single
            // principal can never occupy every slot.
            // NOTE: the tracking-table length must be read BEFORE taking the
            // entry guard — DashMap::len() shared-locks every shard, including
            // the one the entry guard holds exclusively (self-deadlock).
            let share = PER_JKT_SHARE.min(self.capacity.saturating_sub(1)).max(1);
            let can_track = self.owners.contains_key(&tag) || self.owners.len() < MAX_TRACKED_JKTS;
            if can_track {
                match self.owners.entry(tag) {
                    Entry::Occupied(mut entry) => {
                        let ring = entry.get_mut();
                        ring.push_back(key);
                        while ring.len() > share {
                            if let Some(oldest) = ring.pop_front() {
                                self.seen.remove(&oldest);
                            } else {
                                break;
                            }
                        }
                    },
                    Entry::Vacant(slot) => {
                        slot.insert(VecDeque::from([key]));
                        // Untracked principals rely on the fail-closed full path.
                    },
                }
            }
        }
        result
    }
}

/// The DPoP Validator
/// RFC 9449
pub struct DpopValidator {
    validations: AHashMap<Algorithm, Validation>,
    replay: Box<dyn ReplayStore>,
}

impl Default for DpopValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl DpopValidator {
    pub fn new() -> Self {
        Self::with_replay_capacity(DEFAULT_REPLAY_CAPACITY)
    }

    /// Creates a validator remembering at most `capacity` live proof
    /// identifiers for replay detection.
    pub fn with_replay_capacity(capacity: usize) -> Self {
        Self::with_replay_store(Box::new(ReplayCache::new(capacity.max(1))))
    }

    /// Creates a validator that records proofs in `replay`, such as a store shared between
    /// replicas.
    pub fn with_replay_store(replay: Box<dyn ReplayStore>) -> Self {
        let validations = PROOF_ALGORITHMS
            .into_iter()
            .map(|algorithm| {
                let mut validation = Validation::new(algorithm);
                validation.validate_exp = false;
                validation.validate_aud = false;

                // These claims are required by the DPoP proof format and are
                // validated against the current HTTP request below.
                validation.required_spec_claims = ["jti", "htm", "htu", "iat"].into_iter().map(String::from).collect();
                (algorithm, validation)
            })
            .collect();

        Self { validations, replay }
    }

    pub fn validate(&self, dpop_proof: &str, access_token: &str, cnf: &CnfClaim, ctx: DPoPRequestContext) -> Result<(), Error> {
        let proof = self.verify(dpop_proof, &cnf.jkt)?;

        // htm (HTTP Method) comparison must be case-sensitive.
        if proof.claims.htm != ctx.method {
            return Err(Error::Dpop(DpopError::HtmMismatch));
        }

        if !htu_matches(&proof.claims.htu, &ctx) {
            return Err(Error::Dpop(DpopError::HtuMismatch));
        }

        // If the server provided a DPoP-Nonce, the proof must include it.
        if let Some(expected_nonce) = ctx.nonce {
            match &proof.claims.nonce {
                Some(proof_nonce) if proof_nonce == expected_nonce => {},
                _ => return Err(Error::Dpop(DpopError::NonceMismatch)),
            }
        }

        // ath must be present and match the SHA-256 hash of the access token.
        let actual_ath = b64_encode(Sha256::digest(access_token.as_bytes()));
        match proof.claims.ath.as_deref() {
            Some(ath) if constant_time_eq(ath, &actual_ath) => {},
            _ => return Err(Error::Dpop(DpopError::AthMismatch)),
        }

        self.record(&proof)
    }

    /// Checks a proof the client signed for `POST token_endpoint` with the key of thumbprint
    /// `jkt`, before it is passed on to the authorization server (RFC 9449 §5). The proof
    /// carries no `ath`, since no access token is presented to the token endpoint. Its
    /// `jti` is recorded, so the gateway never passes the same proof on twice.
    pub fn validate_token_request(&self, dpop_proof: &str, jkt: &str, token_endpoint: &str) -> Result<(), Error> {
        let proof = self.verify(dpop_proof, jkt)?;

        if proof.claims.htm != "POST" {
            return Err(Error::Dpop(DpopError::HtmMismatch));
        }

        let endpoint = split_url(token_endpoint).ok_or(Error::Dpop(DpopError::HtuMismatch))?;
        if !htu_matches(&proof.claims.htu, &endpoint) {
            return Err(Error::Dpop(DpopError::HtuMismatch));
        }

        if proof.claims.ath.is_some() {
            return Err(Error::Dpop(DpopError::InvalidFormat));
        }

        self.record(&proof)
    }

    /// Verifies the type, algorithm, signature and freshness of a proof, and that it is signed
    /// with the key of thumbprint `jkt`.
    fn verify(&self, dpop_proof: &str, jkt: &str) -> Result<VerifiedProof, Error> {
        let header = decode_header(dpop_proof)?;

        // DPoP proof typ must be "dpop+jwt".
        if header.typ.as_deref() != Some("dpop+jwt") {
            return Err(Error::Dpop(DpopError::InvalidType));
        }

        // DPoP requires an asymmetric signature verified against the public JWK
        match header.alg.family() {
            AlgorithmFamily::Ec | AlgorithmFamily::Rsa | AlgorithmFamily::Ed => {},
            _ => return Err(Error::Dpop(DpopError::InvalidFormat)),
        }

        let validation = self.validations.get(&header.alg).ok_or(Error::Dpop(DpopError::InvalidFormat))?;
        let jwk = header.jwk.as_ref().ok_or(Error::Dpop(DpopError::InvalidFormat))?;

        let client_public_key = DecodingKey::from_jwk(jwk)?;

        let claims = decode::<DpopProofClaims>(dpop_proof, &client_public_key, validation)?.claims;

        let now = get_current_timestamp().as_secs();

        // DPoP proofs are short-lived to limit the window in which a stolen proof
        // can be replayed. Clock skew is tolerated within the same window.
        if !is_fresh(claims.iat, now) {
            return Err(Error::Dpop(DpopError::InvalidFormat));
        }

        let jkt_of_proof = jwk.thumbprint(ThumbprintHash::SHA256)?;
        if !constant_time_eq(jkt, &jkt_of_proof) {
            return Err(Error::Dpop(DpopError::ThumbprintMismatch));
        }

        Ok(VerifiedProof { claims, jkt: jkt_of_proof, now })
    }

    /// Records the `jti` of a fully verified proof, so unsigned or mismatching proofs cannot
    /// fill the replay record.
    fn record(&self, proof: &VerifiedProof) -> Result<(), Error> {
        let issued_at = u64::try_from(proof.claims.iat).unwrap_or(u64::MAX);
        let expires_at = issued_at.saturating_add(MAX_PROOF_AGE_SECS).saturating_add(1);
        self.replay
            .insert(&proof.jkt, &proof.claims.jti, expires_at, proof.now)
            .map_err(Error::Dpop)
    }
}

struct VerifiedProof {
    claims: DpopProofClaims,
    jkt: String,
    now: u64,
}

/// The parts of an absolute `http(s)` URL a proof's `htu` is compared with.
fn split_url(url: &str) -> Option<DPoPRequestContext<'_>> {
    let (scheme, rest) = url.split_once("://")?;
    let rest = strip_query_and_fragment(rest);
    let (authority, path) = rest.find('/').map_or((rest, ""), |start| rest.split_at(start));

    Some(DPoPRequestContext {
        method: "POST",
        scheme,
        authority,
        path,
        nonce: None,
        dpop_proof: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, jwk::Jwk};
    use p256::{ecdsa::SigningKey, pkcs8::EncodePrivateKey};
    use rand::thread_rng;
    use serde_json::json;

    const ACCESS_TOKEN: &str = "access-token";

    fn ctx<'a>(scheme: &'a str, authority: &'a str, path: &'a str) -> DPoPRequestContext<'a> {
        DPoPRequestContext {
            method: "GET",
            scheme,
            authority,
            path,
            nonce: None,
            dpop_proof: None,
        }
    }

    struct ProofKey {
        encoding: EncodingKey,
        jwk: Jwk,
        jkt: String,
    }

    fn proof_key() -> ProofKey {
        let signing_key = SigningKey::random(&mut thread_rng());
        let point = signing_key.verifying_key().to_encoded_point(false);
        let jwk: Jwk = serde_json::from_value(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64_encode(point.x().unwrap()),
            "y": b64_encode(point.y().unwrap()),
        }))
        .unwrap();
        let jkt = jwk.thumbprint(ThumbprintHash::SHA256).unwrap();
        let encoding = EncodingKey::from_ec_der(signing_key.to_pkcs8_der().unwrap().as_bytes());
        ProofKey { encoding, jwk, jkt }
    }

    fn proof(key: &ProofKey, jti: &str, htu: &str) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("dpop+jwt".into());
        header.jwk = Some(key.jwk.clone());
        let claims = DpopProofClaims {
            jti: jti.into(),
            htm: "GET".into(),
            htu: htu.into(),
            iat: get_current_timestamp().as_secs() as usize,
            ath: Some(b64_encode(Sha256::digest(ACCESS_TOKEN.as_bytes()))),
            nonce: None,
        };
        jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap()
    }

    #[test]
    fn advertised_algorithms_are_the_accepted_ones() {
        let names: Vec<String> = PROOF_ALGORITHMS.iter().map(|alg| format!("{alg:?}")).collect();
        assert_eq!(names.join(" "), PROOF_ALGORITHM_NAMES);
    }

    #[test]
    fn a_token_request_proof_is_checked_against_the_token_endpoint() {
        let validator = DpopValidator::new();
        let key = proof_key();
        let endpoint = "https://idp.example.com/oauth/token";

        let token_proof = |jti: &str, htm: &str, htu: &str, ath: Option<String>| {
            let mut header = Header::new(Algorithm::ES256);
            header.typ = Some("dpop+jwt".into());
            header.jwk = Some(key.jwk.clone());
            let claims = DpopProofClaims {
                jti: jti.into(),
                htm: htm.into(),
                htu: htu.into(),
                iat: get_current_timestamp().as_secs() as usize,
                ath,
                nonce: None,
            };
            jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap()
        };

        let good = token_proof("t-1", "POST", endpoint, None);
        assert!(validator.validate_token_request(&good, &key.jkt, endpoint).is_ok());
        assert!(matches!(
            validator.validate_token_request(&good, &key.jkt, endpoint),
            Err(Error::Dpop(DpopError::Replayed))
        ));

        let get = token_proof("t-2", "GET", endpoint, None);
        assert!(matches!(
            validator.validate_token_request(&get, &key.jkt, endpoint),
            Err(Error::Dpop(DpopError::HtmMismatch))
        ));

        let api = token_proof("t-3", "POST", "https://api.example.com/orders", None);
        assert!(matches!(
            validator.validate_token_request(&api, &key.jkt, endpoint),
            Err(Error::Dpop(DpopError::HtuMismatch))
        ));

        let with_ath = token_proof("t-4", "POST", endpoint, Some("hash".into()));
        assert!(matches!(
            validator.validate_token_request(&with_ath, &key.jkt, endpoint),
            Err(Error::Dpop(DpopError::InvalidFormat))
        ));

        let other_key = proof_key();
        let good = token_proof("t-5", "POST", endpoint, None);
        assert!(matches!(
            validator.validate_token_request(&good, &other_key.jkt, endpoint),
            Err(Error::Dpop(DpopError::ThumbprintMismatch))
        ));
    }

    #[test]
    fn a_proof_without_ath_does_not_pass_for_a_resource() {
        let validator = DpopValidator::new();
        let key = proof_key();
        let cnf = CnfClaim { jkt: key.jkt.clone() };

        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("dpop+jwt".into());
        header.jwk = Some(key.jwk.clone());
        let claims = DpopProofClaims {
            jti: "no-ath".into(),
            htm: "GET".into(),
            htu: "https://api.example.com/resource".into(),
            iat: get_current_timestamp().as_secs() as usize,
            ath: None,
            nonce: None,
        };
        let proof = jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap();

        let result = validator.validate(&proof, ACCESS_TOKEN, &cnf, ctx("https", "api.example.com", "/resource"));
        assert!(matches!(result, Err(Error::Dpop(DpopError::AthMismatch))));
    }

    #[test]
    fn proof_iat_accepts_clock_skew_window() {
        assert!(is_fresh(1_000, 1_000));
        assert!(is_fresh(700, 1_000));
        assert!(is_fresh(1_300, 1_000));
    }

    #[test]
    fn proof_iat_rejects_stale_and_future_proofs() {
        assert!(!is_fresh(699, 1_000));
        assert!(!is_fresh(1_301, 1_000));
    }

    #[test]
    fn htu_is_compared_as_absolute_uri() {
        let request = ctx("https", "api.example.com", "/resource");
        assert!(htu_matches("https://api.example.com/resource", &request));
        assert!(htu_matches("HTTPS://API.Example.COM/resource", &request));
        assert!(htu_matches("https://api.example.com:443/resource", &request));
        assert!(htu_matches("https://api.example.com/resource?x=1#frag", &request));

        assert!(!htu_matches("/resource", &request));
        assert!(!htu_matches("http://api.example.com/resource", &request));
        assert!(!htu_matches("https://evil.example.com/resource", &request));
        assert!(!htu_matches("https://api.example.com:8443/resource", &request));
        assert!(!htu_matches("https://api.example.com/Resource", &request));
        assert!(!htu_matches("https://user@api.example.com/resource", &request));
    }

    #[test]
    fn htu_normalizes_request_authority_and_path() {
        assert!(htu_matches("http://localhost/", &ctx("http", "LOCALHOST:80", "")));
        assert!(htu_matches(
            "https://api.example.com:8443/a",
            &ctx("https", "api.example.com:8443", "/a?q=1")
        ));
        assert!(htu_matches("https://[::1]/a", &ctx("https", "[::1]:443", "/a")));
        assert!(!htu_matches("https://[::1]/a", &ctx("https", "[::2]", "/a")));
    }

    #[test]
    fn a_shared_replay_store_detects_replays_across_validators() {
        struct Shared(std::sync::Arc<ReplayCache>);
        impl ReplayStore for Shared {
            fn insert(&self, jkt: &str, jti: &str, expires_at: u64, now: u64) -> Result<(), DpopError> {
                self.0.insert(jkt, jti, expires_at, now)
            }
        }

        let store = std::sync::Arc::new(ReplayCache::new(16));
        let replica_a = DpopValidator::with_replay_store(Box::new(Shared(store.clone())));
        let replica_b = DpopValidator::with_replay_store(Box::new(Shared(store)));
        let key = proof_key();
        let cnf = CnfClaim { jkt: key.jkt.clone() };
        let request = || ctx("https", "api.example.com", "/resource");

        let proof = proof(&key, "jti-shared", "https://api.example.com/resource");
        replica_a.validate(&proof, ACCESS_TOKEN, &cnf, request()).expect("fresh proof must be accepted");
        let replay = replica_b.validate(&proof, ACCESS_TOKEN, &cnf, request());
        assert!(matches!(replay, Err(Error::Dpop(DpopError::Replayed))));
    }

    #[test]
    fn validates_proof_and_rejects_replayed_jti() {
        let validator = DpopValidator::new();
        let key = proof_key();
        let cnf = CnfClaim { jkt: key.jkt.clone() };
        let request = || ctx("https", "api.example.com", "/resource");

        let first = proof(&key, "jti-1", "https://api.example.com/resource");
        validator.validate(&first, ACCESS_TOKEN, &cnf, request()).expect("fresh proof must be accepted");

        let replay = validator.validate(&first, ACCESS_TOKEN, &cnf, request());
        assert!(matches!(replay, Err(Error::Dpop(DpopError::Replayed))));

        let second = proof(&key, "jti-2", "https://api.example.com/resource");
        assert!(validator.validate(&second, ACCESS_TOKEN, &cnf, request()).is_ok());
    }

    #[test]
    fn rejected_proofs_are_not_recorded() {
        let validator = DpopValidator::new();
        let key = proof_key();
        let cnf = CnfClaim { jkt: key.jkt.clone() };

        let proof = proof(&key, "jti-1", "https://api.example.com/resource");
        let mismatch = validator.validate(&proof, ACCESS_TOKEN, &cnf, ctx("https", "api.example.com", "/other"));
        assert!(matches!(mismatch, Err(Error::Dpop(DpopError::HtuMismatch))));

        assert!(validator.validate(&proof, ACCESS_TOKEN, &cnf, ctx("https", "api.example.com", "/resource")).is_ok());
    }

    #[test]
    fn replay_cache_refuses_new_proofs_when_full_of_live_entries() {
        let cache = ReplayCache::new(2);
        assert!(cache.insert("a", "1", 100, 10).is_ok());
        assert!(cache.insert("b", "2", 100, 10).is_ok());
        // A principal with no recorded proofs cannot make room: fail closed.
        assert!(matches!(cache.insert("c", "3", 100, 10), Err(DpopError::ReplayCacheFull)));

        // Expired entries are swept to make room for a different principal.
        assert!(cache.insert("c", "3", 200, 150).is_ok());
        assert!(matches!(cache.insert("c", "3", 200, 151), Err(DpopError::Replayed)));
    }

    #[test]
    fn replay_cache_full_of_own_entries_evicts_own_oldest_record() {
        // A single flooding principal must never lock other principals out: the
        // cache evicts only the flooding principal's own oldest record.
        let cache = ReplayCache::new(4);
        for i in 0..4 {
            assert!(cache.insert("flood", &format!("jti-{i}"), 300, 10).is_ok());
        }
        // Cache is full of the flooding principal's records: its next proof evicts
        // its own oldest entry instead of being refused...
        assert!(cache.insert("flood", "jti-4", 300, 10).is_ok());
        // ...so a different principal's fresh proof is still admitted.
        assert!(cache.insert("victim", "jti-v", 300, 10).is_ok());
        // The flooding principal's oldest jti is no longer protected (self-harm only).
        let replayed_own = replay_key("flood", "jti-0");
        assert!(!cache.seen.contains_key(&replayed_own));
    }
}
