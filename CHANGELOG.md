# Changelog

All notable changes to Ophan are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.3.1] - 2026-12-20

### Added

- `refresh { inject { … cookie { domain = "…" } } }`: shares the cookie with the subdomains of
  that domain. Without it the cookie stays on the host that answered.
- `refresh { inject { … } }`: `prefix` on `header` (an authentication scheme) and `cookie`
  destinations. Without it, a destination takes the prefix of the source with the same name, so
  a cookie read with `prefix = "tk_"` is written back as `tk_<token>`.
- A request that carries an auth cookie name twice (two cookies that differ in `Domain` or
  `Path`) logs a warning, at most once a minute.

### Changed

- `policy auth`, `refresh`: without `sources`, the refresh token is read from the cookie
  `refresh_token`, instead of never being read.
- After a refresh, the upstream receives the new access token where the request carried the
  expired one. After a DPoP refresh, the access token and the `DPoP` proof are removed instead.
- Inject cookies named `__Host-` or `__Secure-` are checked against the attributes the browser
  requires.

### Fixed

- `policy auth`, `refresh`: without `inject`, refreshed tokens were dropped, so the client kept
  presenting the old refresh token, which a provider that rotates refresh tokens takes as a
  reuse. They now go back the way they came: the same cookie, the same header, or
  `X-Access-Token` / `X-Refresh-Token` for `Authorization`. A source without a response
  counterpart (a query parameter) needs `inject`, or the configuration is rejected.
- A header `prefix` is written as a scheme with one space before the token, so `"Token"` and
  `"Token "` give the same `Token <token>`.

## [0.3.0] - 2026-12-19

### Added

- `policy auth`: `audiences = ["…", "…"]` accepts tokens whose `aud` contains any of the
  listed audiences.
- Route `timeouts { tunnel = "…" }`: read and write timeout of an upgraded WebSocket tunnel,
  on both sides (default `24h`).
- `ophan --update`: installs the newest release without breaking changes (the same minor
  while ophan is 0.x, the same major from 1.0) and tells when a newer one with breaking
  changes is available.
- `ophan --rollback`: puts back the binary the last update replaced (`ophan.old`), once it
  accepts the current configuration, and reloads the running instance. A second rollback
  undoes the first.
- `--check` with `--update` or `--upgrade`: reports the release it would install without
  installing it, and exits `1` when there is one.

### Changed

- `ophan --upgrade` asks before installing a release with breaking changes, with a link to
  its notes; without a terminal it refuses unless `--yes` is passed. Drafts and pre-releases
  are never picked by `--update` or `--upgrade latest`.
- **Breaking**: a route without `protocols` no longer accepts WebSocket. A handshake on it gets
  `426`; list it with `protocols = ["http1", "websocket"]`.
- A WebSocket handshake whose `Origin` is not the host and port of the request gets `403`
  (Cross-Site WebSocket Hijacking), unless the route's CORS `allow_origins` lists it.
  Handshakes without `Origin`, from clients that are not browsers, are not checked.
- WebSocket handling is chosen per request instead of per server. A route that accepts
  `websocket` forwards the upgrade to any server, always over HTTP/1.1 and with the tunnel
  timeout; plain requests to a `websocket` server now keep the route's `read`/`send` timeouts
  instead of 24 hours.
- Once an upgrade is accepted, the listener's `timeouts.idle` no longer cuts the tunnel.
- The route warning for `websocket` now fires only when every server of the upstream uses
  `grpc`, since gRPC servers do not accept the HTTP/1.1 connection the upgrade needs.
- Unix listeners: `permissions` is optional again. Without it the socket is `0600` (only the
  user ophan runs as), set by ophan rather than left to the umask.
- `mode "oidc"`: a token's algorithm must be one of the asymmetric algorithms the discovery
  document lists in `id_token_signing_alg_values_supported` (`RS256` when it lists none),
  besides one its key allows.

### Deprecated

- `policy auth`: `audience = "…"`. It is still read, as a one-element `audiences`, with a
  configuration warning.

### Fixed

- `dpop_proof` with an unknown value (for example `"requierd"`) was ignored and fell back to
  `auto`, accepting Bearer tokens; it is now a configuration error.
- `dpop_proof` in a route's `auth extends "…" { }` was ignored; it now overrides the policy.
- OIDC discovery failed as a whole when `id_token_signing_alg_values_supported` or
  `dpop_signing_alg_values_supported` listed an algorithm ophan does not verify: HMAC
  (`HS256`, …) and `ES512`, which Keycloak lists, or `none`, which the specification allows
  for ID tokens sent straight from the token endpoint. Those values are now skipped.
- An idle WebSocket to an `http1` server was cut after the 30s upstream read timeout without a
  close frame, which made the Vite HMR client reload the page and lose its state.

## [0.2.2] - 2026-12-06

Security release from the full security audit of the 0.2.1 source tree
(`run-1`, source-first review with sandboxed local validation of every
confirmed finding). 11 vulnerabilities confirmed and fixed.

### Fixed

- **HIGH** — Static file service: a docroot-writable principal could win a
  symlink-swap race between the two `open()` calls of `open_current` and have
  the gateway serve an out-of-root regular file (arbitrary read with the
  server's permissions; `HEAD` leaked its metadata). The reloaded branch now
  requires the re-opened handle to be the exact file the confinement check
  just validated (`dev`/`ino`) and fails closed otherwise. Defense in depth
  available via `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)`.
  (`libs/ophan-static/src/service.rs`)
- **MEDIUM** — Outbound HTTP decoder: a peer-supplied chunk-size line of
  `FFFFFFFFFFFFFFFE` wrapped the `usize` arithmetic and panicked the process
  (`panic = "abort"` in release → SIGABRT of the whole gateway; reproduced
  exit 134); the same unbounded chunk accumulation bypassed the 10 MiB body
  cap. `read_chunked` now bounds the chunk by the remaining body budget
  before use, uses `checked_add`, and bounds buffer growth per read.
  (`libs/ophan-net/src/http/protocol/decoder.rs`)
- **MEDIUM** — Zero-downtime upgrade handover: the child bound
  `ophan_upgrade.sock` world-writable (0666) with no peer authentication, so
  any local user could win the accept race and stall/abort the handover
  (reproduced end to end: the gateway was left down until restart) or, on the
  temp-dir fallback path, receive the gateway's listening fds. The receiver
  now verifies `SO_PEERCRED` (same service identity only), the socket is
  chmod 0660, the payload assertion became a graceful error, and the
  temp-dir fallback is refused (`upgrade_setup` fails with a clear error
  instead). (`vendor/pingora-core/src/server/transfer_fd/mod.rs`,
  `ophan/src/sys/upgrade.rs`)
- **MEDIUM** — Unix listeners: the compiler directs operators to
  `permissions` as the only access control for unix sockets (it rejects
  `firewall` there) but accepted a missing `permissions` silently, and the
  listener then bound the socket world-read/write (`0o666`, overriding the
  umask) — every local user connected as an implicitly trusted peer. A unix
  listener without `permissions` is now a compile error, and the listener
  default mode is restrictive (`0o660`; the wide mode is an explicit
  operator choice). Shipped configs are unaffected (they set
  `permissions` explicitly). (`ophan/src/config/dsl/compile.rs`,
  `vendor/pingora-core/src/listeners/l4.rs`)
- **MEDIUM** — Hot reload reported success (`Swapped`, "config files
  changed, reloaded") for a `permissions`-only change on a unix listener
  while the socket kept its old, wider mode until restart. `listeners_changed`
  now includes `permissions`, so the change takes the restart-required path.
  (`ophan/src/state.rs`)
- **MEDIUM** — DPoP: one authenticated client could keep the shared
  proof-replay cache full (1 Mi records, ~301–591 s retention with a
  future-dated `iat`), making every fresh DPoP proof process-wide fail with
  503. Admission is now per principal: each key thumbprint may hold at most
  256 live records, and a principal that holds records evicts its OWN oldest
  record when the cache is full — a flood can only weaken replay protection
  for the flooding principal's own proofs; genuine cross-principal pressure
  still fails closed. (`libs/ophan-auth/src/auth/validator/dpop.rs`)
- **MEDIUM** — Auth refresh: requests with no access token and any junk
  refresh-cookie value entered the refresh flow unauthenticated, and 32
  concurrent distinct cookies drained the process-wide 32-permit pool (503
  for every other client's refresh; reproduced against a mock IdP). Refresh
  admission is now per client address: one address holds at most 2 of the
  32 process-wide permits (new `refresh_session_for` /
  `refresh_dpop_session_for`; the middleware passes the resolved client
  address). (`libs/ophan-auth/src/lib.rs`,
  `ophan/src/middlewares/auth/mod.rs`)
- **MEDIUM** — Installers: when the release checksum could not be fetched
  (partial upload — `release.yml` sets `fail_on_unmatched_files: false` —
  or an asset writer omitting it), `install.sh` printed a warning and
  installed the unverified binary as root and started the service with it
  (reproduced with a byte-identical copy); `install.ps1` did the same in its
  catch block. An unfetchable checksum now aborts the install (fail closed);
  a checksum content mismatch already aborted.
  (`scripts/install.sh`, `scripts/install.ps1`)
- **LOW** — TLS: `ssl client_auth = "optional"` was accepted with a warning
  and silently degraded to no client authentication at all (the docs
  presented it as supported; s2n-tls 0.3.42 does implement
  `ClientAuthType::Optional`): presented foreign-CA certificates were served
  like anonymous clients. The value is now rejected as a compile error until
  optional client auth is wired end to end; the listener documentation
  states the accepted values. (`ophan/src/config/dsl/compile.rs`,
  `docs/config_blocks/listener.md`)
- **LOW** — Firewall/`trusted_proxies`: CIDRs written in IPv4-mapped IPv6
  form (`::ffff:203.0.113.0/120`) parsed into the IPv6 range table while
  every runtime peer is canonicalized to plain IPv4 before the lookup, so a
  mapped-form deny never denied anyone and a mapped-form allow locked out
  every IPv4 client (the XDP plan blackholed IPv4 in-kernel). `IpNet` now
  canonicalizes mapped networks to their IPv4 equivalent (prefix ≥ 96) and
  rejects mapped spellings with a prefix below 96.
  (`shared/flatkit/src/net/ipnet.rs`)
- **LOW** — Glob matcher: the backtracking matcher treated exhaustion of its
  fixed 64-frame frontier as a definitive non-match, and the static file
  service consumed that boolean as an authorization decision — a degenerate
  operator exclude pattern (≥ 65-token chain or a 16-overlapping-option
  group cascade) made `is_blacklisted` return false for a matching path and
  the excluded file was served or listed. The matcher now returns a
  tri-state outcome (`Match`/`NoMatch`/`Aborted` via
  `PathMatcherSet::check`), the static exclusion fails closed on `Aborted`,
  and the boolean `matches`/`is_match` semantics are unchanged for the
  fail-safe consumers (auth/limiter skip patterns).
  (`shared/flatkit/src/matchers/path.rs`,
  `libs/ophan-static/src/conf.rs`)

### Changed

- Unix listeners must now set `permissions` explicitly (compile error
  otherwise), so the listener never falls back to the vendored wide default;
  a `permissions` change on a running listener now requires an upgrade
  (restart) instead of being reported as a successful hot swap.
- The upgrade handover socket is `0660` (same-service-identity peers only)
  and the temp-dir fallback for a too-long PID path is refused.
- The release installers refuse to install when the checksum cannot be
  fetched (previously warn-and-continue).
- `AuthService::refresh_session` is unchanged; new
  `refresh_session_for`/`refresh_dpop_session_for` take the client address
  for per-client refresh admission. The DPoP replay store trait
  `ReplayStore::insert` now takes `(jkt, jti)` instead of the derived key.

## [0.2.1] - 2026-12-05

### Added

- `ophan --probe [ready|live|startup]` asks the admin listener of the running instance for a
  health probe and exits `0` when it answers `2xx`, `1` otherwise. It reads only the `admin`
  block of the master file, follows the `health` prefix, reaches an unspecified bind address
  on the loopback, works over a Unix socket and gives up after 2 seconds. The reason of a
  failure is printed on stderr.
- An expired DPoP session is refreshed through the gateway. The `401` names the token
  endpoint in `WWW-Authenticate` (`refresh_htu`); the client repeats the request with a proof
  for it in `DPoP-Refresh` (`refresh { dpop_header }`). The gateway checks that both proofs
  are signed with the key the expired token is bound to, passes the proof on unchanged, and
  requires the new token to be bound to the same key. A nonce the authorization server asks
  for reaches the client as a `401` with `DPoP-Nonce`.
- Every `401` of an auth policy carries a `WWW-Authenticate` challenge (`Bearer` or `DPoP`,
  with `error` and, for DPoP, `algs`), as RFC 6750 and RFC 9449 require.
- A token read from a cookie, a query parameter or a header without the `Bearer` or `DPoP`
  scheme is a DPoP token when the request carries a `DPoP` proof.

### Changed

- The container image runs its `HEALTHCHECK` with `ophan --probe` and no longer ships the
  `httpcheck` binary of microcheck.
- The binary in the container image moved from `/usr/local/bin/ophan` to `/bin/ophan`.
  Commands that call it by its full path must be updated; `ophan` is still on the `PATH`.
- The Docker Swarm example uses `ophan --probe` as its health check.

### Fixed

- An auth policy without a `sources` block read only `Authorization: Bearer`, so a DPoP
  client (`Authorization: DPoP …`) was answered `401` even with `dpop_proof = "auto"` or
  `"required"`. The default now reads the `Bearer` and the `DPoP` schemes and `dpop_proof`
  decides which is accepted.
- The refresh of an expired DPoP token sent the `DPoP` proof of the API request to the token
  endpoint, where an authorization server that follows RFC 9449 rejects it. That proof is no
  longer passed on: a DPoP session refreshes with the client's `DPoP-Refresh` proof, and a
  Bearer session without any proof.

## [0.2.0] - 2026-12-02

See [Migrating to 0.2](docs/public/src/content/docs/migration-0.2.md).

[0.3.1]: https://github.com/zsweiter/ophan/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/zsweiter/ophan/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/zsweiter/ophan/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/zsweiter/ophan/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/zsweiter/ophan/releases/tag/v0.2.0
