# Authentication

Ophan authentication policies validate incoming access tokens and can optionally handle token refresh and DPoP sender-constrained authentication.

## Minimal

```hcl
policy auth "default" {
    issuer = "https://auth.example.com"
    audiences = ["api"]
}
```

With this minimal configuration, the gateway assumes:

- **OIDC Discovery** is available at the issuer's discovery endpoint.
- **JWT Bearer tokens** are used for authentication.
- The `Authorization` header accepts the `Bearer` authentication scheme.
- **JWKS caching** is enabled by default.
- The issuer is used as the base URL for discovering the OpenID configuration and JWKS endpoint.

The minimal configuration is intended for standard OIDC deployments where the identity provider exposes its discovery and JWKS endpoints according to the OIDC specification.

---

## Full

```hcl
policy auth "default" {
    issuer = "https://auth.example.com"
    audiences = ["api"]

    # Only for the refresh flow; validating tokens needs neither.
    # Omit client_secret for a public client.
    client_id = "edge"
    client_secret = env("OPHAN_CLIENT_SECRET")

    # mode is a block. Without one, the policy uses OIDC discovery.
    mode "jwks" {
        # Required.
        algorithms = ["RS256", "ES256"]

        # Optional. If omitted, <issuer>/.well-known/jwks.json.
        uri = "http://localhost:4040/v1/oauth/.well-known/jwks.json"
        ttl = "1h"
    }

    # Alternative: OIDC Discovery, the default. Both fields are optional;
    # discovery_url defaults to <issuer>/.well-known/openid-configuration.
    #
    # mode "oidc" {
    #     discovery_url = "unix:///var/run/auth.sock/.well-known/openid-configuration"
    #     ttl = "1h"
    # }

    # Alternative: a shared HMAC key. Both fields are required.
    #
    # mode "static" {
    #     key = env("JWT_SECRET_KEY")   # base64 by default, standard or URL-safe
    #     alg = "HS256"                 # HS256 | HS384 | HS512
    # }

    # DPoP enforcement:
    #   auto     - accept Bearer or DPoP according to the token/request
    #   required - require a valid DPoP proof
    #   disabled - do not perform DPoP validation
    dpop_proof = "required"

    sources {
        header {
            name = "Authorization"
            prefix = "Bearer "
        }

        cookie {
            name = "access_token"
        }

        query {
            name = "access_token"
        }
    }

    # The block turns the refresh flow on; it needs client_id.
    refresh {
        # Optional. Defaults to true.
        # enabled = false

        # Optional. Defaults to the token_endpoint of the discovery document:
        # the oidc discovery_url, or <issuer>/.well-known/openid-configuration.
        # endpoint = "http://localhost:4040/v1/oauth/token"

        sources {
            cookie {
                name = "refresh_token"
            }
        }

        # Refreshed tokens can be delivered through different channels.
        # This is useful when the same gateway serves browser and mobile
        # clients, which may have different token transport requirements.
        inject {
            access_token {
                header {
                    name = "X-Access-Token"
                }

                cookie {
                    name = "op_token"
                    path = "/"
                    http_only = true
                    secure = true
                    same_site = "Lax"
                }
            }

            refresh_token {
                cookie {
                    name = "op_refresh"
                    path = "/"
                    http_only = true
                    secure = true
                }
            }
        }
    }

    # Paths matching these glob patterns bypass this authentication policy.
    exclude_paths = [
        "src/*"
    ]
}
```

### Authentication sources

The `sources` block defines where the gateway looks for access tokens.

Supported sources include:

- **Header** — extracts the token from an HTTP header, optionally requiring a specific prefix.
- **Cookie** — extracts the token from a cookie.
- **Query parameter** — extracts the token from a URL query parameter.

For example:

```hcl
header {
    name = "Authorization"
    prefix = "Bearer "
}
```

requires an `Authorization` header using the `Bearer` scheme.

### Token verification modes

The authentication policy can obtain signing keys in different ways:

- **JWKS** — retrieve signing keys from a configured JWKS endpoint.
- **OIDC** — use OIDC Discovery to locate the provider's JWKS endpoint. The discovery document only needs `issuer` and `jwks_uri`.
- **Static** — use a statically configured signing key.

JWKS and OIDC modes support key caching to avoid fetching signing keys on every request.

### DPoP

DPoP can be used to bind an access token to a client's public key.

```hcl
dpop_proof = "required"
```

When DPoP is required, requests must provide a valid DPoP proof and the proof must be consistent with the key binding in the access token.

### Client credentials

`client_id` and `client_secret` are only used by the refresh flow: the gateway presents them to the token endpoint, and the refreshed `id_token` must have `client_id` as its audience. A policy that only validates access tokens needs neither. A `refresh` block without `client_id` is rejected; without `client_secret` the gateway acts as a public client.

### Secrets

`client_secret` (in the policy, in `auth extends` and in a route's inline `auth { }`) and the `static` key accept `env("NAME")` and `file("path")`. If `NAME` is not set, the value is read from the file whose path is in `NAME_FILE`, as Docker and Kubernetes mount secrets; `env("NAME_FILE")` reads that file directly, and `file()` reads the path as written. Both take an optional format: `utf8` (the default; a trailing newline is removed), `base64` (standard or URL-safe, padding optional, whitespace ignored) or `base64url`. The `static` key is read as base64 unless it names another format. Setting both `NAME` and `NAME_FILE`, a missing variable or file, an empty secret, an unknown format, or a `client_secret` that does not decode to UTF-8 fail when the configuration loads.

### Token refresh

The `refresh` block configures automatic access-token refresh using a refresh token. The token endpoint is `refresh.endpoint`, or the `token_endpoint` of the discovery document.

The refreshed tokens are injected into the response, as headers or cookies, so the client carries them on the next request: browser applications keep both tokens in `HttpOnly` cookies, and mobile apps read them from response headers and store them securely. Without `inject`, each token goes back the way it came: the same cookie, the same header, or `X-Access-Token` / `X-Refresh-Token` for `Authorization`; a query parameter source needs `inject`. Without `refresh.sources`, the refresh token is read from the cookie `refresh_token`. Cookies default to `path = "/"`, no `domain` (host-only), `secure = true`, `http_only = true` and `same_site = "Strict"`; `same_site = "None"` requires `secure = true`, and `__Host-` / `__Secure-` names are checked against the attributes the browser requires. Tokens are injected only on requests that triggered a refresh, and the refresh token only when the provider rotates it. The upstream receives the new access token in place of the expired one; after a DPoP refresh, the access token and the `DPoP` proof are removed.

A refresh token rejected by the provider (`invalid_grant`) answers `401`; any other provider failure answers `502`.

An expired DPoP session is refreshed with a proof the client signs for the token endpoint: the gateway answers `401` with `WWW-Authenticate: DPoP ..., refresh_htu="<token endpoint>"`, and the client repeats the request with that proof in `DPoP-Refresh` (`refresh.dpop_header`). The gateway checks that both proofs are signed with the key of the expired token's `cnf.jkt`, sends the proof unchanged to the token endpoint, and requires the new token to be bound to the same key.

### Path exclusions

`exclude_paths` accepts glob patterns. Matching paths bypass the authentication policy.

```hcl
exclude_paths = [
    "/health",
    "/metrics",
    "public/*"
]
```

This is commonly used for health checks, metrics endpoints, public assets, or other explicitly unauthenticated routes.
