---
title: Authentication (JWT, OAuth2, HMAC)
description: Validate JWTs, OAuth2 tokens, and HMAC-signed requests at the edge
tags: ["security"]
order: 400
---

Ophan validates access tokens at the edge: JWTs signed by an OpenID Connect provider (keys from OIDC discovery or a JWKS endpoint), or signed with a shared HMAC secret. It can also renew expired sessions with a refresh token.

---

## What Each Use Case Needs

Most gateways only validate access tokens. For that, the gateway needs no client credentials; it never talks to the provider as a client.

| Use case                                 | Required                                            | Optional                               |
| ---------------------------------------- | --------------------------------------------------- | -------------------------------------- |
| Validate tokens from an OIDC provider    | `issuer`, `audiences`                               | `mode "oidc" { }`, `sources`           |
| Validate tokens from a JWKS endpoint     | `issuer`, `audiences`, `mode "jwks" { algorithms }` | `sources`                              |
| Validate tokens signed with a shared key | `issuer`, `audiences`, `mode "static" { key alg }`  | `sources`                              |
| Also renew sessions with a refresh token | the above, `client_id`, `refresh { }`               | `client_secret` (confidential clients) |

`client_id` and `client_secret` are only used for the refresh flow: Ophan presents them to the token endpoint, and the `id_token` it gets back must carry `client_id` as its audience. Without `client_secret`, Ophan acts as a public client.

## Minimal Policy

```hcl
policy auth "default" {
    issuer   = "https://auth.example.com"
    audiences = ["api"]
}
```

Keys come from `https://auth.example.com/.well-known/openid-configuration`; the token from `Authorization: Bearer`. The discovery document and the key set are cached and refetched when a token carries an unknown key id.

## Full Policy

```hcl
policy auth "default" {
    issuer   = "https://auth.example.com"
    audiences = ["api"]

    mode "jwks" {
        algorithms = ["RS256", "ES256"]
        uri        = "https://keys.example.com/jwks.json"   # defaults to <issuer>/.well-known/jwks.json
        ttl        = "1h"
    }

    dpop_proof = "auto"   # auto | required | disabled

    sources {
        header {
            name   = "Authorization"
            prefix = "Bearer "
        }
        cookie {
            name = "access_token"
        }
        query {
            name = "access_token"
        }
    }

    exclude_paths = [
        "/health",
        "/public/*",
    ]
}
```

## Verification Modes

`mode` is a block: `mode "<name>" { ... }`. Without one, the policy uses `oidc` with its defaults.

| Mode     | Keys                                     | Required     | Optional               | Defaults                                                      |
| -------- | ---------------------------------------- | ------------ | ---------------------- | ------------------------------------------------------------- |
| `oidc`   | From the provider's discovery document   | —            | `discovery_url`, `ttl` | `discovery_url = "<issuer>/.well-known/openid-configuration"` |
| `jwks`   | From a JWKS endpoint                     | `algorithms` | `uri`, `ttl`           | `uri = "<issuer>/.well-known/jwks.json"`                      |
| `static` | A shared HMAC secret; nothing is fetched | `key`, `alg` | —                      | —                                                             |

The accepted algorithms are always an explicit list. In `jwks` mode it is `algorithms`, since a
JWKS document does not say which algorithms the issuer signs with. In `oidc` mode it comes from
the discovery document: the asymmetric algorithms of `id_token_signing_alg_values_supported`
(HMAC and `none` are ignored), or `RS256` alone when it lists none, as OpenID Connect requires
every provider to support it. In every mode a token must also use an algorithm its key allows.

`algorithms` lists the only algorithms a token may be signed with, such as `["RS256", "ES256"]`; an unknown name is an error. A field that does not belong to the mode, a missing required field, an unknown mode, `mode = "..."` written as an assignment, or a second `mode` block is a configuration error. So is any key an auth policy does not take.

### OIDC discovery

The default; write the block only to change its fields:

```hcl
mode "oidc" {
    discovery_url = "http://idp.internal/.well-known/openid-configuration"   # defaults to <issuer>/.well-known/openid-configuration
    ttl           = "1h"
}
```

To validate tokens, the discovery document only needs `issuer` and `jwks_uri`. `token_endpoint` is used by the refresh flow when `refresh { endpoint }` is not set. When the discovery document or the key set cannot be fetched (the provider is unreachable or answers an error status) or read, requests answer `502` and the failure is logged as a warning; keys already cached keep validating tokens. A failed fetch is retried after 5 seconds, and a token with an unknown key id refetches the key set at most once every 30 seconds.

### JWKS endpoint

```hcl
mode "jwks" {
    algorithms = ["RS256"]
}
```

Keys come from `<issuer>/.well-known/jwks.json`; set `uri` when the key set lives elsewhere.

### HMAC (shared secret)

```hcl
mode "static" {
    key = env("JWT_SECRET_KEY")   # base64 by default; env("JWT_SECRET_KEY", utf8) for a text key
    alg = "HS256"                 # HS256, HS384 or HS512
}
```

Unless it names another format, the key is read as base64, standard or URL-safe, with or without padding, so the output of `openssl rand -base64 32` works as is; an inline string is base64 too. A key kept as plain text is written `env("JWT_SECRET_KEY", utf8)` or `file("/run/secrets/jwt_key", utf8)`. The token is validated locally against the shared secret.

## Secret Values

Secrets can be read from the environment or from a file instead of being written in the configuration:

| Written                  | Resolved from                                                                |
| ------------------------ | ---------------------------------------------------------------------------- |
| `"value"`                | the inline value                                                             |
| `env("NAME")`            | the variable `NAME`; if it is not set, the file whose path is in `NAME_FILE` |
| `env("NAME_FILE")`       | the file whose path is in `NAME_FILE`                                        |
| `file("/run/secrets/x")` | the file at that path, used as written, like TLS `cert` and `key`            |

`env` and `file` take an optional format, `env("NAME", base64)` or `file("path", base64url)`:

| Format      | The text is                                                                                     |
| ----------- | ----------------------------------------------------------------------------------------------- |
| `utf8`      | the secret itself (default); a trailing newline is removed                                      |
| `base64`    | base64, standard or URL-safe alphabet, padding optional; whitespace and line breaks are ignored |
| `base64url` | base64 with the URL-safe alphabet only, padding optional                                        |

They are accepted by:

| Field                                                                                             | Default format |
| ------------------------------------------------------------------------------------------------- | -------------- |
| `client_secret` in an auth policy, in `auth extends "..." { }` and in a route's inline `auth { }` | `utf8`         |
| `key` of `mode "static"`                                                                          | `base64`       |
| `value` of `trusted_proxies { require_header { } }` (see [Listeners](/listeners))                 | `utf8`         |

A secret that decodes to nothing is an error, and so is a value that must be text but does not decode to UTF-8. Setting both `NAME` and `NAME_FILE`, a missing variable, an unknown format and an unreadable or empty file are errors too. Secrets are resolved when the configuration loads and again on every reload, so `ophan -t` reports these errors and a reload picks up a rotated file.

```yaml
# docker-compose.yml
services:
    ophan:
        environment:
            JWT_SECRET_KEY_FILE: /run/secrets/jwt_key
        secrets: [jwt_key]
secrets:
    jwt_key:
        file: ./jwt_key.txt
```

```yaml
# Kubernetes: a Secret mounted as a file
env:
    - name: OPHAN_CLIENT_SECRET_FILE
      value: /var/run/secrets/ophan/client-secret
volumeMounts:
    - name: oauth
      mountPath: /var/run/secrets/ophan
      readOnly: true
```

A variable filled from a Secret with `valueFrom.secretKeyRef` works the same way with `env("OPHAN_CLIENT_SECRET")`.

## Token Validation

- The signature must verify with a key of the configured mode, and the algorithm must be one the key allows; `alg: none` and HMAC tokens signed with a public key are rejected.
- `exp` is required. `iat` is optional; when present, it cannot be more than 5 minutes in the future.
- `iss` must match `issuer`, and `aud` must contain at least one of `audiences`.
- `exp` and `nbf` allow 60 seconds of clock skew.

A missing or invalid token answers `401` with a `WWW-Authenticate` challenge.

## Token Sources

The `sources` block defines where the access token is read from, in order:

| Source   | Properties       |
| -------- | ---------------- |
| `header` | `name`, `prefix` |
| `cookie` | `name`, `prefix` |
| `query`  | `name`, `prefix` |

With no `sources` block, the token is read from `Authorization` with the `Bearer` or the `DPoP` scheme, and [`dpop_proof`](/dpop) decides which of them is accepted. A value without a scheme is not read.

`prefix` is removed from the value before the token is validated, so it can be an authentication scheme (`Bearer `) or any other marker (`ApiKey `). The token type follows the scheme: `DPoP` for `DPoP`, `Bearer` for `Bearer`. A token read without one of those schemes, from a cookie, a query parameter or a header with another prefix, is a DPoP token when the request carries a `DPoP` proof, and a Bearer token otherwise.

## Refresh Tokens

Access tokens are short-lived on purpose. With a `refresh` block, Ophan renews them itself, so clients don't have to handle the expiry.

A DPoP session is refreshed the same way, with one more step: the gateway answers `401` with the token endpoint in the challenge (`refresh_htu`), and the client repeats the request with a proof for that endpoint in `DPoP-Refresh`. See [DPoP](/dpop#refresh-tokens).

For a Bearer session, when a request arrives:

1. If the access token is valid, the request goes through as usual.
2. If the access token is missing, expired or has an invalid signature, and the request carries a refresh token, Ophan sends it to the token endpoint (`grant_type=refresh_token`, with `client_id` and, if set, `client_secret`).
3. If the provider returns new tokens, Ophan validates the new access token. The request then goes through with the new claims and the new access token, and the new tokens go back to the client in the response: the way they came, or wherever `inject` says.
4. If the provider rejects the refresh token (`invalid_grant`: expired or revoked), the client gets `401` and has to log in again. If the provider can't be reached or answers with any other error, such as `invalid_client` for wrong client credentials, the client gets `502`.

```hcl
policy auth "session" {
    issuer        = "https://auth.example.com"
    audiences     = ["api"]
    client_id     = "edge"
    client_secret = env("OPHAN_CLIENT_SECRET")   # omit for a public client

    refresh {
        sources { cookie { name = "op_refresh" } }   # where the refresh token is read from
        inject { ... }                               # where the new tokens are sent (optional)
    }
}
```

The block turns the refresh flow on. Its fields are optional:

| Field      | Default                                                                                                                                                    |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sources`  | the cookie `refresh_token`                                                                                                                                 |
| `inject`   | each token goes back the way it came (see below)                                                                                                           |
| `enabled`  | `true`; `false` keeps the block but turns the flow off                                                                                                     |
| `endpoint` | the `token_endpoint` of the discovery document: the `oidc` mode's `discovery_url`, or `<issuer>/.well-known/openid-configuration` with `jwks` and `static` |
| `dpop_header` | `DPoP-Refresh`: the request header that carries the client's proof for the token endpoint when a [DPoP](/dpop#refresh-tokens) session is refreshed |

A `refresh` block without `client_id` is a configuration error. `refresh.sources` takes a single source.

### Inject: returning the new tokens

The refreshed tokens go back in the **response to the client**, so the next request carries them. Without `inject`, or for the token `inject` does not list, each token goes back the way it came:

| The token came in                          | It goes back in                                                   |
| ------------------------------------------ | ----------------------------------------------------------------- |
| a cookie                                   | `Set-Cookie` with that name and the default attributes below      |
| a header, such as `X-Refresh-Token`        | the same response header, with the same `prefix` as its scheme: `<prefix> <token>` |
| `Authorization` (`Bearer` or `DPoP`)       | `X-Access-Token` (`X-Refresh-Token` for a refresh token)          |
| a query parameter, or a cookie with `prefix` | nowhere: the configuration is rejected until `inject` names a destination |

With several `sources`, the access token goes back in the one the request used; when the request carried only the refresh token, in the first one. A client that cannot read the new tokens keeps sending the expired ones, and with a provider that rotates refresh tokens the next refresh presents a token the provider already replaced: it takes that as a reuse and ends the session.

`inject` sets the destinations explicitly. `access_token` and `refresh_token` each list one or more:

| Destination | Response field                    | Typical client                      |
| ----------- | --------------------------------- | ----------------------------------- |
| `header`    | `<name>: <token>`                 | mobile apps, CLIs, server-to-server |
| `cookie`    | `Set-Cookie: <name>=<token>; ...` | browsers                            |

Both take an optional `prefix`, so the next request presents the token the way `sources` reads it. In a `header` it is an authentication scheme, written with one space before the token (`prefix = "Token"` writes `Token <token>`); in a `cookie` it is written right before the token (`prefix = "tk_"` writes `tk_<token>`) and may only use characters a cookie value carries, without spaces, quotes, `,`, `;` or `\`. A destination without `prefix` takes the one of the source with the same name: `inject { access_token { cookie { name = "op" } } }` writes `tk_<token>` when `sources` reads the cookie `op` with `prefix = "tk_"`.

Cookie attributes:

| Attribute   | Default    | Notes                                                              |
| ----------- | ---------- | ------------------------------------------------------------------ |
| `name`      | (required) |                                                                    |
| `path`      | `"/"`      | narrow it for the refresh cookie, e.g. `"/auth"`                   |
| `domain`    | none       | the cookie stays on the host that answered; see below             |
| `secure`    | `true`     | only sent over HTTPS                                               |
| `http_only` | `true`     | not readable from JavaScript                                       |
| `same_site` | `"Strict"` | `"Strict"`, `"Lax"` or `"None"`; `"None"` requires `secure = true` |

#### Cookies across subdomains

`SameSite` does not separate subdomains: `app.example.com`, `api.example.com` and `example.com` are the same site, so a `Strict` cookie of `api.example.com` is sent on a `fetch` from `app.example.com` (with `credentials: "include"` and a CORS policy that allows credentials). Which hosts get the cookie is decided by `Domain`:

- **Without `domain`** (the default) the cookie only goes back to the host that set it. `app.example.com` cannot read it, nor receive it on its own requests; it asks the API (`GET /me`) whether there is a session.
- **With `domain = "example.com"`** every subdomain receives the token, including a forgotten or taken-over one. Prefer serving the app and the API from one host behind Ophan (`example.com/` and `example.com/api/*`), or a cookie without the token (`logged_in=1`) to tell the frontend there is a session.

A name starting with `__Host-` makes the browser enforce a host-only, `Secure` cookie on `/`; Ophan rejects a `__Host-` cookie with `domain`, another `path` or `secure = false`, and a `__Secure-` cookie with `secure = false`.

The login backend must set the first cookies with the same `name`, `domain` and `path` that Ophan uses. A cookie that differs in `domain` or `path` is a different cookie: the browser keeps both and sends both, and Ophan reads the first one, which may hold a refresh token the provider already rotated. Ophan logs a warning, at most once a minute, when a request carries a cookie name twice.

`Max-Age` comes from the provider: `expires_in` for the access token, and `refresh_expires_in` for the refresh token. If the provider doesn't send `refresh_expires_in`, the refresh cookie lasts for the browser session. The refresh token is injected only when the provider issues a new one (rotation).

Nothing is injected on requests that did not need a refresh.

### Web: a browser app with cookies

The browser never handles tokens: both live in `HttpOnly` cookies that JavaScript cannot read, which protects them from XSS. The frontend just calls the API, and the browser sends the cookies.

```hcl
policy auth "web" {
    issuer        = "https://auth.example.com"
    audiences     = ["api"]
    client_id     = "web-gateway"
    client_secret = env("OPHAN_CLIENT_SECRET")

    sources { cookie { name = "op_token" } }

    refresh {
        sources { cookie { name = "op_refresh" } }

        inject {
            access_token {
                cookie { name = "op_token" same_site = "Lax" }
            }
            refresh_token {
                cookie { name = "op_refresh" path = "/api" same_site = "Strict" }
            }
        }
    }
}
```

What happens when the access token has expired:

```text
GET /api/orders
Cookie: op_token=<expired>; op_refresh=<refresh>

HTTP/1.1 200 OK
Set-Cookie: op_token=<new access>; Path=/; Max-Age=600; SameSite=Lax; Secure; HttpOnly
Set-Cookie: op_refresh=<new refresh>; Path=/api; Max-Age=86400; SameSite=Strict; Secure; HttpOnly
```

- **`same_site = "Lax"`** on the access cookie keeps the session when the user arrives from a link on another site. Use `"Strict"` if the app is never entered from external links.
- **The refresh cookie** uses `"Strict"` and a narrow `path`, so the browser sends it on as few requests as possible.
- **Cross-site frontends**: when the frontend is served from another site than the API, the cookies need `same_site = "None"`, and the frontend has to send credentials (`fetch(url, { credentials: "include" })`).
- **The first login** (authorization code flow) is not handled by Ophan: your login backend sets the first `op_token` and `op_refresh` cookies with the same names.

### Mobile: an app with headers

Native apps keep tokens in secure storage (Keychain on iOS, Keystore on Android) and send them in headers. Ophan returns the new tokens in response headers; the app replaces what it has stored whenever they appear.

```hcl
policy auth "mobile" {
    issuer    = "https://auth.example.com"
    audiences = ["api"]
    client_id = "mobile-app"            # public client: no client_secret

    sources { header { name = "Authorization" prefix = "Bearer " } }

    refresh {
        sources { header { name = "X-Refresh-Token" } }

        inject {
            access_token  { header { name = "X-Access-Token" } }
            refresh_token { header { name = "X-Refresh-Token" } }
        }
    }
}
```

The app sends both tokens on every request:

```text
GET /api/orders
Authorization: Bearer <expired>
X-Refresh-Token: <refresh>

HTTP/1.1 200 OK
X-Access-Token: <new access>
X-Refresh-Token: <new refresh>
```

On the client, after each response:

```kotlin
response.header("X-Access-Token")?.let { tokenStore.saveAccessToken(it) }
response.header("X-Refresh-Token")?.let { tokenStore.saveRefreshToken(it) }
```

If the refresh token itself has expired, the response is `401` and the app sends the user to log in again.

A gateway serving both web and mobile clients uses one policy for each, assigned to their own routes or hosts, since each policy reads its refresh token from a single source.

### What the upstream receives

The upstream receives the claims of the new token in `x-user-claims`, and the new access token where the request carried the expired one: the same header, with its scheme or `prefix`, or the same cookie. A token read from a query parameter is forwarded as it came. Other headers and cookies, including the refresh token, are forwarded as they came.

After a [DPoP](/dpop#refresh-tokens) refresh, the access token and the `DPoP` proof are removed instead: the client signed the proof for the expired token, so the pair would not verify. An upstream behind Ophan should trust `x-user-claims` and not validate the token again. Ophan removes any `x-user-claims` header sent by the client.

## Claims

A validated token is decoded into claims that later stages use, such as the rate limiter's token identifier (`identifier = "token:sub"`):

- `exp` (required), `sub`, `iat`, `nbf`, `iss`, `aud`, `jti`, `scope`
- any other claim, such as `client_id` or `roles`, kept as is

Tokens without `sub`, such as some client-credentials tokens, are accepted; a limiter keyed on `token:sub` falls back to the client IP for them.

The upstream receives the claims in the `x-user-claims` header: base64url-encoded JSON (no padding) with `user_id` (the `sub`, when present), `scope`, and every non-standard claim.

```json
{ "user_id": "user-42", "scope": "orders:read", "roles": ["admin"] }
```

## Assigning to Routes

```hcl
path "/api/*" {
    backend = upstream("api")
    policies {
        auth = "default"
    }
}
```

## Next Steps

- [WAF](/waf)
- [Authorization Roadmap (RBAC & ABAC)](/authorization)
