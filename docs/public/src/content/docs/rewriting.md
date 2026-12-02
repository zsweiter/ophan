---
title: URL & Header Rewriting
description: Rewrite request paths and change headers at each stage of the exchange
tags: ["routing"]
order: 301
---

Ophan can rewrite request URLs and transform headers before forwarding to a backend, and sanitize headers before returning a response.

---

## URL Rewriting

```hcl
path "/api/*" {
    backend = upstream("api")

    rewrite {
        strip_prefix   = "/api"
        strip_suffix   = ".json"
        trailing_slash = "strip"   # or "ensure", "keep"

        replace {
            "/v1/*"                = "/v2/$1"
            "^/users/(\d+)/posts$" = "/posts?user=$1"
        }
    }
}
```

| Directive        | Purpose                                                   |
| ---------------- | --------------------------------------------------------- |
| `strip_prefix`   | Remove a leading part of the path                         |
| `strip_suffix`   | Remove a trailing part, such as an extension              |
| `replace`        | Block of `"from" = "to"` rules; see the rule kinds below  |
| `path`           | Replace the whole path, using the route parameters        |
| `trailing_slash` | `ensure` adds one, `strip` removes it, `keep` (default)   |

`rewrite` takes one `replace` block. The `=` after the other directives is optional
(`strip_prefix "/api"` also works). The older `replace "from" -> "to"` form is a
configuration error whose message shows the block to write instead.

Strings have no escape sequences: a backslash is written once, as in
`"^/users/(\d+)/posts$"`.

The query of the request is kept. When the rewritten path has its own query, as in
`/posts?user=$1`, the request query follows it: `/users/7/posts?page=2` becomes
`/posts?user=7&page=2`.

### Rule kinds

The `from` side of a `replace` rule decides how it matches. The first matching rule in the order
written wins, with `strip_prefix` and `strip_suffix` first.

| `from`                  | Kind     | Matches                         | `$1` in `to`              |
| ----------------------- | -------- | ------------------------------- | ------------------------- |
| `/old`                  | Exact    | Only `/old`                     | Not allowed               |
| `/v1/*`                 | Prefix   | Paths starting with `/v1/`      | The rest after the prefix |
| `*.json`                | Suffix   | Paths ending with `.json`       | The part before it        |
| `^/users/(\d+)/posts$` | Regex    | Any path the expression matches | Group 1, `$2` group 2...  |

- Without `$1`, a prefix rule puts the rest after `to` and a suffix rule before it:
  `replace { "/v1/*" = "/v2/" }` turns `/v1/users` into `/v2/users`.
- A pattern with `*` and other regex characters, such as `^/api/.*`, is a regex.
- A group is written `$1` or `${1}`; braces separate it from a following digit or letter
  (`${1}0`). A `*` rule can use `$1` more than once.
- `$$` writes a literal `$`, in every kind of rule. Referencing a group the rule does not have
  is a configuration error.
- A target that is not a valid URI path, such as one with a space or a `#`, is a configuration
  error: encode reserved characters (`%20`).
- With `trailing_slash`, the slash is added or removed at the end of the path, before any
  `?query` the target adds: `"/posts?user=$1"` with `ensure` gives `/posts/?user=7`.

### Rewriting with route parameters

`path` sets the whole upstream path from the [route parameters](/routing#route-parameters):

```hcl
path "/users/:id/*" {
    backend = upstream("accounts")
    rewrite { path = "/v2/accounts/{id}/{*}" }
}
```

`/users/42/orders/7` is sent as `/v2/accounts/42/orders/7`. `path` replaces the other rules,
so it cannot be combined with `strip_prefix`, `strip_suffix` or `replace`; `trailing_slash`
still applies.

## Headers

A route changes headers in a `headers` block, with one block per stage of the exchange:

```hcl
path "/api/*" {
    backend = upstream("api")

    headers {
        # 1. The request as it reaches the gateway, before the policies run
        request_ingress {
            remove = ["X-Bad-Header"]
            set    = { "X-Client-Layer" = "edge" }
        }

        # 2. The request sent to the upstream, after the policies
        request_upstream {
            remove = ["Authorization"]   # e.g. the edge already validated the token
            set    = { "X-Forwarded-By" = "Ophan-Edge" }
            append = { "Via" = "1.1 ophan" }
        }

        # 3. The upstream response, before the gateway adds its own headers
        response_origin {
            remove = ["X-Internal-Cluster-ID"]
            set    = { "X-Served-By" = "api" }
        }

        # 4. Every response sent to the client, applied last
        response_egress {
            remove = ["Server", "X-Powered-By"]
            set    = { "Cache-Control" = "no-store" }
            append = { "Vary" = "Origin" }
        }
    }
}
```

| Stage              | Applies to                                                                                     | Operations                  |
| ------------------ | ---------------------------------------------------------------------------------------------- | --------------------------- |
| `request_ingress`  | The request as received, before auth, WAF and the limiter. The changes also reach the upstream | `remove`, `set`             |
| `request_upstream` | Only the request sent to the upstream, after the policies                                      | `remove`, `set`, `append`   |
| `response_origin`  | Only the upstream response, before the gateway adds CORS, rate-limit and `X-Request-Id` headers | `remove`, `set`             |
| `response_egress`  | Every response sent to the client, including the ones the gateway answers itself (`401`, `429`, errors) | `remove`, `set`, `append` |

`request_ingress` is for cleaning what the client sent, such as an identity header it should
not be able to forge, before the policies read it. `response_origin` is for cleaning what the
upstream sent without touching the headers the gateway adds afterwards. Values that are
appended go in the stage that runs later: `request_upstream` or `response_egress`.

Values in `request_upstream` can use the [route parameters](/routing#route-parameters), such
as `"X-User-Id" = "{id}"`.

### Operations

| Operation | Effect                                             | Example result for `Vary: Accept` |
| --------- | -------------------------------------------------- | --------------------------------- |
| `remove`  | Removes every value of the header                  | no `Vary`                         |
| `set`     | Replaces every value of the header with this one   | `Vary: Origin`                    |
| `append`  | Adds a value, keeping the values already there     | `Vary: Accept` and `Vary: Origin` |

Within a stage they apply in that order: `remove`, then `set`, then `append`. Use `set` for
headers that have one value (`Cache-Control`, `X-Forwarded-By`) and `append` for headers that
are lists (`Vary`, `Via`, `Link`). `set` on `Vary` drops the dimensions already there, such
as `Accept-Encoding`, so a cache could serve the wrong variant: prefer `append`.

### Checks

Header rules that break HTTP are configuration errors:

| Headers | Rule |
| ------- | ---- |
| `Content-Length`, `Transfer-Encoding` | They frame the message (RFC 9112 §6): no operation is allowed, the gateway writes them |
| `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Upgrade` | Hop-by-hop (RFC 9110 §7.6.1): only `remove` |
| `Host` | Request stages only. It cannot be removed or appended, and it is set in `request_upstream`: the route is resolved from it before `request_ingress` |
| `Cookie` | Request stages only |
| `Set-Cookie` | Response stages only, and never `set`, which would drop every cookie already set. `append` it in `response_egress`; to replace a cookie, `remove` it first |
| Single-value headers | No `append`: `Access-Control-Allow-Credentials`, `Access-Control-Allow-Origin`, `Access-Control-Max-Age`, `Age`, `Authorization`, `Content-Location`, `Content-Range`, `Content-Type`, `Cookie`, `Date`, `ETag`, `Expires`, `From`, `Host`, `If-Modified-Since`, `If-Range`, `If-Unmodified-Since`, `Last-Modified`, `Location`, `Max-Forwards`, `Proxy-Authorization`, `Range`, `Referer`, `Retry-After`, `Server`, `Strict-Transport-Security`, `User-Agent`, `X-Content-Type-Options`, `X-Frame-Options`. Use `set` |

Other errors name what to write instead: `append` in `request_ingress` or `response_origin`,
`add` (now `append`), an unknown stage or operation, or a stage written twice. The older
`inbound_headers` and `outbound_headers` blocks are an error pointing to `headers`.

### Inheritance

Routes inside a `host` block inherit its `headers`, stage by stage: a `match` that sets or
removes a header replaces the host's rules for that header in that stage, and its `append`
values come after the host's.

## Common Use Cases

- Strip an `/api` prefix before forwarding to an internal service
- Remove sensitive internal headers (`Server`, `X-Powered-By`) before responding
- Set cache control on responses

## Next Steps

- [Path & Header Matching](/routing)
- [Configuration Reference](/configuration)