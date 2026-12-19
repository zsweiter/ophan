```hcl
# Mininal routes config
routes {
    # to backend api
    path "/api/*" {
        hosts   = ["api.example.me"] 
        backend = upstream("api")
    }

    # to backend static
    path "/static/*" {
        hosts = ["storage.domain.com"]
        backend = static("/var/www/public")
    }

    # any host: load balancer health checks, Kubernetes services, direct IP access
    path "/health" {
        hosts = ["*"]
        backend = upstream("api")
    }

    # no hosts: localhost, *.localhost, 127.0.0.1 and ::1 only
    path "/debug/*" {
        backend = upstream("api")
    }
}
```

`hosts` takes names (`api.example.com`), wildcards (`*.example.com`), IP addresses (`10.0.0.7`,
`::1`) or `"*"` for any host, without a port. Exact names win over wildcards, and wildcards over
`"*"`. A route without `hosts` only answers the local machine.

```hcl
routes {
    # Static backend (files)
    path "/" {
        hosts = ["blob.domain.com", "storage.domain.com"]

        backend = static("/var/www/public") 

        static_config {
            listing  = false
            dotfiles = false
            index    = true
            symlinks = false
            exclude_paths = [".git/*", ".env"]
        }
    }

    ## Full configuration with upstream backend
    path "/api/*" {
        hosts   = ["api.example.me", "payments.domain.com"] # Match against Host header
        methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]

        backend = upstream("api")

        timeouts {
            connect = "600s"
            read    = "3600s"
            send    = "3600s"
            tunnel  = "24h"     # idle limit of an upgraded WebSocket
        }

        streaming {
            buffering = false
            chunked   = false
        }

        policies {
            # Allows overriding global configuration
            auth extends "oauth-default" {
                sources {
                    cookie { name = "access_token" }
                }
            }

            cors extends "cors-default" {
                max_age = 7200
            }

            limiter = "limiter-default"
        }

        rewrite {
            strip_prefix   = "/api"
            strip_suffix   = ".json"
            trailing_slash = "ensure" # or "strip", "keep"

            replace {
                "/v1/*"                  = "/v2/$1"
                "^/users/(.*)/posts$"    = "/posts?user=$1"
            }
        }

        # remove, then set (replaces the header), then append (adds a value)
        headers {
            # the request as it reaches the gateway, before the policies
            request_ingress {
                remove = ["X-Bad-Header"]
                set    = { "X-Client-Layer" = "edge" }
            }

            # right before the request is sent to the upstream
            request_upstream {
                remove = ["Authorization"] # e.g. the edge already validated the token
                set    = { "X-Forwarded-By" = "Ophan-Edge" }
                append = { "Via" = "1.1 ophan" }
            }

            # the upstream response, before the gateway adds its headers
            response_origin {
                remove = ["X-Internal-Cluster-ID"]
            }

            # every response sent to the client, applied last
            response_egress {
                remove = ["Server", "X-Powered-By"]
                set    = { "Cache-Control" = "no-store" }
                append = { "Vary" = "Origin" }
            }
        }
    }

    # Planed
    group "public-api" {
        hosts   = ["api.example.me", "payments.domain.com"] # Match against Host header
        methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]

        backend = upstream("api")

        policies {
            # Allows overriding global configuration
            auth extends "oauth-default" {
                sources {
                    cookie { name = "access_token" }
                }
            }

            cors extends "cors-default" {
                allow_origins     = ["https://app.example.com"]
                allow_methods     = ["GET", "POST", "OPTIONS"]
                allow_headers     = ["*"]
                allow_credentials = true
                max_age = 7200
            }

            limiter = "limiter-default"
        }

        headers {
            response_origin {
                remove = ["X-Internal-Cluster-ID"]
            }

            response_egress {
                remove = ["Server", "X-Powered-By"]
                set    = { "Cache-Control" = "no-store" }
                append = { "Vary" = "Origin" }
            }
        }

        match "GET /*" {
            backend = upstream("api")
        }
    }
}
```
