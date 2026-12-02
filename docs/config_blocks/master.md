```hcl
master "ophan-01"  {
    workers = "auto" # or size

    # optional: soft limit of open files; by default raised to the hard limit
    # max_open_files = 65536

    # include all gateways
    includes = "/etc/ophan/gateways/*.conf"

    # optional: user of pingora daemon mode
    user = "www-data"

    # optional: only builds with the `upgrade` feature write a PID file
    pid = "/run/ophan.pid"

    # process log and access log (optional)
    logging {
        format = "text"    # or "json"
        level  = "warn"    # error | warn | info | debug | trace
        output = "/var/log/ophan/error.log"   # or "stderr" (default), "stdout"

        access_log {
            output = "stdout"   # or "stderr", or a file path
        }
    }

    # prometheus metrics and health probes (optional)
    admin {
        listen  = "127.0.0.1:9090" # or "unix:/run/ophan/admin.sock"
        metrics = "/metrics"       # or true, false
        health  = true             # /livez, /readyz, /startupz; a prefix such as "/probes"; or false
    }

    # termination after SIGTERM (optional)
    shutdown {
        drain_delay = "0s"
        timeout     = "3s"
    }

    # reload when the configuration files change (optional, off by default)
    reload {
        watch = "10s"
    }

    # trace propagation and OTLP export (optional)
    tracing {
        propagate = ["w3c"]   # and/or "b3"
        otlp {
            endpoint = "http://127.0.0.1:4318"
            sample   = 1.0
        }
    }
}
```
