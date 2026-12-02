Test-only keys for the mock OpenID Connect provider of the black-box suite. `trusted.pem`
signs valid tokens and its public half is in `jwks.json`; `rogue.pem` signs tokens the
gateway must reject. They protect nothing and must not be used anywhere else.
