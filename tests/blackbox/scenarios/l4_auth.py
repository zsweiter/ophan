"""Level 4: authentication against a mock OIDC provider, with valid and forged tokens, secrets
read from files and the refresh flow."""

import base64
import hashlib
import hmac
import json
import re
import threading
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from blackbox.harness import Setup
from blackbox.oidc import ROGUE_KEY, ROTATED_REFRESH_TOKEN, VALID_REFRESH_TOKEN, Oidc, b64url, jwk_thumbprint, now
from blackbox.rawhttp import Request

pytestmark = pytest.mark.level(4)


def policy_setup(api, oidc: Oidc, policy_extra: str = "") -> Setup:
    return Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{
    path "/private/*" {{ backend = upstream("api")  policies {{ auth = "oidc" }} }}
    path "/public/*" {{ backend = upstream("api") }}
}}
policy auth "oidc" {{
    issuer   = "{oidc.issuer}"
    audiences = ["api"]
    exclude_paths = ["/private/health"]
    {policy_extra}
}}"""
    )


@pytest.fixture
def env(upstream, oidc, start):
    api = upstream("api")
    return api, start(policy_setup(api, oidc))


def status_with(ophan, token: str | None) -> int:
    request = Request.get("/private/data")
    if token is not None:
        request.header("Authorization", f"Bearer {token}")
    return request.send(ophan.http).status


def test_valid_token_is_accepted(env, oidc):
    """A token signed with the JWKS key reaches the upstream."""
    api, ophan = env
    assert status_with(ophan, oidc.token(oidc.claims())) == 200
    assert api.count() == 1


@pytest.mark.parametrize(
    "token",
    [None, "", "not-a-jwt", "a.b.c", "eyJhbGciOiJSUzI1NiJ9.e30.", "x" * 9000],
    ids=["no header", "empty", "not a jwt", "three dots", "no signature", "9000 bytes"],
)
def test_missing_or_malformed_tokens_are_rejected(env, token):
    """No token, an empty one or garbage: 401 (or 400/431 for oversized headers)."""
    api, ophan = env
    expected = (401,) if token is None else (401, 400, 431)
    assert status_with(ophan, token) in expected
    assert api.count() == 0, "a request without a valid token reached the upstream"


def test_basic_credentials_are_401(env):
    """Authorization: Basic is not a bearer token."""
    api, ophan = env
    assert Request.get("/private/data").header("Authorization", "Basic dXNlcjpwYXNz").send(ophan.http).status == 401
    assert api.count() == 0


@pytest.mark.parametrize(
    ("case", "change"),
    [
        ("expired", {"exp": -600}),
        ("not yet valid", {"nbf": 600}),
        ("other audience", {"aud": "other-api"}),
        ("other issuer", {"iss": "https://evil.example"}),
        ("no expiry", {"exp": None}),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_invalid_claims_are_401(env, oidc, case, change):
    """Expired, not yet valid, other audience or issuer, no expiry: 401."""
    api, ophan = env
    claims = oidc.claims()
    for key, value in change.items():
        if value is None:
            del claims[key]
        elif key in ("exp", "nbf"):
            claims[key] = now() + value
        else:
            claims[key] = value
    assert status_with(ophan, oidc.token(claims)) == 401, case
    assert api.count() == 0


def test_optional_claims_may_be_missing(env, oidc):
    """Tokens without iat or sub, such as client-credentials tokens, are accepted."""
    api, ophan = env
    claims = oidc.claims()
    del claims["iat"]
    del claims["sub"]
    claims["client_id"] = "billing"
    assert status_with(ophan, oidc.token(claims)) == 200

    forwarded = api.last().header("x-user-claims")
    decoded = json.loads(base64.urlsafe_b64decode(forwarded + "=" * (-len(forwarded) % 4)))
    assert "user_id" not in decoded
    assert decoded["client_id"] == "billing"


@pytest.mark.parametrize("case", ["unknown key", "alg none", "HS256 with the public key", "payload changed"])
def test_forged_tokens_are_401(env, oidc, case):
    """Unknown key, alg none, HS256 with the public key, payload changed after signing: 401."""
    api, ophan = env
    claims = oidc.claims()
    if case == "unknown key":
        token = oidc.rogue_token(claims)
    elif case == "alg none":
        token = oidc.unsigned_token(claims)
    elif case == "HS256 with the public key":
        token = oidc.confused_token(claims)
    else:
        header, _, signature = oidc.token(claims).split(".")
        token = f"{header}.{b64url(json.dumps({**claims, 'sub': 'admin'}))}.{signature}"

    assert status_with(ophan, token) == 401, ophan.stderr_tail(1)
    assert api.count() == 0, "a forged token reached the upstream"


def test_public_routes_need_no_token(env):
    """Routes without the policy and excluded paths."""
    _, ophan = env
    assert Request.get("/public/info").send(ophan.http).status == 200, "route without the auth policy"
    assert Request.get("/private/health").send(ophan.http).status == 200, "path in exclude_paths"


def test_keys_are_cached(env, oidc):
    """Discovery and JWKS are not fetched per request."""
    _, ophan = env
    token = oidc.token(oidc.claims())
    for i in range(20):
        assert status_with(ophan, token) == 200, f"request {i}"
    assert oidc.fetches() <= 4, f"{oidc.fetches()} requests to the OIDC provider for 20 requests"


def test_minimal_discovery_document(upstream, start):
    """A discovery document with only issuer and jwks_uri is enough to validate tokens."""
    provider = Oidc(minimal=True)
    try:
        api = upstream("api")
        ophan = start(policy_setup(api, provider))
        assert status_with(ophan, provider.token(provider.claims())) == 200
    finally:
        provider.stop()


def hs256(key: bytes, claims: dict) -> str:
    signing_input = f"{b64url(json.dumps({'alg': 'HS256', 'typ': 'JWT'}))}.{b64url(json.dumps(claims))}"
    return f"{signing_input}.{b64url(hmac.new(key, signing_input.encode(), hashlib.sha256).digest())}"


def test_static_key_from_a_secret_file(upstream, spawn, tmp_path):
    """mode "static" reads a padded standard base64 key from the file named by NAME_FILE."""
    key = bytes([0xFB, 0xFF, 0xFE]) + b"k" * 29
    secret = tmp_path / "jwt_key"
    secret.write_text(base64.b64encode(key).decode() + "\n")
    api = upstream("api")
    setup = Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api")  policies {{ auth = "hmac" }} }} }}
policy auth "hmac" {{
    issuer   = "https://issuer.test"
    audiences = ["api"]
    mode "static" {{ key = env("BB_JWT_KEY") alg = "HS256" }}
}}"""
    )
    ophan = spawn(setup, env={"BB_JWT_KEY_FILE": str(secret)}).wait_ready()

    claims = {"iss": "https://issuer.test", "aud": "api", "sub": "u", "exp": now() + 600}
    assert Request.get("/").header("Authorization", f"Bearer {hs256(key, claims)}").send(ophan.http).status == 200
    assert Request.get("/").header("Authorization", f"Bearer {hs256(b'other', claims)}").send(ophan.http).status == 401


@pytest.mark.parametrize(
    ("written", "source"),
    [
        (lambda key: base64.urlsafe_b64encode(key).decode().rstrip("=") + "\n", 'file("{path}", base64url)'),
        (lambda key: base64.b64encode(key).decode(), 'file("{path}")'),
    ],
    ids=["base64url file", "base64 file by default"],
)
def test_static_key_from_file(upstream, spawn, tmp_path, written, source):
    """file() reads the key, decoded with the format it names or base64 by default."""
    key = bytes([0xFB, 0xFF, 0xFE]) + b"k" * 29
    secret = tmp_path / "jwt_key"
    secret.write_text(written(key))
    api = upstream("api")
    key_source = source.format(path=secret)
    setup = Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api")  policies {{ auth = "hmac" }} }} }}
policy auth "hmac" {{
    issuer   = "https://issuer.test"
    audiences = ["api"]
    mode "static" {{ key = {key_source} alg = "HS256" }}
}}"""
    )
    ophan = spawn(setup).wait_ready()

    claims = {"iss": "https://issuer.test", "aud": "api", "sub": "u", "exp": now() + 600}
    assert Request.get("/").header("Authorization", f"Bearer {hs256(key, claims)}").send(ophan.http).status == 200
    assert Request.get("/").header("Authorization", f"Bearer {hs256(b'other', claims)}").send(ophan.http).status == 401


def test_static_text_key_from_env(upstream, spawn):
    """env("NAME", utf8) takes the key as text instead of base64."""
    api = upstream("api")
    setup = Setup(
        f"""upstreams {{ upstream "api" {{ static_servers = ["{api.address}"] }} }}
routes {{ path "/*" {{ backend = upstream("api")  policies {{ auth = "hmac" }} }} }}
policy auth "hmac" {{
    issuer   = "https://issuer.test"
    audiences = ["api"]
    mode "static" {{ key = env("BB_JWT_TEXT_KEY", utf8) alg = "HS256" }}
}}"""
    )
    ophan = spawn(setup, env={"BB_JWT_TEXT_KEY": "a plain text secret of 32 bytes!"}).wait_ready()

    claims = {"iss": "https://issuer.test", "aud": "api", "sub": "u", "exp": now() + 600}
    token = hs256(b"a plain text secret of 32 bytes!", claims)
    assert Request.get("/").header("Authorization", f"Bearer {token}").send(ophan.http).status == 200


def test_secret_set_twice_is_rejected(upstream, spawn, tmp_path):
    """NAME and NAME_FILE set at once: the configuration does not load."""
    secret = tmp_path / "jwt_key"
    secret.write_text("a2V5")
    setup = Setup(
        """routes { path "/*" { backend = static("${DIR}")  policies { auth = "hmac" } } }
policy auth "hmac" {
    issuer   = "https://issuer.test"
    audiences = ["api"]
    mode "static" { key = env("BB_JWT_KEY") alg = "HS256" }
}"""
    )
    ophan = spawn(setup, env={"BB_JWT_KEY": "a2V5", "BB_JWT_KEY_FILE": str(secret)})
    assert ophan.process.wait(15) != 0
    assert "BB_JWT_KEY_FILE" in ophan.stderr()


class DpopClient:
    """A client with its own P-256 key: tokens bound to it (`cnf.jkt`) and proofs signed with it."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        numbers = self.key.public_key().public_numbers()
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(numbers.x.to_bytes(32, "big")),
            "y": b64url(numbers.y.to_bytes(32, "big")),
        }
        self.thumbprint = jwk_thumbprint(self.jwk)

    def token(self, oidc: Oidc, **claims) -> str:
        return oidc.token({**oidc.claims(), "cnf": {"jkt": self.thumbprint}, **claims})

    def proof(self, method: str, url: str, token: str | None = None, nonce: str | None = None) -> str:
        """A proof for `method url`; for a resource it carries `ath`, the hash of `token`."""
        claims: dict = {"jti": uuid.uuid4().hex, "htm": method, "htu": url, "iat": now()}
        if token is not None:
            claims["ath"] = b64url(hashlib.sha256(token.encode()).digest())
        if nonce is not None:
            claims["nonce"] = nonce
        return jwt.encode(claims, self.key, algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": self.jwk})


@pytest.mark.parametrize(
    ("dpop_proof", "scheme", "with_proof", "expected"),
    [
        ("auto", "DPoP", True, 200),
        ("required", "DPoP", True, 200),
        ("auto", "DPoP", False, 401),
        ("auto", "Bearer", True, 401),
        ("required", "Bearer", False, 401),
        ("disabled", "DPoP", True, 401),
    ],
    ids=[
        "auto accepts dpop",
        "required accepts dpop",
        "dpop without proof",
        "bound token as bearer",
        "required refuses bearer",
        "disabled refuses dpop",
    ],
)
def test_dpop_with_the_default_sources(upstream, oidc, start, dpop_proof, scheme, with_proof, expected):
    """Without a sources block, Authorization: DPoP is read and the dpop_proof policy decides."""
    api = upstream("api")
    ophan = start(policy_setup(api, oidc, f'dpop_proof = "{dpop_proof}"'))
    client = DpopClient()
    token = client.token(oidc)

    request = Request.get("/private/data").header("Authorization", f"{scheme} {token}")
    if with_proof:
        request.header("DPoP", client.proof("GET", "http://localhost/private/data", token))

    assert request.send(ophan.http).status == expected
    assert api.count() == (1 if expected == 200 else 0)


API_URL = "http://localhost/private/data"


def dpop_refresh_setup(api, oidc: Oidc) -> Setup:
    """A public client (no secret): the access token in `Authorization: DPoP`, the refresh token
    in a cookie, and the new access token returned in a header."""
    return policy_setup(
        api,
        oidc,
        """client_id = "spa"
    refresh {
        sources { cookie { name = "op_refresh" } }
        inject {
            access_token { header { name = "X-Access-Token" } }
            refresh_token { cookie { name = "op_refresh" path = "/private" } }
        }
    }""",
    )


def dpop_request(client: DpopClient, token: str, refresh_proof: str | None = None, api_proof: str | None = None) -> Request:
    request = (
        Request.get("/private/data")
        .header("Authorization", f"DPoP {token}")
        .header("DPoP", api_proof or client.proof("GET", API_URL, token))
        .header("Cookie", f"op_refresh={VALID_REFRESH_TOKEN}")
    )
    if refresh_proof is not None:
        request.header("DPoP-Refresh", refresh_proof)
    return request


def refresh_htu(response) -> str:
    challenge = response.header("www-authenticate") or ""
    match = re.search(r'refresh_htu="([^"]+)"', challenge)
    assert match, f"no refresh_htu in {challenge!r}"
    return match.group(1)


def test_expired_dpop_session_is_refreshed_with_a_second_proof(upstream, oidc, start):
    """401 names the token endpoint; the retry with a DPoP-Refresh proof gets a token bound to the same key."""
    api = upstream("api")
    ophan = start(dpop_refresh_setup(api, oidc))
    client = DpopClient()
    expired = client.token(oidc, exp=now() - 600)

    challenge = dpop_request(client, expired).send(ophan.http)
    assert challenge.status == 401
    assert challenge.header("www-authenticate").startswith('DPoP error="invalid_token", algs="ES256')
    htu = refresh_htu(challenge)
    assert htu == f"{oidc.issuer}/token"
    assert oidc.token_requests() == [], "no refresh without the client's proof"

    refresh_proof = client.proof("POST", htu)
    response = dpop_request(client, expired, refresh_proof).send(ophan.http)
    assert response.status == 200
    assert oidc.token_proofs() == [refresh_proof], "the proof reaches the provider unchanged"
    assert "dpop-refresh" not in {name.lower() for name, _ in api.last().headers}

    issued = response.header("x-access-token")
    assert jwt.decode(issued, options={"verify_signature": False})["cnf"]["jkt"] == client.thumbprint
    refresh_cookie = next(v for k, v in response.headers if k.lower() == "set-cookie" and v.startswith("op_refresh="))
    assert refresh_cookie.startswith(f"op_refresh={ROTATED_REFRESH_TOKEN};")

    following = (
        Request.get("/private/data")
        .header("Authorization", f"DPoP {issued}")
        .header("DPoP", client.proof("GET", API_URL, issued))
        .send(ophan.http)
    )
    assert following.status == 200
    assert api.count() == 2


@pytest.mark.parametrize(
    "case",
    ["another key", "proof for the api", "api proof of another token", "expired a day ago"],
)
def test_dpop_refresh_refuses_proofs_that_do_not_prove_the_session(upstream, oidc, start, case):
    """Both proofs must be signed with the session's key, for the right target and token: 401, the provider is not asked."""
    api = upstream("api")
    ophan = start(dpop_refresh_setup(api, oidc))
    client = DpopClient()
    expired = client.token(oidc, exp=now() - 600)
    htu = f"{oidc.issuer}/token"
    refresh_proof = client.proof("POST", htu)
    api_proof = None

    if case == "another key":
        refresh_proof = DpopClient().proof("POST", htu)
    elif case == "proof for the api":
        refresh_proof = client.proof("POST", API_URL)
    elif case == "api proof of another token":
        api_proof = client.proof("GET", API_URL, client.token(oidc))
    elif case == "expired a day ago":
        expired = client.token(oidc, exp=now() - 90_000)

    response = dpop_request(client, expired, refresh_proof, api_proof).send(ophan.http)
    assert response.status == 401
    assert "refresh_htu" not in (response.header("www-authenticate") or "")
    assert oidc.token_requests() == []
    assert api.count() == 0


def test_an_accepted_dpop_refresh_cannot_be_replayed(upstream, oidc, start):
    """The proof of a request that was refreshed is spent: sending it again is refused."""
    api = upstream("api")
    ophan = start(dpop_refresh_setup(api, oidc))
    client = DpopClient()
    expired = client.token(oidc, exp=now() - 600)
    htu = f"{oidc.issuer}/token"
    api_proof = client.proof("GET", API_URL, expired)

    assert dpop_request(client, expired, client.proof("POST", htu), api_proof).send(ophan.http).status == 200
    replay = dpop_request(client, expired, client.proof("POST", htu), api_proof).send(ophan.http)
    assert replay.status == 401
    assert 'error="invalid_dpop_proof"' in replay.header("www-authenticate")
    assert len(oidc.token_requests()) == 1
    assert api.count() == 1


def test_dpop_refresh_retries_with_the_provider_nonce(upstream, oidc, start):
    """use_dpop_nonce from the provider reaches the client as a 401 with DPoP-Nonce; the next proof carries it."""
    api = upstream("api")
    ophan = start(dpop_refresh_setup(api, oidc))
    oidc.dpop_nonce = "nonce-1"
    client = DpopClient()
    expired = client.token(oidc, exp=now() - 600)
    htu = f"{oidc.issuer}/token"

    first = dpop_request(client, expired, client.proof("POST", htu)).send(ophan.http)
    assert first.status == 401
    assert first.header("dpop-nonce") == "nonce-1"
    assert 'error="use_dpop_nonce"' in first.header("www-authenticate")
    assert refresh_htu(first) == htu

    second = dpop_request(client, expired, client.proof("POST", htu, nonce="nonce-1")).send(ophan.http)
    assert second.status == 200
    assert len(oidc.token_requests()) == 2
    assert api.count() == 1


def test_parallel_dpop_refreshes_reach_the_provider_once(upstream, oidc, start):
    """Requests of one session refreshing at once share a single token request."""
    api = upstream("api")
    api.slow(0.2)
    ophan = start(dpop_refresh_setup(api, oidc))
    client = DpopClient()
    expired = client.token(oidc, exp=now() - 600)
    htu = f"{oidc.issuer}/token"
    requests = [dpop_request(client, expired, client.proof("POST", htu)) for _ in range(5)]

    statuses: list[int] = []
    threads = [threading.Thread(target=lambda r=r: statuses.append(r.send(ophan.http).status)) for r in requests]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert statuses == [200] * 5
    assert len(oidc.token_requests()) == 1


def test_a_dpop_refresh_token_bound_to_another_key_is_refused(upstream, oidc, start):
    """The provider binds the refresh token of a public client to its key: another key's session cannot use it."""
    api = upstream("api")
    ophan = start(dpop_refresh_setup(api, oidc))
    owner, thief = DpopClient(), DpopClient()
    oidc.dpop_bound_key = owner.thumbprint
    expired = thief.token(oidc, exp=now() - 600)

    response = dpop_request(thief, expired, thief.proof("POST", f"{oidc.issuer}/token")).send(ophan.http)
    assert response.status == 401
    assert api.count() == 0


def refresh_setup(api, oidc: Oidc) -> Setup:
    return policy_setup(
        api,
        oidc,
        """client_id     = "web-gateway"
    client_secret = env("BB_CLIENT_SECRET")
    sources { cookie { name = "op_token" } }
    refresh {
        sources { cookie { name = "op_refresh" } }
        inject {
            access_token {
                header { name = "X-Access-Token" }
                cookie { name = "op_token" same_site = "Lax" }
            }
            refresh_token {
                cookie { name = "op_refresh" path = "/private" }
            }
        }
    }""",
    )


def test_refresh_injects_new_tokens(upstream, oidc, spawn, tmp_path):
    """An expired access token is renewed with the refresh token, and the new tokens are injected."""
    secret = tmp_path / "client_secret"
    secret.write_text("s3cret\n")
    api = upstream("api")
    ophan = spawn(refresh_setup(api, oidc), env={"BB_CLIENT_SECRET_FILE": str(secret)}).wait_ready()

    expired = oidc.token({**oidc.claims(), "exp": now() - 600})
    response = (
        Request.get("/private/data").header("Cookie", f"op_token={expired}; op_refresh={VALID_REFRESH_TOKEN}").send(ophan.http)
    )
    assert response.status == 200
    assert response.header("x-access-token")

    cookies = [v for k, v in response.headers if k.lower() == "set-cookie"]
    access = next(c for c in cookies if c.startswith("op_token="))
    refresh = next(c for c in cookies if c.startswith("op_refresh="))
    for attribute in ["Path=/", "Max-Age=600", "SameSite=Lax", "Secure", "HttpOnly"]:
        assert attribute in access, access
    assert refresh.startswith(f"op_refresh={ROTATED_REFRESH_TOKEN};"), refresh
    for attribute in ["Path=/private", "Max-Age=86400", "SameSite=Strict", "Secure", "HttpOnly"]:
        assert attribute in refresh, refresh

    form = oidc.token_requests()[-1]
    assert form["client_id"] == "web-gateway"
    assert form["client_secret"] == "s3cret"
    assert api.count() == 1


def test_refresh_without_endpoint_uses_the_issuer_discovery(upstream, oidc, spawn, tmp_path):
    """mode "jwks" has no discovery of its own: refresh finds the token endpoint at the issuer."""
    secret = tmp_path / "client_secret"
    secret.write_text("s3cret")
    api = upstream("api")
    setup = policy_setup(
        api,
        oidc,
        f"""mode "jwks" {{ algorithms = ["RS256"]  uri = "{oidc.issuer}/jwks.json" }}
    client_id     = "web-gateway"
    client_secret = env("BB_CLIENT_SECRET")
    sources {{ cookie {{ name = "op_token" }} }}
    refresh {{
        sources {{ cookie {{ name = "op_refresh" }} }}
        inject {{ access_token {{ header {{ name = "X-Access-Token" }} }} }}
    }}""",
    )
    ophan = spawn(setup, env={"BB_CLIENT_SECRET_FILE": str(secret)}).wait_ready()

    expired = oidc.token({**oidc.claims(), "exp": now() - 600})
    response = (
        Request.get("/private/data").header("Cookie", f"op_token={expired}; op_refresh={VALID_REFRESH_TOKEN}").send(ophan.http)
    )
    assert response.status == 200
    assert response.header("x-access-token")
    assert len(oidc.token_requests()) == 1


def test_rejected_refresh_is_401(upstream, oidc, spawn, tmp_path):
    """A refresh token the provider rejects (invalid_grant): 401, nothing injected."""
    secret = tmp_path / "client_secret"
    secret.write_text("s3cret")
    api = upstream("api")
    ophan = spawn(refresh_setup(api, oidc), env={"BB_CLIENT_SECRET_FILE": str(secret)}).wait_ready()

    expired = oidc.token({**oidc.claims(), "exp": now() - 600})
    response = Request.get("/private/data").header("Cookie", f"op_token={expired}; op_refresh=revoked").send(ophan.http)
    assert response.status == 401
    assert response.header("set-cookie") is None
    assert api.count() == 0


def test_refresh_without_inject_returns_tokens_the_way_they_came(upstream, oidc, start):
    """Without `inject`, the access token read from `Authorization` comes back in X-Access-Token and
    the refresh token in its own cookie, so the client follows a provider that rotates refresh
    tokens; the upstream gets the new access token instead of the expired one."""
    oidc.rotation_chain = True
    api = upstream("api")
    ophan = start(
        policy_setup(
            api,
            oidc,
            """client_id = "mobile-app"
    refresh { sources { cookie { name = "op_refresh" } } }""",
        )
    )

    def expired_request(refresh_token: str):
        expired = oidc.token({**oidc.claims(), "exp": now() - 600})
        return (
            Request.get("/private/data")
            .header("Authorization", f"Bearer {expired}")
            .header("Cookie", f"op_refresh={refresh_token}")
            .send(ophan.http)
        )

    refresh_token = VALID_REFRESH_TOKEN
    for _ in range(3):
        response = expired_request(refresh_token)
        assert response.status == 200, response
        issued = response.header("x-access-token")
        assert issued and response.header("authorization") is None
        assert api.last().header("Authorization") == f"Bearer {issued}"

        cookie = next(v for k, v in response.headers if k.lower() == "set-cookie" and v.startswith("op_refresh="))
        for attribute in ["Path=/", "Max-Age=86400", "SameSite=Strict", "Secure", "HttpOnly"]:
            assert attribute in cookie, cookie
        assert "Domain" not in cookie, cookie
        refresh_token = cookie.split(";", 1)[0].removeprefix("op_refresh=")

    assert [form["refresh_token"] for form in oidc.token_requests()] == [VALID_REFRESH_TOKEN, "refresh-1", "refresh-2"]

    time.sleep(6)
    assert expired_request(VALID_REFRESH_TOKEN).status == 401, "a refresh token that was rotated away is refused"


def test_refresh_without_inject_needs_a_source_that_can_carry_it_back(upstream, oidc, spawn):
    """A query parameter has no response counterpart: without `inject` the configuration does not load."""
    api = upstream("api")
    setup = policy_setup(
        api,
        oidc,
        """client_id = "mobile-app"
    sources { query { name = "access_token" } }
    refresh { }""",
    )
    ophan = spawn(setup)
    assert ophan.process.wait(15) != 0
    assert "set inject.access_token" in ophan.stderr()


def test_rotated_keys_are_fetched(env, oidc):
    """After the provider rotates its keys, a token with the new kid makes the gateway refetch them
    once the key set is older than the 30 s refetch cooldown."""
    api, ophan = env
    assert status_with(ophan, oidc.token(oidc.claims())) == 200

    oidc.rotate()
    assert status_with(ophan, oidc.rotated_token(oidc.claims())) == 401, "refetched within the cooldown"
    time.sleep(31)
    assert status_with(ophan, oidc.rotated_token(oidc.claims())) == 200, "token signed with the rotated key"
    assert status_with(ophan, oidc.token(oidc.claims())) == 401, "token signed with the retired key"


def test_unknown_kids_do_not_hammer_the_provider(env, oidc):
    """Tokens with random key ids do not make one JWKS request each."""
    _, ophan = env
    assert status_with(ophan, oidc.token(oidc.claims())) == 200
    before = oidc.fetches()
    for i in range(20):
        token = jwt.encode(oidc.claims(), ROGUE_KEY, algorithm="RS256", headers={"kid": f"random-{i}"})
        assert status_with(ophan, token) == 401
    assert oidc.fetches() - before <= 5, f"{oidc.fetches() - before} fetches for 20 unknown key ids"


def test_cached_keys_survive_a_provider_outage(env, oidc):
    """With the keys cached, the provider going down does not reject valid tokens."""
    _, ophan = env
    assert status_with(ophan, oidc.token(oidc.claims())) == 200
    oidc.down = True
    for _ in range(5):
        assert status_with(ophan, oidc.token(oidc.claims())) == 200


def test_provider_down_at_first_use(upstream, oidc, start):
    """The provider failing before any key was fetched: an error, nothing reaches the upstream,
    and tokens are accepted again once the provider is back (after the 5 s negative cache)."""
    api = upstream("api")
    oidc.down = True
    ophan = start(policy_setup(api, oidc))
    assert status_with(ophan, oidc.token(oidc.claims())) >= 401
    assert api.count() == 0

    oidc.down = False
    time.sleep(5.5)
    assert status_with(ophan, oidc.token(oidc.claims())) == 200, "did not recover once the provider was back"


def test_provider_errors_are_502(upstream, oidc, start):
    """A provider answering 503 to discovery is a bad gateway, not an internal error."""
    api = upstream("api")
    oidc.down = True
    ophan = start(policy_setup(api, oidc))
    assert status_with(ophan, oidc.token(oidc.claims())) == 502
    assert "ERROR" not in ophan.stderr()


@pytest.mark.parametrize(("offset", "expected"), [(-90, 401), (-30, 200), (30, 200)])
def test_expiry_boundary(env, oidc, offset, expected):
    """exp allows 60 s of clock skew: 90 s ago is rejected, 30 s ago is still accepted."""
    _, ophan = env
    claims = {**oidc.claims(), "exp": now() + offset}
    assert status_with(ophan, oidc.token(claims)) == expected
