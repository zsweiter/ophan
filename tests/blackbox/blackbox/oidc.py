"""Mock OpenID Connect provider: discovery document and JWKS, plus tokens signed with the trusted
key, with a key the gateway does not know, or forged."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import jwt
from cryptography.hazmat.primitives import serialization

from .mock import MockServer, Recorded, Reply

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
TRUSTED_KEY = (FIXTURES / "trusted.pem").read_bytes()
TRUSTED_PUBLIC_KEY = (FIXTURES / "trusted.pub.pem").read_bytes()
ROGUE_KEY = (FIXTURES / "rogue.pem").read_bytes()
JWKS = (FIXTURES / "jwks.json").read_bytes()

AUDIENCE = "api"


def now() -> int:
    return int(time.time())


def b64url(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk_thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 SHA-256 thumbprint of an EC or RSA public key."""
    members = ("crv", "kty", "x", "y") if jwk["kty"] == "EC" else ("e", "kty", "n")
    canonical = json.dumps({name: jwk[name] for name in members}, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(canonical.encode()).digest())


VALID_REFRESH_TOKEN = "refresh-ok"
ROTATED_REFRESH_TOKEN = "refresh-rotated"


class Oidc:
    """With `minimal`, the discovery document has only `issuer` and `jwks_uri`.

    `/token` exchanges `VALID_REFRESH_TOKEN` for a new access token and `ROTATED_REFRESH_TOKEN`,
    and answers `400 invalid_grant` for any other refresh token. A request with a `DPoP` proof
    is checked as an RFC 9449 authorization server does (`typ`, signature, `htm`, `htu`, unused
    `jti`, and `nonce` when `dpop_nonce` is set) and gets a DPoP token bound to the proof's key,
    which must be the key of `dpop_bound_key` when it is set.

    With `rotation_chain`, every refresh token it issued is also accepted, each one once, as a
    provider that rotates refresh tokens does: a token used twice is a reuse, and the answer
    is `400 invalid_grant`.
    """

    def __init__(self, minimal: bool = False) -> None:
        self.minimal = minimal
        self.jwks = JWKS
        self.down = False
        self.dpop_nonce: str | None = None
        self.dpop_bound_key: str | None = None
        self._dpop_jtis: set[str] = set()
        self.rotation_chain = False
        self._live_refresh_tokens = {VALID_REFRESH_TOKEN}
        self._issued = 0
        self._server = MockServer(self._handle)

    def rotate(self) -> None:
        """Publishes a new key set: the rogue key under kid `rotated`, without the trusted key."""
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(serialization.load_pem_private_key(ROGUE_KEY, None).public_key()))
        jwk |= {"kid": "rotated", "use": "sig", "alg": "RS256"}
        self.jwks = json.dumps({"keys": [jwk]}).encode()

    def rotated_token(self, claims: dict[str, Any]) -> str:
        """Signed with the key published by `rotate()`."""
        return jwt.encode(claims, ROGUE_KEY, algorithm="RS256", headers={"kid": "rotated"})

    def _handle(self, request: Recorded) -> Reply:
        issuer = self.issuer
        if self.down:
            return Reply(503, b"down")
        if request.path == "/.well-known/openid-configuration":
            document = {"issuer": issuer, "jwks_uri": f"{issuer}/jwks.json"}
            if not self.minimal:
                document |= {
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                }
            return Reply.json(200, document)
        if request.path == "/jwks.json":
            return Reply(200, self.jwks, [("Content-Type", "application/json")])
        if request.path == "/token" and request.method == "POST":
            form = dict(parse_qsl(request.body.decode()))
            if self.rotation_chain:
                return self._rotate(form)
            if form.get("grant_type") != "refresh_token" or form.get("refresh_token") != VALID_REFRESH_TOKEN:
                return Reply.json(400, {"error": "invalid_grant", "error_description": "refresh token expired"})
            proof = request.header("DPoP")
            if proof is not None:
                return self._dpop_token(proof)
            return Reply.json(
                200,
                {
                    "access_token": self.token(self.claims()),
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "refresh_token": ROTATED_REFRESH_TOKEN,
                    "refresh_expires_in": 86400,
                },
            )
        return Reply(404, b"not found")

    def _rotate(self, form: dict[str, str]) -> Reply:
        token = form.get("refresh_token")
        if form.get("grant_type") != "refresh_token" or token not in self._live_refresh_tokens:
            return Reply.json(400, {"error": "invalid_grant", "error_description": "refresh token reused"})
        self._live_refresh_tokens.discard(token)
        self._issued += 1
        issued = f"refresh-{self._issued}"
        self._live_refresh_tokens.add(issued)
        return Reply.json(
            200,
            {
                "access_token": self.token(self.claims()),
                "token_type": "Bearer",
                "expires_in": 600,
                "refresh_token": issued,
                "refresh_expires_in": 86400,
            },
        )

    def _dpop_token(self, proof: str) -> Reply:
        try:
            header = jwt.get_unverified_header(proof)
            key = jwt.PyJWK(header["jwk"])
            claims = jwt.decode(proof, key.key, algorithms=[header["alg"]], options={"verify_aud": False})
        except (jwt.PyJWTError, KeyError, ValueError):
            return Reply.json(400, {"error": "invalid_dpop_proof"})

        if header.get("typ") != "dpop+jwt" or claims.get("htm") != "POST" or claims.get("htu") != f"{self.issuer}/token":
            return Reply.json(400, {"error": "invalid_dpop_proof"})
        if claims.get("jti") in self._dpop_jtis or "ath" in claims:
            return Reply.json(400, {"error": "invalid_dpop_proof"})
        if self.dpop_nonce is not None and claims.get("nonce") != self.dpop_nonce:
            reply = Reply.json(400, {"error": "use_dpop_nonce"})
            reply.headers.append(("DPoP-Nonce", self.dpop_nonce))
            return reply
        self._dpop_jtis.add(claims["jti"])

        jkt = jwk_thumbprint(header["jwk"])
        if self.dpop_bound_key is not None and jkt != self.dpop_bound_key:
            return Reply.json(400, {"error": "invalid_grant", "error_description": "refresh token bound to another key"})

        return Reply.json(
            200,
            {
                "access_token": self.token({**self.claims(), "cnf": {"jkt": jkt}}),
                "token_type": "DPoP",
                "expires_in": 600,
                "refresh_token": ROTATED_REFRESH_TOKEN,
                "refresh_expires_in": 86400,
            },
        )

    def token_requests(self) -> list[dict[str, str]]:
        """Forms posted to `/token`."""
        return [dict(parse_qsl(r.body.decode())) for r in self._server.requests() if r.path == "/token"]

    def token_proofs(self) -> list[str | None]:
        """`DPoP` headers of the requests posted to `/token`."""
        return [r.header("DPoP") for r in self._server.requests() if r.path == "/token"]

    @property
    def issuer(self) -> str:
        return f"http://127.0.0.1:{self._server.port}"

    def fetches(self) -> int:
        """Requests the gateway made for discovery and keys."""
        return self._server.count()

    def claims(self) -> dict[str, Any]:
        """Claims of a valid token: this issuer, the `api` audience, one hour to live."""
        issued = now()
        return {"iss": self.issuer, "aud": AUDIENCE, "sub": "user-1", "iat": issued, "exp": issued + 3600}

    def token(self, claims: dict[str, Any]) -> str:
        """RS256 token signed with the key published in the JWKS."""
        return jwt.encode(claims, TRUSTED_KEY, algorithm="RS256", headers={"kid": "trusted"})

    def rogue_token(self, claims: dict[str, Any]) -> str:
        """Signed with a key that is not in the JWKS, under the trusted key id."""
        return jwt.encode(claims, ROGUE_KEY, algorithm="RS256", headers={"kid": "trusted"})

    def unsigned_token(self, claims: dict[str, Any]) -> str:
        """`alg: none` with no signature."""
        header = b64url(json.dumps({"alg": "none", "typ": "JWT"}))
        return f"{header}.{b64url(json.dumps(claims))}."

    def confused_token(self, claims: dict[str, Any]) -> str:
        """HS256 with the public key as the HMAC secret: the algorithm confusion attack."""
        signing_input = f"{b64url(json.dumps({'alg': 'HS256', 'typ': 'JWT', 'kid': 'trusted'}))}.{b64url(json.dumps(claims))}"
        signature = hmac.new(TRUSTED_PUBLIC_KEY, signing_input.encode(), hashlib.sha256).digest()
        return f"{signing_input}.{b64url(signature)}"

    def stop(self) -> None:
        self._server.stop()
