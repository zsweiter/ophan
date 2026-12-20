---
title: DPoP (Proof-of-Possession)
description: Sender-constrained tokens with DPoP, and client recipes for browsers, Android and the JVM
tags: ["security"]
order: 400.5
---

A Bearer token works for whoever holds it: if it leaks, anyone can use it until it expires.
With [DPoP (RFC 9449)](https://datatracker.ietf.org/doc/html/rfc9449) the authorization server
binds the token to a key pair that the client generates, and the client signs a short proof
with that key on every request. A stolen token is useless without the private key, and the
private key never leaves the client.

Ophan checks DPoP on every request that reaches a route with an `auth` policy. The client owns
the key and signs the proofs; with a [`refresh` block](#refresh-tokens) the gateway also renews
an expired session with a proof the client signs for the token endpoint, so the client never
needs to know where the authorization server is.

## Policy

```hcl
policy auth "api" {
    issuer   = "https://auth.example.com"
    audiences = ["api"]

    dpop_proof = "required"   # auto | required | disabled
}
```

| `dpop_proof`      | `Authorization: DPoP …`              | `Authorization: Bearer …`                                 |
| ----------------- | ------------------------------------ | --------------------------------------------------------- |
| `auto` (default)  | Accepted with a valid `DPoP` proof   | Accepted, unless the token is DPoP-bound (`cnf.jkt`)      |
| `required`        | Accepted with a valid `DPoP` proof   | Rejected                                                  |
| `disabled`        | Rejected                             | Accepted, unless the token is DPoP-bound                  |

Any other value is a configuration error. A route can tighten or relax the policy with
`auth extends "<policy>" { dpop_proof = "required" }`.

Without a `sources` block the token is read from `Authorization` with either scheme. A
`sources` block replaces that default: declare `header { name = "Authorization" }` without a
prefix to keep both schemes, since a source with `prefix = "Bearer "` only reads `Bearer` and
`Authorization: DPoP …` then reaches the gateway as a request without a token.

## What Ophan Checks

For a request with `Authorization: DPoP <token>` and a `DPoP: <proof>` header:

| Check                | Rule                                                                                                   |
| -------------------- | ------------------------------------------------------------------------------------------------------ |
| Header               | `typ` is `dpop+jwt`; `alg` is asymmetric (`ES256`, `ES384`, `RS256`–`RS512`, `PS256`–`PS512`, `EdDSA`); `jwk` holds the public key |
| Signature            | Verifies with the `jwk` of the header                                                                  |
| Binding              | The SHA-256 thumbprint of `jwk` equals the token's `cnf.jkt`                                           |
| `htm`                | The request method, case-sensitive                                                                     |
| `htu`                | The request URL, without query or fragment: scheme, host, port and path                               |
| `ath`                | Base64url SHA-256 of the access token                                                                  |
| `iat`                | Within 5 minutes of the gateway's clock                                                                |
| `jti`                | Not seen before: a replayed proof answers `401`                                                        |

A token with `cnf.jkt` sent as `Bearer` is rejected (RFC 9449 §7.1). Failures answer `401`
with `WWW-Authenticate: DPoP`.

`htu` is the URL the client called. Behind a proxy that terminates TLS, such as
[Cloudflare Tunnel](/deployment#behind-cloudflare-tunnel), Ophan takes the scheme from
`X-Forwarded-Proto` of a [trusted proxy](/network-filtering#trusted_proxies); otherwise an
`https://` proof does not match a request that reached the gateway over plain HTTP.

The replay cache is per replica: see [Multiple Replicas](/deployment#multiple-replicas).

## Refresh Tokens

A DPoP session is refreshed with a proof signed with the session's key for `POST` to the token
endpoint (RFC 9449 §5). The gateway cannot sign it, but it can tell the client where to sign
it and pass the proof on, so the token endpoint stays configured in one place: the policy.

```hcl
policy auth "api" {
    issuer    = "https://auth.example.com"
    audiences = ["api"]
    client_id = "web-app"

    refresh {
        sources { cookie { name = "op_refresh" } }       # where the refresh token is read from
        # dpop_header = "DPoP-Refresh"                   # the default
        # without inject, the access token read from Authorization goes back in X-Access-Token
        # and the refresh token in its cookie
    }
}
```

1. The access token expired. The gateway answers `401` and names the token endpoint in the
   challenge, as the `refresh_htu` parameter:

   ```
   HTTP/1.1 401 Unauthorized
   WWW-Authenticate: DPoP error="invalid_token", algs="ES256 ES384 RS256 RS384 RS512 PS256 PS384 PS512 EdDSA",
                     refresh_htu="https://auth.example.com/oauth/token"
   ```

2. The client repeats the request with a new proof for it and a second proof, for the token
   endpoint, in `DPoP-Refresh`:

   ```
   GET /orders HTTP/1.1
   Authorization: DPoP <the expired access token>
   DPoP:          <proof: htm=GET, htu=https://api.example.com/orders, ath=hash of the expired token>
   DPoP-Refresh:  <proof: htm=POST, htu=https://auth.example.com/oauth/token, no ath>
   Cookie:        op_refresh=<refresh token>
   ```

3. The gateway checks both proofs, sends `DPoP-Refresh` unchanged to the token endpoint with the
   refresh token and `client_id` (and `client_secret` for a confidential client), passes the
   request on, and returns the new tokens the way they came (see
   [Inject](/authentication#inject-returning-the-new-tokens)): here the access token in
   `X-Access-Token` and the rotated refresh token in its cookie.

Before it asks the authorization server, the gateway checks that the client holds the key the
session is bound to:

| Check                         | Rule                                                                                              |
| ----------------------------- | ------------------------------------------------------------------------------------------------- |
| Expired access token          | Signature, `iss` and `aud` verify; it expired at most 24 hours ago; it has `cnf.jkt`              |
| `DPoP`                        | Every check of [What Ophan Checks](#what-ophan-checks), against the expired token                 |
| `DPoP-Refresh`                | `htm` is `POST`, `htu` is the token endpoint, no `ath`, unused `jti`, fresh `iat`                 |
| Same key                      | Both proofs are signed with the key of the token's `cnf.jkt`                                      |
| New access token              | `token_type` is `DPoP`, and a JWT access token is bound to the same `cnf.jkt`                     |

Any failure answers `401`, and the authorization server is not asked. Requests of one session
that refresh at the same time share a single token request, so a rotated refresh token is never
sent twice. `DPoP-Refresh` is removed before the request reaches the upstream, and so are the
expired access token and its `DPoP` proof: the upstream reads the claims of the new token from
`x-user-claims`.

A refresh token kept in an `HttpOnly` cookie never reaches JavaScript; a public client's refresh
token is also bound to its key by the authorization server, so a copied cookie does not refresh
without the private key.

Without a `refresh` block the client refreshes directly at the token endpoint, with the same
proof and the form body of RFC 6749:

```
POST /oauth/token HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded
DPoP: <proof with htm=POST, htu=https://auth.example.com/oauth/token, no ath>

grant_type=refresh_token&refresh_token=...&client_id=...
```

A Bearer session in cookies is refreshed by the gateway without any proof, inside the request,
as described in [Authentication](/authentication#refresh-tokens).

## Nonces

An authorization server may require a nonce in the proof (RFC 9449 §8). It then answers
`400` with `{"error": "use_dpop_nonce"}` and a `DPoP-Nonce` header; the client repeats the
request with a new proof that carries `nonce`. A resource server signals the same with `401`,
`WWW-Authenticate: DPoP error="use_dpop_nonce"` and `DPoP-Nonce`.

Ophan does not issue nonces itself. When the authorization server asks for one during a
refresh, the gateway answers `401` with its `DPoP-Nonce`, `error="use_dpop_nonce"` and
`refresh_htu`, and the client signs a new `DPoP-Refresh` proof with that nonce. The recipes
below handle every case and keep the last nonce per origin.

## Browsers

### CORS

A browser app on another origin sends `DPoP` and `DPoP-Refresh` as custom headers, sends the
refresh cookie, and must read `DPoP-Nonce`, `WWW-Authenticate` and the new access token, so the
[CORS policy](/cors-headers) allows and exposes them:

```hcl
policy cors "web" {
    allow_origins     = ["https://app.example.com"]
    allow_credentials = true
    allow_headers     = ["Authorization", "DPoP", "DPoP-Refresh", "Content-Type"]
    expose_headers    = ["DPoP-Nonce", "WWW-Authenticate", "X-Access-Token"]
}
```

### A non-extractable key with WebCrypto

`generateKey` with `extractable: false` creates a private key that JavaScript can use to sign
but can never read or export, not even through an XSS. The `CryptoKeyPair` can be stored in
IndexedDB as is, so the same key survives reloads; the refresh token is bound to it.

```js
// dpop.js
const encoder = new TextEncoder();

const base64url = (bytes) =>
    btoa(String.fromCharCode(...new Uint8Array(bytes)))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

const encodeJson = (value) => base64url(encoder.encode(JSON.stringify(value)));

function keyStore() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open("dpop", 1);
        request.onupgradeneeded = () => request.result.createObjectStore("keys");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

async function readKeys() {
    const db = await keyStore();
    return new Promise((resolve, reject) => {
        const request = db.transaction("keys").objectStore("keys").get("current");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

async function writeKeys(keys) {
    const db = await keyStore();
    return new Promise((resolve, reject) => {
        const tx = db.transaction("keys", "readwrite");
        tx.objectStore("keys").put(keys, "current");
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
    });
}

let keysPromise;

export function dpopKeys() {
    keysPromise ??= (async () => {
        const stored = await readKeys();
        if (stored) return stored;

        const keys = await crypto.subtle.generateKey(
            { name: "ECDSA", namedCurve: "P-256" },
            false, // the private key cannot be exported
            ["sign", "verify"],
        );
        await writeKeys(keys);
        return keys;
    })();
    return keysPromise;
}

export async function createProof({ method, url, accessToken, nonce }) {
    const { privateKey, publicKey } = await dpopKeys();
    const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", publicKey);
    const target = new URL(url, location.href);

    const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } };
    const payload = {
        jti: crypto.randomUUID(),
        htm: method.toUpperCase(),
        htu: target.origin + target.pathname,
        iat: Math.floor(Date.now() / 1000),
    };
    if (accessToken) {
        payload.ath = base64url(await crypto.subtle.digest("SHA-256", encoder.encode(accessToken)));
    }
    if (nonce) {
        payload.nonce = nonce;
    }

    const signingInput = `${encodeJson(header)}.${encodeJson(payload)}`;
    // WebCrypto returns the raw r || s signature that JWS ES256 expects
    const signature = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        privateKey,
        encoder.encode(signingInput),
    );
    return `${signingInput}.${base64url(signature)}`;
}

const nonces = new Map();

export function rememberNonce(url, headers) {
    const nonce = headers.get("DPoP-Nonce");
    if (nonce) nonces.set(new URL(url, location.href).origin, nonce);
}

export function nonceFor(url) {
    return nonces.get(new URL(url, location.href).origin);
}
```

### Refreshing through the gateway

The access token lives in memory and the refresh token in the gateway's `HttpOnly` cookie. A
`401` that names `refresh_htu` is answered with a second proof for that URL.

```js
// challenge.js
export function challengeOf(headers) {
    const value = headers.get("WWW-Authenticate") ?? "";
    const param = (name) => value.match(new RegExp(`${name}="([^"]*)"`))?.[1];
    return { error: param("error"), refreshHtu: param("refresh_htu") };
}
```

### Signing every `fetch`

A new proof for every request and every retry: a proof is single-use.

```js
// api.js
import { challengeOf } from "./challenge.js";
import { createProof, nonceFor, rememberNonce } from "./dpop.js";

let accessToken = null; // set after sign-in

export async function dpopFetch(input, init = {}) {
    const request = new Request(input, { credentials: "include", ...init });

    const send = async (refreshHtu) => {
        const headers = new Headers(request.headers);
        headers.set("Authorization", `DPoP ${accessToken}`);
        headers.set(
            "DPoP",
            await createProof({ method: request.method, url: request.url, accessToken, nonce: nonceFor(request.url) }),
        );
        if (refreshHtu) {
            headers.set("DPoP-Refresh", await createProof({ method: "POST", url: refreshHtu, nonce: nonceFor(refreshHtu) }));
        }

        const response = await fetch(new Request(request.clone(), { headers }));
        rememberNonce(refreshHtu && response.status === 401 ? refreshHtu : request.url, response.headers);
        accessToken = response.headers.get("X-Access-Token") ?? accessToken;
        return response;
    };

    let response = await send();
    for (let retry = 0; retry < 2 && response.status === 401; retry++) {
        const { error, refreshHtu } = challengeOf(response.headers);
        if (error !== "use_dpop_nonce" && !refreshHtu) break;
        response = await send(refreshHtu);
    }
    return response;
}

// const orders = await dpopFetch("https://api.example.com/orders?page=2").then((r) => r.json());
```

The loop retries at most twice: once with the refresh proof, and once more when the
authorization server asks for a nonce.

### axios interceptors

The request interceptor signs each request, retries included, and adds the refresh proof when
the previous answer named `refresh_htu`; the response interceptor keeps the new access token
and retries.

```js
// api.js
import axios from "axios";
import { challengeOf } from "./challenge.js";
import { createProof, nonceFor, rememberNonce } from "./dpop.js";

let accessToken = null; // set after sign-in

export const api = axios.create({ baseURL: "https://api.example.com", withCredentials: true });

api.interceptors.request.use(async (config) => {
    const url = new URL(api.getUri(config), location.href);

    config.headers.set("Authorization", `DPoP ${accessToken}`);
    config.headers.set(
        "DPoP",
        await createProof({ method: config.method ?? "get", url: url.href, accessToken, nonce: nonceFor(url.href) }),
    );
    if (config._refreshHtu) {
        const htu = config._refreshHtu;
        config.headers.set("DPoP-Refresh", await createProof({ method: "POST", url: htu, nonce: nonceFor(htu) }));
    }
    return config;
});

api.interceptors.response.use(
    (response) => {
        rememberNonce(api.getUri(response.config), new Headers(response.headers));
        accessToken = response.headers["x-access-token"] ?? accessToken;
        return response;
    },
    async (error) => {
        const { config, response } = error;
        if (!response || response.status !== 401 || (config._dpopRetries ?? 0) >= 2) throw error;

        const headers = new Headers(response.headers);
        const { error: code, refreshHtu } = challengeOf(headers);
        rememberNonce(config._refreshHtu ?? api.getUri(config), headers);
        if (code !== "use_dpop_nonce" && !refreshHtu) throw error;

        config._dpopRetries = (config._dpopRetries ?? 0) + 1;
        config._refreshHtu = refreshHtu ?? config._refreshHtu;
        return api(config); // the request interceptor signs new proofs
    },
);

// const { data } = await api.get("/orders", { params: { page: 2 } });
```

## Android (Kotlin)

The key lives in the Android Keystore: the private key is generated inside it and never
leaves it (`setIsStrongBoxBacked(true)` puts it in a secure element where available). The
Keystore signs in DER, while JWS needs the raw `r || s`, so the proof converts it.

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import okhttp3.HttpUrl
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID

object DpopKeys {
    private const val ALIAS = "dpop"

    fun keyPair(): KeyPair {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry)?.let {
            return KeyPair(it.certificate.publicKey, it.privateKey)
        }

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.initialize(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        )
        return generator.generateKeyPair()
    }
}

class DpopProofs(private val keys: KeyPair = DpopKeys.keyPair()) {
    private val jwk = (keys.public as ECPublicKey).w.let { point ->
        JSONObject()
            .put("kty", "EC")
            .put("crv", "P-256")
            .put("x", base64url(unsigned32(point.affineX)))
            .put("y", base64url(unsigned32(point.affineY)))
    }

    fun create(method: String, url: HttpUrl, accessToken: String? = null, nonce: String? = null): String {
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("jwk", jwk)
        val payload = JSONObject()
            .put("jti", UUID.randomUUID().toString())
            .put("htm", method)
            .put("htu", url.newBuilder().query(null).fragment(null).build().toString())
            .put("iat", System.currentTimeMillis() / 1000)
        accessToken?.let { payload.put("ath", base64url(sha256(it))) }
        nonce?.let { payload.put("nonce", it) }

        val signingInput = "${base64url(header.toString().toByteArray())}.${base64url(payload.toString().toByteArray())}"
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(signingInput.toByteArray())
            sign()
        }
        return "$signingInput.${base64url(derToJose(der))}"
    }

    private fun sha256(value: String) = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())

    private fun base64url(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun unsigned32(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        return when {
            bytes.size == 32 -> bytes
            bytes.size > 32 -> bytes.copyOfRange(bytes.size - 32, bytes.size)
            else -> ByteArray(32 - bytes.size) + bytes
        }
    }

    // DER: 0x30 len 0x02 rLen r 0x02 sLen s (short lengths for P-256)
    private fun derToJose(der: ByteArray): ByteArray {
        val rLength = der[3].toInt()
        val r = BigInteger(1, der.copyOfRange(4, 4 + rLength))
        val sLength = der[5 + rLength].toInt()
        val s = BigInteger(1, der.copyOfRange(6 + rLength, 6 + rLength + sLength))
        return unsigned32(r) + unsigned32(s)
    }
}
```

### An OkHttp interceptor

The interceptor signs every request and answers a `401` that names `refresh_htu` with a second
proof for that URL; the refresh token stays in the gateway's cookie, kept by OkHttp's
`CookieJar`. OkHttp's `Authenticator` is not used because its retries skip application
interceptors and would resend the old proof.

```kotlin
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import java.util.concurrent.ConcurrentHashMap

class Nonces {
    private val byHost = ConcurrentHashMap<String, String>()
    fun of(url: HttpUrl): String? = byHost[url.host]
    fun remember(url: HttpUrl, response: Response) {
        response.header("DPoP-Nonce")?.let { byHost[url.host] = it }
    }
}

class DpopInterceptor(
    private val proofs: DpopProofs,
    private val nonces: Nonces,
    @Volatile var accessToken: String, // set after sign-in
) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        var refreshHtu: HttpUrl? = null
        var response = send(chain, request, null)

        repeat(2) {
            if (response.code != 401) return response
            val challenge = response.header("WWW-Authenticate").orEmpty()
            refreshHtu = param(challenge, "refresh_htu")?.toHttpUrl() ?: refreshHtu
            if (param(challenge, "error") != "use_dpop_nonce" && param(challenge, "refresh_htu") == null) return response

            response.close()
            response = send(chain, request, refreshHtu)
        }
        return response
    }

    private fun send(chain: Interceptor.Chain, request: Request, refreshHtu: HttpUrl?): Response {
        val token = accessToken
        val signed = request.newBuilder()
            .header("Authorization", "DPoP $token")
            .header("DPoP", proofs.create(request.method, request.url, token, nonces.of(request.url)))
        refreshHtu?.let { signed.header("DPoP-Refresh", proofs.create("POST", it, nonce = nonces.of(it))) }

        val response = chain.proceed(signed.build())
        nonces.remember(if (refreshHtu != null && response.code == 401) refreshHtu else request.url, response)
        response.header("X-Access-Token")?.let { accessToken = it }
        return response
    }

    private fun param(challenge: String, name: String): String? =
        Regex("""$name="([^"]*)"""").find(challenge)?.groupValues?.get(1)
}

// val proofs = DpopProofs()
// val dpop = DpopInterceptor(proofs, Nonces(), accessToken = signedInToken)
// val api = OkHttpClient.Builder().cookieJar(persistentCookieJar).addInterceptor(dpop).build()
```

## JVM (Java)

A backend that calls an API protected with DPoP. The JDK signs ES256 directly in the JWS
format with `SHA256withECDSAinP1363Format`. The key is generated in memory and never written
anywhere; for a hardware key, load it from a PKCS#11 provider instead. The
[Nimbus OAuth 2.0 SDK](https://connect2id.com/products/nimbus-oauth-openid-connect-sdk) also
ships a DPoP proof factory.

```java
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class Dpop {
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private final KeyPair keys;
    private final String jwk;
    private final Map<String, String> nonces = new ConcurrentHashMap<>();

    public Dpop(KeyPair keys) {
        this.keys = keys;
        var point = ((ECPublicKey) keys.getPublic()).getW();
        this.jwk = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"%s\",\"y\":\"%s\"}".formatted(
            BASE64URL.encodeToString(unsigned32(point.getAffineX())),
            BASE64URL.encodeToString(unsigned32(point.getAffineY())));
    }

    public static KeyPair generateKeys() throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    public String proof(String method, URI uri, String accessToken) throws GeneralSecurityException {
        var htu = uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath();
        var payload = new StringBuilder()
            .append("{\"jti\":\"").append(UUID.randomUUID())
            .append("\",\"htm\":\"").append(method)
            .append("\",\"htu\":\"").append(htu)
            .append("\",\"iat\":").append(Instant.now().getEpochSecond());
        if (accessToken != null) {
            var digest = MessageDigest.getInstance("SHA-256").digest(accessToken.getBytes(StandardCharsets.US_ASCII));
            payload.append(",\"ath\":\"").append(BASE64URL.encodeToString(digest)).append('"');
        }
        var nonce = nonces.get(uri.getRawAuthority());
        if (nonce != null) {
            payload.append(",\"nonce\":\"").append(nonce).append('"');
        }
        payload.append('}');

        var header = "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + jwk + "}";
        var signingInput = encode(header) + "." + encode(payload.toString());

        var signer = Signature.getInstance("SHA256withECDSAinP1363Format");
        signer.initSign(keys.getPrivate());
        signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + BASE64URL.encodeToString(signer.sign());
    }

    /** Sends a request with DPoP, retrying once when the server asks for a nonce. */
    public HttpResponse<String> send(HttpClient client, HttpRequest.Builder builder, String method, URI uri, String accessToken)
            throws Exception {
        HttpResponse<String> response = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            var request = builder.copy()
                .uri(uri)
                .header("Authorization", "DPoP " + accessToken)
                .header("DPoP", proof(method, uri, accessToken))
                .build();
            response = client.send(request, HttpResponse.BodyHandlers.ofString());
            response.headers().firstValue("DPoP-Nonce").ifPresent(n -> nonces.put(uri.getRawAuthority(), n));

            var challenge = response.headers().firstValue("WWW-Authenticate").orElse("");
            if (response.statusCode() != 401 || !challenge.contains("use_dpop_nonce")) {
                break;
            }
        }
        return response;
    }

    private static String encode(String json) {
        return BASE64URL.encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] unsigned32(BigInteger value) {
        var bytes = value.toByteArray();
        if (bytes.length == 32) return bytes;
        if (bytes.length > 32) return Arrays.copyOfRange(bytes, bytes.length - 32, bytes.length);
        var padded = new byte[32];
        System.arraycopy(bytes, 0, padded, 32 - bytes.length, bytes.length);
        return padded;
    }
}

// var dpop = new Dpop(Dpop.generateKeys());
// var uri = URI.create("https://api.example.com/orders");
// var response = dpop.send(HttpClient.newHttpClient(), HttpRequest.newBuilder().GET(), "GET", uri, accessToken);
```

To refresh through the gateway, repeat a request answered with a `refresh_htu` challenge,
adding `DPoP-Refresh` with `dpop.proof("POST", URI.create(refreshHtu), null)` (no `ath`),
and keep the access token of the `X-Access-Token` answer. Without a `refresh` block, send the
same proof to the token endpoint with the form body of [Refresh Tokens](#refresh-tokens).

## Checklist

- One key pair per client installation, kept for as long as its refresh token lives.
- A new proof for every request and every retry; never reuse one.
- `htu` without query or fragment; `htm` in upper case.
- `ath` on requests to the API, not on proofs for the token endpoint (`DPoP-Refresh`).
- Synchronized clocks: Ophan accepts proofs up to 5 minutes old or ahead.
- CORS that allows `DPoP` and `DPoP-Refresh`, and exposes `WWW-Authenticate`, `DPoP-Nonce`
  and the header the new access token is injected into.
- A custom `sources` block keeps the `DPoP` scheme: `header { name = "Authorization" }`
  without a prefix. A token read from a cookie or a header without a scheme is a DPoP token
  when the request carries a `DPoP` proof.

The full protocol is in [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449).
