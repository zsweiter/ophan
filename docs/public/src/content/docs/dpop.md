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

Ophan checks DPoP on every request that reaches a route with an `auth` policy. The client does
the rest: it owns the key, signs the proofs and refreshes its tokens.

## Policy

```hcl
policy auth "api" {
    issuer   = "https://auth.example.com"
    audience = "api"

    dpop_proof = "required"   # auto | required | disabled

    sources {
        header { name = "Authorization" }   # no prefix: accepts both "DPoP" and "Bearer"
    }
}
```

| `dpop_proof`      | `Authorization: DPoP …`              | `Authorization: Bearer …`                                 |
| ----------------- | ------------------------------------ | --------------------------------------------------------- |
| `auto` (default)  | Accepted with a valid `DPoP` proof   | Accepted, unless the token is DPoP-bound (`cnf.jkt`)      |
| `required`        | Accepted with a valid `DPoP` proof   | Rejected                                                  |
| `disabled`        | Rejected                             | Accepted, unless the token is DPoP-bound                  |

Declare the `Authorization` source **without a prefix**. A source with `prefix = "Bearer "`,
which is also the default when the policy has no `sources` block, only reads the `Bearer`
scheme, so `Authorization: DPoP …` reaches the gateway as a request without a token.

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

Refreshing a DPoP-bound session is the **client's** job. The token request needs its own
proof, signed with the same private key, for `POST` to the token endpoint (RFC 9449 §5):

```
POST /oauth/token HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded
DPoP: <proof with htm=POST, htu=https://auth.example.com/oauth/token, no ath>

grant_type=refresh_token&refresh_token=...&client_id=...
```

For public clients (browsers, mobile apps) the authorization server also binds the refresh
token to the key, so only the client that holds it can refresh.

Do not combine DPoP with the gateway's [`refresh` block](/authentication#refresh-tokens).
The gateway cannot sign a proof for the client's key, and the `DPoP` header of the API
request it would pass on was signed for that request (`htm`, `htu`, `ath`), not for the token
endpoint, so an authorization server that follows RFC 9449 rejects it. The `refresh` block is
for Bearer sessions kept in cookies.

## Nonces

An authorization server may require a nonce in the proof (RFC 9449 §8). It then answers
`400` with `{"error": "use_dpop_nonce"}` and a `DPoP-Nonce` header; the client repeats the
request with a new proof that carries `nonce`. A resource server signals the same with `401`,
`WWW-Authenticate: DPoP error="use_dpop_nonce"` and `DPoP-Nonce`. Ophan does not issue
nonces itself, but the recipes below handle both cases, and keep the last nonce per origin.

## Browsers

### CORS

A browser app on another origin sends `DPoP` as a custom header and must read `DPoP-Nonce`
and `WWW-Authenticate`, so the [CORS policy](/cors-headers) allows and exposes them:

```hcl
policy cors "web" {
    allow_origins  = ["https://app.example.com"]
    allow_headers  = ["Authorization", "DPoP", "Content-Type"]
    expose_headers = ["DPoP-Nonce", "WWW-Authenticate"]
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

### Refreshing with a proof

```js
// tokens.js
import { createProof, nonceFor, rememberNonce } from "./dpop.js";

const TOKEN_ENDPOINT = "https://auth.example.com/oauth/token";
const CLIENT_ID = "web-app";

let accessToken = null;
let refreshToken = null;
let refreshing = null;

export const tokens = {
    access: () => accessToken,

    set(response) {
        accessToken = response.access_token;
        refreshToken = response.refresh_token ?? refreshToken;
    },

    // concurrent 401s share one refresh
    refresh() {
        refreshing ??= refreshOnce().finally(() => (refreshing = null));
        return refreshing;
    },
};

async function refreshOnce() {
    if (!refreshToken) return false;

    const post = async () =>
        fetch(TOKEN_ENDPOINT, {
            method: "POST",
            headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                DPoP: await createProof({ method: "POST", url: TOKEN_ENDPOINT, nonce: nonceFor(TOKEN_ENDPOINT) }),
            },
            body: new URLSearchParams({
                grant_type: "refresh_token",
                refresh_token: refreshToken,
                client_id: CLIENT_ID,
            }),
        });

    let response = await post();
    rememberNonce(TOKEN_ENDPOINT, response.headers);

    if (response.status === 400 && response.headers.has("DPoP-Nonce")) {
        const { error } = await response.clone().json().catch(() => ({}));
        if (error === "use_dpop_nonce") {
            response = await post();
            rememberNonce(TOKEN_ENDPOINT, response.headers);
        }
    }

    if (!response.ok) return false;
    tokens.set(await response.json()); // token_type is "DPoP"
    return true;
}
```

### Signing every `fetch`

A new proof for every request and every retry: a proof is single-use.

```js
// api.js
import { createProof, nonceFor, rememberNonce } from "./dpop.js";
import { tokens } from "./tokens.js";

const isNonceChallenge = (response) =>
    response.headers.has("DPoP-Nonce") &&
    (response.headers.get("WWW-Authenticate") ?? "").includes("use_dpop_nonce");

export async function dpopFetch(input, init = {}) {
    const request = new Request(input, init);

    const send = async () => {
        const accessToken = tokens.access();
        const headers = new Headers(request.headers);
        headers.set("Authorization", `DPoP ${accessToken}`);
        headers.set(
            "DPoP",
            await createProof({ method: request.method, url: request.url, accessToken, nonce: nonceFor(request.url) }),
        );

        const response = await fetch(new Request(request.clone(), { headers }));
        rememberNonce(request.url, response.headers);
        return response;
    };

    let response = await send();
    if (response.status === 401 && isNonceChallenge(response)) {
        response = await send();
    }
    if (response.status === 401 && (await tokens.refresh())) {
        response = await send();
    }
    return response;
}

// const orders = await dpopFetch("https://api.example.com/orders?page=2").then((r) => r.json());
```

### axios interceptors

The request interceptor signs each request, retries included; the response interceptor
retries once after a nonce challenge or a refresh.

```js
// api.js
import axios from "axios";
import { createProof, nonceFor, rememberNonce } from "./dpop.js";
import { tokens } from "./tokens.js";

export const api = axios.create({ baseURL: "https://api.example.com" });

api.interceptors.request.use(async (config) => {
    const url = new URL(api.getUri(config), location.href);
    const accessToken = tokens.access();

    config.headers.set("Authorization", `DPoP ${accessToken}`);
    config.headers.set(
        "DPoP",
        await createProof({ method: config.method ?? "get", url: url.href, accessToken, nonce: nonceFor(url.href) }),
    );
    return config;
});

api.interceptors.response.use(
    (response) => {
        rememberNonce(api.getUri(response.config), new Headers(response.headers));
        return response;
    },
    async (error) => {
        const { config, response } = error;
        if (!response || config._dpopRetried) throw error;

        const headers = new Headers(response.headers);
        rememberNonce(api.getUri(config), headers);

        const nonceChallenge = headers.has("DPoP-Nonce") && (headers.get("WWW-Authenticate") ?? "").includes("use_dpop_nonce");
        if (response.status === 401 && (nonceChallenge || (await tokens.refresh()))) {
            config._dpopRetried = true;
            return api(config); // the request interceptor signs a new proof
        }
        throw error;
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

### Refresh and an OkHttp interceptor

The token store refreshes with its own proof and a client without the interceptor. The
interceptor signs every request and retries once after a nonce challenge or a refresh;
OkHttp's `Authenticator` is not used because its retries skip application interceptors and
would resend the old proof.

```kotlin
import okhttp3.FormBody
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

class Nonces {
    private val byHost = ConcurrentHashMap<String, String>()
    fun of(url: HttpUrl): String? = byHost[url.host]
    fun remember(response: Response) {
        response.header("DPoP-Nonce")?.let { byHost[response.request.url.host] = it }
    }
}

class TokenStore(
    private val http: OkHttpClient,
    private val proofs: DpopProofs,
    private val nonces: Nonces,
    private val tokenEndpoint: HttpUrl,
    private val clientId: String,
) {
    @Volatile var accessToken: String = ""
        private set
    @Volatile private var refreshToken: String = ""

    fun set(json: JSONObject) {
        accessToken = json.getString("access_token")
        refreshToken = json.optString("refresh_token", refreshToken)
    }

    @Synchronized
    fun refresh(failedToken: String): Boolean {
        if (accessToken != failedToken) return true // another thread already refreshed
        if (refreshToken.isEmpty()) return false

        fun post(): Response {
            val form = FormBody.Builder()
                .add("grant_type", "refresh_token")
                .add("refresh_token", refreshToken)
                .add("client_id", clientId)
                .build()
            val request = Request.Builder()
                .url(tokenEndpoint)
                .header("DPoP", proofs.create("POST", tokenEndpoint, nonce = nonces.of(tokenEndpoint)))
                .post(form)
                .build()
            return http.newCall(request).execute().also(nonces::remember)
        }

        var response = post()
        if (response.code == 400 && response.header("DPoP-Nonce") != null) { // use_dpop_nonce
            response.close()
            response = post()
        }
        response.use {
            if (!it.isSuccessful) return false
            set(JSONObject(it.body?.string() ?: return false))
            return true
        }
    }
}

class DpopInterceptor(
    private val proofs: DpopProofs,
    private val tokens: TokenStore,
    private val nonces: Nonces,
) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()

        var token = tokens.accessToken
        var response = chain.proceed(sign(request, token))

        if (response.code == 401 && isNonceChallenge(response)) {
            response.close()
            response = chain.proceed(sign(request, token))
        }
        if (response.code == 401 && tokens.refresh(token)) {
            response.close()
            token = tokens.accessToken
            response = chain.proceed(sign(request, token))
        }
        return response
    }

    private fun sign(request: Request, token: String): Request =
        request.newBuilder()
            .header("Authorization", "DPoP $token")
            .header("DPoP", proofs.create(request.method, request.url, token, nonces.of(request.url)))
            .build()

    private fun isNonceChallenge(response: Response): Boolean {
        nonces.remember(response)
        return response.header("DPoP-Nonce") != null &&
            response.header("WWW-Authenticate").orEmpty().contains("use_dpop_nonce")
    }
}

// val proofs = DpopProofs()
// val nonces = Nonces()
// val tokens = TokenStore(OkHttpClient(), proofs, nonces, "https://auth.example.com/oauth/token".toHttpUrl(), "mobile-app")
// val api = OkHttpClient.Builder().addInterceptor(DpopInterceptor(proofs, tokens, nonces)).build()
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

The refresh request follows the same shape: `POST` to the token endpoint with
`dpop.proof("POST", tokenEndpoint, null)` (no `ath`) and the form body of
[Refresh Tokens](#refresh-tokens).

## Checklist

- One key pair per client installation, kept for as long as its refresh token lives.
- A new proof for every request and every retry; never reuse one.
- `htu` without query or fragment; `htm` in upper case.
- `ath` on requests to the API, not on requests to the token endpoint.
- Synchronized clocks: Ophan accepts proofs up to 5 minutes old or ahead.
- The `Authorization` source without a `Bearer` prefix, and CORS that allows `DPoP`.

The full protocol is in [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449).
