# jwt

[![Go Reference](https://pkg.go.dev/badge/github.com/NyeKo-ItL/jwt.svg)](https://pkg.go.dev/github.com/NyeKo-ItL/jwt)
[![Latest release](https://img.shields.io/github/v/release/NyeKo-ItL/jwt?display_name=tag&sort=semver)](https://github.com/NyeKo-ItL/jwt/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/NyeKo-ItL/jwt/actions/workflows/ci.yml/badge.svg)](https://github.com/NyeKo-ItL/jwt/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/NyeKo-ItL/jwt/graph/badge.svg?token=9IQF77HVZA)](https://codecov.io/gh/NyeKo-ItL/jwt)
[![Scheduled fuzzing](https://github.com/NyeKo-ItL/jwt/actions/workflows/fuzz.yml/badge.svg)](https://github.com/NyeKo-ItL/jwt/actions/workflows/fuzz.yml)
[![Release](https://github.com/NyeKo-ItL/jwt/actions/workflows/release.yml/badge.svg)](https://github.com/NyeKo-ItL/jwt/actions/workflows/release.yml)

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/NyeKo-ItL/jwt/badge)](https://securityscorecards.dev/viewer/?uri=github.com/NyeKo-ItL/jwt)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14616/badge)](https://www.bestpractices.dev/projects/14616)
[![CodeQL](https://github.com/NyeKo-ItL/jwt/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/NyeKo-ItL/jwt/actions/workflows/github-code-scanning/codeql)
[![Security scans](https://github.com/NyeKo-ItL/jwt/actions/workflows/security.yml/badge.svg)](https://github.com/NyeKo-ItL/jwt/actions/workflows/security.yml)
[![Dependabot Updates](https://github.com/NyeKo-ItL/jwt/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/NyeKo-ItL/jwt/actions/workflows/dependabot/dependabot-updates)

A single-package JWT / JOSE library for Go with secure defaults: JWS signing
and verification, JWE encryption, JWK / JWKS handling with pluggable key
resolution, OpenID Connect and provider claim sets, the RFC 9068 access-token
profile, the RFC 9999 `cmw` attestation claim, opaque tokens, revocation, and an RFC 6750 HTTP bearer adapter.

- **One import path, no third-party runtime dependencies.** Standard library only.
- **Hard to misuse.** Algorithm allowlists are mandatory, `alg: none` cannot be
  expressed, audience is enforced, `crit` is honored, and untrusted JSON and
  base64url are decoded strictly.
- **Checked against the standards.** RFC test vectors, interoperability tests
  against `golang-jwt/jwt/v5` and `go-jose/go-jose/v4`, continuous fuzzing, and a
  requirement-by-requirement [compliance matrix](COMPLIANCE.md).

> **Status: stable, used in production.** The v1 API follows Semantic Versioning.
> Changes are listed in the [CHANGELOG](CHANGELOG.md). Requires **Go 1.27.5** or later.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Usage](#usage)
  - [Reusable options](#reusable-options)
  - [OAuth 2.0 access tokens (RFC 9068)](#oauth-20-access-tokens-rfc-9068)
  - [Attestation CMW claim (RFC 9999)](#attestation-cmw-claim-rfc-9999)
  - [Selective disclosure (SD-JWT, RFC 9901)](#selective-disclosure-sd-jwt-rfc-9901)
  - [Verifiable credentials (SD-JWT VC)](#verifiable-credentials-sd-jwt-vc)
  - [OpenID Connect ID tokens over JWKS](#openid-connect-id-tokens-over-jwks)
  - [Encrypted tokens (JWE)](#encrypted-tokens-jwe)
  - [HTTP middleware (RFC 6750)](#http-middleware-rfc-6750)
  - [Publishing a JWKS](#publishing-a-jwks)
  - [Keys, opaque tokens and revocation](#keys-opaque-tokens-and-revocation)
  - [Errors](#errors)
- [Supported algorithms](#supported-algorithms)
- [Security model](#security-model)
- [Standards](#standards)
- [Project](#project)

## Install

```sh
go get github.com/NyeKo-ItL/jwt
```

## Quick start

A claims value is any struct that marshals to a JSON object. Embed
`jwt.RegisteredClaims` to get `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`
and `cnf`, and give every other field an exact `json` tag. Member names are
matched case-sensitively.

```go
type MyClaims struct {
    jwt.RegisteredClaims
    Role string `json:"role,omitempty"`
}

// Issue
signer, _ := jwt.NewEd25519Signer(priv, "key-1") // kid is optional
token, _ := jwt.Sign(MyClaims{
    RegisteredClaims: jwt.RegisteredClaims{
        Issuer:    "https://auth.example.com",
        Audience:  jwt.Audience{"https://api.example.com"},
        ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
    },
    Role: "admin",
}, signer)

// Verify
keys := jwt.StaticKeyProvider(jwt.FromEd25519PublicKey(pub, "key-1"))

var claims MyClaims
err := jwt.Parse(ctx, token, &claims, keys,
    jwt.WithAllowedAlgorithms(jwt.Ed25519), // mandatory
    jwt.WithIssuer("https://auth.example.com"),
    jwt.WithAudience("https://api.example.com"),
)
```

`Parse` always checks the signature, `exp` and `nbf`. It rejects a token that
carries an `aud` claim unless `WithAudience` names one of its values
([RFC 7519 §4.1.3](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3)).

`jwt.ParseInsecure` decodes a payload **without verifying anything**. Use it
only to inspect a token you will not trust, for example to look up a session by
the `jti` of an expired token.

## Usage

Every snippet below is also a compiled, tested example in
[`example_test.go`](example_test.go), shown on
[pkg.go.dev](https://pkg.go.dev/github.com/NyeKo-ItL/jwt#pkg-examples). Runnable
programs live in [`examples/`](examples).

### Reusable options

Declare a policy once as `jwt.ParseOptions` and combine it with per-call `With*`
options. Options apply left to right; the allowlists and required claims merge.

```go
var apiOpts = jwt.ParseOptions{
    AllowedAlgorithms: []jwt.Algorithm{jwt.Ed25519},
    Issuer:            "https://auth.example.com",
}

err := jwt.Parse(ctx, token, &claims, keys, apiOpts, jwt.WithAudience("orders"))
```

| Option                                                               | Effect                                                                                                                                            |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `WithAllowedAlgorithms(...)`                                         | **Required.** Accepted JWS `alg` values; `none` is never accepted; a key without `alg` is rejected when several compatible algorithms are allowed |
| `WithIssuer(iss)`                                                    | `iss` must equal `iss`                                                                                                                            |
| `WithAudience(aud)`                                                  | `aud` must contain `aud`; a token without `aud` is rejected                                                                                       |
| `WithoutAudienceCheck()`                                             | Accept a token whose `aud` names someone else — only for components that are not the recipient                                                    |
| `WithRequiredType(typ)`                                              | `typ` header must match, e.g. `jwt.AccessTokenType` ([RFC 8725 §3.11](https://www.rfc-editor.org/rfc/rfc8725#section-3.11))                       |
| `WithRequiredClaims(names...)`                                       | Each named claim must be present                                                                                                                  |
| `WithLeeway(d)`                                                      | Clock-skew allowance for `exp` / `nbf` (default 0)                                                                                                |
| `WithClock(now)`                                                     | Time source for all time checks                                                                                                                   |
| `WithAllowedKeyAlgorithms(...)`, `WithAllowedContentAlgorithms(...)` | **Required for `DecryptClaims`.** JWE `alg` / `enc` allowlists                                                                                    |
| `WithVerifierProvider(provider)`                                     | Resolve a custom `Verifier` by `alg`/`kid`, e.g. from an HSM or KMS                                                                               |
| `MiddlewareOptions{Realm, OnError}`                                  | `Middleware` only                                                                                                                                 |

### OAuth 2.0 access tokens (RFC 9068)

```go
// Authorization server: typ MUST be "at+jwt"
token, _ := jwt.Sign(jwt.AccessTokenClaims{
    RegisteredClaims: jwt.RegisteredClaims{
        Issuer:    iss,
        Subject:   userID,
        Audience:  jwt.Audience{resource},
        IssuedAt:  jwt.NewNumericDate(now),
        ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
        ID:        tokenID, // jti is REQUIRED by RFC 9068
    },
    ClientID: clientID,
    Scope:    "orders:read",
}, signer, jwt.WithType(jwt.AccessTokenType))

// Resource server: all RFC 9068 §4 checks
var at jwt.AccessTokenClaims
err := jwt.Parse(ctx, token, &at, keys,
    jwt.WithAllowedAlgorithms(jwt.ES256),
    jwt.WithRequiredType(jwt.AccessTokenType),
    jwt.WithIssuer(iss),
    jwt.WithAudience(resource),
)
if err == nil {
    err = jwt.ValidateAccessTokenClaims(at) // iss, exp, aud, sub, client_id, iat, jti present
}
```

### Attestation CMW claim (RFC 9999)

The RATS Conceptual Message Wrapper travels in the registered `cmw` claim as a
JSON record (`[media-type, base64url-value, ind?]`) or a collection (an object
of labelled CMWs). `CMWClaims` models the claim; `ParseCMW` validates the
RFC 9999 §6 CDDL strictly (media types, unpadded base64url, `ind` bitmap,
`__cmwc_t` URI/OID, duplicate members, nesting depth). Errors wrap
`ErrInvalidClaim`.

```go
var claims jwt.CMWClaims
err := jwt.Parse(ctx, token, &claims, keys, jwt.WithAllowedAlgorithms(jwt.ES256))
if err == nil && claims.CMW != nil && claims.CMW.Collection != nil {
    evidence := claims.CMW.Collection.Members["attester A"].Record
    if evidence != nil && evidence.Indicator != nil && *evidence.Indicator&jwt.CMWEvidence != 0 {
        // evidence.Type is the media type, evidence.Value the decoded bytes
    }
}
```

A CMW can also be signed on its own as a JWS (RFC 9999 §4.2). The payload is the
CMW, not a JWT Claims Set, and `cty` is `application/cmw+json`:

```go
token, err := jwt.SignCMW(cmw, signer)

cmw, err := jwt.ParseSignedCMW(ctx, token, keys, jwt.WithAllowedAlgorithms(jwt.ES256))
```

`ParseSignedCMW` keeps every `Parse` defence (mandatory algorithm allowlist,
key lookup by `kid` only, no `none`), requires the `cty`, and skips the JWT
`exp` / `iss` / `aud` checks, which do not apply to a CMW. Only the compact
serialization is supported. The CBOR forms (CWT `cmw`, CBOR tags, X.509
extension, COSE signing) are out of scope for a JWT library.

### Selective disclosure (SD-JWT, RFC 9901)

`SignSDJWT` replaces chosen claims with salted digests and returns the
Issuer-signed JWT plus the Disclosures that reveal them. The Holder reveals a
subset with `Present`, and proves possession of its key with `WithKeyBinding`.
`VerifySDJWT` is the Verifier side.

```go
issued, err := jwt.SignSDJWT(claims, issuerSigner, jwt.SDOptions{
    Disclosable: []string{"/email", "/address/locality"}, // JSON Pointers
    Decoys:      map[string]int{"": 2},                   // hide the claim count
    HolderKey:   &holderKey,                              // cnf.jwk, for Key Binding
})

// Holder: reveal only the e-mail address, bound to this Verifier's nonce.
held, err := jwt.VerifySDJWT(ctx, issued.String(), &claims, issuerKeys,
    jwt.SDVerifyOptions{AsHolder: true}, jwt.WithAllowedAlgorithms(jwt.ES256))
pres, err := held.Present("/email")
pres, err = pres.WithKeyBinding(holderSigner, jwt.SDKeyBindingParams{Audience: aud, Nonce: nonce})

// Verifier: the policy is the Verifier's, never the Holder's.
res, err := jwt.VerifySDJWT(ctx, pres.String(), &claims, issuerKeys, jwt.SDVerifyOptions{
    RequireKeyBinding:    true,
    KeyBindingAudience:   aud,
    KeyBindingNonce:      nonce,
    KeyBindingAlgorithms: []jwt.Algorithm{jwt.ES256},
}, jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithIssuer(issuer))
```

Verification rejects altered, repeated or unmatched Disclosures, reserved or
colliding claim names, and unsupported or disallowed `_sd_alg`; undisclosed
digests and decoys are accepted. Inputs are bounded (1 MiB, 1024 Disclosures
by default, nesting depth 64). Not implemented: the JWS JSON serialization
(RFC 9901 §8). A runnable program is in [`examples/sdjwt`](examples/sdjwt).

### Verifiable credentials (SD-JWT VC)

`SignSDJWTVC` and `VerifySDJWTVC` apply the
[SD-JWT VC profile (draft-28)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)
to the SD-JWT API above: `typ` is `dc+sd-jwt`, `vct` is required, `aka_vcts`
and `vct#integrity` follow the draft, and `iss`, `exp`, `nbf`, `cnf`, `vct`,
`status` and the like can never be disclosable. The Verifier states the types
it accepts; a credential matches by its `vct` or one of its `aka_vcts`.

```go
res, err := jwt.VerifySDJWTVC(ctx, presentation, &claims, issuerKeys, jwt.VCVerifyOptions{
    AcceptedTypes: []string{"urn:example:eudi:pid"},
    SDVerifyOptions: jwt.SDVerifyOptions{ // holder binding, when the credential must be presented by its Holder
        RequireKeyBinding: true, KeyBindingAudience: aud, KeyBindingNonce: nonce,
        KeyBindingAlgorithms: []jwt.Algorithm{jwt.ES256},
    },
}, jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithIssuer(issuer))
```

**Type Metadata is opt-in and never follows a URL on its own.** Set
`VCVerifyOptions.TypeMetadata` to a `TypeMetadataSource` and the credential's
metadata is retrieved (`vct`, then each `extends`), checked against
`vct#integrity` and `extends#integrity`, merged, and the claims are validated
against it (`mandatory`, `sd`). Any failure rejects. Sources: `TypeMetadataSet`
(documents you already hold, offline) or `TypeMetadataFetcher`, which requires
your URL policy and only contacts hosts it approves:

```go
fetcher := jwt.NewTypeMetadataFetcher(func(u *url.URL) error {
    if u.Host != "types.example.com" {
        return errors.New("type host not approved")
    }
    return nil
})
opts := jwt.VCVerifyOptions{AcceptedTypes: types, TypeMetadata: fetcher, RequireTypeIntegrity: true}
```

Fetches are HTTPS only (every redirect too), 256 KiB and 30 s at most, JSON
only, and made through a client that refuses to connect to loopback,
private-use, link-local and other non-global addresses, which also stops DNS
rebinding. The Issuer's keys are your decision (draft §2.5): pass keys you
have authenticated, or let `IssuerMetadataResolver` find them from the
JWT VC Issuer Metadata of an `iss` your policy approves:

```go
resolver := jwt.NewIssuerMetadataResolver(allowIssuerHosts)
keys, issuer, err := resolver.KeysFor(ctx, presentation)
res, err := jwt.VerifySDJWTVC(ctx, presentation, &claims, keys, opts, jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithIssuer(issuer))
```

`ComputeIntegrity` produces the `vct#integrity` of a document an Issuer
publishes. Not implemented: token status list resolution (`status` is carried,
checking it is yours), the inline X.509 key mechanism, and rendering of display
metadata. A runnable offline program is in [`examples/sdjwtvc`](examples/sdjwtvc).

### OpenID Connect ID tokens over JWKS

```go
uri, err := jwt.DiscoverJWKSURI(ctx, "https://accounts.google.com", nil)
if err != nil { /* errors.Is(err, jwt.ErrKeyFetch) */ }
keys := jwt.NewKeyFetcher(uri)

var core jwt.IDTokenClaims
err = jwt.Parse(ctx, rawIDToken, &core, keys,
    jwt.WithAllowedAlgorithms(jwt.RS256),
    jwt.WithIssuer("https://accounts.google.com"),
    jwt.WithAudience(clientID),
    jwt.WithRequiredClaims("iss", "sub", "aud", "exp", "iat"),
)
if err == nil {
    err = jwt.ValidateIDTokenForContext(core, jwt.IDTokenValidationContext{
        ClientID:         clientID,
        ExpectedNonce:    nonceFromSession,
        RequireNonce:     true,
        AccessToken:      accessToken, // required when at_hash is present
        AuthorizationCode: code,       // required when c_hash is present
        SigningAlgorithm: jwt.RS256,
    })
}
```

- **`DiscoverJWKSURI`** follows OpenID Connect Discovery 1.0: the issuer must be
  `https`, the document's `issuer` must equal it exactly, and there is no
  fallback URL.
- **`KeyFetcher`** is HTTPS-only (every redirect included), size/key-count
  capped, and governed by a URL policy. Concurrent lookups share one request,
  and attempts are rate-limited even when they fail. Stale keys are served only
  for `WithMaxStaleDuration` (default 24 h; pass `0` to fail closed immediately).
  `no-cache`, `no-store`, and capped `max-age` are honored. Preapprove issuer
  hosts; use `WithURLPolicy` for an explicit allowlist.
- **Identifying users:** use `sub` (or Entra's `oid` + `tid`), never `email`.

### Encrypted tokens (JWE)

```go
signer, _ := jwt.NewEd25519Signer(signingKey, "sig-1")
inner, _ := jwt.Sign(claims, signer)

enc, _ := jwt.NewECDHESEncrypter(&recipient.PublicKey, jwt.ECDHESA256KW, jwt.A256GCM, "enc-1")
compact, _ := jwt.EncryptNestedJWT(inner, enc, jwt.WithJWEType("example+jwt"))

dec, _ := jwt.NewECDHESDecrypter(recipient, "enc-1")
var out MyClaims
err := jwt.DecryptNestedJWT(ctx, compact, &out, dec, verificationKeys, jwt.NestedJWTPolicies{
    JWE: []jwt.ParseOption{
        jwt.WithAllowedKeyAlgorithms(jwt.ECDHESA256KW),
        jwt.WithAllowedContentAlgorithms(jwt.A256GCM),
        jwt.WithRequiredType("example+jwt"),
    },
    JWS: []jwt.ParseOption{
        jwt.WithAllowedAlgorithms(jwt.Ed25519),
        jwt.WithIssuer(issuer),
        jwt.WithAudience(audience),
    },
})
```

Every decryption failure returns the single `jwt.ErrDecryptionFailed`, and no
plaintext is exposed before the AEAD tag verifies. Compression (`zip`) is
refused.

**A public-key JWE authenticates the ciphertext to the recipient, not the
sender.** Anyone with the recipient public key can create one. Never use direct
asymmetric `DecryptClaims` output for authorization; sign then encrypt and use
`DecryptNestedJWT`. Direct `EncryptClaims`/`DecryptClaims` remains appropriate
when sender authenticity is established separately, such as a strictly scoped
symmetric-key channel.

### HTTP middleware (RFC 6750)

```go
h := jwt.Middleware(keys,
    jwt.WithAllowedAlgorithms(jwt.ES256),
    jwt.WithAudience("https://api.example.com"),
    jwt.MiddlewareOptions{
        Realm:   "api",
        OnError: func(r *http.Request, err error) { slog.WarnContext(r.Context(), "auth failed", "err", err) },
    },
)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    var claims MyClaims
    if err := jwt.ClaimsFromContext(r.Context(), &claims); err != nil { /* ... */ }
    if claims.Role != "admin" {
        jwt.WriteInsufficientScope(w, "api", "admin") // 403
        return
    }
}))
```

| Failure                                                         | Response                                      |
| --------------------------------------------------------------- | --------------------------------------------- |
| No or unparsable `Authorization: Bearer`                        | `401`, `WWW-Authenticate: Bearer realm="api"` |
| Malformed token                                                 | `400`, `error="invalid_request"`              |
| Expired, not yet valid, bad signature, wrong issuer/audience, … | `401`, `error="invalid_token"`                |
| JWKS unreachable, request context ended                         | `503`, no challenge                           |
| Misconfiguration or KeyProvider backend failure                 | `500`, no challenge                           |

Responses contain fixed text only. The full error, which may include internal
hostnames, goes to `OnError`.

### Publishing a JWKS

The [HTTPS JWKS example](examples/jwks) serves a public signing key from
`/.well-known/jwks.json` with `application/jwk-set+json`. Supply public keys
from your persistent signing key store in production. Run
`go run ./examples/jwks` to print a sample, or pass `-cert` and `-key`
to serve it over HTTPS. For example:

```go
key := jwt.FromEd25519PublicKey(pub)
kid, err := jwt.Thumbprint(key) // stable for this public key
if err != nil { return err }
key.Kid, key.Use, key.Alg = kid, "sig", string(jwt.Ed25519)
set := jwt.NewKeySet(key)
mux.Handle("/.well-known/jwks.json", set.JWKSHandler())
```

The library handler serves GET and HEAD and marshals the set before writing a
response. Symmetric (`oct`) keys refuse to marshal (`jwt.ErrOctNotServable`); public key
constructors do not include private material. Publish the next public key
before signing with its new `kid`. Keep the old public key in the set until
all tokens signed with it have expired, including allowed clock skew. Use
`set.Add` and `set.Remove` to update the set safely during rotation.

For OpenID Connect discovery, serve
`/.well-known/openid-configuration` with the exact configured `issuer` and a
`jwks_uri` pointing to the HTTPS route above. Configure an explicit URL
policy for discovery and fetching, including redirects:

```go
policy := func(u *url.URL) error {
    if u.Scheme != "https" || u.Host != "auth.example.com" ||
        u.User != nil || u.RawQuery != "" || u.Fragment != "" {
        return fmt.Errorf("unapproved issuer URL")
    }
    return nil
}
uri, err := jwt.DiscoverJWKSURI(ctx, "https://auth.example.com", nil, policy)
if err != nil { return err }
keys := jwt.NewKeyFetcher(uri, jwt.WithURLPolicy(policy)) // reuse across requests
var claims jwt.RegisteredClaims
err = jwt.Parse(ctx, token, &claims, keys,
    jwt.WithAllowedAlgorithms(jwt.Ed25519),
    jwt.WithIssuer("https://auth.example.com"),
    jwt.WithAudience("my-api"),
    jwt.WithRequiredClaims("exp", "sub"),
)
```

`KeyFetcher` caches keys and refreshes them subject to its cache and minimum
refresh limits. Configure approved hosts for providers that publish keys on a
separate host. Never construct the fetcher from an unverified token's URL.

If a consumer needs an informational JOSE `jku`, pass
`jwt.WithJWKSetURL("https://auth.example.com/.well-known/jwks.json")` to
`Sign`. Parsing never follows `jku`; discovery uses the issuer's
`jwks_uri`. An application claim containing a URL is likewise only a hint.

### Keys, opaque tokens and revocation

- **Key material:** parsers for explicit, already-decoded encodings, with no
  file I/O and no format guessing: `ParsePKCS8PrivateKey`,
  `ParsePKCS1PrivateKey`, `ParseSEC1ECPrivateKey`, `ParsePKIXPublicKey`,
  `ParseEd25519PrivateKeySeed`, `ParseOpenSSHPrivateKey`, … Key generation is
  out of scope; use `crypto/*`.
- **Thumbprints:** `Thumbprint(key)` / `ThumbprintBytes(kty, raw)`
  ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)), e.g. for `cnf.jkt`
  ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)).
- **Opaque tokens:** `NewOpaqueToken()` returns a random credential plus the
  SHA-256 hash you store; `VerifyOpaqueTokenHash(storedHash, raw)` compares in
  constant time. `OpaqueToken` redacts `Raw` from normal Go formatting.
  `OpaqueTokenFromRaw` is deterministic and only as strong as its input.
- **Refresh rotation:** `TokenFamily` and `RotationResult` model reuse
  detection; storage is yours (see
  [`examples/refresh_rotation`](examples/refresh_rotation)).
- **Revocation:** the `RevocationStore` interface (by `jti`, key thumbprint or
  token family) with an in-memory, single-process `NewMemoryRevocationStore`.
  `Parse` does not consult it; check it after parsing. Use
  `NewMemoryRevocationStoreWithCapacity` for a bounded local store.
- **Testing:** [`jwttest`](jwttest) provides fakes and conformance suites for
  your own `KeyProvider` / `RevocationStore` implementations.

### Errors

Errors produced by library validation wrap a sentinel usable with `errors.Is`.
Callback errors from signers/verifiers/providers are wrapped with context while
preserving the original error identity:

| Sentinel                                                                                              | Meaning                                                            |
| ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `ErrMalformedToken`, `ErrInvalidClaims`, `ErrInvalidDestination`                                      | Malformed compact input, non-object Claims Set, or nil destination |
| `ErrInvalidSignature`                                                                                 | Signature or MAC does not verify                                   |
| `ErrExpired`, `ErrNotYetValid`                                                                        | `exp` / `nbf`                                                      |
| `ErrIssuerMismatch`, `ErrAudienceMismatch`, `ErrTypeMismatch`, `ErrMissingClaim`                      | Claim or header policy                                             |
| `ErrAlgorithmNotAllowed`                                                                              | `alg` / `enc` outside the allowlist, or key family mismatch        |
| `ErrKeyNotFound`, `ErrKeyUsage`                                                                       | No key for `kid`; key's `use` / `key_ops` / `alg` forbid it        |
| `ErrUnsupportedCritical`                                                                              | Token carries a `crit` header                                      |
| `ErrDecryptionFailed`                                                                                 | Any JWE decryption failure                                         |
| `ErrKeyFetch`, `ErrKeyProvider`, `ErrVerifierProvider`                                                | JWKS/discovery or provider infrastructure failure                  |
| `ErrNoAllowedAlgorithms`                                                                              | Missing mandatory allowlist (configuration)                        |
| `ErrWeakKey`, `ErrMalformedKey`, `ErrKeyTypeMismatch`, `ErrUnsupportedAlgorithm`, `ErrOctNotServable` | Key or constructor problems                                        |

## Supported algorithms

|               | Sign / encrypt                                                                       | Verify / decrypt                                                                          |
| ------------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| **JWS**       | `HS256` `HS384` `HS512`, `PS256` `PS384` `PS512`, `ES256` `ES384` `ES512`, `Ed25519` | the same, plus `RS256` `RS384` `RS512` and the deprecated `EdDSA` (only when allowlisted) |
| **JWE `alg`** | `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A256KW`, `A256KW`, `dir`                         | same                                                                                      |
| **JWE `enc`** | `A128GCM`, `A192GCM`, `A256GCM`                                                      | same                                                                                      |
| **JWK `kty`** | `RSA` (≥ 2048 bits), `EC` (P-256/384/521), `OKP` (Ed25519), `oct`                    | same                                                                                      |

- **Not provided:** `none`, `RSA1_5`, `RSA-OAEP` (SHA-1), AES-CBC-HMAC,
  `A128KW`/`A192KW`, PBES2, Ed448/X25519, and JSON serialization. The reasons
  are in [COMPLIANCE.md](COMPLIANCE.md).
- **Custom algorithms:** `Signer`, `Encrypter`, `Decrypter`, `KeyProvider`, and
  `VerifierProvider` are plain interfaces. Use `WithVerifierProvider` for an
  HSM/KMS verifier. Mandatory allowlists and returned `alg`/`kid` checks still
  apply.
- **`Ed25519` naming:** tokens are signed with the `Ed25519` identifier from
  [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864), which replaces `EdDSA`.
  Verifiers that predate RFC 9864, such as `golang-jwt/jwt/v5`, need a
  one-line alias; see [`interop/jws_test.go`](interop/jws_test.go).

## Security model

The library enforces the invariants listed in [SECURITY.md](SECURITY.md).
Highlights:

- **Algorithms:** mandatory allowlists (JWS and JWE); `none` is unrepresentable.
  A key only verifies its own family and its own `alg`/`use`, so RSA cannot be
  confused with HMAC.
- **Untrusted header parameters:** `jku`, `x5u`, `jwk` and `x5c` are never
  dereferenced or trusted, and any `crit` header is rejected.
- **Strict decoding:** canonical base64url; `encoding/json/v2` for headers,
  claims and JWKs (exact member names, no duplicates, valid UTF-8); `NumericDate`
  only as JSON numbers; 1 MiB token limit.
- **Claim checks:** `exp`, `nbf` and `aud` are always enforced; the clock is
  injectable.
- **Secrets:** constant-time comparisons; minimum key sizes (HMAC ≥ hash size,
  RSA 2048–8192 bits); deterministic ECDSA; deep-copied key material.
- **Decryption:** JWE decryption fails closed with one generic error.
- **Remote keys:** JWKS fetching is HTTPS-only, bounded and rate-limited;
  discovery validates the issuer.

**Still your responsibility:**

- TLS for your own endpoints.
- `nonce` and `azp` checks for OIDC logins.
- Scope and role authorization.
- `jti` replay or revocation checks via `RevocationStore`.
- Key generation, storage and rotation.
- Never using `ParseInsecure` output for authorization.

**Reporting a vulnerability:** use a
[private security advisory](https://github.com/NyeKo-ItL/jwt/security/advisories/new).
Do not open a public issue.

## Standards

| Standard                                                                                                                                                       | Coverage                                     |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) JWS                                                                                                         | Compact serialization, full header, `crit`   |
| [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516) JWE                                                                                                         | Compact serialization, AEAD algorithms       |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) JWK                                                                                                         | Keys and key sets, `use` / `key_ops` / `alg` |
| [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) JWA                                                                                                         | Algorithms above; canonical key encodings    |
| [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) JWT                                                                                                         | Registered claims and validation             |
| [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) JWK Thumbprint                                                                                              | Any hash, SHA-256 default                    |
| [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800) Proof-of-Possession                                                                                         | `cnf` with `jwk` / `jkt`                     |
| [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037) CFRG curves                                                                                                 | Ed25519 keys and signatures                  |
| [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) Fully-specified algorithms                                                                                  | `Ed25519`; `EdDSA` deprecated                |
| [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) JWT BCP                                                                                                     | All §3 practices (some opt-in)               |
| [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) Bearer tokens                                                                                               | Header method, challenges, error codes       |
| [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens                                                                                           | Claims, `at+jwt`, validation                 |
| [RFC 9999](https://www.rfc-editor.org/rfc/rfc9999) RATS Conceptual Message Wrapper                                                                             | JSON `cmw` claim, signed CMW (§4.2)         |
| [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901) SD-JWT                                                                                                                    | Compact serialization, Key Binding           |
| [SD-JWT VC](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28) (draft-28)                                                                  | `dc+sd-jwt`, Type Metadata, Issuer Metadata  |
| [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) / [Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) | ID-token claims, JWKS discovery              |

The per-requirement status — implemented, opt-in, not implemented, and the few
deliberate deviations with their reasons — is in **[COMPLIANCE.md](COMPLIANCE.md)**.
A weekly workflow watches these standards for errata, updates and registry
changes.

## Project

| Document                                                  | Purpose                                                  |
| --------------------------------------------------------- | -------------------------------------------------------- |
| [pkg.go.dev](https://pkg.go.dev/github.com/NyeKo-ItL/jwt) | API reference with examples                              |
| [COMPLIANCE.md](COMPLIANCE.md)                            | Standards traceability matrix                            |
| [SECURITY.md](SECURITY.md)                                | Enforced security invariants and vulnerability reporting |
| [CHANGELOG.md](CHANGELOG.md)                              | Release notes, including breaking changes                |
| [MIGRATION.md](MIGRATION.md)                              | Breaking changes and migration guidance for v1           |
| [CONTRIBUTING.md](CONTRIBUTING.md)                        | Development setup and contribution rules                 |
| [spec.md](spec.md)                                        | Original design specification and rationale              |
| [examples/](examples)                                     | Runnable programs                                        |
| [testdata/README.md](testdata/README.md)                  | Provenance of test vectors and fixtures                  |

**Quality gates** (CI):

- `go test -race` on Go 1.27.5+ with RFC known-answer vectors.
- Interoperability tests ([`interop/`](interop)).
- Coverage ≥ 85%.
- `golangci-lint`, including doc-comment checks.
- `govulncheck`, CodeQL and OpenSSF Scorecard.
- Scheduled fuzzing of `Parse`, `DecryptClaims` and `ParseKeySet`.
- A fail-closed `apidiff` gate that computes the minimum SemVer bump; release
  tags rerun every quality/security gate and require a matching changelog section.

**Versioning:** [Semantic Versioning](https://semver.org/). The stable v1 API
remains backward compatible across minor and patch releases. Breaking changes
require a major version bump and are documented in the changelog.

## License

MIT — see [LICENSE](LICENSE).
