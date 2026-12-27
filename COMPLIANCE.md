# Standards compliance

This document maps the requirements of each standard this library targets to
the code that implements them and the tests that prove it. It is the
reference for "what does `jwt` implement, and what does it deliberately not".

**Legend**

| Mark | Meaning                                                                          |
| ---- | -------------------------------------------------------------------------------- |
| ✅   | Implemented and enforced by the library, with tests                              |
| 🟡   | Supported, but the caller must opt in or perform the check (the reason is given) |
| ⛔   | Not implemented, by design — the reason is given                                 |
| ⚠️   | Deliberate deviation from a normative statement — the reason is given            |

Scope: the library is a JWT/JOSE **library** (sign, verify, encrypt, decrypt,
keys, claim validation, bearer extraction). It is not an OAuth authorization
server nor an OIDC relying-party flow engine (`spec.md` §2.2), so RFC 6749,
RFC 7009, RFC 7591, RFC 7636, RFC 8414, RFC 8707 and RFC 9728 are out of scope.

Test names refer to `*_test.go` in the module root unless a path is given;
`interop/` is a separate module testing against `golang-jwt/jwt/v5` and
`go-jose/go-jose/v4`. Standards status and implementation conformance were last checked on **2026-10-11**; the
weekly standards-watch workflow reports later changes.

---

## RFC 7515 — JSON Web Signature (JWS)

Rejected erratum 9334 (Appendix C) only proposed modernising the informative
C# base64url sample; it changes no requirement, so this implementation is not
affected.

| §                        | Requirement                                                                              | Status                                                                                                                                | Implementation · Tests                                                                                                          |
| ------------------------ | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| 2                        | Base64url without padding; no line breaks or other characters                            | ✅ Canonical decoding: padding, CR/LF, non-alphabet and non-zero trailing bits rejected                                               | `internal/b64` · `TestDecodeIsCanonical`, `TestDecodeRejectsLineBreaks`, `TestParseRejectsNonCanonicalBase64`                   |
| 4                        | Header is a JSON object; names are case-sensitive; duplicates rejected or last-wins      | ✅ Strict `encoding/json/v2` decoding, duplicates rejected                                                                            | `strictjson.go` · `TestParseHeaderNamesAreCaseSensitive`, `TestParseRejectsDuplicateMemberNames`, `TestParseRejectsInvalidUTF8` |
| 4.1.1                    | `alg` REQUIRED, verified before use                                                      | ✅ Mandatory allowlist, `none` unrepresentable                                                                                        | `jwt.go` `parseVerified` · `TestParseRequiresAllowlist`, `TestParseRejectsAlgNone`, `TestParseRejectsAlgNotInAllowlist`         |
| 4.1.2–4.1.3, 4.1.5–4.1.8 | `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256`                                            | ✅ Parsed and exposed on `Header`; never fetched or trusted (RFC 8725 §3.10)                                                          | `header.go` · `TestHeaderFullRoundTrip`                                                                                         |
| 4.1.4                    | `kid`                                                                                    | ✅ Only key-selection input                                                                                                           | `keyprovider.go`, `keyset.go` · `TestParseKeyResolution`, `TestKeyProviderConformance`                                          |
| 4.1.9–4.1.10             | `typ`, `cty` media types; `application/` may be omitted                                  | ✅ Media-type comparison                                                                                                              | `typeMatches` · `TestTypeMatchesMediaTypeRules`                                                                                 |
| 4.1.11                   | `crit`: reject if any listed extension is not understood; not empty; no registered names | ✅ No extension is implemented, so any `crit` is rejected before key lookup; registered `ek` and `psk_id` are also rejected in `crit` | `checkCritical` · `TestParseRejectsCriticalHeaders`, `TestCriticalHeaderCheckedBeforeKeyLookup`                                 |
| 4.2–4.3                  | Public / private header parameters                                                       | ✅ Ignored unless listed in `crit`                                                                                                    | —                                                                                                                               |
| 5.1                      | Message signature creation                                                               | ✅ `Sign`                                                                                                                             | `TestSignParseRoundTripAllFamilies`, `interop/TestJWS_OursVerifiedElsewhere`                                                    |
| 5.2                      | Validation steps (decode, understood params, verify over the received ASCII input)       | ✅                                                                                                                                    | `parseVerified` · `TestKnownAnswerJWS`, `interop/TestJWS_ElsewhereVerifiedByOurs`                                               |
| 5.3                      | Exact string comparison                                                                  | ✅                                                                                                                                    | `TestParseClaimNamesAreCaseSensitive`                                                                                           |
| 6                        | Key identification                                                                       | ✅ `kid` only                                                                                                                         | —                                                                                                                               |
| 7.1                      | Compact serialization                                                                    | ✅                                                                                                                                    | `split3` · `TestSplit3`, `TestParseMalformedTokens`                                                                             |
| 7.2                      | JSON serialization (general / flattened), multiple signatures                            | ⛔ Compact-only library; tokens travel in HTTP headers                                                                                | —                                                                                                                               |
| 10.7                     | Algorithm validation                                                                     | ✅                                                                                                                                    | see §4.1.1                                                                                                                      |
| App. A.1–A.4             | Examples                                                                                 | ✅ Known-answer tests                                                                                                                 | `testdata/vectors/jose.json` · `TestKnownAnswerJWS`                                                                             |
| App. A.5                 | Unsecured JWS                                                                            | ✅ Rejected                                                                                                                           | `TestKnownAnswerUnsecuredJWSRejected`                                                                                           |
| App. F                   | Detached content                                                                         | ⛔ Not supported                                                                                                                      | —                                                                                                                               |

## RFC 7516 — JSON Web Encryption (JWE)

| §                      | Requirement                                                                | Status                                                                                                                              | Implementation · Tests                                                                                                                                                    |
| ---------------------- | -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 4.1.1–4.1.2            | `alg` and `enc` REQUIRED and understood                                    | ✅ Both required; both mandatory allowlists in `DecryptClaims`, checked before the `Decrypter`                                      | `parseJWEProtected`, `DecryptClaims` · `TestDecryptClaimsRequiresAllowlists`, `TestDecryptClaimsEnforcesAllowlists`, `TestDecryptClaimsAllowlistAppliesToCustomDecrypter` |
| 4.1.3                  | `zip`                                                                      | ⛔ Compression unsupported, so `zip` is refused (removes decompression-bomb risk, RFC 8725 §3.6)                                    | `TestDecryptRejectsZipAndCrit`                                                                                                                                            |
| 4.1.4–4.1.12           | `jku`, `jwk`, `kid`, `x5*`, `typ`, `cty`                                   | ✅ `kid`, `typ`, `cty` modeled; built-ins emit `typ`/`cty`; `kid` checked against the decrypter; others ignored, never dereferenced | `TestDecryptClaimsRequiredType`, `TestV1JWEDecrypterKeyIDPolicy`                                                                                                          |
| HPKE header parameters | `ek`, `psk_id`                                                             | ✅ Modeled on `Header` for inspection and treated as registered names by `crit`; HPKE processing is not implemented                 | `header.go`, `strictjson.go`, `TestParseRejectsCriticalHeaders`                                                                                                           |
| 4.1.13                 | `crit`                                                                     | ✅ Rejected as for JWS                                                                                                              | `TestDecryptRejectsZipAndCrit`                                                                                                                                            |
| 5.1                    | Encryption                                                                 | ✅                                                                                                                                  | `TestJWERoundTripAllAlgorithms`, `interop/TestJWE_OursDecryptedByGoJose`                                                                                                  |
| 5.2                    | Decryption; AAD = ASCII(BASE64URL(protected header)); fail on tag mismatch | ✅ Single generic error, no plaintext on failure; impossible AES-KW lengths rejected before cryptographic work                      | `jwe.go`, `jwe_aeskw.go` · `TestJWEFailsClosedOnTamper`, `TestV1JWEAESKWKnownVectorAndExactLengthGuards`, `TestKnownAnswerJWE`, `interop/TestJWE_GoJoseDecryptedByOurs`   |
| 7.1                    | Compact serialization                                                      | ✅ 1 MiB cap                                                                                                                        | `TestDecryptRejectsOversizedInput`, `TestJWEMalformedCompact`                                                                                                             |
| 7.2                    | JSON serialization, multiple recipients, JWE AAD                           | ⛔ Compact-only                                                                                                                     | —                                                                                                                                                                         |
| 9                      | Distinguishing JWS from JWE                                                | ✅ By segment count                                                                                                                 | `TestSplit3`, `TestJWEMalformedCompact`                                                                                                                                   |
| 11.5                   | Timing attacks on decryption                                               | ✅ Every failure collapses to `ErrDecryptionFailed`; RSA-OAEP via constant-time `crypto/rsa`                                        | `TestJWERejectsWrongRecipient`                                                                                                                                            |

## RFC 7517 — JSON Web Key (JWK)

| §            | Requirement                                                                     | Status                                                                                                                                                                      | Implementation · Tests                                                        |
| ------------ | ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| 4            | JWK is a JSON object; member names unique                                       | ✅ Strict decoding                                                                                                                                                          | `Key.UnmarshalJSON` · `TestParseKeyRejectsNonCanonicalMaterial`               |
| 4.1          | `kty` REQUIRED                                                                  | ✅ `RSA`, `EC`, `OKP`, `oct`                                                                                                                                                | `ParseKey` · `TestParseKey`                                                   |
| 4.2          | `use`: `sig` / `enc`                                                            | ✅ A key with `use` ≠ `sig` cannot verify                                                                                                                                   | `permitsVerify` · `TestParseHonorsJWKUsageConstraints`                        |
| 4.3          | `key_ops`; no duplicates; consistent with `use`                                 | ✅ Must include `verify` to verify; duplicates and inconsistency rejected                                                                                                   | `TestKeyOpsRoundTripAndValidation`                                            |
| 4.4          | `alg`                                                                           | ✅ Key only verifies its own algorithm (`EdDSA` ≡ `Ed25519`, RFC 9864 §5)                                                                                                   | `TestHMACKeyUsageConstraints`, `TestJWKAlgEdDSAAndEd25519AreTheSameKey`       |
| 4.5          | `kid`                                                                           | ✅ Indexed O(1) lookup with deep-copy boundaries                                                                                                                            | `TestKeySetAddReplaceRemoveLookup`, `TestV1KeysKeySetDeepCopiesEveryBoundary` |
| 4.6–4.9      | `x5u`, `x5c`, `x5t`, `x5t#S256` members                                         | ⛔ Not modeled; a JWK carrying them still parses, they are dropped                                                                                                          | —                                                                             |
| 5            | JWK Set `keys` REQUIRED                                                         | ✅                                                                                                                                                                          | `ParseKeySet` · `TestParseKeySet`                                             |
| 5            | Implementations SHOULD ignore JWKs they do not understand or that are malformed | ✅ `ParseKeySetPermissive` ignores unusable members and returns indexed diagnostics; `ParseKeySet` remains explicit strict mode. Both enforce document/key/material limits. | `TestV1KeysParseKeySetStrictAndPermissive`, `TestV1KeysParseKeySetLimits`     |
| 8.1.1 (IANA) | `oct` keys never published                                                      | ✅ `MarshalJSON` refuses `oct`                                                                                                                                              | `TestOctKeyDoesNotMarshal`, `TestKeySetMarshalJSON`                           |
| 9.1          | Key provenance: obtain keys over TLS                                            | ✅ `KeyFetcher` is HTTPS-only on every redirect hop                                                                                                                         | `TestKeyFetcherRejectsRedirectToHTTP`                                         |

## RFC 7518 — JSON Web Algorithms (JWA)

Implementation requirement levels are those of the IANA JOSE registry.

### JWS (§3)

| Algorithm                    | IANA level              | Status                                                                                                                                         | Tests                                                                                 |
| ---------------------------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| HS256 / HS384 / HS512 (§3.2) | Required / Optional     | ✅ Sign + verify; key ≥ hash size, constant-time compare                                                                                       | `TestHMACRejectsShortKey`, `TestHMACVerifyRejectsTampered`, `TestKnownAnswerJWS`      |
| RS256 / RS384 / RS512 (§3.3) | Recommended / Optional  | 🟡 Verify only (≥ 2048 bits). Signing is withheld to steer new tokens to PSS/ECDSA/Ed25519 (spec §0.2); verification is needed for major IdPs. | `TestRSAPKCS1VerifyOnly`, `TestRSARejectsWeakKey`, `TestKnownAnswerJWS`               |
| ES256 / ES384 / ES512 (§3.4) | Recommended+ / Optional | ✅ Sign + verify; deterministic RFC 6979, fixed-length `R‖S`, curve must match                                                                 | `TestV1KeysECDSARFC6979Vector`, `TestECDSARejectsCurveMismatch`, `TestKnownAnswerJWS` |
| PS256 / PS384 / PS512 (§3.5) | Optional                | ✅ Sign + verify; salt = hash size                                                                                                             | `TestRSAPSSRoundTrip`, `TestKnownAnswerJWS` (PS384)                                   |
| none (§3.6)                  | Deprecated              | ⛔ Never implemented, never accepted (RFC 8725 §3.2)                                                                                           | `TestParseRejectsAlgNone`                                                             |

### JWE key management (§4)

| Algorithm                               | IANA level             | Status                                                                                                          | Tests                                                                                                                           |
| --------------------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| RSA1_5 (§4.2)                           | Deprecated-            | ⛔ Padding-oracle prone; deprecated in IANA (draft-ietf-jose-deprecate-none-rsa15)                              | —                                                                                                                               |
| RSA-OAEP (§4.3, SHA-1)                  | Recommended+           | ⛔ Only the SHA-256 variant is offered                                                                          | —                                                                                                                               |
| RSA-OAEP-256 (§4.3)                     | Optional               | ✅ 2048–8192 bits                                                                                               | `TestJWERoundTripAllAlgorithms`, `interop/`                                                                                     |
| A128KW / A192KW (§4.4)                  | Recommended / Optional | ⛔ Only A256KW                                                                                                  | —                                                                                                                               |
| A256KW (§4.4)                           | Recommended            | ✅ RFC 3394                                                                                                     | `TestKnownAnswerAESKeyWrapRFC3394`                                                                                              |
| dir (§4.5)                              | Recommended            | ✅                                                                                                              | `TestKnownAnswerJWE`                                                                                                            |
| ECDH-ES (§4.6)                          | Recommended+           | ✅ P-256/384/521; `epk` required, public-only and on-curve; `apu`/`apv` distinct and included in the Concat KDF | `TestConcatKDFRFC7518AppendixC`, `TestDecryptECDHESWithPartyInfoRFC7518AppendixC`, `TestDecryptECDHESRejectsBadPartyInfoAndEPK` |
| ECDH-ES+A128KW / +A192KW (§4.6)         | Recommended / Optional | ⛔ Only +A256KW                                                                                                 | —                                                                                                                               |
| ECDH-ES+A256KW (§4.6)                   | Recommended            | ✅ AlgorithmID = `alg`                                                                                          | `TestDecryptECDHESWithPartyInfoKeyWrap`, `interop/`                                                                             |
| HPKE-0…HPKE-7 and HPKE-{0,1,2,3,5,7}-KE | Optional               | ⛔ Not implemented; callers must provide their own `Encrypter`/`Decrypter` if HPKE support is required          | —                                                                                                                               |
| A*GCMKW (§4.7), PBES2 (§4.8)            | Optional               | ⛔                                                                                                              | —                                                                                                                               |

### JWE content encryption (§5)

| Algorithm                            | IANA level                           | Status                                                                                                                                                                                                       |
| ------------------------------------ | ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A128CBC-HS256 / A256CBC-HS512 (§5.2) | **Required**                         | ⚠️ Not implemented. The library limits JWE to AES-GCM (spec §3.1): no identified producer requires CBC-HMAC, and it avoids the MAC-then-decrypt construction. A caller can still supply its own `Decrypter`. |
| A192CBC-HS384 (§5.2)                 | Optional                             | ⛔ Same reason                                                                                                                                                                                               |
| A128GCM / A192GCM / A256GCM (§5.3)   | Recommended / Optional / Recommended | ✅ 96-bit IV, 128-bit tag enforced — `TestJWERoundTripAllAlgorithms`, `TestKnownAnswerJWE`                                                                                                                   |

### Keys (§6)

| §               | Requirement                                  | Status                                                                            | Tests                                                                            |
| --------------- | -------------------------------------------- | --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| 6.2.1.2–6.2.1.3 | EC `x`/`y` are the full coordinate length    | ✅ Exact length required                                                          | `TestParseKeyRejectsNonCanonicalMaterial`, `TestCanonicalKeyMaterialStillParses` |
| 6.3.1.1–6.3.1.2 | RSA `n`/`e` use the minimum number of octets | ✅ Leading zeros rejected                                                         | `TestParseKeyRejectsNonCanonicalMaterial`                                        |
| 6.3.2           | RSA private key members                      | ⛔ Private keys are parsed from DER/SSH (`ParsePKCS8PrivateKey`, …), not from JWK | —                                                                                |
| 6.4             | `oct` `k`                                    | ✅                                                                                | `TestSecretRejectsEmptyOct`                                                      |

## RFC 7519 — JSON Web Token (JWT)

| §           | Requirement                                                   | Status                                                                                           | Implementation · Tests                                                     |
| ----------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- |
| 2           | NumericDate is a JSON number                                  | ✅ JSON numbers only, years 1–9999; fractional seconds preserved                                 | `NumericDate` · `TestNumericDateStrict`, `TestParseRejectsNonNumericDates` |
| 4           | Claim names unique                                            | ✅ Duplicates rejected                                                                           | `TestParseRejectsDuplicateMemberNames`                                     |
| 4.1.1 `iss` | Application-specific processing                               | 🟡 Checked when `WithIssuer` is given (RFC 8725 §3.8 recommends it)                              | `TestParseIssuerAndAudience`                                               |
| 4.1.2 `sub` | Application-specific                                          | 🟡 Exposed; not validated                                                                        | —                                                                          |
| 4.1.3 `aud` | Reject if present and the principal does not identify with it | ✅ Enforced by default; `WithoutAudienceCheck` is an explicit opt-out                            | `TestParseAudienceEnforcement`, `TestDecryptClaimsAudienceEnforcement`     |
| 4.1.4 `exp` | MUST NOT accept on or after `exp`                             | ✅ Optional leeway                                                                               | `TestParseTimeChecks`                                                      |
| 4.1.5 `nbf` | MUST NOT accept before `nbf`                                  | ✅ Optional leeway                                                                               | `TestParseTimeChecks`                                                      |
| 4.1.6 `iat` | Informational                                                 | 🟡 Exposed; not validated                                                                        | —                                                                          |
| 4.1.7 `jti` | Unique ID; replay prevention                                  | 🟡 Exposed; replay/revocation via `RevocationStore`                                              | `TestRevocationStoreConformance`                                           |
| 4.2–4.3     | Public / private claims                                       | ✅ Any caller struct or map                                                                      | `TestParseStrictDecodingKeepsProviderStructsWorking`                       |
| 5.1 `typ`   | `JWT` recommended                                             | ✅ `Sign` sets `typ: JWT` by default                                                             | `TestSignStampsDefaultType`                                                |
| 5.2 `cty`   | `JWT` for nested JWTs                                         | ✅ `EncryptNestedJWT` forces `cty: JWT`; `DecryptNestedJWT` requires it and verifies both layers | `TestV1JWENestedSignedThenEncrypted`                                       |
| 5.3         | Claims replicated as header parameters                        | ⛔ Not supported                                                                                 | —                                                                          |
| 6           | Unsecured JWTs                                                | ⛔ Always rejected                                                                               | `TestKnownAnswerUnsecuredJWSRejected`                                      |
| 7.1         | Creating a JWT                                                | ✅ `Sign`, `EncryptClaims`                                                                       | —                                                                          |
| 7.2         | Validating a JWT (steps 1–10)                                 | ✅ Step order documented in `parseVerified`; step 10 claims set must be an object                | `TestParseRejectsNonObjectPayload`                                         |
| 7.3         | String comparison                                             | ✅ Exact                                                                                         | —                                                                          |
| 8           | "HS256 and `none` MUST be implemented"                        | ⚠️ `none` is deliberately not implemented, following RFC 8725 §3.2 which updates RFC 7519        | —                                                                          |
| 8           | RS256, ES256 RECOMMENDED                                      | ✅ (RS256 verify-only)                                                                           | —                                                                          |

## RFC 7638 — JWK Thumbprint

| §       | Requirement                                               | Status                                                        | Tests                                                                                         |
| ------- | --------------------------------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| 3.1–3.2 | Required members only, lexicographic order, no whitespace | ✅                                                            | `TestThumbprintRFC7638Vector`, `TestThumbprintPerKeyType`, `TestKnownAnswerThumbprintRFC8037` |
| 3.3     | Canonical key representation                              | ✅ Non-canonical JWKs rejected, so one key has one thumbprint | `TestThumbprintIsUniquePerKey`                                                                |
| 3.4     | Hash choice; SHA-256 by default                           | ✅ Optional `crypto.Hash`                                     | `TestThumbprintOtherHash`, `TestThumbprintUnavailableHash`                                    |

## RFC 7800 — Proof-of-Possession Key Semantics

| §                 | Requirement                       | Status                                                              | Tests                          |
| ----------------- | --------------------------------- | ------------------------------------------------------------------- | ------------------------------ |
| 3.1               | `cnf` claim                       | ✅ `RegisteredClaims.Confirmation`                                  | `TestConfirmationJSON`         |
| 3.2               | `cnf.jwk`                         | ✅                                                                  | `TestConfirmationJWKRoundTrip` |
| 3.3               | `cnf.jwe` (encrypted key)         | ⛔ Not modeled                                                      | —                              |
| 3.4               | `cnf.kid`                         | ⛔ Not modeled                                                      | —                              |
| (RFC 9449 / 8705) | `cnf.jkt`                         | ✅ Modeled; computed with `Thumbprint`                              | `TestConfirmationJSON`         |
| 5–6               | Verifying the proof of possession | 🟡 Caller's responsibility (depends on the PoP protocol, e.g. DPoP) | —                              |

## RFC 8037 — CFRG curves in JOSE

| §        | Requirement                | Status                                        | Tests                                                                              |
| -------- | -------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------- |
| 2        | OKP key type, `crv`, `x`   | ✅ Ed25519 only; `x` must be 32 bytes         | `TestParseKeyRejectsNonCanonicalMaterial`, `TestEd25519RequiresEd25519Curve`       |
| 2        | OKP private key `d`        | ⛔ Private keys come from raw/DER/SSH parsers | `TestParseEd25519Raw`                                                              |
| 3.1      | EdDSA signatures (Ed25519) | ✅ Now identified as `Ed25519` (RFC 9864)     | `TestEd25519SignatureMatchesRFC8037Vector`, `TestParseRFC8037LegacyVectorVerifies` |
| 3.1      | Ed448                      | ⛔ Not in the Go standard library             | —                                                                                  |
| 3.2      | ECDH-ES with X25519 / X448 | ⛔ Not offered for JWE                        | —                                                                                  |
| App. A.3 | Thumbprint example         | ✅                                            | `TestKnownAnswerThumbprintRFC8037`                                                 |

## RFC 9864 — Fully-Specified Algorithms for JOSE

| §           | Requirement                                        | Status                                                                            | Tests                                                                         |
| ----------- | -------------------------------------------------- | --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| 2.2         | `Ed25519` JWS algorithm                            | ✅ Emitted by `NewEd25519Signer`                                                  | `TestEd25519SignerEmitsFullySpecifiedAlg`, `interop/` (golang-jwt with alias) |
| 4.1.2 / 4.4 | `EdDSA` Deprecated: the replacement SHOULD be used | ✅ Never emitted; verified only when explicitly allowlisted, marked `Deprecated:` | `TestParseEd25519AllowlistIsExplicit`                                         |
| 5           | Key representation unchanged apart from `alg`      | ✅ `EdDSA` and `Ed25519` JWK `alg` interchangeable                                | `TestJWKAlgEdDSAAndEd25519AreTheSameKey`                                      |
| 3           | Fully-specified encryption                         | ✅ All built-in JWE algorithms are fully specified                                | —                                                                             |

Interoperability note: `go-jose/v4` does not know `Ed25519` yet (those interop
subtests are skipped with that reason); `golang-jwt/v5` needs the one-line
alias shown in `interop/jws_test.go`.

## RFC 8725 — JWT Best Current Practices

| §    | Practice                                                            | Status                                                                                                                            | Tests                                                                                                 |
| ---- | ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| 3.1  | Perform algorithm verification                                      | ✅ Mandatory allowlists; custom verifiers checked; a key without `alg` is rejected when several compatible algorithms are allowed | `TestParseRequiresAllowlist`, `TestDecryptClaimsRequiresAllowlists`, `TestParseAlgConfusionRSAasHMAC` |
| 3.2  | Use appropriate algorithms                                          | ✅ No `none`, RSA1_5 or CBC-HMAC; RSA 2048–8192; deterministic ECDSA                                                              | `TestRSARejectsWeakKey`                                                                               |
| 3.3  | Validate all cryptographic operations                               | ✅ `DecryptNestedJWT` authenticates outer JWE and inner JWS before exposing claims                                                | `TestV1JWENestedSignedThenEncrypted`                                                                  |
| 3.4  | Validate cryptographic inputs (e.g. ECDH points)                    | ✅                                                                                                                                | `TestDecryptECDHESRejectsBadPartyInfoAndEPK`                                                          |
| 3.5  | Ensure cryptographic keys have sufficient entropy                   | 🟡 Minimum HMAC key length enforced; entropy of caller-supplied secrets cannot be measured                                        | `TestHMACRejectsShortKey`                                                                             |
| 3.6  | Avoid compression of encryption inputs                              | ✅ `zip` refused                                                                                                                  | `TestDecryptRejectsZipAndCrit`                                                                        |
| 3.7  | Use UTF-8                                                           | ✅ Invalid UTF-8 rejected                                                                                                         | `TestParseRejectsInvalidUTF8`                                                                         |
| 3.8  | Validate issuer and subject                                         | 🟡 `WithIssuer`; subject semantics are application-specific                                                                       | `TestParseIssuerAndAudience`                                                                          |
| 3.9  | Use and validate audience                                           | ✅ Enforced by default                                                                                                            | `TestParseAudienceEnforcement`                                                                        |
| 3.10 | Do not trust received claims (`kid`, `jku`, `x5u`)                  | ✅ Never dereferenced; JWKS fetching uses HTTPS, URL policy, redirect checks, size/key caps, bounded stale use and rate limiting  | `TestKeyFetcherRejectsRedirectToHTTP`, `TestKeyFetcherSingleFlightColdStart`                          |
| 3.11 | Use explicit typing                                                 | ✅ `Sign` always sets `typ`; `WithRequiredType` compares it for JWS and JWE                                                       | `TestParseRequiredTypeRejectsForeignMediaType`, `TestDecryptClaimsRequiredType`                       |
| 3.12 | Use mutually exclusive validation rules for different kinds of JWTs | 🟡 Combine `WithRequiredType`, `WithIssuer`, `WithAudience` per token kind (see README)                                           | —                                                                                                     |

## RFC 6750 — Bearer Token Usage

| §   | Requirement                                                                               | Status                                                                      | Tests                                                                                                            |
| --- | ----------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| 2.1 | `Authorization: Bearer` with `b64token` syntax                                            | ✅ Strict syntax, `1*SP`, single header                                     | `TestBearerTokenSyntax`, `TestBearerTokenRejectsMultipleAuthorizationHeaders`                                    |
| 2.2 | Form-encoded body parameter                                                               | ⛔ Not supported (MAY)                                                      | —                                                                                                                |
| 2.3 | URI query parameter                                                                       | ⛔ Not supported (SHOULD NOT be used)                                       | —                                                                                                                |
| 3   | `WWW-Authenticate: Bearer` challenge; `realm`; no error code when credentials are missing | ✅                                                                          | `TestWriteChallengeMapping`, `TestMiddlewareRealmAndReporting`                                                   |
| 3.1 | `invalid_request` 400, `invalid_token` 401, `insufficient_scope` 403 (+ `scope`)          | ✅ Fixed descriptions; infrastructure failures are 5xx, not `invalid_token` | `TestWriteChallengeMapping`, `TestWriteInsufficientScope`, `TestMiddlewareInfrastructureFailureIs503AndReported` |
| 5.3 | Transport and storage recommendations (TLS, no cookies)                                   | 🟡 Deployment concern                                                       | —                                                                                                                |

## RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens

| §           | Requirement                                                                | Status                                                                                                                                                                                | Tests                                                                                  |
| ----------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| 2.1         | `typ` MUST be `at+jwt`                                                     | ✅ Issuers: `WithType(AccessTokenType)`                                                                                                                                               | `TestSignOptions`                                                                      |
| 2.2         | REQUIRED `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti`             | ✅ `ValidateAccessTokenClaims` requires every claim and validates StringOrURI values                                                                                                  | `TestValidateAccessTokenClaims`, `TestValidateAccessTokenClaimsNamesEveryMissingClaim` |
| 2.2.1–2.2.3 | `auth_time`, `acr`, `amr`, `scope`, `groups`, `roles`, `entitlements`      | ✅ `AccessTokenClaims`                                                                                                                                                                | `TestAccessTokenClaimsFlatJSON`                                                        |
| 4           | Resource server MUST check `typ`, `iss`, `aud`, signature algorithm, `exp` | 🟡 All available; the caller combines them: `WithRequiredType(AccessTokenType)`, `WithIssuer`, `WithAudience`, `WithAllowedAlgorithms`, then `ValidateAccessTokenClaims` (see README) | —                                                                                      |
| 4           | Obtain keys from AS metadata `jwks_uri` (RFC 8414)                         | 🟡 Pass the URI to `NewKeyFetcher`; `DiscoverJWKSURI` implements OIDC Discovery, not RFC 8414                                                                                         | —                                                                                      |
| 4           | Scope-based authorization                                                  | 🟡 Application logic; `WriteInsufficientScope` for the response                                                                                                                       | `TestWriteInsufficientScope`                                                           |

## RFC 9901 — Selective Disclosure for JWTs (SD-JWT)

Compact serialization only. Code: `sdjwt.go`, `sdjwt_issue.go`,
`sdjwt_present.go`. Vectors: `testdata/vectors/sdjwt.json` (RFC §5.1, §5.2,
A.1–A.4, verbatim). Interop (`interop/sdjwt_test.go`): the Python `sd-jwt`
reference and `go-sd-jwt`, both directions.

| §         | Requirement                                                                                     | Status                                                                                                          | Tests                                                                    |
| --------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| 4         | Format `JWT~D1~...~DN~[KB]`; final `~` mandatory                                                | ✅ `ParseSDJWT` rejects a missing tilde, empty Disclosures and malformed base64url                                | `TestParseSDJWTFraming`                                                  |
| 4.1       | Issuer-signed JWT is a JWS; `none` forbidden; algorithm allowlist                              | ✅ Verified through the `Parse` path: mandatory `WithAllowedAlgorithms`, `none` refused                           | `TestVerifySDJWTIssuerJWTChecks`                                         |
| 4.1.1     | `_sd_alg`; default sha-256; Verifier restricts                                                  | ✅ sha-256/384/512 and sha3-256/384/512; `SDVerifyOptions.AllowedHashAlgorithms`; unknown names rejected          | `TestSDJWTEveryHashAlgorithm`, `TestSDDigestKnownAnswers`            |
| 4.1.2     | Holder key in `cnf`                                                                             | ✅ `SDOptions.HolderKey` emits `cnf.jwk`; the verifier also resolves other `cnf` forms via `HolderKeyResolver`    | `TestVerifySDJWTHolderKeyResolution`                                     |
| 4.2.1–2   | Disclosures `[salt, name, value]` / `[salt, value]`                                             | ✅ Wrong arity, non-string salt or name rejected; both JSON encodings of a Disclosure accepted                    | `TestVerifySDJWTRejectsManipulation`, `TestSDDisclosureEncodingVariantsAreAccepted` |
| 4.2.3     | Digest over the Disclosure as transmitted                                                       | ✅ Never re-encoded                                                                                               | `TestSDDigestKnownAnswers`                                               |
| 4.2.4     | `_sd` array, sorted/randomised; `{"...": digest}` array elements                                | ✅ Issuer sorts `_sd`; array digests keep position                                                                | `TestSignSDJWTHidesOrderAndUsesFreshSalts`                                        |
| 4.2.5     | Decoy digests                                                                                   | ✅ `SDOptions.Decoys`; verifier accepts undisclosed digests and decoys                                            | `TestSDJWTRoundTrip`                                           |
| 4.2.6     | Recursive Disclosures                                                                           | ✅ Issue, present (ancestors followed) and verify; depth bounded at 64                                            | `TestSDJWTRoundTrip`, `TestPresentSelection`                         |
| 4.3       | Key Binding JWT: `typ` `kb+jwt`; `iat`, `aud`, `nonce`, `sd_hash`                               | ✅ `SDJWT.WithKeyBinding` / verifier                                                                              | `TestVerifySDJWTKeyBindingRules`, `TestSDKnownAnswerKeyBindingFailures`       |
| 7.1       | Verification: signature, `_sd_alg`, every Disclosure matched once, no duplicates, reserved names | ✅ Unmatched, repeated and altered Disclosures, repeated digests, name collisions, misplaced `...`, nested `_sd_alg` rejected | `TestVerifySDJWTRejectsManipulation` (about 45 cases), `FuzzVerifySDJWT`, `FuzzProcessSDPayload` |
| 7.1       | Claims validated on the processed payload                                                       | ✅ `exp`, `nbf`, `iss`, `aud` through the usual `ParseOption`s, after processing                                  | `TestVerifySDJWTValidityClaims`                                          |
| 7.2       | Holder processing                                                                               | ✅ `SDVerifyOptions.AsHolder`; `SDResult.Present`, then `WithKeyBinding` last                                     | `TestPresentSelection`, `TestWithKeyBindingValidation`                           |
| 7.3       | Verifier decides on Key Binding by policy, not by what was sent                                 | ✅ `RequireKeyBinding` rejects a bare SD-JWT (`ErrMissingKeyBinding`); mandatory algorithm allowlist, `aud` exact match, nonce constant-time, `iat` window, `sd_hash`; symmetric holder keys refused | `TestVerifySDJWTKeyBindingRules`                    |
| 8         | JWS JSON serialization                                                                          | ⛔ Optional serialization; the compact form is the one every profile uses                                          | —                                                                        |
| 9.3       | Salts: at least 128 bits of fresh entropy                                                       | ✅ 16 bytes from `crypto/rand` per Disclosure                                                                     | `TestSignSDJWTHidesOrderAndUsesFreshSalts`                                        |
| 9.7       | Validity claims never selectively disclosable                                                   | ✅ `iss`, `exp`, `nbf`, `cnf`, and `aud` as a whole refused at issuance                                           | `TestSignSDJWTRejectsBadInput`                                           |
| 9.11      | Explicit typing                                                                                 | ✅ `typ: sd-jwt` by default, `WithType` for profiles; `WithRequiredType` on verification                          | `TestVerifySDJWTIssuerJWTChecks`                                                          |

Deliberate limits: inputs are capped at 1 MiB and 1024 Disclosures
(`SDVerifyOptions.MaxDisclosures`), nesting at depth 64. The processed payload
must be a JSON object with unique member names. A Key Binding JWT sent when
the Verifier did not require one is ignored, never verified. The interop
`go-sd-jwt` panics on a `null` Disclosure value, so that one case is skipped
for it only.

## SD-JWT VC claims (standards watch, 2026-12-20)

The [IANA JWT registry](https://www.iana.org/assignments/jwt/jwt.xhtml#claims)
lists `vct`, `aka_vcts` and `vct#integrity` for
[draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28).
Section 2.2.2.1 defines `vct` as the credential type identifier; section
2.2.2.2 defines `aka_vcts` as additional type identifiers, excluding `vct`.
Section 6 defines `vct#integrity` for the type metadata document.

Selective disclosure itself is implemented (RFC 9901, above). This library does
not implement the SD-JWT VC profile or type metadata retrieval and integrity
checks. These registrations therefore
require no change to the generic JWT, OIDC or access token claim models.
Applications may represent these claims in their own claim structs; profile
validation and any metadata retrieval policy remain their responsibility.

## RFC 9999 — RATS Conceptual Message Wrapper (CMW)

Only the JSON forms carried in a JWT are in scope; the CBOR, CWT, X.509 and
COSE parts of the RFC are not JWT concerns. Verified
erratum 9088 (swapped CBOR tag numbers) concerns only the CBOR tags, so it does
not affect this implementation.

| §   | Requirement                                                                  | Status                                                                                  | Tests                                                          |
| --- | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| 3.1 | JSON record `[type, value, ind?]`, `type` a media type, `value` base64url    | ✅ `ParseCMW` rejects wrong arity, bad media types, empty/padded/non-base64url values   | `TestParseCMWRFC9999Record`, `TestParseCMWRejects`             |
| 3.1 | `ind` is an unsigned bitmap; bits 5–31 unassigned                            | ✅ `CMWIndicator` (uint32), constants for bits 0–4; unassigned bits are preserved       | `TestCMWIndicatorBits`, `TestParseCMWRejects`                  |
| 3.3 | JSON collection: labelled CMWs, optional `__cmwc_t` URI or OID               | ✅ `CMWCollection`; at least one member, `__cmwc_t` validated, nesting capped at 16     | `TestParseCMWRFC9999Collection`, `TestParseCMWAcceptsCollectionTypeForms` |
| 3.3 | Duplicate member names                                                       | ✅ Rejected (strict JSON decoding)                                                      | `TestParseCMWRejects`                                          |
| 4.3.1 | `cmw` JWT claim carries a json-record or json-collection                   | ✅ `CMWClaims.CMW`; marshalling validates first                                         | `TestCMWClaimRoundTripThroughJWT`, `TestCMWValidateAndMarshalReject` |
| 4.2 | Sign a JSON CMW with JWS, `cty: application/cmw+json`, payload is the CMW | ✅ `SignCMW` / `ParseSignedCMW` (compact serialization; flattened JSON serialization is not supported) | `TestSignedCMWRoundTrip`, `TestParseSignedCMWRejects`          |
| 4.2 | Verifier checks `alg` and `cty`                                              | ✅ Mandatory allowlist, `none` refused, `cty` required; JWT claim checks skipped       | `TestParseSignedCMWRejects`                                    |
| 4.1, 4.4, 5.2–5.5 | CBOR records/tags/collections, COSE_Sign1, X.509 extension, CWT       | ⛔ Not a JWT concern                                                                    | —                                                              |
| 9.4 | IANA CMW Indicators registry (bits 0–4)                                      | ✅ `CMWIndicator` constants; the registry is watched by `standards-watch`               | `TestCMWIndicatorBits`                                         |
| 9.2 | IANA JWT claim `cmw`                                                         | ✅ `CMWClaimName`                                                                       | `TestCMWClaimRoundTripThroughJWT`                              |

## OpenID Connect Core 1.0 and Discovery 1.0

| Section                   | Requirement                                                | Status                                                                                                        | Tests                                                                                    |
| ------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Core §2                   | ID token REQUIRED claims `iss`, `sub`, `aud`, `exp`, `iat` | ✅ `ValidateIDTokenClaims`; `WithRequiredClaims` rejects missing and `null` values                            | `TestGoogleIDTokenFixture`, `TestOktaIDTokenFixture`, `TestEntraIDTokenDocumentedClaims` |
| Core §5.1                 | Standard claims                                            | ✅ `StandardClaims`, `Address`; string-typed booleans accepted                                                | `TestProviderFixturesRoundTrip`, `TestBoolAcceptsOIDCProviderForms`                      |
| Core §3.1.3.7 step 2      | `iss` MUST match                                           | 🟡 `WithIssuer`                                                                                               | —                                                                                        |
| Core §3.1.3.7 step 3      | `aud` MUST contain the client ID                           | ✅ `WithAudience`; a foreign `aud` is rejected by default                                                     | `TestParseAudienceEnforcement`                                                           |
| Core §3.1.3.7 step 3      | Reject additional untrusted audiences                      | ✅ `ValidateIDTokenForContext` with `TrustedAudiences`                                                        | `TestV1CoreValidateIDTokenForContext`                                                    |
| Core §3.1.3.7 steps 4–5   | `azp` checks                                               | ✅ `ValidateIDTokenForContext` requires the configured client ID                                              | `TestV1CoreValidateIDTokenForContext`                                                    |
| Core §3.1.3.7 steps 6–8   | Signature validation with the negotiated `alg`             | ✅ `WithAllowedAlgorithms`                                                                                    | —                                                                                        |
| Core §3.1.3.7 step 9      | `exp`                                                      | ✅                                                                                                            | `TestParseTimeChecks`                                                                    |
| Core §3.1.3.7 step 10     | `iat` too far away (MAY)                                   | 🟡 Not validated                                                                                              | —                                                                                        |
| Core §3.1.3.7 step 11     | `nonce` MUST match the request value                       | ✅ Exact comparison through `IDTokenValidationContext`; retaining nonce state remains the RP's responsibility | `TestV1CoreValidateIDTokenForContext`                                                    |
| Core §3.2.2.9 / §3.3.2.11 | `at_hash` / `c_hash`                                       | ✅ Left-half hash validated against access token/code and the negotiated JWS algorithm                        | `TestV1CoreValidateIDTokenForContext`                                                    |
| Core §3.1.3.7 steps 12–13 | `acr`, `auth_time` / `max_age`                             | 🟡 Relying-party logic                                                                                        | —                                                                                        |
| Discovery §4              | Well-known path, trailing `/` removed                      | ✅                                                                                                            | `TestDiscoverJWKSURITrailingSlashIssuer`                                                 |
| Discovery §4.3            | Returned `issuer` MUST equal the requested one; TLS        | ✅ No fallback URL                                                                                            | `TestDiscoverJWKSURIRejections`, `TestDiscoverJWKSURINoSilentFallback`                   |

---

## Standards tracked for changes

| Document                             | Status (2026-11-30)                      | Relevance                                              |
| ------------------------------------ | ---------------------------------------- | ------------------------------------------------------ |
| RFC 9864                             | Published; updates RFC 7518 and RFC 8037 | Implemented (above)                                    |
| draft-ietf-oauth-rfc8725bis          | In the RFC Editor queue                  | Will update RFC 8725; re-check §3 once published       |
| draft-ietf-jose-deprecate-none-rsa15 | Active; rev 08; RFC Ed Queue             | No code impact: neither `none` nor RSA1_5 is supported |
| RFC 8996, RFC 9700                   | Published; update RFC 6750               | Deployment guidance (TLS 1.2+, OAuth security BCP)     |

The weekly `standards-watch` workflow checks RFC status and errata, the IANA
JOSE and JWT registries, and these drafts, and opens an issue when something
changes.
