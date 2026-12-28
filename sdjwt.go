package jwt

import (
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"
	"time"

	jsonv2 "encoding/json/v2"

	"github.com/NyeKo-ItL/jwt/internal/b64"
)

// SD-JWT (RFC 9901): selective disclosure for JWTs.
//
// An SD-JWT is an Issuer-signed JWT whose payload carries salted digests
// instead of some claims, followed by the Disclosures that reveal them:
//
//	<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~<KB-JWT or empty>
//
// This file holds the shared types, the compact parser and the Verifier and
// Holder processing of RFC 9901 §7; sdjwt_issue.go issues SD-JWTs (§4.2) and
// sdjwt_present.go creates presentations and Key Binding JWTs (§4.3, §7.2).
// Only the compact serialization is implemented; the optional JWS JSON
// serialization of §8 is not.

const (
	// SDJWTType is the "typ" header Sign stamps on an Issuer-signed JWT by
	// default: the subtype of the "application/sd-jwt" media type registered
	// by RFC 9901 §11.2.1. Application profiles should override it with their
	// own "example+sd-jwt" value through WithType (RFC 9901 §9.11).
	SDJWTType = "sd-jwt"

	// KeyBindingType is the "typ" of a Key Binding JWT (RFC 9901 §4.3).
	KeyBindingType = "kb+jwt"

	// sdDigestsKey is the "_sd" member that carries the digests of selectively
	// disclosable object properties (RFC 9901 §4.2.4.1).
	sdDigestsKey = "_sd"
	// sdArrayKey is the "..." member that stands for a selectively disclosable
	// array element (RFC 9901 §4.2.4.2).
	sdArrayKey = "..."
	// sdHashClaim is the "_sd_alg" claim naming the digest algorithm
	// (RFC 9901 §4.1.1).
	sdHashClaim = "_sd_alg"

	// maxSDJWTBytes bounds a whole serialized SD-JWT, like maxTokenBytes
	// bounds a JWT, so hostile input cannot force unbounded work.
	maxSDJWTBytes = maxTokenBytes
	// defaultMaxSDDisclosures bounds the Disclosures one SD-JWT may carry.
	defaultMaxSDDisclosures = 1024
	// maxSDDepth bounds JSON nesting while processing, including nesting
	// created by recursive Disclosures (RFC 9901 §4.2.6).
	maxSDDepth = 64
	// defaultKeyBindingMaxAge is the acceptable age of a Key Binding JWT's
	// "iat" when SDVerifyOptions.KeyBindingMaxAge is zero (RFC 9901 §7.3
	// step 5e leaves the window to the Verifier).
	defaultKeyBindingMaxAge = 5 * time.Minute
)

var (
	// ErrInvalidSDJWT reports an SD-JWT whose structure, Disclosures or
	// digests violate RFC 9901: a missing trailing "~", a malformed, repeated
	// or unreferenced Disclosure, a repeated digest, a reserved claim name, a
	// name collision, or input beyond the configured bounds. The Issuer-signed
	// JWT's own failures keep their usual errors (ErrInvalidSignature,
	// ErrAlgorithmNotAllowed, ErrExpired, ...).
	ErrInvalidSDJWT = errors.New("jwt: invalid SD-JWT")
	// ErrMissingKeyBinding reports that the Verifier requires Key Binding and
	// the presentation carries no Key Binding JWT (RFC 9901 §7.3 step 2).
	ErrMissingKeyBinding = errors.New("jwt: SD-JWT key binding required")
	// ErrInvalidKeyBinding reports a Key Binding JWT that fails RFC 9901 §7.3
	// step 5: wrong key, "typ", signature, freshness, "aud", "nonce" or
	// "sd_hash". The error also wraps the specific cause when there is one.
	ErrInvalidKeyBinding = errors.New("jwt: invalid SD-JWT key binding")
	// ErrInvalidSDOptions reports a configuration error: key binding required
	// without an audience, nonce or algorithm allowlist, an unsupported hash
	// algorithm, or an invalid selection of claims to disclose.
	ErrInvalidSDOptions = errors.New("jwt: invalid SD-JWT options")
	// ErrSDSelection reports a claim path given to SDResult.Present that
	// matches neither a Disclosure nor a claim of the SD-JWT.
	ErrSDSelection = errors.New("jwt: SD-JWT selection matches no claim")
)

// SDHashAlgorithm names the digest algorithm of an SD-JWT, the value of the
// "_sd_alg" claim (RFC 9901 §4.1.1): a "Hash Name String" of the IANA
// "Named Information Hash Algorithm Registry". Truncated digests such as
// "sha-256-32" are unfit for this purpose (RFC 9901 §9.4) and are not
// supported.
type SDHashAlgorithm string

// The digest algorithms this package implements. SDSHA256 is the default and
// the only algorithm RFC 9901 §4.1.1 requires.
const (
	SDSHA256   SDHashAlgorithm = "sha-256"
	SDSHA384   SDHashAlgorithm = "sha-384"
	SDSHA512   SDHashAlgorithm = "sha-512"
	SDSHA3_256 SDHashAlgorithm = "sha3-256" //nolint:revive,staticcheck // mirrors the registry name
	SDSHA3_384 SDHashAlgorithm = "sha3-384" //nolint:revive,staticcheck // mirrors the registry name
	SDSHA3_512 SDHashAlgorithm = "sha3-512" //nolint:revive,staticcheck // mirrors the registry name
)

var supportedSDHashes = []SDHashAlgorithm{SDSHA256, SDSHA384, SDSHA512, SDSHA3_256, SDSHA3_384, SDSHA3_512}

func (h SDHashAlgorithm) newHash() (hash.Hash, bool) {
	switch h {
	case SDSHA256:
		return sha256.New(), true
	case SDSHA384:
		return sha512.New384(), true
	case SDSHA512:
		return sha512.New(), true
	case SDSHA3_256:
		return sha3.New256(), true
	case SDSHA3_384:
		return sha3.New384(), true
	case SDSHA3_512:
		return sha3.New512(), true
	default:
		return nil, false
	}
}

// digest returns the base64url-encoded digest of the US-ASCII bytes of s
// (RFC 9901 §4.2.3). It returns ErrInvalidSDOptions for an unsupported
// algorithm.
func (h SDHashAlgorithm) digest(s string) (string, error) {
	hh, ok := h.newHash()
	if !ok {
		return "", fmt.Errorf("%w: unsupported hash algorithm %q", ErrInvalidSDOptions, string(h))
	}

	hh.Write([]byte(s))

	return b64.Encode(hh.Sum(nil)), nil
}

// SDJWT is a compact-serialized SD-JWT or SD-JWT+KB, split into its parts
// (RFC 9901 §4). The parts are unverified strings: ParseSDJWT checks only the
// framing, and VerifySDJWT performs the verification of RFC 9901 §7.
type SDJWT struct {
	// IssuerSigned is the Issuer-signed JWT, a compact JWS.
	IssuerSigned string
	// Disclosures are the base64url-encoded Disclosures in transmission
	// order. The digests in the Issuer-signed JWT bind each one.
	Disclosures []string
	// KeyBinding is the Key Binding JWT of an SD-JWT+KB; empty for an SD-JWT.
	KeyBinding string
}

// String returns the compact serialization:
// <Issuer-signed JWT>~<D.1>~...~<D.N>~<KB-JWT, possibly empty>. The final
// "~" is always present, as RFC 9901 §4 requires.
func (s SDJWT) String() string {
	var b strings.Builder

	b.WriteString(s.IssuerSigned)
	b.WriteByte('~')

	for _, d := range s.Disclosures {
		b.WriteString(d)
		b.WriteByte('~')
	}

	b.WriteString(s.KeyBinding)

	return b.String()
}

// ParseSDJWT splits a compact SD-JWT or SD-JWT+KB into its parts
// (RFC 9901 §7.1 step 1, §7.3 step 3). It checks only the framing — the
// trailing "~" cannot be omitted, no part between tildes is empty, and the
// Issuer-signed JWT and any Key Binding JWT have three segments — and bounds
// the input to 1 MiB. It verifies nothing; use VerifySDJWT.
func ParseSDJWT(serialization string) (SDJWT, error) {
	if len(serialization) > maxSDJWTBytes {
		return SDJWT{}, fmt.Errorf("%w: input exceeds %d bytes", ErrInvalidSDJWT, maxSDJWTBytes)
	}

	parts := strings.Split(serialization, "~")
	if len(parts) < 2 {
		return SDJWT{}, fmt.Errorf("%w: missing the \"~\" that ends the Issuer-signed JWT", ErrInvalidSDJWT)
	}

	if _, _, _, ok := split3(parts[0]); !ok {
		return SDJWT{}, fmt.Errorf("%w: the Issuer-signed JWT does not have three segments", ErrInvalidSDJWT)
	}

	sd := SDJWT{IssuerSigned: parts[0], KeyBinding: parts[len(parts)-1]}

	if len(parts) > 2 {
		sd.Disclosures = slices.Clone(parts[1 : len(parts)-1])
	}

	for i, d := range sd.Disclosures {
		if d == "" {
			return SDJWT{}, fmt.Errorf("%w: Disclosure %d is empty", ErrInvalidSDJWT, i)
		}
	}

	if sd.KeyBinding != "" {
		if _, _, _, ok := split3(sd.KeyBinding); !ok {
			return SDJWT{}, fmt.Errorf("%w: the Key Binding JWT does not have three segments", ErrInvalidSDJWT)
		}
	}

	return sd, nil
}

// SDDisclosure is a decoded Disclosure that the processing of an SD-JWT
// matched to a digest (RFC 9901 §4.2).
type SDDisclosure struct {
	// Encoded is the Disclosure exactly as transmitted (base64url).
	Encoded string
	// Salt is the Disclosure's salt, which only the Holder may reveal.
	Salt string
	// Name is the claim name of an object property; empty for an array
	// element.
	Name string
	// ArrayElement reports a Disclosure for an array element (RFC 9901
	// §4.2.2) rather than for an object property (§4.2.1).
	ArrayElement bool
	// Value is the disclosed JSON value. It still contains the digests of
	// recursive Disclosures; Payload holds the fully processed claims.
	Value json.RawMessage
	// Path is the RFC 6901 JSON Pointer of the claim in SDResult.Payload,
	// e.g. "/address/street_address" or "/nationalities/1".
	Path string
}

// SDKeyBinding describes a verified Key Binding JWT (RFC 9901 §4.3).
type SDKeyBinding struct {
	// Header is the Key Binding JWT's JOSE header.
	Header Header
	// Audience is its "aud" claim: the single Verifier it was created for.
	Audience string
	// Nonce is its "nonce" claim.
	Nonce string
	// IssuedAt is its "iat" claim.
	IssuedAt time.Time
	// HolderKey is the key that verified it, taken from the SD-JWT's "cnf".
	HolderKey Key
}

// SDResult is the outcome of a successful VerifySDJWT.
type SDResult struct {
	// SDJWT is the verified input, split into its parts.
	SDJWT SDJWT
	// Header is the Issuer-signed JWT's JOSE header.
	Header Header
	// HashAlgorithm is the digest algorithm: "_sd_alg", or sha-256 by default.
	HashAlgorithm SDHashAlgorithm
	// Disclosures are the Disclosures that matched a digest. VerifySDJWT
	// rejects the SD-JWT when any Disclosure remains unmatched, so these are
	// exactly the Disclosures received.
	Disclosures []SDDisclosure
	// Payload is the Processed SD-JWT Payload (RFC 9901 §7.1): the claims with
	// the matched Disclosures applied and the "_sd", "..." and "_sd_alg"
	// machinery removed.
	Payload json.RawMessage
	// KeyBinding is the verified Key Binding JWT; nil when Key Binding was not
	// required, in which case any Key Binding JWT sent is ignored.
	KeyBinding *SDKeyBinding

	layout *sdLayout
}

// HolderKeyResolver maps the "cnf" claim of an SD-JWT to the Holder's public
// key when the confirmation method is not an embedded "jwk" (RFC 7800 §3).
// cnf is the claim's JSON object. The key is used only to verify the Key
// Binding JWT.
type HolderKeyResolver func(ctx context.Context, cnf json.RawMessage) (Key, error)

// SDVerifyOptions configures VerifySDJWT beyond the ParseOptions that govern
// the Issuer-signed JWT. The zero value verifies an SD-JWT without Key
// Binding and accepts every supported digest algorithm.
type SDVerifyOptions struct {
	// AllowedHashAlgorithms restricts the digest algorithms accepted in
	// "_sd_alg" (RFC 9901 §7.1 step 2d). Empty accepts every supported
	// algorithm. An absent "_sd_alg" means sha-256 and must be allowed.
	AllowedHashAlgorithms []SDHashAlgorithm
	// MaxDisclosures bounds the number of Disclosures; zero means 1024.
	MaxDisclosures int
	// AsHolder processes the SD-JWT as a Holder receiving it from the Issuer
	// (RFC 9901 §7.2): an SD-JWT+KB is rejected and no Key Binding is checked.
	AsHolder bool

	// RequireKeyBinding makes the Verifier demand a valid Key Binding JWT
	// (RFC 9901 §7.3). The decision is the Verifier's policy and must never
	// depend on whether the Holder sent one (RFC 9901 §9.5): a bare SD-JWT is
	// then rejected with ErrMissingKeyBinding. When false, a Key Binding JWT
	// is ignored, not verified.
	RequireKeyBinding bool
	// KeyBindingAudience is the identifier the Key Binding JWT's "aud" must
	// equal exactly. Required with RequireKeyBinding.
	KeyBindingAudience string
	// KeyBindingNonce is the nonce the Verifier issued for this transaction;
	// the Key Binding JWT's "nonce" must equal it. Required with
	// RequireKeyBinding.
	KeyBindingNonce string
	// KeyBindingAlgorithms is the allowlist for the Key Binding JWT's "alg"
	// (RFC 9901 §7.3 step 5b, RFC 8725 §3.1). Required with
	// RequireKeyBinding.
	KeyBindingAlgorithms []Algorithm
	// KeyBindingMaxAge is the acceptable age of the Key Binding JWT's "iat";
	// zero means 5 minutes. An "iat" in the future beyond the leeway is
	// always rejected.
	KeyBindingMaxAge time.Duration
	// HolderKey resolves the Holder's key from "cnf" when it is not an
	// embedded "jwk". Nil accepts only "cnf.jwk".
	HolderKey HolderKeyResolver
}

// sdDisclosure is a Disclosure after framing checks, before matching.
type sdDisclosure struct {
	encoded string
	salt    string
	elems   []jsontext.Value
}

// sdProcessor applies the Disclosures to an Issuer-signed payload
// (RFC 9901 §7.1 step 3).
type sdProcessor struct {
	hash        SDHashAlgorithm
	disclosures []sdDisclosure
	byDigest    map[string]int
	seen        map[string]struct{}
	used        []bool
	matched     []SDDisclosure
	layout      *sdLayout
}

// sdLayout records what the processed payload no longer shows: the digests
// that matched no Disclosure. SD-JWT VC claim metadata is defined against the
// credential "as issued" (draft-ietf-oauth-sd-jwt-vc-28 §5.6), so it needs the
// positions of undisclosed array elements and to know whether an object could
// be hiding properties.
type sdLayout struct {
	// hidden maps the JSON Pointer of a processed object to the number of
	// digests of its "_sd" array that matched no Disclosure (undisclosed
	// claims or decoys: the two cannot be told apart).
	hidden map[string]int
	// arrays maps the JSON Pointer of a processed array to its elements as
	// issued, in order.
	arrays map[string][]sdSlot
	// digests counts every digest seen in "_sd" arrays and array elements.
	digests int
}

// sdSlot is one array element as issued.
type sdSlot struct {
	// index is the position in the processed array; -1 for an element that
	// was not disclosed.
	index int
	// fromDisclosure reports an element revealed by a Disclosure.
	fromDisclosure bool
}

func invalidSD(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidSDJWT, fmt.Sprintf(format, args...))
}

// newSDProcessor decodes every Disclosure and indexes it by digest. A
// Disclosure that is not canonical base64url of a JSON array that starts with
// a string salt, or that repeats another, rejects the SD-JWT (RFC 9901 §4,
// §7.1 steps 3 and 5).
func newSDProcessor(hashAlg SDHashAlgorithm, encoded []string) (*sdProcessor, error) {
	p := &sdProcessor{
		hash:        hashAlg,
		disclosures: make([]sdDisclosure, 0, len(encoded)),
		byDigest:    make(map[string]int, len(encoded)),
		seen:        make(map[string]struct{}),
		used:        make([]bool, len(encoded)),
		layout:      &sdLayout{hidden: map[string]int{}, arrays: map[string][]sdSlot{}},
	}

	for i, enc := range encoded {
		raw, err := b64.Decode(enc)
		if err != nil {
			return nil, invalidSD("Disclosure %d is not base64url", i)
		}

		var elems []jsontext.Value
		if err := decodeStrict(raw, &elems); err != nil || elems == nil {
			return nil, invalidSD("Disclosure %d is not a JSON array", i)
		}

		if len(elems) == 0 {
			return nil, invalidSD("Disclosure %d is an empty array", i)
		}

		var salt string
		if err := decodeStrict(elems[0], &salt); err != nil || elems[0].Kind() != '"' {
			return nil, invalidSD("Disclosure %d has a salt that is not a string", i)
		}

		digest, err := hashAlg.digest(enc)
		if err != nil {
			return nil, err
		}

		if _, dup := p.byDigest[digest]; dup {
			return nil, invalidSD("Disclosure %d repeats an earlier Disclosure", i)
		}

		p.byDigest[digest] = i
		p.disclosures = append(p.disclosures, sdDisclosure{encoded: enc, salt: salt, elems: elems})
	}

	return p, nil
}

// process applies the Disclosures to the payload object and returns the
// Processed SD-JWT Payload. Every digest is seen exactly once and every
// Disclosure must be matched (RFC 9901 §7.1 steps 4 and 5).
func (p *sdProcessor) process(payload []byte) ([]byte, error) {
	out, err := p.object(payload, "", 0, true)
	if err != nil {
		return nil, err
	}

	for i, used := range p.used {
		if !used {
			return nil, invalidSD("Disclosure %d is not referenced by any digest", i)
		}
	}

	return out, nil
}

func (p *sdProcessor) value(raw jsontext.Value, path string, depth int) (jsontext.Value, error) {
	if depth > maxSDDepth {
		return nil, invalidSD("claims are nested deeper than %d levels", maxSDDepth)
	}

	switch raw.Kind() {
	case '{':
		return p.object(raw, path, depth, false)
	case '[':
		return p.array(raw, path, depth)
	default:
		return raw, nil
	}
}

// see records a digest found in the payload and rejects a repeat, which RFC
// 9901 §4.1 and §7.1 step 4 forbid even for decoys.
func (p *sdProcessor) see(digest string) error {
	if _, dup := p.seen[digest]; dup {
		return invalidSD("digest %q appears more than once", digest)
	}

	p.seen[digest] = struct{}{}
	p.layout.digests++

	return nil
}

func (p *sdProcessor) object(raw jsontext.Value, path string, depth int, root bool) (jsontext.Value, error) {
	var members map[string]jsontext.Value
	if err := decodeObject(raw, &members); err != nil {
		return nil, invalidSD("payload member at %q is not a valid JSON object: %v", path, err)
	}

	// RFC 9901 §4.1 item 7: "..." only conveys an array element's digest.
	if _, ok := members[sdArrayKey]; ok {
		return nil, invalidSD("object at %q has a %q member outside an array element digest", path, sdArrayKey)
	}

	// RFC 9901 §4.1.1: "_sd_alg" lives at the top level only; §7.1 step 3f
	// removes it. A nested one is a misplaced claim, not data to pass on.
	if _, ok := members[sdHashClaim]; ok {
		if !root {
			return nil, invalidSD("%q is only allowed at the top level (found at %q)", sdHashClaim, path)
		}

		delete(members, sdHashClaim)
	}

	digestsRaw, hasDigests := members[sdDigestsKey]
	delete(members, sdDigestsKey)

	out := make(map[string]jsontext.Value, len(members))

	for name, v := range members {
		pv, err := p.value(v, path+"/"+escapePointerToken(name), depth+1)
		if err != nil {
			return nil, err
		}

		out[name] = pv
	}

	if hasDigests {
		if err := p.objectDigests(digestsRaw, out, path, depth); err != nil {
			return nil, err
		}
	}

	return jsonv2.Marshal(out, jsonv2.Deterministic(true))
}

// objectDigests resolves the "_sd" array of one object (RFC 9901 §7.1 step 3c
// ii): a digest with no Disclosure is a decoy or an undisclosed claim and is
// ignored; a matching Disclosure becomes a claim of the object.
func (p *sdProcessor) objectDigests(raw jsontext.Value, out map[string]jsontext.Value, path string, depth int) error {
	var digests []string
	if err := decodeStrict(raw, &digests); err != nil || digests == nil {
		return invalidSD("%q at %q is not an array of strings", sdDigestsKey, path)
	}

	for _, digest := range digests {
		if err := p.see(digest); err != nil {
			return err
		}

		idx, ok := p.byDigest[digest]
		if !ok {
			p.layout.hidden[path]++

			continue
		}

		dis := p.disclosures[idx]
		p.used[idx] = true

		if len(dis.elems) != 3 {
			return invalidSD("Disclosure for %q at %q must have three elements (salt, name, value)", digest, path)
		}

		var name string
		if err := decodeStrict(dis.elems[1], &name); err != nil || dis.elems[1].Kind() != '"' {
			return invalidSD("Disclosure at %q has a claim name that is not a string", path)
		}

		// RFC 9901 §4.2.1 and §7.1 step 3c ii: reserved names are rejected
		// (including "_sd_alg", which would collide with the hash claim).
		if name == sdDigestsKey || name == sdArrayKey || name == sdHashClaim {
			return invalidSD("Disclosure at %q uses the reserved claim name %q", path, name)
		}

		if _, exists := out[name]; exists {
			return invalidSD("Disclosure at %q repeats the claim %q", path, name)
		}

		childPath := path + "/" + escapePointerToken(name)

		p.matched = append(p.matched, SDDisclosure{
			Encoded: dis.encoded, Salt: dis.salt, Name: name,
			Value: slices.Clone(dis.elems[2]), Path: childPath,
		})

		v, err := p.value(dis.elems[2], childPath, depth+1)
		if err != nil {
			return err
		}

		out[name] = v
	}

	return nil
}

func (p *sdProcessor) array(raw jsontext.Value, path string, depth int) (jsontext.Value, error) {
	var elems []jsontext.Value
	if err := decodeStrict(raw, &elems); err != nil {
		return nil, invalidSD("payload member at %q is not a valid JSON array: %v", path, err)
	}

	out := make([]jsontext.Value, 0, len(elems))
	slots := make([]sdSlot, 0, len(elems))

	defer func() { p.layout.arrays[path] = slots }()

	for _, e := range elems {
		digest, isDigest, err := arrayElementDigest(e)
		if err != nil {
			return nil, err
		}

		childPath := path + "/" + strconv.Itoa(len(out))

		if !isDigest {
			v, err := p.value(e, childPath, depth+1)
			if err != nil {
				return nil, err
			}

			slots = append(slots, sdSlot{index: len(out)})
			out = append(out, v)

			continue
		}

		if err := p.see(digest); err != nil {
			return nil, err
		}

		idx, ok := p.byDigest[digest]
		if !ok {
			// RFC 9901 §7.1 step 3d: an element without a Disclosure is
			// removed (a decoy or an undisclosed element).
			slots = append(slots, sdSlot{index: -1})

			continue
		}

		dis := p.disclosures[idx]
		p.used[idx] = true

		if len(dis.elems) != 2 {
			return nil, invalidSD("Disclosure for %q at %q must have two elements (salt, value)", digest, path)
		}

		p.matched = append(p.matched, SDDisclosure{
			Encoded: dis.encoded, Salt: dis.salt, ArrayElement: true,
			Value: slices.Clone(dis.elems[1]), Path: childPath,
		})

		v, err := p.value(dis.elems[1], childPath, depth+1)
		if err != nil {
			return nil, err
		}

		slots = append(slots, sdSlot{index: len(out), fromDisclosure: true})
		out = append(out, v)
	}

	return jsonv2.Marshal(out)
}

// arrayElementDigest recognizes {"...": "<digest>"} (RFC 9901 §4.2.4.2). An
// object whose only member is "..." with a string value is a digest; any
// other object with a "..." member is rejected, since the key MUST NOT appear
// elsewhere (§4.1 item 7).
func arrayElementDigest(e jsontext.Value) (digest string, isDigest bool, err error) {
	if e.Kind() != '{' {
		return "", false, nil
	}

	var members map[string]jsontext.Value
	if err := decodeObject(e, &members); err != nil {
		return "", false, invalidSD("array element is not a valid JSON object: %v", err)
	}

	raw, ok := members[sdArrayKey]
	if !ok {
		return "", false, nil
	}

	if len(members) != 1 {
		return "", false, invalidSD("array element digest object has members besides %q", sdArrayKey)
	}

	if err := decodeStrict(raw, &digest); err != nil || raw.Kind() != '"' {
		return "", false, invalidSD("array element digest is not a string")
	}

	return digest, true, nil
}

// sdHashAlgorithmOf reads "_sd_alg" from the top level of the Issuer-signed
// payload; absent means sha-256 (RFC 9901 §4.1.1).
func sdHashAlgorithmOf(payload []byte, allowed []SDHashAlgorithm) (SDHashAlgorithm, error) {
	var members map[string]jsontext.Value
	if err := decodeObject(payload, &members); err != nil {
		return "", fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	alg := SDSHA256

	if raw, ok := members[sdHashClaim]; ok {
		var s string
		if err := decodeStrict(raw, &s); err != nil || raw.Kind() != '"' {
			return "", invalidSD("%q is not a string", sdHashClaim)
		}

		alg = SDHashAlgorithm(s)
	}

	if _, ok := alg.newHash(); !ok {
		return "", fmt.Errorf("%w: %q: %w", ErrUnsupportedAlgorithm, sdHashClaim, invalidSD("hash algorithm %q is not supported", string(alg)))
	}

	if len(allowed) > 0 && !slices.Contains(allowed, alg) {
		return "", fmt.Errorf("%w: hash algorithm %q", ErrAlgorithmNotAllowed, string(alg))
	}

	return alg, nil
}

// VerifySDJWT verifies an SD-JWT or SD-JWT+KB (RFC 9901 §7.1, §7.3): it
// splits the input, verifies the Issuer-signed JWT with a key resolved from
// keys, applies the Disclosures, checks that every digest and Disclosure is
// accounted for, validates the registered claims of the processed payload and,
// when sd.RequireKeyBinding is set, verifies the Key Binding JWT. It then
// unmarshals the processed payload into dst, atomically.
//
// opts are the same ParseOptions as Parse: WithAllowedAlgorithms is mandatory
// (RFC 8725 §3.1) and applies to the Issuer-signed JWT; WithIssuer,
// WithAudience, WithRequiredType (use it, RFC 9901 §9.11), WithClock and
// WithLeeway apply as they do for Parse. The claim checks run on the
// processed payload, so a claim that only a Disclosure carries counts. Name
// every claim the application depends on for validity (RFC 9901 §9.7) with
// WithRequiredClaims, e.g. WithRequiredClaims("exp"): a Holder may withhold the
// Disclosure of a claim the Issuer wrongly made selectively disclosable.
//
// RFC 9901 §9.5 forbids deciding whether to require Key Binding from the
// input; set sd.RequireKeyBinding from policy.
func VerifySDJWT[C any](ctx context.Context, serialization string, dst *C, keys KeyProvider, sd SDVerifyOptions, opts ...ParseOption) (*SDResult, error) {
	if dst == nil {
		return nil, ErrInvalidDestination
	}

	cfg := parseConfig{now: time.Now}

	for _, o := range opts {
		if isNilValue(o) {
			continue
		}

		o.applyParse(&cfg)
	}

	res, err := verifySDJWT(ctx, serialization, keys, sd, cfg)
	if err != nil {
		return nil, err
	}

	if err := decodeFreshObject(res.Payload, dst); err != nil {
		return nil, fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	return res, nil
}

func verifySDJWT(ctx context.Context, serialization string, keys KeyProvider, sd SDVerifyOptions, cfg parseConfig) (*SDResult, error) {
	if err := sd.validate(); err != nil {
		return nil, err
	}

	parsed, err := ParseSDJWT(serialization)
	if err != nil {
		return nil, err
	}

	if sd.AsHolder && parsed.KeyBinding != "" {
		return nil, invalidSD("a Holder must not accept an SD-JWT+KB from the Issuer (RFC 9901 §7.2)")
	}

	maxDisclosures := sd.MaxDisclosures
	if maxDisclosures <= 0 {
		maxDisclosures = defaultMaxSDDisclosures
	}

	if len(parsed.Disclosures) > maxDisclosures {
		return nil, invalidSD("%d Disclosures exceed the limit of %d", len(parsed.Disclosures), maxDisclosures)
	}

	// RFC 9901 §7.1 step 2a-2c: verify the Issuer-signed JWT first. The
	// claims are validated after processing (step 6), so the JWT is parsed
	// raw here.
	var header Header

	jwtCfg := cfg
	jwtCfg.rawPayload = true
	jwtCfg.headerOut = &header

	payload, err := parseVerified(ctx, parsed.IssuerSigned, keys, jwtCfg)
	if err != nil {
		return nil, err
	}

	hashAlg, err := sdHashAlgorithmOf(payload, sd.AllowedHashAlgorithms)
	if err != nil {
		return nil, err
	}

	proc, err := newSDProcessor(hashAlg, parsed.Disclosures)
	if err != nil {
		return nil, err
	}

	processed, err := proc.process(payload)
	if err != nil {
		return nil, err
	}

	// RFC 9901 §7.1 step 6, RFC 7519 §7.2: validity claims of the processed
	// payload.
	var reg RegisteredClaims
	if err := decodeObject(processed, &reg); err != nil {
		return nil, fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	if err := validateClaims(processed, &reg, header, cfg); err != nil {
		return nil, err
	}

	res := &SDResult{
		SDJWT: parsed, Header: header, HashAlgorithm: hashAlg,
		Disclosures: proc.matched, Payload: json.RawMessage(processed),
		layout: proc.layout,
	}

	if sd.RequireKeyBinding && !sd.AsHolder {
		kb, err := verifySDKeyBinding(ctx, parsed, processed, hashAlg, sd, cfg)
		if err != nil {
			return nil, err
		}

		res.KeyBinding = kb
	}

	return res, nil
}

// validate rejects option combinations that cannot produce a safe decision.
func (sd SDVerifyOptions) validate() error {
	for _, h := range sd.AllowedHashAlgorithms {
		if _, ok := h.newHash(); !ok {
			return fmt.Errorf("%w: unsupported hash algorithm %q", ErrInvalidSDOptions, string(h))
		}
	}

	if !sd.RequireKeyBinding || sd.AsHolder {
		return nil
	}

	switch {
	case sd.KeyBindingAudience == "":
		return fmt.Errorf("%w: KeyBindingAudience is required with RequireKeyBinding", ErrInvalidSDOptions)
	case sd.KeyBindingNonce == "":
		return fmt.Errorf("%w: KeyBindingNonce is required with RequireKeyBinding", ErrInvalidSDOptions)
	case len(withoutNone(sd.KeyBindingAlgorithms)) == 0:
		return fmt.Errorf("%w: KeyBindingAlgorithms is required with RequireKeyBinding", ErrNoAllowedAlgorithms)
	}

	return nil
}

func invalidKB(cause error, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if cause == nil {
		return fmt.Errorf("%w: %s", ErrInvalidKeyBinding, msg)
	}

	return fmt.Errorf("%w: %s: %w", ErrInvalidKeyBinding, msg, cause)
}

// sdKeyBindingClaims is the payload of a Key Binding JWT (RFC 9901 §4.3).
type sdKeyBindingClaims struct {
	IssuedAt *NumericDate `json:"iat"`
	Audience string       `json:"aud"`
	Nonce    string       `json:"nonce"`
	SDHash   string       `json:"sd_hash"`
}

// verifySDKeyBinding implements RFC 9901 §7.3 steps 2 and 5.
func verifySDKeyBinding(ctx context.Context, sd SDJWT, processed []byte, hashAlg SDHashAlgorithm, opts SDVerifyOptions, cfg parseConfig) (*SDKeyBinding, error) {
	if sd.KeyBinding == "" {
		return nil, ErrMissingKeyBinding
	}

	holderKey, err := holderKeyFromCnf(ctx, processed, opts.HolderKey)
	if err != nil {
		return nil, err
	}

	// RFC 9901 §7.3 step 5b-5d, 5h: algorithm allowlist, signature by the
	// Holder's key, "typ" kb+jwt, and the generic JWT checks ("exp", "nbf").
	// "aud" is compared below because it must be a single string.
	kbCfg := parseConfig{
		allowedAlgs:  opts.KeyBindingAlgorithms,
		requiredType: KeyBindingType,
		now:          cfg.now,
		leeway:       cfg.leeway,
		skipAudience: true,
	}

	var header Header

	kbCfg.headerOut = &header

	payload, err := parseVerified(ctx, sd.KeyBinding, StaticKeyProvider(holderKey), kbCfg)
	if err != nil {
		return nil, invalidKB(err, "Key Binding JWT")
	}

	var claims sdKeyBindingClaims
	if err := decodeObject(payload, &claims); err != nil {
		return nil, invalidKB(err, "claims (\"aud\" must be a single string)")
	}

	// RFC 9901 §7.3 step 5e: the "iat" window.
	if claims.IssuedAt == nil {
		return nil, invalidKB(ErrMissingClaim, "\"iat\" is required")
	}

	maxAge := opts.KeyBindingMaxAge
	if maxAge <= 0 {
		maxAge = defaultKeyBindingMaxAge
	}

	now := cfg.now()
	if claims.IssuedAt.After(now.Add(cfg.leeway)) {
		return nil, invalidKB(nil, "\"iat\" is in the future")
	}

	if now.Sub(claims.IssuedAt.Time) > maxAge+cfg.leeway {
		return nil, invalidKB(nil, "\"iat\" is older than %s", maxAge)
	}

	// RFC 9901 §7.3 step 5f: bound to this Verifier and transaction.
	if claims.Audience != opts.KeyBindingAudience {
		return nil, invalidKB(ErrAudienceMismatch, "\"aud\" is not the expected audience")
	}

	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(opts.KeyBindingNonce)) != 1 {
		return nil, invalidKB(nil, "\"nonce\" does not match")
	}

	// RFC 9901 §7.3 step 5g, §4.3.1: "sd_hash" covers the Issuer-signed JWT and
	// the presented Disclosures.
	want, err := hashAlg.digest(sdHashInput(sd))
	if err != nil {
		return nil, err
	}

	if subtle.ConstantTimeCompare([]byte(claims.SDHash), []byte(want)) != 1 {
		return nil, invalidKB(nil, "\"sd_hash\" does not match the presented SD-JWT")
	}

	return &SDKeyBinding{
		Header: header, Audience: claims.Audience, Nonce: claims.Nonce,
		IssuedAt: claims.IssuedAt.Time, HolderKey: holderKey,
	}, nil
}

// sdHashInput is the string "sd_hash" covers (RFC 9901 §4.3.1): the
// Issuer-signed JWT and the selected Disclosures, each followed by "~".
func sdHashInput(sd SDJWT) string {
	return SDJWT{IssuerSigned: sd.IssuerSigned, Disclosures: sd.Disclosures}.String()
}

// holderKeyFromCnf determines the Holder's public key from the processed
// payload (RFC 9901 §4.1.2, §7.3 step 5a).
func holderKeyFromCnf(ctx context.Context, processed []byte, resolver HolderKeyResolver) (Key, error) {
	var members map[string]jsontext.Value
	if err := decodeObject(processed, &members); err != nil {
		return Key{}, fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	raw, ok := members["cnf"]
	if !ok {
		return Key{}, invalidKB(nil, "the SD-JWT has no \"cnf\" claim naming the Holder's key")
	}

	if resolver != nil {
		key, err := resolver(ctx, raw)
		if err != nil {
			return Key{}, invalidKB(err, "resolving the Holder key")
		}

		return checkHolderKey(key)
	}

	var cnf struct {
		JWK *Key `json:"jwk"`
	}

	if err := decodeObject(raw, &cnf); err != nil {
		return Key{}, invalidKB(err, "\"cnf\"")
	}

	if cnf.JWK == nil {
		return Key{}, invalidKB(nil, "\"cnf\" has no \"jwk\"; set SDVerifyOptions.HolderKey for other confirmation methods")
	}

	return checkHolderKey(*cnf.JWK)
}

// checkHolderKey refuses a symmetric key: a Holder key is a public key.
func checkHolderKey(key Key) (Key, error) {
	if key.Kty == KeyTypeOct || key.Kty == "" {
		return Key{}, invalidKB(ErrKeyTypeMismatch, "the Holder key must be an asymmetric public key")
	}

	return key, nil
}
