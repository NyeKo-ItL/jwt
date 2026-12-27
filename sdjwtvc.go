package jwt

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28): the profile of SD-JWT (RFC 9901)
// for verifiable digital credentials.
//
// This file holds the profile itself: the "dc+sd-jwt" type, the "vct",
// "aka_vcts" and "vct#integrity" claims, the integrity metadata of section 6,
// and SignSDJWTVC / VerifySDJWTVC. sdjwtvc_typemeta.go processes Type Metadata
// (section 5) and sdjwtvc_fetch.go retrieves it and the JWT VC Issuer Metadata
// (section 4) over HTTPS under an explicit policy.

const (
	// SDJWTVCType is the "typ" header an SD-JWT VC MUST carry
	// (draft-ietf-oauth-sd-jwt-vc-28 §2.2.1).
	SDJWTVCType = "dc+sd-jwt"
	// SDJWTVCMediaType is the media type of an SD-JWT VC (§2.1), for use in
	// Content-Type and Accept headers.
	SDJWTVCMediaType = "application/dc+sd-jwt"

	// VCTClaimName is the "vct" claim, the credential type (§2.2.2.1).
	VCTClaimName = "vct"
	// VCTIntegrityClaimName is the "vct#integrity" claim, the integrity
	// metadata of the Type Metadata document (§6).
	VCTIntegrityClaimName = "vct#integrity"
	// AKAVCTsClaimName is the "aka_vcts" claim, additional types (§2.2.2.2).
	AKAVCTsClaimName = "aka_vcts"

	maxVCTypeLength    = 2048
	maxAKAVCTs         = 64
	maxIntegrityLength = 4096
)

var (
	// ErrInvalidSDJWTVC reports an SD-JWT that is valid as an SD-JWT but
	// breaks the SD-JWT VC profile: a missing or malformed "vct", "aka_vcts"
	// or "vct#integrity", or a claim that must not be selectively
	// disclosable. Failures of the SD-JWT itself keep ErrInvalidSDJWT.
	ErrInvalidSDJWTVC = errors.New("jwt: invalid SD-JWT VC")
	// ErrTypeNotAccepted reports an SD-JWT VC whose "vct" and "aka_vcts" name
	// none of the types the Verifier accepts (§2.2.2.2).
	ErrTypeNotAccepted = errors.New("jwt: SD-JWT VC type not accepted")
	// ErrIntegrity reports a document that does not match its integrity
	// metadata, or integrity metadata that cannot be used (§6).
	ErrIntegrity = errors.New("jwt: integrity check failed")
)

// VCClaims models the claims SD-JWT VC adds to a JWT Claims Set. Embed it in
// your credential struct to issue with SignSDJWTVC. The registered claims it
// embeds follow §2.2.2.3: "iss", "exp", "nbf", "cnf", "vct", "vct#integrity",
// "aka_vcts" and "status" can never be selectively disclosable.
type VCClaims struct {
	RegisteredClaims
	// VCT is the credential type: a case-sensitive Collision-Resistant Name,
	// in practice an HTTPS URL or a URN (§2.2.2.1). Required.
	VCT string `json:"vct"`
	// VCTIntegrity is the integrity metadata of the Type Metadata document
	// (§6), for example "sha256-...". Optional.
	VCTIntegrity string `json:"vct#integrity,omitempty"`
	// AKAVCTs lists additional types of the credential (§2.2.2.2). It must be
	// non-empty when present and must not contain VCT.
	AKAVCTs []string `json:"aka_vcts,omitempty"`
	// Status is the "status" claim (a Token Status List reference). The
	// library does not interpret it: checking the status is the Verifier's
	// policy (§2.4).
	Status json.RawMessage `json:"status,omitempty"`
}

// vcNeverDisclosed are the top-level claims §2.2.2.3 forbids in a Disclosure,
// together with all their subclaims.
var vcNeverDisclosed = map[string]bool{
	"iss": true, "nbf": true, "exp": true, "cnf": true,
	VCTClaimName: true, VCTIntegrityClaimName: true, AKAVCTsClaimName: true,
	"status": true,
}

// SignSDJWTVC issues an SD-JWT VC: an SD-JWT (see SignSDJWT) whose "typ" is
// "dc+sd-jwt" and whose claims follow the profile. It refuses to sign claims
// that a conforming Verifier would reject:
//
//   - "vct" is required and a Collision-Resistant Name;
//   - "aka_vcts" is a non-empty array of such names without duplicates and
//     without the "vct" value;
//   - "vct#integrity" is well-formed integrity metadata (§6);
//   - none of "iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts"
//     and "status", nor any subclaim, is listed in sd.Disclosable;
//   - an SD-JWT VC without selectively disclosable claims carries no "_sd"
//     claim, so sd.Decoys needs sd.Disclosable (§2.2.2.5).
//
// Set sd.HolderKey to make the credential key-bound ("cnf", §2.2.2.3). The
// "typ" cannot be overridden.
func SignSDJWTVC[C any](claims C, signer Signer, sd SDOptions, opts ...SignOption) (SDJWT, error) {
	return signSDJWTVC(claims, signer, sd, rand.Reader, opts...)
}

func signSDJWTVC[C any](claims C, signer Signer, sd SDOptions, entropy io.Reader, opts ...SignOption) (SDJWT, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return SDJWT{}, err
	}

	if err := checkVCClaims(raw); err != nil {
		return SDJWT{}, err
	}

	for _, ptr := range sd.Disclosable {
		toks, err := parsePointer(ptr)
		if err != nil {
			return SDJWT{}, err
		}

		if len(toks) > 0 && vcNeverDisclosed[toks[0]] {
			return SDJWT{}, fmt.Errorf("%w: %q must not be selectively disclosable (§2.2.2.3)", ErrInvalidSDJWTVC, ptr)
		}
	}

	if len(sd.Disclosable) == 0 && len(sd.Decoys) != 0 {
		return SDJWT{}, fmt.Errorf("%w: decoys need selectively disclosable claims: an SD-JWT VC without them has no \"_sd\" (§2.2.2.5)", ErrInvalidSDOptions)
	}

	signOpts := append(slices.Clone(opts), WithType(SDJWTVCType))

	return signSDJWTWith(claims, signer, sd, entropy, true, signOpts...)
}

// vcClaimSet is the part of a payload the profile reads.
type vcClaimSet struct {
	vct       string
	integrity string
	aka       []string
}

// checkVCClaims enforces the claim rules of §2.2.2 on a JSON Claims Set.
func checkVCClaims(payload []byte) error {
	_, err := readVCClaims(payload)

	return err
}

func readVCClaims(payload []byte) (vcClaimSet, error) {
	var members map[string]jsontext.Value
	if err := decodeObject(payload, &members); err != nil {
		return vcClaimSet{}, fmt.Errorf("%w: claims: %w", ErrInvalidSDJWTVC, err)
	}

	var out vcClaimSet

	rawVCT, ok := members[VCTClaimName]
	if !ok {
		return out, fmt.Errorf("%w: %q is required (§2.2.2.1)", ErrInvalidSDJWTVC, VCTClaimName)
	}

	if err := decodeStrict(rawVCT, &out.vct); err != nil || rawVCT.Kind() != '"' {
		return out, fmt.Errorf("%w: %q must be a string", ErrInvalidSDJWTVC, VCTClaimName)
	}

	if !isCollisionResistantName(out.vct) {
		return out, fmt.Errorf("%w: %q is not a Collision-Resistant Name (§2.2.2.1)", ErrInvalidSDJWTVC, VCTClaimName)
	}

	if raw, ok := members[VCTIntegrityClaimName]; ok {
		if err := decodeStrict(raw, &out.integrity); err != nil || raw.Kind() != '"' {
			return out, fmt.Errorf("%w: %q must be a string (§6)", ErrInvalidSDJWTVC, VCTIntegrityClaimName)
		}

		if _, err := parseIntegrity(out.integrity); err != nil {
			return out, fmt.Errorf("%w: %q: %w", ErrInvalidSDJWTVC, VCTIntegrityClaimName, err)
		}
	}

	if raw, ok := members[AKAVCTsClaimName]; ok {
		if err := checkAKAVCTs(raw, out.vct, &out.aka); err != nil {
			return out, err
		}
	}

	return out, nil
}

func checkAKAVCTs(raw jsontext.Value, vct string, out *[]string) error {
	var list []jsontext.Value
	if err := decodeStrict(raw, &list); err != nil || list == nil {
		return fmt.Errorf("%w: %q must be an array of strings (§2.2.2.2)", ErrInvalidSDJWTVC, AKAVCTsClaimName)
	}

	if len(list) == 0 || len(list) > maxAKAVCTs {
		return fmt.Errorf("%w: %q must hold between 1 and %d types (§2.2.2.2)", ErrInvalidSDJWTVC, AKAVCTsClaimName, maxAKAVCTs)
	}

	seen := make(map[string]struct{}, len(list))

	for _, item := range list {
		var name string
		if err := decodeStrict(item, &name); err != nil || item.Kind() != '"' {
			return fmt.Errorf("%w: %q must be an array of strings (§2.2.2.2)", ErrInvalidSDJWTVC, AKAVCTsClaimName)
		}

		if !isCollisionResistantName(name) {
			return fmt.Errorf("%w: %q holds %q, which is not a Collision-Resistant Name (§2.2.2.2)", ErrInvalidSDJWTVC, AKAVCTsClaimName, name)
		}

		if name == vct {
			return fmt.Errorf("%w: %q must not contain the %q value (§2.2.2.2)", ErrInvalidSDJWTVC, AKAVCTsClaimName, VCTClaimName)
		}

		if _, dup := seen[name]; dup {
			return fmt.Errorf("%w: %q repeats %q", ErrInvalidSDJWTVC, AKAVCTsClaimName, name)
		}

		seen[name] = struct{}{}

		*out = append(*out, name)
	}

	return nil
}

var (
	oidPattern  = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*))+$`)
	uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// dnsPattern is a domain name with at least two LDH labels and an
	// alphabetic top-level label, optionally followed by a path.
	dnsPattern = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(/[^\s]*)?$`)
)

// isCollisionResistantName reports whether s is a name in a namespace that
// prevents collisions (RFC 7515 §2): an absolute URI (an HTTPS URL, a URN), a
// domain name, an OID or a UUID.
func isCollisionResistantName(s string) bool {
	if s == "" || len(s) > maxVCTypeLength {
		return false
	}

	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}

	if oidPattern.MatchString(s) || uuidPattern.MatchString(s) || dnsPattern.MatchString(s) {
		return true
	}

	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return false
	}

	// "scheme:" alone, or a bare "scheme://", names nothing.
	return u.Opaque != "" || u.Host != "" || (u.Path != "" && u.Path != "/")
}

// VCVerifyOptions configures VerifySDJWTVC.
type VCVerifyOptions struct {
	// SDVerifyOptions governs the SD-JWT: the accepted digest algorithms, the
	// bound on Disclosures, and the Key Binding policy. Set RequireKeyBinding
	// (with audience, nonce and algorithms) when the credential must be
	// presented by its Holder (§2.4).
	SDVerifyOptions

	// AcceptedTypes lists the credential types the Verifier requests. The
	// SD-JWT VC is accepted when its "vct", or one of its "aka_vcts", equals
	// one of them (§2.2.2.2). Type Metadata never changes this match (§5.4).
	// Required unless AcceptAnyType is set.
	AcceptedTypes []string
	// AcceptAnyType accepts any credential type. It makes the decision
	// explicit: use it only when the application checks Result.VCT itself.
	AcceptAnyType bool

	// TypeMetadata, when set, makes the Verifier process the Type Metadata of
	// the credential (§5.7): it is retrieved from this source for "vct" and
	// each "extends", checked against "vct#integrity" and "extends#integrity",
	// merged, and the claims are validated against its claim metadata. Any
	// failure rejects the credential. Nil does not process Type Metadata, and
	// the library never retrieves anything the caller did not provide a
	// source for.
	TypeMetadata TypeMetadataSource
	// RequireTypeIntegrity rejects a credential without "vct#integrity" when
	// TypeMetadata is set, so that the metadata cannot be swapped by whoever
	// controls the server.
	RequireTypeIntegrity bool
	// MaxTypeMetadataDepth bounds the "extends" chain; zero means 8.
	MaxTypeMetadataDepth int
}

// VCResult is the outcome of a successful VerifySDJWTVC.
type VCResult struct {
	*SDResult
	// VCT, VCTIntegrity and AKAVCTs are the credential's type claims.
	VCT          string
	VCTIntegrity string
	AKAVCTs      []string
	// TypeMetadata is the effective Type Metadata (after "extends") when
	// VCVerifyOptions.TypeMetadata was set; nil otherwise.
	TypeMetadata *TypeMetadata
}

// IsType reports whether the credential is of the type t: its "vct" or one of
// its "aka_vcts" (§2.2.2.2).
func (r *VCResult) IsType(t string) bool {
	return r.VCT == t || slices.Contains(r.AKAVCTs, t)
}

// VerifySDJWTVC verifies an SD-JWT VC (§2.4): everything VerifySDJWT checks,
// with the "dc+sd-jwt" type required, plus the profile rules:
//
//   - "vct" is present and well-formed; "aka_vcts" and "vct#integrity" follow
//     §2.2.2.2 and §6;
//   - no claim that §2.2.2.3 keeps out of Disclosures was disclosed;
//   - a Holder receiving the credential rejects a payload that has digests but
//     no Disclosures (§2.2.2.5);
//   - the credential is of an accepted type (VCVerifyOptions.AcceptedTypes);
//   - with VCVerifyOptions.TypeMetadata, the Type Metadata is retrieved,
//     checked for integrity, and the claims satisfy its claim metadata.
//
// The caller decides how the Issuer's key is trusted (§2.5): pass keys it has
// already authenticated for this Issuer, or build them with
// IssuerMetadataResolver or from an X.509 chain it validated itself. Checking
// "status" is left to the caller (§2.4); see VCClaims.Status.
func VerifySDJWTVC[C any](ctx context.Context, serialization string, dst *C, keys KeyProvider, vc VCVerifyOptions, opts ...ParseOption) (*VCResult, error) {
	if dst == nil {
		return nil, ErrInvalidDestination
	}

	if err := vc.validate(); err != nil {
		return nil, err
	}

	// The type is last so that no caller option can weaken it.
	cfg := parseConfig{now: time.Now}

	for _, o := range append(slices.Clone(opts), WithRequiredType(SDJWTVCType)) {
		if isNilValue(o) {
			continue
		}

		o.applyParse(&cfg)
	}

	res, err := verifySDJWT(ctx, serialization, keys, vc.SDVerifyOptions, cfg)
	if err != nil {
		return nil, err
	}

	set, err := readVCClaims(res.Payload)
	if err != nil {
		return nil, err
	}

	if err := checkVCDisclosures(res, vc.AsHolder); err != nil {
		return nil, err
	}

	out := &VCResult{SDResult: res, VCT: set.vct, VCTIntegrity: set.integrity, AKAVCTs: set.aka}

	if !vc.AcceptAnyType && !slices.ContainsFunc(vc.AcceptedTypes, out.IsType) {
		return nil, fmt.Errorf("%w: %q", ErrTypeNotAccepted, set.vct)
	}

	if vc.TypeMetadata != nil {
		if vc.RequireTypeIntegrity && set.integrity == "" {
			return nil, fmt.Errorf("%w: the credential has no %q, which the Verifier requires", ErrInvalidSDJWTVC, VCTIntegrityClaimName)
		}

		meta, err := ResolveTypeMetadata(ctx, vc.TypeMetadata, set.vct, set.integrity, vc.MaxTypeMetadataDepth)
		if err != nil {
			return nil, err
		}

		if err := meta.ValidateClaims(res); err != nil {
			return nil, err
		}

		out.TypeMetadata = meta
	}

	if err := decodeFreshObject(res.Payload, dst); err != nil {
		return nil, fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	return out, nil
}

func (vc VCVerifyOptions) validate() error {
	if !vc.AcceptAnyType && len(vc.AcceptedTypes) == 0 {
		return fmt.Errorf("%w: set AcceptedTypes, or AcceptAnyType to accept every credential type", ErrInvalidSDOptions)
	}

	if vc.AcceptAnyType && len(vc.AcceptedTypes) != 0 {
		return fmt.Errorf("%w: AcceptAnyType and AcceptedTypes are mutually exclusive", ErrInvalidSDOptions)
	}

	if vc.RequireTypeIntegrity && vc.TypeMetadata == nil {
		return fmt.Errorf("%w: RequireTypeIntegrity needs a TypeMetadata source", ErrInvalidSDOptions)
	}

	if vc.MaxTypeMetadataDepth < 0 {
		return fmt.Errorf("%w: MaxTypeMetadataDepth is negative", ErrInvalidSDOptions)
	}

	return nil
}

// checkVCDisclosures rejects a Disclosure of a claim, or of a subclaim of a
// claim, that §2.2.2.3 keeps out of them, and an issuance whose payload has
// digests but no Disclosures (§2.2.2.5).
func checkVCDisclosures(res *SDResult, asHolder bool) error {
	for _, d := range res.Disclosures {
		first, _, _ := strings.Cut(strings.TrimPrefix(d.Path, "/"), "/")

		if name := unescapePointerToken(first); vcNeverDisclosed[name] {
			return fmt.Errorf("%w: %q or one of its subclaims was selectively disclosed (§2.2.2.3)", ErrInvalidSDJWTVC, name)
		}
	}

	if asHolder && len(res.Disclosures) == 0 && res.layout != nil && res.layout.digests != 0 {
		return fmt.Errorf("%w: the credential has digests but no Disclosures; one without selectively disclosable claims must not have \"_sd\" (§2.2.2.5)", ErrInvalidSDJWTVC)
	}

	return nil
}

func unescapePointerToken(tok string) string {
	return strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
}

// Integrity metadata (draft-ietf-oauth-sd-jwt-vc-28 §6, W3C SRI §3): one or
// more whitespace-separated "<algorithm>-<base64 digest>" expressions.

type integrityExpr struct {
	alg    string
	digest []byte
}

// integrityAlgorithms are the hash algorithms W3C SRI defines, weakest first.
var integrityAlgorithms = []string{"sha256", "sha384", "sha512"}

func newIntegrityHash(alg string) (hash.Hash, bool) {
	switch alg {
	case "sha256":
		return sha256.New(), true
	case "sha384":
		return sha512.New384(), true
	case "sha512":
		return sha512.New(), true
	default:
		return nil, false
	}
}

var integrityToken = regexp.MustCompile(`^([a-zA-Z0-9]+)-([A-Za-z0-9+/_-]+={0,2})(\?\S*)?$`)

// parseIntegrity splits integrity metadata into its expressions, dropping the
// options (SRI §3.2.1) and the digests of algorithms this library does not
// know. Metadata with no well-formed expression is an error.
func parseIntegrity(s string) ([]integrityExpr, error) {
	if len(s) > maxIntegrityLength {
		return nil, fmt.Errorf("%w: integrity metadata exceeds %d bytes", ErrIntegrity, maxIntegrityLength)
	}

	fields := strings.Fields(s)
	if len(fields) == 0 {
		return nil, fmt.Errorf("%w: integrity metadata is empty", ErrIntegrity)
	}

	exprs := make([]integrityExpr, 0, len(fields))

	for _, f := range fields {
		m := integrityToken.FindStringSubmatch(f)
		if m == nil {
			return nil, fmt.Errorf("%w: malformed integrity expression", ErrIntegrity)
		}

		digest, err := decodeIntegrityDigest(m[2])
		if err != nil {
			return nil, fmt.Errorf("%w: malformed integrity digest", ErrIntegrity)
		}

		exprs = append(exprs, integrityExpr{alg: strings.ToLower(m[1]), digest: digest})
	}

	return exprs, nil
}

func decodeIntegrityDigest(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.Strict().DecodeString(s); err == nil {
			return b, nil
		}
	}

	return nil, errors.New("not base64")
}

// VerifyIntegrity checks document against integrity metadata (§6). It hashes
// the octets of document with the strongest algorithm among sha256, sha384 and
// sha512 that the metadata uses, and succeeds when the result equals the digest
// of any expression using that algorithm. It fails when the metadata is
// malformed or uses none of those algorithms. Errors wrap ErrIntegrity.
func VerifyIntegrity(document []byte, integrity string) error {
	exprs, err := parseIntegrity(integrity)
	if err != nil {
		return err
	}

	for i := len(integrityAlgorithms) - 1; i >= 0; i-- {
		alg := integrityAlgorithms[i]

		var candidates []integrityExpr

		for _, e := range exprs {
			if e.alg == alg {
				candidates = append(candidates, e)
			}
		}

		if len(candidates) == 0 {
			continue
		}

		h, _ := newIntegrityHash(alg)
		h.Write(document)

		sum := h.Sum(nil)

		for _, c := range candidates {
			if subtle.ConstantTimeCompare(sum, c.digest) == 1 {
				return nil
			}
		}

		return fmt.Errorf("%w: the document does not match its %s digest", ErrIntegrity, alg)
	}

	return fmt.Errorf("%w: no supported hash algorithm (sha256, sha384, sha512)", ErrIntegrity)
}

// ComputeIntegrity returns the integrity metadata of document for algorithm
// ("sha256", "sha384" or "sha512"), the value an Issuer puts in "vct#integrity"
// or a Type Metadata publisher in "extends#integrity". The digest covers the
// exact octets served, so compute it over the bytes the server returns.
func ComputeIntegrity(document []byte, algorithm string) (string, error) {
	h, ok := newIntegrityHash(algorithm)
	if !ok {
		return "", fmt.Errorf("%w: unsupported hash algorithm %q", ErrIntegrity, algorithm)
	}

	h.Write(document)

	return algorithm + "-" + base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}
