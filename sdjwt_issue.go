package jwt

import (
	"crypto/rand"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"

	jsonv2 "encoding/json/v2"

	"github.com/NyeKo-ItL/jwt/internal/b64"
)

// sdSaltBytes is the entropy of each salt: 128 bits, the minimum RFC 9901 §9.3
// recommends.
const sdSaltBytes = 16

// SDOptions selects what SignSDJWT hides and how.
type SDOptions struct {
	// Disclosable lists the claims the Holder may reveal one by one, as
	// RFC 6901 JSON Pointers into the claims: "/email", "/address/locality"
	// (a member of a nested object) or "/nationalities/1" (an array element,
	// by its index in the input claims). To hide a claim and let the Holder
	// reveal members of it separately, list both: "/address" and
	// "/address/locality" (recursive Disclosures, RFC 9901 §4.2.6).
	//
	// "iss", "exp", "nbf" and "cnf", and "aud" as a whole, cannot be
	// listed: an Issuer MUST NOT make the claims that decide a credential's
	// validity selectively disclosable (RFC 9901 §9.7).
	Disclosable []string
	// Decoys maps the JSON Pointer of an object or array of the input claims
	// ("" is the top level) to the number of decoy digests added to it, which
	// hide the real number of claims or elements (RFC 9901 §4.2.5).
	Decoys map[string]int
	// HashAlgorithm is the digest algorithm; zero means sha-256.
	HashAlgorithm SDHashAlgorithm
	// HolderKey, when set, is embedded as "cnf": {"jwk": ...} so that the
	// Holder can later prove possession of its private key with a Key Binding
	// JWT (RFC 9901 §4.1.2). It must be a public key. The claims must not
	// already contain "cnf".
	HolderKey *Key
}

// SignSDJWT issues an SD-JWT (RFC 9901 §4): it replaces each claim named by
// sd.Disclosable with a salted digest, signs the resulting payload as a JWT
// and returns it with the Disclosures that reveal the claims. Give all of it
// to the Holder; the Holder decides what to reveal to each Verifier.
//
// claims must marshal to a JSON object; embed RegisteredClaims to carry "iss",
// "exp", "iat", ... in the clear. The "typ" header is SDJWTType unless
// WithType overrides it — profiles such as SD-JWT VC set their own
// (RFC 9901 §9.11). Salts and decoys come from crypto/rand.
func SignSDJWT[C any](claims C, signer Signer, sd SDOptions, opts ...SignOption) (SDJWT, error) {
	return signSDJWT(claims, signer, sd, rand.Reader, opts...)
}

func signSDJWT[C any](claims C, signer Signer, sd SDOptions, entropy io.Reader, opts ...SignOption) (SDJWT, error) {
	return signSDJWTWith(claims, signer, sd, entropy, false, opts...)
}

// signSDJWTWith is signSDJWT with the profile switch SD-JWT VC needs: when
// omitUnusedAlg is set and nothing is hidden, the payload carries neither
// "_sd" nor "_sd_alg" (draft-ietf-oauth-sd-jwt-vc-28 §2.2.2.5).
func signSDJWTWith[C any](claims C, signer Signer, sd SDOptions, entropy io.Reader, omitUnusedAlg bool, opts ...SignOption) (SDJWT, error) {
	hashAlg := sd.HashAlgorithm
	if hashAlg == "" {
		hashAlg = SDSHA256
	}

	if _, ok := hashAlg.newHash(); !ok {
		return SDJWT{}, fmt.Errorf("%w: unsupported hash algorithm %q", ErrInvalidSDOptions, string(hashAlg))
	}

	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return SDJWT{}, err
	}

	tree, err := toSDTree(jsontext.Value(payloadJSON), 0)
	if err != nil {
		return SDJWT{}, fmt.Errorf("%w: claims JSON: %w", ErrInvalidClaims, err)
	}

	root, ok := tree.(map[string]any)
	if !ok {
		return SDJWT{}, fmt.Errorf("%w: claims JSON: %w", ErrInvalidClaims, errNotObject)
	}

	if err := rejectReservedNames(root); err != nil {
		return SDJWT{}, err
	}

	if sd.HolderKey != nil {
		if _, exists := root["cnf"]; exists {
			return SDJWT{}, fmt.Errorf("%w: the claims already contain \"cnf\"", ErrInvalidSDOptions)
		}

		cnf, err := holderConfirmation(*sd.HolderKey)
		if err != nil {
			return SDJWT{}, err
		}

		root["cnf"] = cnf
	}

	iss := &sdIssuer{hash: hashAlg, entropy: entropy, decoys: map[string]int{}}

	pointers, err := iss.plan(root, sd)
	if err != nil {
		return SDJWT{}, err
	}

	for _, ptr := range pointers {
		if err := iss.disclose(root, ptr); err != nil {
			return SDJWT{}, err
		}
	}

	finalRoot, err := iss.finalize(root, "")
	if err != nil {
		return SDJWT{}, err
	}

	if len(iss.decoys) != 0 {
		return SDJWT{}, fmt.Errorf("%w: a Decoys pointer does not name an object or array of the claims", ErrInvalidSDOptions)
	}

	out, ok := finalRoot.(map[string]any)
	if !ok {
		return SDJWT{}, fmt.Errorf("%w: claims JSON: %w", ErrInvalidClaims, errNotObject)
	}

	if !omitUnusedAlg || len(iss.disclosures) != 0 || len(sd.Decoys) != 0 {
		out[sdHashClaim] = string(hashAlg)
	}

	payload, err := jsonv2.Marshal(out, jsonv2.Deterministic(true))
	if err != nil {
		return SDJWT{}, err
	}

	signOpts := append([]SignOption{WithType(SDJWTType)}, opts...)

	token, err := Sign(json.RawMessage(payload), signer, signOpts...)
	if err != nil {
		return SDJWT{}, err
	}

	return SDJWT{IssuerSigned: token, Disclosures: iss.disclosures}, nil
}

// holderConfirmation builds the "cnf" claim of RFC 7800 §3.2 for a public key.
func holderConfirmation(key Key) (map[string]any, error) {
	if key.Kty == KeyTypeOct || key.Kty == "" {
		return nil, fmt.Errorf("%w: HolderKey must be an asymmetric public key", ErrInvalidSDOptions)
	}

	raw, err := key.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("%w: HolderKey: %w", ErrInvalidSDOptions, err)
	}

	return map[string]any{"jwk": jsontext.Value(raw)}, nil
}

// rejectReservedNames refuses claims that already use the names the format
// reserves: "_sd" and "..." anywhere (RFC 9901 §4.1 item 7) and "_sd_alg"
// (§4.1.1), which SignSDJWT sets itself.
func rejectReservedNames(node any) error {
	switch n := node.(type) {
	case map[string]any:
		for name, child := range n {
			if name == sdDigestsKey || name == sdArrayKey || name == sdHashClaim {
				return fmt.Errorf("%w: the claims use the reserved name %q", ErrInvalidClaims, name)
			}

			if err := rejectReservedNames(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range n {
			if err := rejectReservedNames(child); err != nil {
				return err
			}
		}
	}

	return nil
}

// sdForbiddenClaims are the registered claims an Issuer MUST NOT make
// selectively disclosable (RFC 9901 §9.7). "aud" is handled separately: its
// individual entries may be.
var sdForbiddenClaims = []string{"iss", "exp", "nbf", "cnf"}

// sdIssuer carries the state of one issuance.
type sdIssuer struct {
	hash        SDHashAlgorithm
	entropy     io.Reader
	decoys      map[string]int
	disclosures []string
}

// sdPointer is a validated Disclosable entry.
type sdPointer struct {
	path   string
	tokens []string
}

// plan validates sd against the claims and returns the pointers in the order
// they must be disclosed: deepest first, so that a Disclosure always contains
// the digests of the claims nested in it (RFC 9901 §4.2.6).
func (b *sdIssuer) plan(root map[string]any, sd SDOptions) ([]sdPointer, error) {
	seen := map[string]bool{}
	pointers := make([]sdPointer, 0, len(sd.Disclosable))

	for _, ptr := range sd.Disclosable {
		tokens, err := parsePointer(ptr)
		if err != nil {
			return nil, fmt.Errorf("%w: Disclosable %q: %w", ErrInvalidSDOptions, ptr, err)
		}

		if len(tokens) == 0 {
			return nil, fmt.Errorf("%w: Disclosable %q: the whole claims set cannot be made disclosable", ErrInvalidSDOptions, ptr)
		}

		if seen[ptr] {
			return nil, fmt.Errorf("%w: Disclosable %q is listed twice", ErrInvalidSDOptions, ptr)
		}

		seen[ptr] = true

		if slices.Contains(sdForbiddenClaims, tokens[0]) || (tokens[0] == "aud" && len(tokens) == 1) {
			return nil, fmt.Errorf("%w: Disclosable %q: %q decides validity and must stay in the clear (RFC 9901 §9.7)", ErrInvalidSDOptions, ptr, tokens[0])
		}

		if _, ok := resolveSDTree(root, tokens); !ok {
			return nil, fmt.Errorf("%w: Disclosable %q does not name a claim", ErrInvalidSDOptions, ptr)
		}

		pointers = append(pointers, sdPointer{path: ptr, tokens: tokens})
	}

	for ptr, n := range sd.Decoys {
		tokens, err := parsePointer(ptr)
		if err != nil {
			return nil, fmt.Errorf("%w: Decoys %q: %w", ErrInvalidSDOptions, ptr, err)
		}

		if n < 0 || n > defaultMaxSDDisclosures {
			return nil, fmt.Errorf("%w: Decoys %q: count %d is out of range", ErrInvalidSDOptions, ptr, n)
		}

		target, ok := resolveSDTree(root, tokens)
		if !ok {
			return nil, fmt.Errorf("%w: Decoys %q does not name an object or array", ErrInvalidSDOptions, ptr)
		}

		switch target.(type) {
		case map[string]any, []any:
		default:
			return nil, fmt.Errorf("%w: Decoys %q does not name an object or array", ErrInvalidSDOptions, ptr)
		}

		if n > 0 {
			b.decoys[ptr] = n
		}
	}

	sort.SliceStable(pointers, func(i, j int) bool {
		if len(pointers[i].tokens) != len(pointers[j].tokens) {
			return len(pointers[i].tokens) > len(pointers[j].tokens)
		}

		return pointers[i].path < pointers[j].path
	})

	return pointers, nil
}

// disclose replaces the claim at ptr with a digest and records its Disclosure
// (RFC 9901 §4.2.1, §4.2.2, §4.2.4).
func (b *sdIssuer) disclose(root map[string]any, ptr sdPointer) error {
	parentTokens, last := ptr.tokens[:len(ptr.tokens)-1], ptr.tokens[len(ptr.tokens)-1]

	parent, ok := resolveSDTree(root, parentTokens)
	if !ok {
		return fmt.Errorf("%w: Disclosable %q does not name a claim", ErrInvalidSDOptions, ptr.path)
	}

	switch p := parent.(type) {
	case map[string]any:
		value, ok := p[last]
		if !ok {
			return fmt.Errorf("%w: Disclosable %q does not name a claim", ErrInvalidSDOptions, ptr.path)
		}

		delete(p, last)

		value, err := b.finalize(value, ptr.path)
		if err != nil {
			return err
		}

		digest, err := b.encode([]any{nil, last, value})
		if err != nil {
			return err
		}

		digests, _ := p[sdDigestsKey].([]any)
		p[sdDigestsKey] = append(digests, digest)
	case []any:
		idx, err := arrayIndex(last, len(p))
		if err != nil {
			return fmt.Errorf("%w: Disclosable %q: %w", ErrInvalidSDOptions, ptr.path, err)
		}

		value, err := b.finalize(p[idx], ptr.path)
		if err != nil {
			return err
		}

		digest, err := b.encode([]any{nil, value})
		if err != nil {
			return err
		}

		p[idx] = map[string]any{sdArrayKey: digest}
	default:
		return fmt.Errorf("%w: Disclosable %q does not name a claim", ErrInvalidSDOptions, ptr.path)
	}

	return nil
}

// encode builds a Disclosure from [salt, ...rest]: the first element of parts
// is replaced by a fresh salt. It stores the Disclosure and returns its digest.
func (b *sdIssuer) encode(parts []any) (string, error) {
	salt, err := b.random(sdSaltBytes)
	if err != nil {
		return "", err
	}

	parts[0] = b64.Encode(salt)

	raw, err := jsonv2.Marshal(parts, jsonv2.Deterministic(true))
	if err != nil {
		return "", err
	}

	encoded := b64.Encode(raw)
	b.disclosures = append(b.disclosures, encoded)

	return b.hash.digest(encoded)
}

func (b *sdIssuer) random(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(b.entropy, buf); err != nil {
		return nil, fmt.Errorf("jwt: reading random bytes: %w", err)
	}

	return buf, nil
}

// decoyDigest is the digest of a random number (RFC 9901 §4.2.5).
func (b *sdIssuer) decoyDigest() (string, error) {
	buf, err := b.random(sdSaltBytes)
	if err != nil {
		return "", err
	}

	return b.hash.digest(b64.Encode(buf))
}

// finalize completes a subtree before it is encoded or signed: it adds the
// requested decoys and puts every "_sd" array in an order that does not
// reveal the order of the claims (RFC 9901 §4.2.4.1, §4.2.5). path is the
// subtree's JSON Pointer in the input claims, the coordinates Decoys uses.
func (b *sdIssuer) finalize(node any, path string) (any, error) {
	switch n := node.(type) {
	case map[string]any:
		for name, child := range n {
			if name == sdDigestsKey || name == sdArrayKey {
				continue
			}

			out, err := b.finalize(child, path+"/"+escapePointerToken(name))
			if err != nil {
				return nil, err
			}

			n[name] = out
		}

		count := b.decoys[path]
		delete(b.decoys, path)

		digests, _ := n[sdDigestsKey].([]any)

		for range count {
			d, err := b.decoyDigest()
			if err != nil {
				return nil, err
			}

			digests = append(digests, d)
		}

		if digests != nil {
			sort.Slice(digests, func(i, j int) bool { return digests[i].(string) < digests[j].(string) })

			n[sdDigestsKey] = digests
		}

		return n, nil
	case []any:
		for i, child := range n {
			out, err := b.finalize(child, path+"/"+strconv.Itoa(i))
			if err != nil {
				return nil, err
			}

			n[i] = out
		}

		count := b.decoys[path]
		delete(b.decoys, path)

		for range count {
			d, err := b.decoyDigest()
			if err != nil {
				return nil, err
			}

			pos, err := rand.Int(b.entropy, big.NewInt(int64(len(n)+1)))
			if err != nil {
				return nil, fmt.Errorf("jwt: reading random bytes: %w", err)
			}

			n = slices.Insert(n, int(pos.Int64()), any(map[string]any{sdArrayKey: d}))
		}

		return n, nil
	default:
		return node, nil
	}
}

// toSDTree converts JSON into a tree of map[string]any, []any and scalar
// jsontext.Values, which keeps every number's exact text. Duplicate member
// names are rejected.
func toSDTree(raw jsontext.Value, depth int) (any, error) {
	if depth > maxSDDepth {
		return nil, fmt.Errorf("nested deeper than %d levels", maxSDDepth)
	}

	switch raw.Kind() {
	case '{':
		var members map[string]jsontext.Value
		if err := decodeObject(raw, &members); err != nil {
			return nil, err
		}

		out := make(map[string]any, len(members))

		for name, v := range members {
			child, err := toSDTree(v, depth+1)
			if err != nil {
				return nil, err
			}

			out[name] = child
		}

		return out, nil
	case '[':
		var elems []jsontext.Value
		if err := decodeStrict(raw, &elems); err != nil {
			return nil, err
		}

		out := make([]any, 0, len(elems))

		for _, v := range elems {
			child, err := toSDTree(v, depth+1)
			if err != nil {
				return nil, err
			}

			out = append(out, child)
		}

		return out, nil
	default:
		return slices.Clone(raw), nil
	}
}

// resolveSDTree follows a pointer's tokens through objects and arrays.
func resolveSDTree(node any, tokens []string) (any, bool) {
	for _, tok := range tokens {
		switch n := node.(type) {
		case map[string]any:
			child, ok := n[tok]
			if !ok {
				return nil, false
			}

			node = child
		case []any:
			idx, err := arrayIndex(tok, len(n))
			if err != nil {
				return nil, false
			}

			node = n[idx]
		default:
			return nil, false
		}
	}

	return node, true
}

// parsePointer splits an RFC 6901 JSON Pointer into unescaped reference
// tokens. The empty pointer has no tokens.
func parsePointer(ptr string) ([]string, error) {
	if ptr == "" {
		return nil, nil
	}

	if ptr[0] != '/' {
		return nil, fmt.Errorf("a JSON Pointer must be empty or start with %q", "/")
	}

	tokens := strings.Split(ptr[1:], "/")
	for i, tok := range tokens {
		var b strings.Builder

		for j := 0; j < len(tok); j++ {
			if tok[j] != '~' {
				b.WriteByte(tok[j])

				continue
			}

			if j+1 >= len(tok) || (tok[j+1] != '0' && tok[j+1] != '1') {
				return nil, fmt.Errorf("invalid escape in %q", tok)
			}

			if tok[j+1] == '0' {
				b.WriteByte('~')
			} else {
				b.WriteByte('/')
			}

			j++
		}

		tokens[i] = b.String()
	}

	return tokens, nil
}

// escapePointerToken is the RFC 6901 §3 escaping of one reference token.
func escapePointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")

	return strings.ReplaceAll(tok, "/", "~1")
}

// arrayIndex parses an RFC 6901 §4 array index: digits without leading
// zeros, within length.
func arrayIndex(tok string, length int) (int, error) {
	if tok == "" || (len(tok) > 1 && tok[0] == '0') {
		return 0, fmt.Errorf("%q is not an array index", tok)
	}

	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return 0, fmt.Errorf("%q is not an array index", tok)
		}
	}

	idx, err := strconv.Atoi(tok)
	if err != nil || idx >= length {
		return 0, fmt.Errorf("array index %q is out of range", tok)
	}

	return idx, nil
}
