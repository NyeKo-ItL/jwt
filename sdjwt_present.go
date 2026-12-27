package jwt

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/NyeKo-ItL/jwt/internal/b64"
)

// Present selects the Disclosures to send to a Verifier (RFC 9901 §7.2): it
// returns the SD-JWT without Key Binding, holding only the Disclosures that
// reveal the claims named by paths.
//
// Each path is an RFC 6901 JSON Pointer into the claims the Holder received
// (SDResult.Payload, with every Disclosure applied), such as "/email",
// "/address" or "/nationalities/1". A path reveals that claim, every claim
// below it, and the Disclosures of the claims that contain it, because a
// Verifier could not place a nested Disclosure otherwise (RFC 9901 §4.2.6).
// The path "" reveals everything. A path that is not a claim of the SD-JWT is
// an error, ErrSDSelection, so a typo never silently reveals less (or more)
// than the Holder intended. With no paths, nothing selectively disclosable is revealed.
//
// The Holder must have received the SD-JWT with VerifySDJWT, ideally with
// SDVerifyOptions.AsHolder, so that res lists every Disclosure with its
// Path. Add Key Binding to the result with SDJWT.WithKeyBinding.
func (res *SDResult) Present(paths ...string) (SDJWT, error) {
	tree, err := toSDTree(res.Payload, 0)
	if err != nil {
		return SDJWT{}, fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	selected := make(map[string]bool, len(res.Disclosures))

	for _, path := range paths {
		tokens, err := parsePointer(path)
		if err != nil {
			return SDJWT{}, fmt.Errorf("%w: %q: %w", ErrSDSelection, path, err)
		}

		for _, d := range res.Disclosures {
			if pathContains(d.Path, path) || pathContains(path, d.Path) {
				selected[d.Encoded] = true
			}
		}

		if _, exists := resolveSDTree(tree, tokens); !exists {
			return SDJWT{}, fmt.Errorf("%w: %q", ErrSDSelection, path)
		}
	}

	out := SDJWT{IssuerSigned: res.SDJWT.IssuerSigned}

	for _, d := range res.SDJWT.Disclosures {
		if selected[d] {
			out.Disclosures = append(out.Disclosures, d)
		}
	}

	return out, nil
}

// pathContains reports whether pointer outer is pointer inner or one of its
// ancestors.
func pathContains(outer, inner string) bool {
	return outer == inner || strings.HasPrefix(inner, outer+"/")
}

// SDKeyBindingParams are the inputs of a Key Binding JWT (RFC 9901 §4.3).
type SDKeyBindingParams struct {
	// Audience identifies the Verifier the presentation is for: "aud".
	Audience string
	// Nonce is the value the Verifier supplied for this transaction: "nonce".
	Nonce string
	// IssuedAt is "iat"; zero means the current time.
	IssuedAt time.Time
}

// WithKeyBinding returns the SD-JWT with a Key Binding JWT appended
// (RFC 9901 §4.3, §7.2 step 5): a JWT of "typ" kb+jwt signed by the Holder's
// key, whose "sd_hash" covers the Issuer-signed JWT and the Disclosures as
// they are now. Add it last, after Present: changing the Disclosures
// afterwards invalidates it. The SD-JWT must not already carry one.
func (s SDJWT) WithKeyBinding(signer Signer, params SDKeyBindingParams) (SDJWT, error) {
	if s.KeyBinding != "" {
		return SDJWT{}, fmt.Errorf("%w: the SD-JWT already has a Key Binding JWT", ErrInvalidSDOptions)
	}

	if params.Audience == "" || params.Nonce == "" {
		return SDJWT{}, fmt.Errorf("%w: a Key Binding JWT needs an audience and a nonce", ErrInvalidSDOptions)
	}

	hashAlg, err := issuerSignedHashAlgorithm(s.IssuerSigned)
	if err != nil {
		return SDJWT{}, err
	}

	sdHash, err := hashAlg.digest(sdHashInput(s))
	if err != nil {
		return SDJWT{}, err
	}

	iat := params.IssuedAt
	if iat.IsZero() {
		iat = time.Now()
	}

	// Whole seconds, like every "iat" in RFC 9901: some Verifiers parse an
	// integer only.
	iat = iat.Truncate(time.Second)

	token, err := Sign(sdKeyBindingClaims{
		IssuedAt: NewNumericDate(iat),
		Audience: params.Audience,
		Nonce:    params.Nonce,
		SDHash:   sdHash,
	}, signer, WithType(KeyBindingType))
	if err != nil {
		return SDJWT{}, err
	}

	return SDJWT{IssuerSigned: s.IssuerSigned, Disclosures: slices.Clone(s.Disclosures), KeyBinding: token}, nil
}

// issuerSignedHashAlgorithm reads "_sd_alg" from an Issuer-signed JWT without
// verifying it: a Holder uses it only to hash what it is about to sign.
func issuerSignedHashAlgorithm(issuerSigned string) (SDHashAlgorithm, error) {
	_, p, _, ok := split3(issuerSigned)
	if !ok {
		return "", invalidSD("the Issuer-signed JWT does not have three segments")
	}

	payload, err := b64.Decode(p)
	if err != nil {
		return "", invalidSD("the Issuer-signed JWT payload is not base64url")
	}

	return sdHashAlgorithmOf(json.RawMessage(payload), nil)
}
