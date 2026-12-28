package jwt

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NyeKo-ItL/jwt/internal/b64"
)

var sdNow = time.Unix(1_800_000_000, 0)

func sdClock() ParseOption { return WithClock(func() time.Time { return sdNow }) }

// sdFixture is an Issuer (Ed25519), a Holder (ES256) and the keys a Verifier
// needs.
type sdFixture struct {
	issuer     Signer
	issuerKeys KeyProvider
	holder     Signer
	holderKey  Key
}

func newSDFixture(t testing.TB) sdFixture {
	t.Helper()

	tk := newTestKeys(t)

	issuer, err := NewEd25519Signer(tk.edPriv, "issuer-1")
	if err != nil {
		t.Fatal(err)
	}

	holder, err := NewECDSASigner(ES256, tk.p256)
	if err != nil {
		t.Fatal(err)
	}

	return sdFixture{
		issuer:     issuer,
		issuerKeys: StaticKeyProvider(FromEd25519PublicKey(tk.edPub, "issuer-1")),
		holder:     holder,
		holderKey:  FromECDSAPublicKey(&tk.p256.PublicKey),
	}
}

func (f sdFixture) claims() map[string]any {
	return map[string]any{
		"iss":           "https://issuer.example",
		"sub":           "user_42",
		"iat":           sdNow.Unix() - 60,
		"exp":           sdNow.Unix() + 3600,
		"given_name":    "John",
		"email":         "john@example.com",
		"updated_at":    int64(9007199254740993), // beyond float64 precision
		"address":       map[string]any{"street_address": "1 Main St", "locality": "Anytown", "country": "US"},
		"nationalities": []any{"US", "DE", "FR"},
	}
}

// forge signs payload (JSON text) as the Issuer and serializes it with the
// given Disclosures, for tests that need input a correct Issuer never emits.
func (f sdFixture) forge(t testing.TB, payload string, disclosures ...string) string {
	t.Helper()

	token, err := Sign(json.RawMessage(payload), f.issuer, WithType("example+sd-jwt"))
	if err != nil {
		t.Fatal(err)
	}

	return SDJWT{IssuerSigned: token, Disclosures: disclosures}.String()
}

func (f sdFixture) verify(sd string, opts SDVerifyOptions, extra ...ParseOption) (map[string]any, *SDResult, error) {
	var claims map[string]any

	all := append([]ParseOption{WithAllowedAlgorithms(Ed25519), sdClock()}, extra...)
	res, err := VerifySDJWT(context.Background(), sd, &claims, f.issuerKeys, opts, all...)

	return claims, res, err
}

// sdDisc encodes a Disclosure: [salt, parts...].
func sdDisc(salt string, parts ...any) string {
	raw, err := json.Marshal(append([]any{salt}, parts...))
	if err != nil {
		panic(err)
	}

	return b64.Encode(raw)
}

func sdDigest(enc string) string {
	d, err := SDSHA256.digest(enc)
	if err != nil {
		panic(err)
	}

	return d
}

func mustSDJWT(t testing.TB, claims any, signer Signer, sd SDOptions, opts ...SignOption) SDJWT {
	t.Helper()

	issued, err := SignSDJWT(claims, signer, sd, opts...)
	if err != nil {
		t.Fatalf("SignSDJWT: %v", err)
	}

	return issued
}

func TestSDJWTRoundTrip(t *testing.T) {
	f := newSDFixture(t)
	claims := f.claims()

	issued := mustSDJWT(t, claims, f.issuer, SDOptions{
		Disclosable: []string{
			"/given_name", "/email", "/updated_at",
			"/address", "/address/street_address", "/address/locality",
			"/nationalities/1", "/nationalities/2",
		},
		Decoys:    map[string]int{"": 3, "/nationalities": 2, "/address": 1},
		HolderKey: &f.holderKey,
	}, WithType("example+sd-jwt"))

	if got := len(issued.Disclosures); got != 8 {
		t.Fatalf("Disclosures = %d, want 8", got)
	}

	if !strings.HasSuffix(issued.String(), "~") {
		t.Fatal("an SD-JWT must end with ~")
	}

	// The Issuer-signed JWT must not leak a hidden claim.
	_, p, _, _ := split3(issued.IssuerSigned)
	body, _ := b64.Decode(p)

	for _, secret := range []string{"John", "john@example.com", "Anytown", "1 Main St", "given_name", "email", "locality"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("Issuer-signed payload leaks %q: %s", secret, body)
		}
	}

	// The Holder receives the SD-JWT: every Disclosure applies, all claims are back.
	var received map[string]any

	res, err := VerifySDJWT(context.Background(), issued.String(), &received, f.issuerKeys,
		SDVerifyOptions{AsHolder: true}, WithAllowedAlgorithms(Ed25519), WithRequiredType("example+sd-jwt"), sdClock())
	if err != nil {
		t.Fatalf("holder VerifySDJWT: %v", err)
	}

	want := f.claims()
	want["cnf"] = map[string]any{"jwk": mustJSONMap(t, f.holderKey)}
	want["updated_at"] = json.Number("9007199254740993")

	jsonEqual(t, res.Payload, mustJSON(t, want))

	if !bytes.Contains(res.Payload, []byte("9007199254740993")) {
		t.Fatalf("large integer lost precision: %s", res.Payload)
	}

	if res.Header.Type != "example+sd-jwt" || res.HashAlgorithm != SDSHA256 {
		t.Fatalf("header/hash = %+v / %q", res.Header, res.HashAlgorithm)
	}

	// Present part of it, with Key Binding.
	pres, err := res.Present("/given_name", "/address/locality", "/nationalities/1")
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	if got := len(pres.Disclosures); got != 4 { // given_name, address, locality, "DE"
		t.Fatalf("presented %d Disclosures, want 4", got)
	}

	bound, err := pres.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "https://verifier.example", Nonce: "n-0S6_WzA2Mj", IssuedAt: sdNow})
	if err != nil {
		t.Fatalf("WithKeyBinding: %v", err)
	}

	verifierOpts := SDVerifyOptions{
		RequireKeyBinding:    true,
		KeyBindingAudience:   "https://verifier.example",
		KeyBindingNonce:      "n-0S6_WzA2Mj",
		KeyBindingAlgorithms: []Algorithm{ES256},
	}

	claimsOut, vres, err := f.verify(bound.String(), verifierOpts, WithRequiredType("example+sd-jwt"), WithRequiredClaims("exp", "iss"))
	if err != nil {
		t.Fatalf("verifier VerifySDJWT: %v", err)
	}

	jsonEqual(t, vres.Payload, mustJSON(t, map[string]any{
		"iss": "https://issuer.example", "sub": "user_42", "iat": sdNow.Unix() - 60, "exp": sdNow.Unix() + 3600,
		"given_name":    "John",
		"address":       map[string]any{"locality": "Anytown", "country": "US"},
		"nationalities": []any{"US", "DE"},
		"cnf":           map[string]any{"jwk": mustJSONMap(t, f.holderKey)},
	}))

	if claimsOut["given_name"] != "John" || vres.KeyBinding == nil || vres.KeyBinding.Audience != "https://verifier.example" {
		t.Fatalf("claims = %v, key binding = %+v", claimsOut, vres.KeyBinding)
	}

	if vres.KeyBinding.Header.Type != KeyBindingType || !vres.KeyBinding.IssuedAt.Equal(sdNow) {
		t.Fatalf("key binding = %+v", vres.KeyBinding)
	}

	// Presenting nothing reveals only the clear claims.
	none, err := res.Present()
	if err != nil || len(none.Disclosures) != 0 {
		t.Fatalf("Present() = %+v, %v", none, err)
	}

	if _, vr, err := f.verify(none.String(), SDVerifyOptions{}); err != nil || bytes.Contains(vr.Payload, []byte("John")) {
		t.Fatalf("undisclosed verify = %v, %s", err, vr.Payload)
	}

	// The empty pointer reveals everything.
	all, err := res.Present("")
	if err != nil || len(all.Disclosures) != 8 {
		t.Fatalf("Present(\"\") = %d Disclosures, %v", len(all.Disclosures), err)
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()

	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func mustJSONMap(t testing.TB, v any) map[string]any {
	t.Helper()

	var m map[string]any
	if err := json.Unmarshal(mustJSON(t, v), &m); err != nil {
		t.Fatal(err)
	}

	return m
}

func TestSDJWTEveryHashAlgorithm(t *testing.T) {
	f := newSDFixture(t)

	for _, h := range supportedSDHashes {
		t.Run(string(h), func(t *testing.T) {
			issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{Disclosable: []string{"/email", "/nationalities/0"}, HashAlgorithm: h, HolderKey: &f.holderKey})

			_, res, err := f.verify(issued.String(), SDVerifyOptions{AllowedHashAlgorithms: []SDHashAlgorithm{h}})
			if err != nil || res.HashAlgorithm != h || len(res.Disclosures) != 2 {
				t.Fatalf("verify = %+v, %v", res, err)
			}

			bound, err := issued.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "aud", Nonce: "n", IssuedAt: sdNow})
			if err != nil {
				t.Fatal(err)
			}

			_, vres, err := f.verify(bound.String(), SDVerifyOptions{
				RequireKeyBinding: true, KeyBindingAudience: "aud", KeyBindingNonce: "n", KeyBindingAlgorithms: []Algorithm{ES256},
			})
			if err != nil || vres.KeyBinding == nil {
				t.Fatalf("key binding verify = %v", err)
			}

			// A Verifier whose policy excludes the algorithm refuses it.
			other := SDSHA256
			if h == SDSHA256 {
				other = SDSHA512
			}

			if _, _, err := f.verify(issued.String(), SDVerifyOptions{AllowedHashAlgorithms: []SDHashAlgorithm{other}}); !errors.Is(err, ErrAlgorithmNotAllowed) {
				t.Fatalf("disallowed hash err = %v", err)
			}
		})
	}
}

// RFC 9901 §4.2.4.1: the "_sd" digests must not reveal the order of the
// claims, and every Disclosure carries a fresh salt (§9.3).
func TestSignSDJWTHidesOrderAndUsesFreshSalts(t *testing.T) {
	f := newSDFixture(t)

	claims := map[string]any{}
	pointers := make([]string, 0, 40)

	for i := range 40 {
		name := fmt.Sprintf("c%02d", i)
		claims[name] = "same value"
		pointers = append(pointers, "/"+name)
	}

	issued := mustSDJWT(t, claims, f.issuer, SDOptions{Disclosable: pointers})

	salts := map[string]bool{}
	digests := make([]string, 0, 40)

	for _, d := range issued.Disclosures {
		raw, _ := b64.Decode(d)

		var elems []string
		if err := json.Unmarshal(raw, &elems); err != nil {
			t.Fatal(err)
		}

		if salts[elems[0]] {
			t.Fatalf("salt %q reused", elems[0])
		}

		salts[elems[0]] = true

		if len(elems[0]) != 22 { // 128 bits, base64url
			t.Fatalf("salt %q is not 128 bits", elems[0])
		}

		digests = append(digests, sdDigest(d))
	}

	_, p, _, _ := split3(issued.IssuerSigned)
	body, _ := b64.Decode(p)

	var payload struct {
		SD []string `json:"_sd"`
	}

	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}

	if !slices.IsSorted(payload.SD) {
		t.Fatal("\"_sd\" is not sorted: it reveals the claim order")
	}

	sorted := slices.Clone(digests)
	slices.Sort(sorted)

	if !slices.Equal(sorted, payload.SD) {
		t.Fatal("\"_sd\" does not hold exactly the Disclosure digests")
	}
}

func TestSignSDJWTRejectsBadInput(t *testing.T) {
	f := newSDFixture(t)
	hmacKey := FromHMACSecret(bytes.Repeat([]byte{1}, 32))

	tests := []struct {
		name   string
		claims any
		sd     SDOptions
		want   error
	}{
		{"unknown pointer", f.claims(), SDOptions{Disclosable: []string{"/nope"}}, ErrInvalidSDOptions},
		{"pointer without slash", f.claims(), SDOptions{Disclosable: []string{"email"}}, ErrInvalidSDOptions},
		{"bad escape", f.claims(), SDOptions{Disclosable: []string{"/a~2"}}, ErrInvalidSDOptions},
		{"whole document", f.claims(), SDOptions{Disclosable: []string{""}}, ErrInvalidSDOptions},
		{"duplicate pointer", f.claims(), SDOptions{Disclosable: []string{"/email", "/email"}}, ErrInvalidSDOptions},
		{"array index out of range", f.claims(), SDOptions{Disclosable: []string{"/nationalities/3"}}, ErrInvalidSDOptions},
		{"array index with leading zero", f.claims(), SDOptions{Disclosable: []string{"/nationalities/01"}}, ErrInvalidSDOptions},
		{"issuer", f.claims(), SDOptions{Disclosable: []string{"/iss"}}, ErrInvalidSDOptions},
		{"expiry", f.claims(), SDOptions{Disclosable: []string{"/exp"}}, ErrInvalidSDOptions},
		{"not before", map[string]any{"nbf": 1}, SDOptions{Disclosable: []string{"/nbf"}}, ErrInvalidSDOptions},
		{"inside cnf", map[string]any{"cnf": map[string]any{"jkt": "x"}}, SDOptions{Disclosable: []string{"/cnf/jkt"}}, ErrInvalidSDOptions},
		{"audience as a whole", map[string]any{"aud": []any{"a", "b"}}, SDOptions{Disclosable: []string{"/aud"}}, ErrInvalidSDOptions},
		{"reserved _sd", map[string]any{"_sd": []any{}}, SDOptions{}, ErrInvalidClaims},
		{"reserved nested ...", map[string]any{"a": map[string]any{"...": "x"}}, SDOptions{}, ErrInvalidClaims},
		{"reserved _sd_alg", map[string]any{"_sd_alg": "sha-256"}, SDOptions{}, ErrInvalidClaims},
		{"not an object", []string{"a"}, SDOptions{}, ErrInvalidClaims},
		{"unsupported hash", f.claims(), SDOptions{HashAlgorithm: "sha-256-32"}, ErrInvalidSDOptions},
		{"claims already hold cnf", map[string]any{"cnf": map[string]any{}}, SDOptions{HolderKey: &f.holderKey}, ErrInvalidSDOptions},
		{"symmetric holder key", f.claims(), SDOptions{HolderKey: &hmacKey}, ErrInvalidSDOptions},
		{"decoys on a scalar", f.claims(), SDOptions{Decoys: map[string]int{"/email": 1}}, ErrInvalidSDOptions},
		{"decoys on a missing path", f.claims(), SDOptions{Decoys: map[string]int{"/nope": 1}}, ErrInvalidSDOptions},
		{"negative decoys", f.claims(), SDOptions{Decoys: map[string]int{"": -1}}, ErrInvalidSDOptions},
		{"bad decoy pointer", f.claims(), SDOptions{Decoys: map[string]int{"x": 1}}, ErrInvalidSDOptions},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := SignSDJWT(tt.claims, f.issuer, tt.sd); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}

	if _, err := SignSDJWT(f.claims(), nil, SDOptions{}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("nil signer err = %v", err)
	}
}

// The "aud" claim may be a string or an array; individual array entries may
// be disclosable (RFC 9901 §9.7).
func TestSignSDJWTAudienceEntries(t *testing.T) {
	f := newSDFixture(t)
	issued := mustSDJWT(t, map[string]any{"aud": []any{"a", "b"}}, f.issuer, SDOptions{Disclosable: []string{"/aud/1"}})

	claims, _, err := f.verify(issued.String(), SDVerifyOptions{}, WithAudience("a"))
	if err != nil || !slices.Equal(claims["aud"].([]any), []any{"a", "b"}) {
		t.Fatalf("claims = %v, %v", claims, err)
	}
}

// failingReader makes the random source fail.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestSignSDJWTRandomnessFailure(t *testing.T) {
	f := newSDFixture(t)

	for _, sd := range []SDOptions{
		{Disclosable: []string{"/email"}},
		{Decoys: map[string]int{"": 1}},
		{Decoys: map[string]int{"/nationalities": 1}},
	} {
		if _, err := signSDJWT(f.claims(), f.issuer, sd, failingReader{}); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%+v: err = %v", sd, err)
		}
	}
}

func TestSignSDJWTUsesSystemRandomness(t *testing.T) {
	f := newSDFixture(t)

	a := mustSDJWT(t, f.claims(), f.issuer, SDOptions{Disclosable: []string{"/email"}})
	b := mustSDJWT(t, f.claims(), f.issuer, SDOptions{Disclosable: []string{"/email"}})

	if a.Disclosures[0] == b.Disclosures[0] {
		t.Fatal("two issuances produced the same Disclosure")
	}

	var buf [1]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		t.Fatal(err)
	}
}

func TestParseSDJWTFraming(t *testing.T) {
	jwt := "a.b.c"

	good := []struct {
		in   string
		want SDJWT
	}{
		{jwt + "~", SDJWT{IssuerSigned: jwt}},
		{jwt + "~d1~d2~", SDJWT{IssuerSigned: jwt, Disclosures: []string{"d1", "d2"}}},
		{jwt + "~d1~a.b.c", SDJWT{IssuerSigned: jwt, Disclosures: []string{"d1"}, KeyBinding: "a.b.c"}},
		{jwt + "~a.b.c", SDJWT{IssuerSigned: jwt, KeyBinding: "a.b.c"}},
	}

	for _, tt := range good {
		got, err := ParseSDJWT(tt.in)
		if err != nil || got.IssuerSigned != tt.want.IssuerSigned || !slices.Equal(got.Disclosures, tt.want.Disclosures) || got.KeyBinding != tt.want.KeyBinding {
			t.Fatalf("ParseSDJWT(%q) = %+v, %v", tt.in, got, err)
		}

		if got.String() != tt.in {
			t.Fatalf("String() = %q, want %q", got.String(), tt.in)
		}
	}

	bad := map[string]string{
		"no tilde at all":          jwt,
		"empty":                    "",
		"JWT with two segments":    "a.b~",
		"JWT with four segments":   "a.b.c.d~",
		"empty Disclosure":         jwt + "~d1~~d2~",
		"leading tilde":            "~d1~",
		"KB with two segments":     jwt + "~d1~a.b",
		"KB with four segments":    jwt + "~a.b.c.d",
		"oversized":                jwt + "~" + strings.Repeat("A", maxSDJWTBytes) + "~",
		"a JWE as Issuer-signed":   "a.b.c.d.e~",
		"only separators":          "~~",
		"Disclosure then bad tail": jwt + "~d1~d2",
	}

	for name, in := range bad {
		if _, err := ParseSDJWT(in); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

// RFC 9901 §7.1: the Verifier must reject every manipulation of the
// Disclosures and of the digests.
func TestVerifySDJWTRejectsManipulation(t *testing.T) {
	f := newSDFixture(t)

	given := sdDisc("salt-given-name-0001", "given_name", "John")
	givenDigest := sdDigest(given)
	family := sdDisc("salt-family-name-002", "family_name", "Doe")
	familyDigest := sdDigest(family)

	nat := sdDisc("salt-nationality-003", "FR")
	natDigest := sdDigest(nat)

	outer := sdDisc("salt-outer-00000004", "address", map[string]any{"_sd": []string{sdDigest(sdDisc("salt-inner-00000005", "city", "Paris"))}})
	inner := sdDisc("salt-inner-00000005", "city", "Paris")

	tests := []struct {
		name        string
		payload     string
		disclosures []string
		want        error
	}{
		{"digest without Disclosure is a decoy, still valid → control", `{"_sd":["` + givenDigest + `"]}`, nil, nil},
		{"Disclosure without a digest", `{"x":1}`, []string{given}, ErrInvalidSDJWT},
		{"altered Disclosure value", `{"_sd":["` + givenDigest + `"]}`, []string{sdDisc("salt-given-name-0001", "given_name", "Mallory")}, ErrInvalidSDJWT},
		{"Disclosure sent twice", `{"_sd":["` + givenDigest + `"]}`, []string{given, given}, ErrInvalidSDJWT},
		{"same digest twice in _sd", `{"_sd":["` + givenDigest + `","` + givenDigest + `"]}`, []string{given}, ErrInvalidSDJWT},
		{"same digest in two objects", `{"_sd":["` + givenDigest + `"],"a":{"_sd":["` + givenDigest + `"]}}`, []string{given}, ErrInvalidSDJWT},
		{"repeated decoy digest", `{"_sd":["x","x"]}`, nil, ErrInvalidSDJWT},
		{"repeated digest across array and object", `{"_sd":["` + natDigest + `"],"n":[{"...":"` + natDigest + `"}]}`, []string{nat}, ErrInvalidSDJWT},
		{"array Disclosure in _sd", `{"_sd":["` + natDigest + `"]}`, []string{nat}, ErrInvalidSDJWT},
		{"object Disclosure in array", `{"n":[{"...":"` + givenDigest + `"}]}`, []string{given}, ErrInvalidSDJWT},
		{"claim name already present", `{"given_name":"Jane","_sd":["` + givenDigest + `"]}`, []string{given}, ErrInvalidSDJWT},
		{"claim name inserted twice", `{"_sd":["` + givenDigest + `","` + sdDigest(sdDisc("salt-other", "given_name", "X")) + `"]}`, []string{given, sdDisc("salt-other", "given_name", "X")}, ErrInvalidSDJWT},
		{"reserved name _sd", `{"_sd":["` + sdDigest(sdDisc("s", "_sd", 1)) + `"]}`, []string{sdDisc("s", "_sd", 1)}, ErrInvalidSDJWT},
		{"reserved name ...", `{"_sd":["` + sdDigest(sdDisc("s", "...", 1)) + `"]}`, []string{sdDisc("s", "...", 1)}, ErrInvalidSDJWT},
		{"reserved name _sd_alg", `{"_sd":["` + sdDigest(sdDisc("s", "_sd_alg", "sha-256")) + `"]}`, []string{sdDisc("s", "_sd_alg", "sha-256")}, ErrInvalidSDJWT},
		{"claim name not a string", `{"_sd":["` + sdDigest(sdDisc("s", 7, 1)) + `"]}`, []string{sdDisc("s", 7, 1)}, ErrInvalidSDJWT},
		{"object Disclosure with two elements", `{"_sd":["` + sdDigest(sdDisc("s", "x")) + `"]}`, []string{sdDisc("s", "x")}, ErrInvalidSDJWT},
		{"object Disclosure with four elements", `{"_sd":["` + sdDigest(sdDisc("s", "x", 1, 2)) + `"]}`, []string{sdDisc("s", "x", 1, 2)}, ErrInvalidSDJWT},
		{"array Disclosure with three elements", `{"n":[{"...":"` + sdDigest(sdDisc("s", "x", 1)) + `"}]}`, []string{sdDisc("s", "x", 1)}, ErrInvalidSDJWT},
		{"salt not a string", `{"_sd":["` + sdDigest(b64.Encode([]byte(`[1,"x",2]`))) + `"]}`, []string{b64.Encode([]byte(`[1,"x",2]`))}, ErrInvalidSDJWT},
		{"Disclosure is an object", `{}`, []string{b64.Encode([]byte(`{"a":1}`))}, ErrInvalidSDJWT},
		{"Disclosure is null", `{}`, []string{b64.Encode([]byte(`null`))}, ErrInvalidSDJWT},
		{"Disclosure is an empty array", `{}`, []string{b64.Encode([]byte(`[]`))}, ErrInvalidSDJWT},
		{"Disclosure is not JSON", `{}`, []string{b64.Encode([]byte(`[`))}, ErrInvalidSDJWT},
		{"Disclosure is not base64url", `{}`, []string{"not base64!"}, ErrInvalidSDJWT},
		{"Disclosure is padded base64", `{}`, []string{given + "="}, ErrInvalidSDJWT},
		{"Disclosure has a duplicate member in its value", `{"_sd":["` + sdDigest(b64.Encode([]byte(`["s","x",{"a":1,"a":2}]`))) + `"]}`, []string{b64.Encode([]byte(`["s","x",{"a":1,"a":2}]`))}, ErrInvalidSDJWT},
		{"_sd is not an array", `{"_sd":"x"}`, nil, ErrInvalidSDJWT},
		{"_sd holds a non-string", `{"_sd":[1]}`, nil, ErrInvalidSDJWT},
		{"_sd is null", `{"_sd":null}`, nil, ErrInvalidSDJWT},
		{"... in an object member", `{"a":{"...":"x"}}`, nil, ErrInvalidSDJWT},
		{"... with a sibling", `{"n":[{"...":"x","y":1}]}`, nil, ErrInvalidSDJWT},
		{"... not a string", `{"n":[{"...":1}]}`, nil, ErrInvalidSDJWT},
		{"nested _sd_alg", `{"a":{"_sd_alg":"sha-256"}}`, nil, ErrInvalidSDJWT},
		{"_sd_alg not a string", `{"_sd_alg":1}`, nil, ErrInvalidSDJWT},
		{"_sd_alg unsupported", `{"_sd_alg":"sha-256-32"}`, nil, ErrUnsupportedAlgorithm},
		{"_sd_alg case sensitive", `{"_sd_alg":"SHA-256"}`, nil, ErrUnsupportedAlgorithm},
		{"recursive child without its parent", `{"x":1}`, []string{inner}, ErrInvalidSDJWT},
		{"recursive parent without child is fine", `{"_sd":["` + sdDigest(outer) + `"]}`, []string{outer}, nil},
		{"recursive parent and child", `{"_sd":["` + sdDigest(outer) + `"]}`, []string{outer, inner}, nil},
		{"decoy digests and unused digests are fine", `{"_sd":["` + givenDigest + `","` + familyDigest + `","decoy1","decoy2"]}`, []string{given}, nil},
		{"undisclosed array element is removed", `{"n":["US",{"...":"` + natDigest + `"},"DE"]}`, nil, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := f.verify(f.forge(t, tt.payload, tt.disclosures...), SDVerifyOptions{})
			if tt.want == nil {
				if err != nil {
					t.Fatalf("err = %v", err)
				}

				return
			}

			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifySDJWTPayloadMustBeAnObject(t *testing.T) {
	f := newSDFixture(t)

	for _, payload := range []any{[]int{1}, "x", 7, nil} {
		sd := mintToken(t, Header{Algorithm: Ed25519}, payload, f.issuer) + "~"
		if _, _, err := f.verify(sd, SDVerifyOptions{}); !errors.Is(err, ErrMalformedToken) {
			t.Fatalf("payload %v: err = %v", payload, err)
		}
	}
}

func TestVerifySDJWTProcessingResults(t *testing.T) {
	f := newSDFixture(t)

	nat0, nat1 := sdDisc("s-nat-0", "US"), sdDisc("s-nat-1", "DE")
	city := sdDisc("s-city", "city", "Paris")
	addr := sdDisc("s-addr", "address", map[string]any{"_sd": []string{sdDigest(city)}, "zip": "75"})
	payload := `{"iss":"i","n":[{"...":"` + sdDigest(nat0) + `"},{"...":"decoy-in-array"},{"...":"` + sdDigest(nat1) + `"}],"_sd":["` + sdDigest(addr) + `","decoy"],"_sd_alg":"sha-256"}`

	claims, res, err := f.verify(f.forge(t, payload, nat1, addr, city, nat0), SDVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}

	jsonEqual(t, res.Payload, []byte(`{"iss":"i","n":["US","DE"],"address":{"zip":"75","city":"Paris"}}`))

	if _, ok := claims["_sd_alg"]; ok {
		t.Fatal("_sd_alg leaked into the claims")
	}

	byPath := map[string]SDDisclosure{}
	for _, d := range res.Disclosures {
		byPath[d.Path] = d
	}

	for path, name := range map[string]string{"/address": "address", "/address/city": "city", "/n/0": "", "/n/1": ""} {
		d, ok := byPath[path]
		if !ok || d.Name != name || d.ArrayElement != (name == "") || d.Encoded == "" || d.Salt == "" || len(d.Value) == 0 {
			t.Fatalf("Disclosure at %s = %+v (%v)", path, d, ok)
		}
	}

	if len(res.Disclosures) != 4 {
		t.Fatalf("got %d Disclosures", len(res.Disclosures))
	}
}

// RFC 9901 §7.1 step 6, §9.7: the claim checks run on the processed payload,
// and a Verifier names the claims it needs.
func TestVerifySDJWTValidityClaims(t *testing.T) {
	f := newSDFixture(t)

	expired := sdDisc("s-exp", "exp", sdNow.Unix()-10)
	future := sdDisc("s-nbf", "nbf", sdNow.Unix()+1000)
	other := sdDisc("s-iss", "iss", "https://evil.example")
	aud := sdDisc("s-aud", "aud", "someone-else")

	tests := []struct {
		name    string
		payload string
		discl   []string
		opts    []ParseOption
		want    error
	}{
		{"disclosed exp is enforced", `{"_sd":["` + sdDigest(expired) + `"]}`, []string{expired}, nil, ErrExpired},
		{"disclosed nbf is enforced", `{"_sd":["` + sdDigest(future) + `"]}`, []string{future}, nil, ErrNotYetValid},
		{"disclosed iss is enforced", `{"_sd":["` + sdDigest(other) + `"]}`, []string{other}, []ParseOption{WithIssuer("https://issuer.example")}, ErrIssuerMismatch},
		{"disclosed aud is enforced", `{"_sd":["` + sdDigest(aud) + `"]}`, []string{aud}, []ParseOption{WithAudience("me")}, ErrAudienceMismatch},
		{"withheld exp passes unless required", `{"_sd":["` + sdDigest(expired) + `"]}`, nil, nil, nil},
		{"withheld exp is caught by WithRequiredClaims", `{"_sd":["` + sdDigest(expired) + `"]}`, nil, []ParseOption{WithRequiredClaims("exp")}, ErrMissingClaim},
		{"plain exp is enforced", `{"exp":` + fmt.Sprint(sdNow.Unix()-10) + `}`, nil, nil, ErrExpired},
		{"aud without WithAudience is rejected", `{"aud":"x"}`, nil, nil, ErrAudienceMismatch},
		{"typ is enforced", `{}`, nil, []ParseOption{WithRequiredType("dc+sd-jwt")}, ErrTypeMismatch},
		{"typ matches", `{}`, nil, []ParseOption{WithRequiredType("example+sd-jwt")}, nil},
		{"leeway applies", `{"exp":` + fmt.Sprint(sdNow.Unix()-10) + `}`, nil, []ParseOption{WithLeeway(time.Minute)}, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := f.verify(f.forge(t, tt.payload, tt.discl...), SDVerifyOptions{}, tt.opts...)
			if !errors.Is(err, tt.want) && (tt.want != nil || err != nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifySDJWTIssuerJWTChecks(t *testing.T) {
	f := newSDFixture(t)
	valid := f.forge(t, `{"x":1}`)

	t.Run("signature", func(t *testing.T) {
		parts := strings.SplitN(valid, "~", 2)
		sig := []byte(parts[0])
		sig[len(sig)-3] ^= 1

		if _, _, err := f.verify(string(sig)+"~"+parts[1], SDVerifyOptions{}); err == nil {
			t.Fatal("tampered signature accepted")
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		other := newSDFixture(t)

		var claims map[string]any
		if _, err := VerifySDJWT(context.Background(), valid, &claims, other.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms(Ed25519), sdClock()); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("algorithm not allowed", func(t *testing.T) {
		var claims map[string]any
		if _, err := VerifySDJWT(context.Background(), valid, &claims, f.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms(ES256)); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("allowlist is mandatory", func(t *testing.T) {
		var claims map[string]any
		if _, err := VerifySDJWT(context.Background(), valid, &claims, f.issuerKeys, SDVerifyOptions{}); !errors.Is(err, ErrNoAllowedAlgorithms) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("alg none", func(t *testing.T) {
		none := mintToken(t, Header{Algorithm: "none", Type: "example+sd-jwt"}, map[string]any{"x": 1}, nil)

		var claims map[string]any
		if _, err := VerifySDJWT(context.Background(), none+"~", &claims, f.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms("none", Ed25519)); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("unsigned input", func(t *testing.T) {
		unsigned := mintToken(t, Header{Algorithm: Ed25519}, map[string]any{"x": 1}, nil)

		var claims map[string]any
		if _, err := VerifySDJWT(context.Background(), unsigned+"~", &claims, f.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms(Ed25519)); err == nil {
			t.Fatal("unsigned JWT accepted")
		}
	})

	t.Run("nil destination", func(t *testing.T) {
		if _, err := VerifySDJWT[map[string]any](context.Background(), valid, nil, f.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms(Ed25519)); !errors.Is(err, ErrInvalidDestination) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("destination untouched on failure", func(t *testing.T) {
		claims := map[string]any{"keep": true}

		_, err := VerifySDJWT(context.Background(), f.forge(t, `{"exp":1}`), &claims, f.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms(Ed25519), sdClock())
		if !errors.Is(err, ErrExpired) || claims["keep"] != true {
			t.Fatalf("err = %v, claims = %v", err, claims)
		}
	})

	t.Run("destination type mismatch", func(t *testing.T) {
		var claims struct {
			X string `json:"x"`
		}

		if _, err := VerifySDJWT(context.Background(), valid, &claims, f.issuerKeys, SDVerifyOptions{}, WithAllowedAlgorithms(Ed25519), sdClock()); !errors.Is(err, ErrMalformedToken) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("nil options are ignored", func(t *testing.T) {
		var claims map[string]any
		if _, err := VerifySDJWT(context.Background(), valid, &claims, f.issuerKeys, SDVerifyOptions{}, nil, WithAllowedAlgorithms(Ed25519)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("VerifierProvider", func(t *testing.T) {
		var claims map[string]any

		_, err := VerifySDJWT(context.Background(), valid, &claims, nil, SDVerifyOptions{}, WithAllowedAlgorithms(Ed25519),
			WithVerifierProvider(VerifierProviderFunc(func(_ context.Context, _ Algorithm, kid string) (Verifier, bool, error) {
				k, ok, err := f.issuerKeys.Lookup(context.Background(), kid)
				if err != nil || !ok {
					return nil, false, err
				}

				v, err := k.verifierForAlg(Ed25519)

				return v, err == nil, err
			})))
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestVerifySDJWTBounds(t *testing.T) {
	f := newSDFixture(t)

	t.Run("too many Disclosures", func(t *testing.T) {
		discl := make([]string, 0, 5)
		digests := make([]string, 0, 5)

		for i := range 5 {
			d := sdDisc(fmt.Sprintf("salt-%d", i), fmt.Sprintf("c%d", i), i)
			discl = append(discl, d)
			digests = append(digests, `"`+sdDigest(d)+`"`)
		}

		sd := f.forge(t, `{"_sd":[`+strings.Join(digests, ",")+`]}`, discl...)

		if _, _, err := f.verify(sd, SDVerifyOptions{MaxDisclosures: 4}); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("err = %v", err)
		}

		if _, _, err := f.verify(sd, SDVerifyOptions{MaxDisclosures: 5}); err != nil {
			t.Fatalf("at the limit: %v", err)
		}

		many := make([]string, defaultMaxSDDisclosures+1)
		for i := range many {
			many[i] = sdDisc(fmt.Sprint(i), "x", i)
		}

		if _, _, err := f.verify(f.forge(t, `{}`, many...), SDVerifyOptions{}); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("default limit: %v", err)
		}
	})

	t.Run("nesting depth", func(t *testing.T) {
		deep := strings.Repeat(`{"a":`, maxSDDepth+2) + `1` + strings.Repeat(`}`, maxSDDepth+2)
		if _, _, err := f.verify(f.forge(t, deep), SDVerifyOptions{}); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("deep payload: %v", err)
		}

		ok := strings.Repeat(`{"a":`, maxSDDepth-2) + `1` + strings.Repeat(`}`, maxSDDepth-2)
		if _, _, err := f.verify(f.forge(t, ok), SDVerifyOptions{}); err != nil {
			t.Fatalf("payload within the limit: %v", err)
		}

		// Recursive Disclosures count towards the depth.
		value := any("end")

		var discl []string

		digest := ""

		for i := range maxSDDepth + 2 {
			var d string
			if digest == "" {
				d = sdDisc(fmt.Sprint("s", i), "k", value)
			} else {
				d = sdDisc(fmt.Sprint("s", i), "k", map[string]any{"_sd": []string{digest}})
			}

			discl = append(discl, d)
			digest = sdDigest(d)
		}

		if _, _, err := f.verify(f.forge(t, `{"_sd":["`+digest+`"]}`, discl...), SDVerifyOptions{}); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("recursive Disclosures: %v", err)
		}
	})

	t.Run("array nesting depth", func(t *testing.T) {
		deep := strings.Repeat(`[`, maxSDDepth+2) + strings.Repeat(`]`, maxSDDepth+2)
		if _, _, err := f.verify(f.forge(t, `{"a":`+deep+`}`), SDVerifyOptions{}); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("claims too deep to issue", func(t *testing.T) {
		deep := strings.Repeat(`{"a":`, maxSDDepth+2) + `1` + strings.Repeat(`}`, maxSDDepth+2)

		claims := json.RawMessage(deep)
		if _, err := SignSDJWT(claims, f.issuer, SDOptions{}); !errors.Is(err, ErrInvalidClaims) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestVerifySDJWTOptionsValidation(t *testing.T) {
	f := newSDFixture(t)
	issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{})

	tests := []struct {
		name string
		opts SDVerifyOptions
		want error
	}{
		{"unsupported hash in policy", SDVerifyOptions{AllowedHashAlgorithms: []SDHashAlgorithm{"md5"}}, ErrInvalidSDOptions},
		{"key binding without audience", SDVerifyOptions{RequireKeyBinding: true, KeyBindingNonce: "n", KeyBindingAlgorithms: []Algorithm{ES256}}, ErrInvalidSDOptions},
		{"key binding without nonce", SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "a", KeyBindingAlgorithms: []Algorithm{ES256}}, ErrInvalidSDOptions},
		{"key binding without algorithms", SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "a", KeyBindingNonce: "n"}, ErrNoAllowedAlgorithms},
		{"key binding with only none", SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "a", KeyBindingNonce: "n", KeyBindingAlgorithms: []Algorithm{"none"}}, ErrNoAllowedAlgorithms},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := f.verify(issued.String(), tt.opts); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}

	// A bare SD-JWT is rejected when Key Binding is required.
	_, _, err := f.verify(issued.String(), SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "a", KeyBindingNonce: "n", KeyBindingAlgorithms: []Algorithm{ES256}})
	if !errors.Is(err, ErrMissingKeyBinding) {
		t.Fatalf("bare SD-JWT: %v", err)
	}
}

func TestPresentSelection(t *testing.T) {
	f := newSDFixture(t)
	issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{
		Disclosable: []string{"/given_name", "/email", "/address", "/address/locality", "/address/country", "/nationalities/0", "/nationalities/2"},
	})

	var claims map[string]any

	res, err := VerifySDJWT(context.Background(), issued.String(), &claims, f.issuerKeys, SDVerifyOptions{AsHolder: true}, WithAllowedAlgorithms(Ed25519), sdClock())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		paths []string
		want  int
	}{
		{"nothing", nil, 0},
		{"a claim", []string{"/email"}, 1},
		{"a plain claim needs no Disclosure", []string{"/sub"}, 0},
		{"a member reveals its container", []string{"/address/locality"}, 2},
		{"a container reveals its members", []string{"/address"}, 3},
		{"a plain member inside a hidden container", []string{"/address/street_address"}, 1},
		{"sibling prefixes do not collide", []string{"/address/country"}, 2},
		{"array elements", []string{"/nationalities/0", "/nationalities/2"}, 2},
		{"a plain array element", []string{"/nationalities/1"}, 0},
		{"the whole array", []string{"/nationalities"}, 2},
		{"duplicates", []string{"/email", "/email"}, 1},
		{"everything", []string{""}, 7},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := res.Present(tt.paths...)
			if err != nil || len(got.Disclosures) != tt.want || got.KeyBinding != "" {
				t.Fatalf("Present(%q) = %d Disclosures, kb %q, %v; want %d", tt.paths, len(got.Disclosures), got.KeyBinding, err, tt.want)
			}

			// Presentations keep the order of the original Disclosures.
			idx := -1

			for _, d := range got.Disclosures {
				at := slices.Index(issued.Disclosures, d)
				if at <= idx {
					t.Fatal("Disclosures were reordered")
				}

				idx = at
			}
		})
	}

	for _, bad := range []string{"/nope", "/address/nope", "/nationalities/9", "email", "/a~2", "/nationalities/-"} {
		if _, err := res.Present(bad); !errors.Is(err, ErrSDSelection) {
			t.Fatalf("Present(%q) err = %v", bad, err)
		}
	}
}

func TestWithKeyBindingValidation(t *testing.T) {
	f := newSDFixture(t)
	issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{})

	if _, err := issued.WithKeyBinding(f.holder, SDKeyBindingParams{Nonce: "n"}); !errors.Is(err, ErrInvalidSDOptions) {
		t.Fatalf("no audience: %v", err)
	}

	if _, err := issued.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a"}); !errors.Is(err, ErrInvalidSDOptions) {
		t.Fatalf("no nonce: %v", err)
	}

	if _, err := issued.WithKeyBinding(nil, SDKeyBindingParams{Audience: "a", Nonce: "n"}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("nil signer: %v", err)
	}

	bound, err := issued.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}

	// Default "iat" is the current time.
	_, p, _, _ := split3(bound.KeyBinding)
	body, _ := b64.Decode(p)

	var kb struct {
		IAT int64 `json:"iat"`
	}

	if err := json.Unmarshal(body, &kb); err != nil || time.Since(time.Unix(kb.IAT, 0)) > time.Minute {
		t.Fatalf("iat = %d, %v", kb.IAT, err)
	}

	if _, err := bound.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n"}); !errors.Is(err, ErrInvalidSDOptions) {
		t.Fatalf("second binding: %v", err)
	}

	if _, err := (SDJWT{IssuerSigned: "x.y.z"}).WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n"}); !errors.Is(err, ErrInvalidSDJWT) {
		t.Fatalf("garbage Issuer-signed JWT: %v", err)
	}

	if _, err := (SDJWT{IssuerSigned: "x.!.z"}).WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n"}); !errors.Is(err, ErrInvalidSDJWT) {
		t.Fatalf("garbage payload: %v", err)
	}

	unknown := f.forge(t, `{"_sd_alg":"md5"}`)

	parsed, _ := ParseSDJWT(unknown)
	if _, err := parsed.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n"}); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("unknown _sd_alg: %v", err)
	}
}

// kbFixture builds a presentation whose Key Binding JWT the caller can bend.
type kbCase struct {
	name   string
	header Header
	claims map[string]any
	signer func(f sdFixture) Signer
	want   error
}

func TestVerifySDJWTKeyBindingRules(t *testing.T) {
	f := newSDFixture(t)
	tk := newTestKeys(t)

	issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{Disclosable: []string{"/email"}, HolderKey: &f.holderKey})
	input := SDJWT{IssuerSigned: issued.IssuerSigned, Disclosures: issued.Disclosures}
	hashed, _ := SDSHA256.digest(sdHashInput(input))

	good := func() map[string]any {
		return map[string]any{"iat": sdNow.Unix(), "aud": "https://v.example", "nonce": "n1", "sd_hash": hashed}
	}

	with := func(mut func(map[string]any)) map[string]any {
		c := good()
		mut(c)

		return c
	}

	holderSigner := func(f sdFixture) Signer { return f.holder }
	otherSigner := func(sdFixture) Signer {
		s, _ := NewECDSASigner(ES256, tk.p256)
		return s
	}

	opts := SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "https://v.example", KeyBindingNonce: "n1", KeyBindingAlgorithms: []Algorithm{ES256}}

	cases := []kbCase{
		{"valid", Header{Algorithm: ES256, Type: KeyBindingType}, good(), holderSigner, nil},
		{"typ as media type", Header{Algorithm: ES256, Type: "application/kb+jwt"}, good(), holderSigner, nil},
		{"wrong typ", Header{Algorithm: ES256, Type: "JWT"}, good(), holderSigner, ErrInvalidKeyBinding},
		{"missing typ", Header{Algorithm: ES256}, good(), holderSigner, ErrInvalidKeyBinding},
		{"signed by another key", Header{Algorithm: ES256, Type: KeyBindingType}, good(), func(sdFixture) Signer { s, _ := NewECDSASigner(ES256, newTestKeys(t).p256); return s }, ErrInvalidKeyBinding},
		{"algorithm not allowed", Header{Algorithm: ES384, Type: KeyBindingType}, good(), func(sdFixture) Signer { s, _ := NewECDSASigner(ES384, tk.p384); return s }, ErrInvalidKeyBinding},
		{"missing iat", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { delete(c, "iat") }), holderSigner, ErrInvalidKeyBinding},
		{"iat in the future", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["iat"] = sdNow.Unix() + 120 }), holderSigner, ErrInvalidKeyBinding},
		{"iat too old", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["iat"] = sdNow.Unix() - 3600 }), holderSigner, ErrInvalidKeyBinding},
		{"missing aud", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { delete(c, "aud") }), holderSigner, ErrInvalidKeyBinding},
		{"aud mismatch", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["aud"] = "https://other.example" }), holderSigner, ErrAudienceMismatch},
		{"aud as an array", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["aud"] = []string{"https://v.example"} }), holderSigner, ErrInvalidKeyBinding},
		{"missing nonce", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { delete(c, "nonce") }), holderSigner, ErrInvalidKeyBinding},
		{"nonce mismatch", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["nonce"] = "n2" }), holderSigner, ErrInvalidKeyBinding},
		{"nonce not a string", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["nonce"] = 1 }), holderSigner, ErrInvalidKeyBinding},
		{"missing sd_hash", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { delete(c, "sd_hash") }), holderSigner, ErrInvalidKeyBinding},
		{"wrong sd_hash", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["sd_hash"] = sdDigest("other") }), holderSigner, ErrInvalidKeyBinding},
		{"expired kb-jwt", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["exp"] = sdNow.Unix() - 1 }), holderSigner, ErrInvalidKeyBinding},
		{"not yet valid kb-jwt", Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["nbf"] = sdNow.Unix() + 60 }), holderSigner, ErrInvalidKeyBinding},
		{"crit header", Header{Algorithm: ES256, Type: KeyBindingType, Critical: []string{"x"}}, good(), holderSigner, ErrInvalidKeyBinding},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_ = otherSigner

			kb := mintToken(t, tt.header, tt.claims, tt.signer(f))
			sd := SDJWT{IssuerSigned: issued.IssuerSigned, Disclosures: issued.Disclosures, KeyBinding: kb}

			_, res, err := f.verify(sd.String(), opts)
			if tt.want == nil {
				if err != nil || res.KeyBinding == nil {
					t.Fatalf("err = %v", err)
				}

				return
			}

			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}

			if !errors.Is(err, ErrInvalidKeyBinding) {
				t.Fatalf("err = %v does not wrap ErrInvalidKeyBinding", err)
			}
		})
	}

	t.Run("alg none", func(t *testing.T) {
		kb := mintToken(t, Header{Algorithm: "none", Type: KeyBindingType}, good(), nil)
		sd := SDJWT{IssuerSigned: issued.IssuerSigned, Disclosures: issued.Disclosures, KeyBinding: kb}

		o := opts
		o.KeyBindingAlgorithms = []Algorithm{"none", ES256}

		if _, _, err := f.verify(sd.String(), o); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("leeway applies to iat", func(t *testing.T) {
		kb := mintToken(t, Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["iat"] = sdNow.Unix() + 120 }), f.holder)
		sd := SDJWT{IssuerSigned: issued.IssuerSigned, Disclosures: issued.Disclosures, KeyBinding: kb}

		if _, _, err := f.verify(sd.String(), opts, WithLeeway(5*time.Minute)); err != nil {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("custom max age", func(t *testing.T) {
		kb := mintToken(t, Header{Algorithm: ES256, Type: KeyBindingType}, with(func(c map[string]any) { c["iat"] = sdNow.Unix() - 3600 }), f.holder)
		sd := SDJWT{IssuerSigned: issued.IssuerSigned, Disclosures: issued.Disclosures, KeyBinding: kb}

		o := opts
		o.KeyBindingMaxAge = 2 * time.Hour

		if _, _, err := f.verify(sd.String(), o); err != nil {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("Key Binding JWT for another SD-JWT", func(t *testing.T) {
		other := mustSDJWT(t, f.claims(), f.issuer, SDOptions{HolderKey: &f.holderKey})

		bound, err := other.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "https://v.example", Nonce: "n1", IssuedAt: sdNow})
		if err != nil {
			t.Fatal(err)
		}

		sd := SDJWT{IssuerSigned: issued.IssuerSigned, Disclosures: issued.Disclosures, KeyBinding: bound.KeyBinding}
		if _, _, err := f.verify(sd.String(), opts); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestVerifySDJWTHolderKeyResolution(t *testing.T) {
	f := newSDFixture(t)
	opts := SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "a", KeyBindingNonce: "n", KeyBindingAlgorithms: []Algorithm{ES256}}

	bind := func(t *testing.T, issued SDJWT) string {
		t.Helper()

		bound, err := issued.WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n", IssuedAt: sdNow})
		if err != nil {
			t.Fatal(err)
		}

		return bound.String()
	}

	t.Run("no cnf", func(t *testing.T) {
		sd := bind(t, mustSDJWT(t, f.claims(), f.issuer, SDOptions{}))
		if _, _, err := f.verify(sd, opts); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("cnf without jwk", func(t *testing.T) {
		sd := bind(t, SDJWTFromString(t, f.forge(t, `{"cnf":{"kid":"holder-1"}}`)))
		if _, _, err := f.verify(sd, opts); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("cnf resolved by the application", func(t *testing.T) {
		sd := bind(t, SDJWTFromString(t, f.forge(t, `{"cnf":{"kid":"holder-1"}}`)))

		o := opts
		o.HolderKey = func(_ context.Context, cnf json.RawMessage) (Key, error) {
			if !strings.Contains(string(cnf), "holder-1") {
				return Key{}, errors.New("unexpected cnf")
			}

			return f.holderKey, nil
		}

		if _, res, err := f.verify(sd, o); err != nil || res.KeyBinding == nil {
			t.Fatalf("err = %v", err)
		}

		o.HolderKey = func(context.Context, json.RawMessage) (Key, error) { return Key{}, errors.New("unknown holder") }
		if _, _, err := f.verify(sd, o); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("resolver failure: %v", err)
		}

		o.HolderKey = func(context.Context, json.RawMessage) (Key, error) {
			return FromHMACSecret(bytes.Repeat([]byte{7}, 32)), nil
		}
		if _, _, err := f.verify(sd, o); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("symmetric key from resolver: %v", err)
		}
	})

	t.Run("cnf with a symmetric key", func(t *testing.T) {
		sd := bind(t, SDJWTFromString(t, f.forge(t, `{"cnf":{"jwk":{"kty":"oct","k":"`+b64.Encode(bytes.Repeat([]byte{7}, 32))+`"}}}`)))
		if _, _, err := f.verify(sd, opts); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("cnf that is not an object", func(t *testing.T) {
		sd := bind(t, SDJWTFromString(t, f.forge(t, `{"cnf":"x"}`)))
		if _, _, err := f.verify(sd, opts); err == nil {
			t.Fatal("accepted")
		}
	})

	t.Run("cnf disclosed by a Disclosure", func(t *testing.T) {
		// Allowed by the verifier (the digest is signed); the Issuer, not the
		// Verifier, is at fault for hiding it.
		jwk := mustJSONMap(t, f.holderKey)
		d := sdDisc("s-cnf", "cnf", map[string]any{"jwk": jwk})

		bound, err := SDJWTFromString(t, f.forge(t, `{"_sd":["`+sdDigest(d)+`"]}`, d)).WithKeyBinding(f.holder, SDKeyBindingParams{Audience: "a", Nonce: "n", IssuedAt: sdNow})
		if err != nil {
			t.Fatal(err)
		}

		if _, _, err := f.verify(bound.String(), opts); err != nil {
			t.Fatalf("err = %v", err)
		}

		// Without the Disclosure there is no key to verify with.
		withheld := SDJWT{IssuerSigned: bound.IssuerSigned, KeyBinding: bound.KeyBinding}
		if _, _, err := f.verify(withheld.String(), opts); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("withheld cnf: %v", err)
		}
	})

	t.Run("a Holder ignores Key Binding options", func(t *testing.T) {
		issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{HolderKey: &f.holderKey})

		o := opts
		o.AsHolder = true

		if _, res, err := f.verify(issued.String(), o); err != nil || res.KeyBinding != nil {
			t.Fatalf("err = %v", err)
		}
	})
}

func SDJWTFromString(t testing.TB, s string) SDJWT {
	t.Helper()

	sd, err := ParseSDJWT(s)
	if err != nil {
		t.Fatal(err)
	}

	return sd
}

func TestSDHashAlgorithmDigest(t *testing.T) {
	if _, err := SDHashAlgorithm("md5").digest("x"); !errors.Is(err, ErrInvalidSDOptions) {
		t.Fatalf("err = %v", err)
	}

	a, _ := SDSHA256.digest("x")
	b, _ := SDSHA3_256.digest("x")

	if a == b || a == "" {
		t.Fatal("digests must differ across algorithms")
	}
}

func TestSDJWTStringIsIdempotent(t *testing.T) {
	f := newSDFixture(t)
	issued := mustSDJWT(t, f.claims(), f.issuer, SDOptions{Disclosable: []string{"/email", "/given_name"}})

	parsed, err := ParseSDJWT(issued.String())
	if err != nil || parsed.String() != issued.String() {
		t.Fatalf("round trip: %v", err)
	}

	// Parse copies the Disclosures: mutating the SDJWT cannot alter the input.
	parsed.Disclosures[0] = "x"

	again, _ := ParseSDJWT(issued.String())
	if again.Disclosures[0] == "x" {
		t.Fatal("ParseSDJWT shares memory")
	}
}

// JSON Pointer escapes (RFC 6901 §3) address claim names containing "/" and
// "~", in issuance and in Present.
func TestSDJWTEscapedClaimNames(t *testing.T) {
	f := newSDFixture(t)
	claims := map[string]any{
		"a/b": "slash", "c~d": "tilde", "e~1f": "literal escape",
		"nested": map[string]any{"x/y": []any{[]any{"deep", "er"}, "flat"}},
	}

	issued := mustSDJWT(t, claims, f.issuer, SDOptions{
		Disclosable: []string{"/a~1b", "/c~0d", "/e~01f", "/nested/x~1y/0/1", "/nested/x~1y/0"},
		Decoys:      map[string]int{"/nested/x~1y/0": 1, "/nested/x~1y": 1},
	})

	var got map[string]any

	res, err := VerifySDJWT(context.Background(), issued.String(), &got, f.issuerKeys, SDVerifyOptions{AsHolder: true}, WithAllowedAlgorithms(Ed25519))
	if err != nil {
		t.Fatal(err)
	}

	jsonEqual(t, res.Payload, mustJSON(t, claims))

	paths := make([]string, 0, len(res.Disclosures))
	for _, d := range res.Disclosures {
		paths = append(paths, d.Path)
	}

	slices.Sort(paths)

	want := []string{"/a~1b", "/c~0d", "/e~01f", "/nested/x~1y/0", "/nested/x~1y/0/1"}
	if !slices.Equal(paths, want) {
		t.Fatalf("paths = %q, want %q", paths, want)
	}

	pres, err := res.Present("/c~0d", "/nested/x~1y/0/1")
	if err != nil || len(pres.Disclosures) != 3 { // c~d, the inner array, "er"
		t.Fatalf("Present = %d Disclosures, %v", len(pres.Disclosures), err)
	}

	if _, err := res.Present("/a/b"); !errors.Is(err, ErrSDSelection) {
		t.Fatalf("unescaped path err = %v", err)
	}
}
