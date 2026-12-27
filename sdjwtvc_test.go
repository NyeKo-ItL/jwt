package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NyeKo-ItL/jwt/internal/b64"
)

// Tests of the SD-JWT VC profile (draft-ietf-oauth-sd-jwt-vc-28 §2, §6).

const vcTestType = "https://credentials.example.com/identity_credential"

type vcVector struct {
	Source     string          `json:"source"`
	SDJWT      string          `json:"sd_jwt"`
	KeyBinding bool            `json:"key_binding"`
	Clock      int64           `json:"clock"`
	VCT        string          `json:"vct"`
	Payload    json.RawMessage `json:"payload"`
}

type vcVectors struct {
	IssuerKey  json.RawMessage `json:"issuer_key"`
	KeyBinding struct {
		Audience string `json:"audience"`
		Nonce    string `json:"nonce"`
		IssuedAt int64  `json:"iat"`
	} `json:"key_binding"`
	Vectors []vcVector `json:"vectors"`
}

func loadVCVectors(t testing.TB) vcVectors {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "sdjwtvc.json"))
	if err != nil {
		t.Fatal(err)
	}

	var v vcVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	if len(v.Vectors) < 5 {
		t.Fatal("vector file is incomplete")
	}

	return v
}

func (v vcVectors) keys(t testing.TB) KeyProvider {
	t.Helper()

	var k Key
	if err := json.Unmarshal(v.IssuerKey, &k); err != nil {
		t.Fatal(err)
	}

	return StaticKeyProvider(k)
}

func (v vcVectors) options(vec vcVector) VCVerifyOptions {
	opts := VCVerifyOptions{AcceptedTypes: []string{vec.VCT}}

	if vec.KeyBinding {
		opts.RequireKeyBinding = true
		opts.KeyBindingAudience = v.KeyBinding.Audience
		opts.KeyBindingNonce = v.KeyBinding.Nonce
		opts.KeyBindingAlgorithms = []Algorithm{ES256}
	} else if vec.Payload == nil {
		opts.AsHolder = true // issuance: the Holder gets every Disclosure
	}

	return opts
}

func TestKnownAnswerSDJWTVC(t *testing.T) {
	vs := loadVCVectors(t)
	keys := vs.keys(t)

	for _, v := range vs.Vectors {
		t.Run(v.Source, func(t *testing.T) {
			clock := WithClock(func() time.Time { return time.Unix(v.Clock, 0) })

			var claims map[string]any

			res, err := VerifySDJWTVC(context.Background(), v.SDJWT, &claims, keys, vs.options(v),
				WithAllowedAlgorithms(ES256), clock)
			if err != nil {
				t.Fatalf("VerifySDJWTVC: %v", err)
			}

			if res.VCT != v.VCT || !res.IsType(v.VCT) {
				t.Fatalf("VCT = %q", res.VCT)
			}

			if res.Header.Type != SDJWTVCType {
				t.Fatalf("typ = %q", res.Header.Type)
			}

			if (res.KeyBinding != nil) != v.KeyBinding {
				t.Fatalf("key binding verified = %v", res.KeyBinding != nil)
			}

			if len(v.Payload) > 0 {
				jsonEqual(t, res.Payload, v.Payload)
			}

			if claims["vct"] != v.VCT {
				t.Fatalf("claims[vct] = %v", claims["vct"])
			}
		})
	}
}

func TestKnownAnswerSDJWTVCNegatives(t *testing.T) {
	vs := loadVCVectors(t)
	keys := vs.keys(t)
	clock := WithClock(func() time.Time { return time.Unix(vs.Vectors[1].Clock, 0) })
	presentation := vs.Vectors[1] // Figure 8, with Key Binding
	issuance := vs.Vectors[0]     // Figure 7

	verify := func(sd string, opts VCVerifyOptions) error {
		var claims map[string]any

		_, err := VerifySDJWTVC(context.Background(), sd, &claims, keys, opts, WithAllowedAlgorithms(ES256), clock)

		return err
	}

	t.Run("type not requested", func(t *testing.T) {
		opts := vs.options(presentation)
		opts.AcceptedTypes = []string{"https://other.example/type"}

		if err := verify(presentation.SDJWT, opts); !errors.Is(err, ErrTypeNotAccepted) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		opts := vs.options(presentation)
		opts.KeyBindingAudience = "https://evil.example"

		if err := verify(presentation.SDJWT, opts); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("key binding required but absent", func(t *testing.T) {
		opts := vs.options(presentation)

		if err := verify(vs.Vectors[2].SDJWT, opts); !errors.Is(err, ErrMissingKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("an SD-JWT that is not an SD-JWT VC", func(t *testing.T) {
		rfc := loadSDJWTVectors(t).Vectors[0] // typ example+sd-jwt

		var claims map[string]any

		_, err := VerifySDJWTVC(context.Background(), rfc.SDJWT, &claims, keys,
			VCVerifyOptions{AcceptAnyType: true}, WithAllowedAlgorithms(ES256), clock)
		if !errors.Is(err, ErrTypeMismatch) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("issuance stripped of its Disclosures", func(t *testing.T) {
		parsed, err := ParseSDJWT(issuance.SDJWT)
		if err != nil {
			t.Fatal(err)
		}

		stripped := SDJWT{IssuerSigned: parsed.IssuerSigned}.String()
		opts := vs.options(issuance)

		if err := verify(stripped, opts); !errors.Is(err, ErrInvalidSDJWTVC) {
			t.Fatalf("a Holder accepted digests without Disclosures: %v", err)
		}

		// A Verifier legitimately sees exactly that in a presentation that
		// reveals nothing.
		opts.AsHolder = false
		if err := verify(stripped, opts); err != nil {
			t.Fatalf("presentation without Disclosures: %v", err)
		}
	})

	t.Run("tampered Disclosure", func(t *testing.T) {
		parsed, _ := ParseSDJWT(issuance.SDJWT)
		parsed.Disclosures[0] = sdDisc("salt", "given_name", "Mallory")

		if err := verify(parsed.String(), vs.options(issuance)); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("err = %v", err)
		}
	})
}

// vcFixture adds SD-JWT VC issuance to sdFixture.
func vcClaims() map[string]any {
	return map[string]any{
		"iss":        "https://issuer.example",
		"iat":        sdNow.Unix() - 60,
		"exp":        sdNow.Unix() + 3600,
		"vct":        vcTestType,
		"given_name": "John",
		"email":      "john@example.com",
		"address":    map[string]any{"locality": "Anytown", "country": "US"},
		"degrees":    []any{"BSc", "MSc", "PhD"},
	}
}

func (f sdFixture) verifyVC(sd string, opts VCVerifyOptions, extra ...ParseOption) (map[string]any, *VCResult, error) {
	var claims map[string]any

	all := append([]ParseOption{WithAllowedAlgorithms(Ed25519), sdClock()}, extra...)
	res, err := VerifySDJWTVC(context.Background(), sd, &claims, f.issuerKeys, opts, all...)

	return claims, res, err
}

// forgeVC signs payload as the Issuer with the SD-JWT VC type.
func (f sdFixture) forgeVC(t testing.TB, payload string, disclosures ...string) string {
	t.Helper()

	token, err := Sign(json.RawMessage(payload), f.issuer, WithType(SDJWTVCType))
	if err != nil {
		t.Fatal(err)
	}

	return SDJWT{IssuerSigned: token, Disclosures: disclosures}.String()
}

func TestSDJWTVCRoundTrip(t *testing.T) {
	fx := newSDFixture(t)

	issued, err := SignSDJWTVC(vcClaims(), fx.issuer, SDOptions{
		Disclosable: []string{"/given_name", "/email", "/address/locality", "/degrees/1"},
		Decoys:      map[string]int{"": 2},
		HolderKey:   &fx.holderKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	header := mustDecodeHeader(t, issued.IssuerSigned)
	if header.Type != SDJWTVCType {
		t.Fatalf("typ = %q, want dc+sd-jwt", header.Type)
	}

	// The Holder checks what it received, then presents the e-mail address.
	claims, held, err := fx.verifyVC(issued.String(), VCVerifyOptions{AcceptedTypes: []string{vcTestType}, SDVerifyOptions: SDVerifyOptions{AsHolder: true}})
	if err != nil {
		t.Fatal(err)
	}

	if claims["given_name"] != "John" || len(claims) != 9 {
		t.Fatalf("holder view = %v", claims)
	}

	pres, err := held.Present("/email")
	if err != nil {
		t.Fatal(err)
	}

	pres, err = pres.WithKeyBinding(fx.holder, SDKeyBindingParams{Audience: "https://rp.example", Nonce: "n-1", IssuedAt: sdNow})
	if err != nil {
		t.Fatal(err)
	}

	vcOpts := VCVerifyOptions{
		AcceptedTypes: []string{vcTestType},
		SDVerifyOptions: SDVerifyOptions{
			RequireKeyBinding: true, KeyBindingAudience: "https://rp.example", KeyBindingNonce: "n-1",
			KeyBindingAlgorithms: []Algorithm{ES256},
		},
	}

	claims, res, err := fx.verifyVC(pres.String(), vcOpts)
	if err != nil {
		t.Fatal(err)
	}

	if claims["email"] != "john@example.com" {
		t.Fatalf("email not disclosed: %v", claims)
	}

	if _, leaked := claims["given_name"]; leaked {
		t.Fatal("given_name was not presented")
	}

	if res.KeyBinding == nil || res.VCT != vcTestType {
		t.Fatalf("result = %+v", res)
	}

	// The same token, presented to a Verifier with another nonce, is refused.
	vcOpts.KeyBindingNonce = "n-2"
	if _, _, err := fx.verifyVC(pres.String(), vcOpts); !errors.Is(err, ErrInvalidKeyBinding) {
		t.Fatalf("replayed nonce: %v", err)
	}
}

func mustDecodeHeader(t testing.TB, compact string) Header {
	t.Helper()

	raw, err := b64.Decode(strings.Split(compact, ".")[0])
	if err != nil {
		t.Fatal(err)
	}

	var h Header
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}

	return h
}

func TestSDJWTVCTypeCannotBeOverridden(t *testing.T) {
	fx := newSDFixture(t)

	issued, err := SignSDJWTVC(vcClaims(), fx.issuer, SDOptions{Disclosable: []string{"/email"}}, WithType("vc+sd-jwt"))
	if err != nil {
		t.Fatal(err)
	}

	if got := mustDecodeHeader(t, issued.IssuerSigned).Type; got != SDJWTVCType {
		t.Fatalf("typ = %q", got)
	}
}

func TestSDJWTVCWithoutDisclosableClaims(t *testing.T) {
	fx := newSDFixture(t)

	issued, err := SignSDJWTVC(vcClaims(), fx.issuer, SDOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if len(issued.Disclosures) != 0 {
		t.Fatal("Disclosures present")
	}

	payload, err := b64.Decode(strings.Split(issued.IssuerSigned, ".")[1])
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"_sd", "_sd_alg"} {
		if strings.Contains(string(payload), `"`+name+`"`) {
			t.Fatalf("payload has %q (§2.2.2.5): %s", name, payload)
		}
	}

	// A Holder accepts it: no digests, so nothing is missing.
	_, _, err = fx.verifyVC(issued.String(), VCVerifyOptions{AcceptedTypes: []string{vcTestType}, SDVerifyOptions: SDVerifyOptions{AsHolder: true}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSignSDJWTVCRejectsBadInput(t *testing.T) {
	fx := newSDFixture(t)

	with := func(edit func(m map[string]any)) map[string]any {
		m := vcClaims()
		edit(m)

		return m
	}

	cases := []struct {
		name   string
		claims map[string]any
		sd     SDOptions
		want   error
	}{
		{"no vct", with(func(m map[string]any) { delete(m, "vct") }), SDOptions{}, ErrInvalidSDJWTVC},
		{"vct is a number", with(func(m map[string]any) { m["vct"] = 7 }), SDOptions{}, ErrInvalidSDJWTVC},
		{"vct is empty", with(func(m map[string]any) { m["vct"] = "" }), SDOptions{}, ErrInvalidSDJWTVC},
		{"vct is not collision resistant", with(func(m map[string]any) { m["vct"] = "identity" }), SDOptions{}, ErrInvalidSDJWTVC},
		{"vct has a space", with(func(m map[string]any) { m["vct"] = "https://a.example/a b" }), SDOptions{}, ErrInvalidSDJWTVC},
		{"vct is a bare scheme", with(func(m map[string]any) { m["vct"] = "https:" }), SDOptions{}, ErrInvalidSDJWTVC},
		{"aka_vcts empty", with(func(m map[string]any) { m["aka_vcts"] = []string{} }), SDOptions{}, ErrInvalidSDJWTVC},
		{"aka_vcts holds vct", with(func(m map[string]any) { m["aka_vcts"] = []string{vcTestType} }), SDOptions{}, ErrInvalidSDJWTVC},
		{"aka_vcts duplicate", with(func(m map[string]any) { m["aka_vcts"] = []string{"urn:a:b", "urn:a:b"} }), SDOptions{}, ErrInvalidSDJWTVC},
		{"aka_vcts not a name", with(func(m map[string]any) { m["aka_vcts"] = []string{"nope"} }), SDOptions{}, ErrInvalidSDJWTVC},
		{"aka_vcts not strings", with(func(m map[string]any) { m["aka_vcts"] = []int{1} }), SDOptions{}, ErrInvalidSDJWTVC},
		{"aka_vcts a string", with(func(m map[string]any) { m["aka_vcts"] = "urn:a:b" }), SDOptions{}, ErrInvalidSDJWTVC},
		{"integrity malformed", with(func(m map[string]any) { m["vct#integrity"] = "nonsense" }), SDOptions{}, ErrInvalidSDJWTVC},
		{"integrity not a string", with(func(m map[string]any) { m["vct#integrity"] = 1 }), SDOptions{}, ErrInvalidSDJWTVC},
		{"disclosable iss", vcClaims(), SDOptions{Disclosable: []string{"/iss"}}, ErrInvalidSDJWTVC},
		{"disclosable exp", vcClaims(), SDOptions{Disclosable: []string{"/exp"}}, ErrInvalidSDJWTVC},
		{"disclosable vct", vcClaims(), SDOptions{Disclosable: []string{"/vct"}}, ErrInvalidSDJWTVC},
		{"disclosable status", with(func(m map[string]any) { m["status"] = map[string]any{"a": 1} }), SDOptions{Disclosable: []string{"/status"}}, ErrInvalidSDJWTVC},
		{"disclosable subclaim of status", with(func(m map[string]any) { m["status"] = map[string]any{"a": 1} }), SDOptions{Disclosable: []string{"/status/a"}}, ErrInvalidSDJWTVC},
		{"disclosable aka_vcts element", with(func(m map[string]any) { m["aka_vcts"] = []string{"urn:a:b"} }), SDOptions{Disclosable: []string{"/aka_vcts/0"}}, ErrInvalidSDJWTVC},
		{"decoys without disclosable claims", vcClaims(), SDOptions{Decoys: map[string]int{"": 1}}, ErrInvalidSDOptions},
		{"bad pointer", vcClaims(), SDOptions{Disclosable: []string{"email"}}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := SignSDJWTVC(tc.claims, fx.issuer, tc.sd)
			if err == nil {
				t.Fatal("signed")
			}

			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSignSDJWTVCAcceptsNameForms(t *testing.T) {
	fx := newSDFixture(t)

	for _, name := range []string{
		"https://credentials.example.com/identity_credential",
		"urn:example:eudi:pid:aendgard:1",
		"credentials.example.com",
		"credentials.example.com/identity/v2",
		"1.3.6.1.4.1.311",
		"2b2a3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
	} {
		claims := vcClaims()
		claims["vct"] = name

		if _, err := SignSDJWTVC(claims, fx.issuer, SDOptions{}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestSignSDJWTVCUsesVCClaims(t *testing.T) {
	fx := newSDFixture(t)

	type credential struct {
		VCClaims
		GivenName string `json:"given_name"`
	}

	c := credential{
		VCClaims: VCClaims{
			RegisteredClaims: RegisteredClaims{Issuer: "https://issuer.example", ExpiresAt: NewNumericDate(sdNow.Add(time.Hour))},
			VCT:              vcTestType,
			AKAVCTs:          []string{"urn:example:eudi:pid"},
			Status:           json.RawMessage(`{"status_list":{"idx":1,"uri":"https://issuer.example/sl"}}`),
		},
		GivenName: "Ada",
	}

	issued, err := SignSDJWTVC(c, fx.issuer, SDOptions{Disclosable: []string{"/given_name"}})
	if err != nil {
		t.Fatal(err)
	}

	var got credential

	res, err := VerifySDJWTVC(context.Background(), issued.String(), &got, fx.issuerKeys,
		VCVerifyOptions{AcceptedTypes: []string{"urn:example:eudi:pid"}, SDVerifyOptions: SDVerifyOptions{AsHolder: true}},
		WithAllowedAlgorithms(Ed25519), sdClock())
	if err != nil {
		t.Fatal(err)
	}

	if got.VCT != vcTestType || got.GivenName != "Ada" || len(got.AKAVCTs) != 1 || len(got.Status) == 0 {
		t.Fatalf("decoded = %+v", got)
	}

	if !res.IsType("urn:example:eudi:pid") || !res.IsType(vcTestType) || res.IsType("urn:other:type") {
		t.Fatal("IsType")
	}
}

func TestVerifySDJWTVCRejectsProfileViolations(t *testing.T) {
	fx := newSDFixture(t)

	base := func(extra string) string {
		return `{"iss":"https://issuer.example","vct":"` + vcTestType + `"` + extra + `}`
	}

	// A Disclosure that reveals a claim the profile keeps out of Disclosures.
	expDisc := sdDisc("s1", "exp", sdNow.Unix()+60)
	statusDisc := sdDisc("s2", "status", map[string]any{"a": 1})
	subDisc := sdDisc("s3", "jwk", map[string]any{"kty": "oct"})
	vctDisc := sdDisc("s4", "vct", vcTestType)
	arrDisc := sdDisc("s5", "urn:a:b")

	opts := VCVerifyOptions{AcceptedTypes: []string{vcTestType}}

	cases := []struct {
		name string
		sd   string
		want error
	}{
		{"no vct", fx.forgeVC(t, `{"iss":"https://issuer.example"}`), ErrInvalidSDJWTVC},
		{"vct not a string", fx.forgeVC(t, `{"vct":["a"]}`), ErrInvalidSDJWTVC},
		{"vct null", fx.forgeVC(t, `{"vct":null}`), ErrInvalidSDJWTVC},
		{"vct not collision resistant", fx.forgeVC(t, `{"vct":"x"}`), ErrInvalidSDJWTVC},
		{"vct disclosed", fx.forgeVC(t, `{"_sd":["`+sdDigest(vctDisc)+`"],"_sd_alg":"sha-256"}`, vctDisc), ErrInvalidSDJWTVC},
		{"aka_vcts empty", fx.forgeVC(t, base(`,"aka_vcts":[]`)), ErrInvalidSDJWTVC},
		{"aka_vcts with vct", fx.forgeVC(t, base(`,"aka_vcts":["`+vcTestType+`"]`)), ErrInvalidSDJWTVC},
		{"aka_vcts not strings", fx.forgeVC(t, base(`,"aka_vcts":[1]`)), ErrInvalidSDJWTVC},
		{"aka_vcts null", fx.forgeVC(t, base(`,"aka_vcts":null`)), ErrInvalidSDJWTVC},
		{"aka_vcts duplicate", fx.forgeVC(t, base(`,"aka_vcts":["urn:a:b","urn:a:b"]`)), ErrInvalidSDJWTVC},
		{"integrity unusable", fx.forgeVC(t, base(`,"vct#integrity":"nonsense"`)), ErrInvalidSDJWTVC},
		{"integrity empty", fx.forgeVC(t, base(`,"vct#integrity":""`)), ErrInvalidSDJWTVC},
		{"exp disclosed", fx.forgeVC(t, `{"vct":"`+vcTestType+`","_sd":["`+sdDigest(expDisc)+`"],"_sd_alg":"sha-256"}`, expDisc), ErrInvalidSDJWTVC},
		{"status disclosed", fx.forgeVC(t, `{"vct":"`+vcTestType+`","_sd":["`+sdDigest(statusDisc)+`"],"_sd_alg":"sha-256"}`, statusDisc), ErrInvalidSDJWTVC},
		{"subclaim of cnf disclosed", fx.forgeVC(t, `{"vct":"`+vcTestType+`","cnf":{"_sd":["`+sdDigest(subDisc)+`"]},"_sd_alg":"sha-256"}`, subDisc), ErrInvalidSDJWTVC},
		{"element of aka_vcts disclosed", fx.forgeVC(t, `{"vct":"`+vcTestType+`","aka_vcts":[{"...":"`+sdDigest(arrDisc)+`"}],"_sd_alg":"sha-256"}`, arrDisc), ErrInvalidSDJWTVC},
		{"wrong typ", func() string {
			token, err := Sign(json.RawMessage(base("")), fx.issuer, WithType("vc+sd-jwt"))
			if err != nil {
				t.Fatal(err)
			}

			return SDJWT{IssuerSigned: token}.String()
		}(), ErrTypeMismatch},
		{"no typ", func() string {
			token, err := Sign(json.RawMessage(base("")), fx.issuer)
			if err != nil {
				t.Fatal(err)
			}

			return SDJWT{IssuerSigned: token}.String()
		}(), ErrTypeMismatch},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := fx.verifyVC(tc.sd, opts)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("a later WithRequiredType cannot weaken the type", func(t *testing.T) {
		token, err := Sign(json.RawMessage(base("")), fx.issuer, WithType("example+sd-jwt"))
		if err != nil {
			t.Fatal(err)
		}

		_, _, err = fx.verifyVC(SDJWT{IssuerSigned: token}.String(), opts, WithRequiredType("example+sd-jwt"))
		if !errors.Is(err, ErrTypeMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestVerifySDJWTVCAcceptsAKAVCTs(t *testing.T) {
	fx := newSDFixture(t)
	sd := fx.forgeVC(t, `{"vct":"urn:example:eudi:pid:aendgard:1","aka_vcts":["urn:example:eudi:pid"]}`)

	// Type matching uses vct and aka_vcts, nothing else (§2.2.2.2).
	for want, ok := range map[string]bool{
		"urn:example:eudi:pid:aendgard:1": true, "urn:example:eudi:pid": true, "urn:example:eudi": false,
	} {
		_, _, err := fx.verifyVC(sd, VCVerifyOptions{AcceptedTypes: []string{want}})
		if (err == nil) != ok {
			t.Errorf("accepted type %q: err = %v", want, err)
		}
	}
}

func TestVerifySDJWTVCOptionsValidation(t *testing.T) {
	fx := newSDFixture(t)
	sd := fx.forgeVC(t, `{"vct":"`+vcTestType+`"}`)

	cases := map[string]VCVerifyOptions{
		"no accepted type":     {},
		"both":                 {AcceptAnyType: true, AcceptedTypes: []string{vcTestType}},
		"integrity w/o source": {AcceptAnyType: true, RequireTypeIntegrity: true},
		"negative depth":       {AcceptAnyType: true, MaxTypeMetadataDepth: -1},
		"key binding w/o aud":  {AcceptAnyType: true, SDVerifyOptions: SDVerifyOptions{RequireKeyBinding: true}},
	}

	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := fx.verifyVC(sd, opts); !errors.Is(err, ErrInvalidSDOptions) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	if _, err := VerifySDJWTVC[map[string]any](context.Background(), sd, nil, fx.issuerKeys, VCVerifyOptions{AcceptAnyType: true}, WithAllowedAlgorithms(Ed25519)); !errors.Is(err, ErrInvalidDestination) {
		t.Fatalf("nil destination: %v", err)
	}
}

func TestVerifySDJWTVCStillChecksTheSDJWT(t *testing.T) {
	fx := newSDFixture(t)
	opts := VCVerifyOptions{AcceptedTypes: []string{vcTestType}}

	expired := fx.forgeVC(t, `{"vct":"`+vcTestType+`","exp":1}`)
	if _, _, err := fx.verifyVC(expired, opts); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}

	// An unmatched Disclosure is rejected like any SD-JWT's.
	stray := fx.forgeVC(t, `{"vct":"`+vcTestType+`"}`, sdDisc("s", "x", 1))
	if _, _, err := fx.verifyVC(stray, opts); !errors.Is(err, ErrInvalidSDJWT) {
		t.Fatalf("stray Disclosure: %v", err)
	}

	// The algorithm allowlist is the caller's.
	var claims map[string]any

	_, err := VerifySDJWTVC(context.Background(), fx.forgeVC(t, `{"vct":"`+vcTestType+`"}`), &claims, fx.issuerKeys, opts, WithAllowedAlgorithms(ES256))
	if !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("allowlist: %v", err)
	}
}

func TestIntegrityKnownAnswers(t *testing.T) {
	doc := []byte("alert('Hello, world.');\n")

	known := map[string]string{
		"sha256": "sha256-2bFiUYFsEtYN75RIC+mtHU+3nmgdm+dbAlyyOuDzC5E=",
		"sha384": "sha384-qu8P7hCLFcBpas8BOnGmaANCkfXJIpFttDEaxOj0Pq9H6Q8NYjsMb+PVqwuJygVe",
		"sha512": "sha512-djMdtjKnqK07QjqbjTql6XrUJbDbMvxugNStVRmQj3aLSbVarUoHYwo4yA9ZGpABkDociUs0GwWXMGG7QPsFew==",
	}

	for alg, want := range known {
		got, err := ComputeIntegrity(doc, alg)
		if err != nil || got != want {
			t.Fatalf("ComputeIntegrity(%s) = %q, %v; want %q", alg, got, err, want)
		}

		if err := VerifyIntegrity(doc, want); err != nil {
			t.Fatalf("VerifyIntegrity(%s): %v", alg, err)
		}

		if err := VerifyIntegrity(append(doc, ' '), want); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("a changed document passed %s: %v", alg, err)
		}
	}

	if _, err := ComputeIntegrity(doc, "md5"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("md5: %v", err)
	}
}

func TestVerifyIntegrityRules(t *testing.T) {
	doc := []byte("doc")
	good256, _ := ComputeIntegrity(doc, "sha256")
	good512, _ := ComputeIntegrity(doc, "sha512")
	bad512, _ := ComputeIntegrity([]byte("other"), "sha512")
	bad256, _ := ComputeIntegrity([]byte("other"), "sha256")

	cases := []struct {
		name      string
		integrity string
		ok        bool
	}{
		{"single", good256, true},
		{"several, strongest matches", good256 + " " + good512, true},
		{"several, any of the strongest matches", bad512 + " " + good512, true},
		{"strongest wins over a matching weaker one", good256 + " " + bad512, false},
		{"weaker mismatch with strongest match", bad256 + " " + good512, true},
		{"options are ignored", good256 + "?ct=text/plain", true},
		{"unknown algorithms are ignored", "sha999-AAAA " + good256, true},
		{"only unknown algorithms", "sha999-AAAA", false},
		{"md5 is not supported", "md5-1B2M2Y8AsgTpgAmY7PhCfg==", false},
		{"empty", "", false},
		{"blank", "   ", false},
		{"no digest", "sha256-", false},
		{"no dash", "sha256", false},
		{"not base64", "sha256-!!!", false},
		{"too long", "sha256-" + strings.Repeat("A", maxIntegrityLength), false},
		{"url alphabet accepted", strings.NewReplacer("+", "-", "/", "_").Replace(good256), true},
		{"unpadded accepted", strings.TrimRight(good256, "="), true},
		{"truncated digest", good256[:len(good256)-6], false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyIntegrity(doc, tc.integrity)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}

			if err != nil && !errors.Is(err, ErrIntegrity) {
				t.Fatalf("error does not wrap ErrIntegrity: %v", err)
			}
		})
	}
}
