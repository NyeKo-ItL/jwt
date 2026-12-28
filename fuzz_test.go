package jwt

import (
	"context"
	"errors"
	"testing"
)

// The fuzz targets assert the spec §4.11 guarantee: no public parsing or
// decryption entry point may panic on malformed, truncated or oversized
// input — it must always return an error instead.

func FuzzParse(f *testing.F) {
	tk := newTestKeys(f)
	signer, _ := NewHMACSigner(HS256, tk.hmac, "h1")
	seed, _ := Sign(appClaims{RegisteredClaims: RegisteredClaims{Subject: "seed"}}, signer)
	f.Add(seed)
	f.Add("")
	f.Add("a.b.c")
	f.Add("....")

	keys := StaticKeyProvider(FromHMACSecret(tk.hmac, "h1"))

	f.Fuzz(func(t *testing.T, token string) {
		_, _ = parse[appClaims](context.Background(), token, keys, WithAllowedAlgorithms(HS256))
		_, _ = parseInsecure[appClaims](token)
	})
}

func FuzzDecryptClaims(f *testing.F) {
	tk := newTestKeys(f)
	enc, _ := NewA256KWEncrypter(tk.hmac[:32], A256GCM, "k1")
	seed, _ := EncryptClaims(appClaims{RegisteredClaims: RegisteredClaims{Subject: "seed"}}, enc)
	f.Add(seed)
	f.Add("")
	f.Add("a.b.c.d.e")

	dec, _ := NewA256KWDecrypter(tk.hmac[:32], "k1")

	f.Fuzz(func(t *testing.T, compact string) {
		_, _ = decryptClaims[appClaims](context.Background(), compact, dec, jweAllow)
	})
}

func FuzzParseKeySet(f *testing.F) {
	f.Add(`{"keys":[]}`)
	f.Add(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`)
	f.Add(`{`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, doc string) {
		_, _ = ParseKeySet([]byte(doc))
		_, _ = ParseKey([]byte(doc))
	})
}

func FuzzVerifySDJWT(f *testing.F) {
	fx := newSDFixture(f)

	issued, err := SignSDJWT(fx.claims(), fx.issuer, SDOptions{
		Disclosable: []string{"/email", "/address", "/address/locality", "/nationalities/1"},
		Decoys:      map[string]int{"": 2},
		HolderKey:   &fx.holderKey,
	})
	if err != nil {
		f.Fatal(err)
	}

	bound, err := issued.WithKeyBinding(fx.holder, SDKeyBindingParams{Audience: "a", Nonce: "n", IssuedAt: sdNow})
	if err != nil {
		f.Fatal(err)
	}

	f.Add(issued.String())
	f.Add(bound.String())
	f.Add("")
	f.Add("a.b.c~")
	f.Add("a.b.c~~")
	f.Add("a.b.c~WyJhIiwiYiIsImMiXQ~")

	// Unsigned payloads that exercise the processing of digests and
	// Disclosures, signed so that the fuzzer reaches them.
	for _, payload := range []string{
		`{"_sd":["x"],"a":[{"...":"y"}]}`,
		`{"_sd_alg":"sha-512","_sd":[]}`,
		`{"a":{"_sd":["` + sdDigest(sdDisc("s", "k", "v")) + `"]}}`,
	} {
		f.Add(fx.forge(f, payload, sdDisc("s", "k", "v")))
	}

	opts := SDVerifyOptions{RequireKeyBinding: true, KeyBindingAudience: "a", KeyBindingNonce: "n", KeyBindingAlgorithms: []Algorithm{ES256}}

	f.Fuzz(func(t *testing.T, sd string) {
		var claims map[string]any

		_, _ = VerifySDJWT(context.Background(), sd, &claims, fx.issuerKeys, opts, WithAllowedAlgorithms(Ed25519), sdClock())
		_, _ = VerifySDJWT(context.Background(), sd, &claims, fx.issuerKeys, SDVerifyOptions{AsHolder: true}, WithAllowedAlgorithms(Ed25519), sdClock())
		_, _ = ParseSDJWT(sd)
	})
}

// processSDPayload fuzzes the Disclosure processing without a signature, the
// code that handles the most attacker-controlled structure.
func FuzzProcessSDPayload(f *testing.F) {
	f.Add(`{"_sd":["x"],"a":[{"...":"y"}]}`, sdDisc("s", "k", "v"), sdDisc("s2", "w"))
	f.Add(`{"_sd":["`+sdDigest(sdDisc("s", "k", "v"))+`"]}`, sdDisc("s", "k", "v"), "")
	f.Add(`[1]`, "", "")

	f.Fuzz(func(t *testing.T, payload, d1, d2 string) {
		discl := make([]string, 0, 2)

		for _, d := range []string{d1, d2} {
			if d != "" {
				discl = append(discl, d)
			}
		}

		p, err := newSDProcessor(SDSHA256, discl)
		if err != nil {
			return
		}

		_, _ = p.process([]byte(payload))
	})
}

func FuzzVerifySDJWTVC(f *testing.F) {
	fx := newSDFixture(f)

	issued, err := SignSDJWTVC(vcClaims(), fx.issuer, SDOptions{
		Disclosable: []string{"/email", "/address/locality", "/degrees/1"},
		Decoys:      map[string]int{"": 1},
	})
	if err != nil {
		f.Fatal(err)
	}

	set := TypeMetadataSet{vcTestType: []byte(`{"vct":"` + vcTestType + `","claims":[{"path":["email"],"sd":"always"},{"path":["degrees",null],"mandatory":true}]}`)}

	f.Add(issued.String())
	f.Add(fx.forgeVC(f, `{"vct":"`+vcTestType+`","aka_vcts":["urn:a:b"],"vct#integrity":"sha256-AAAA"}`))
	f.Add(fx.forgeVC(f, `{"vct":"x"}`))
	f.Add(fx.forgeVC(f, `{"vct":"`+vcTestType+`","cnf":{"_sd":["x"]}}`, sdDisc("s", "k", "v")))
	f.Add("")

	f.Fuzz(func(t *testing.T, sd string) {
		var claims map[string]any

		_, _ = VerifySDJWTVC(context.Background(), sd, &claims, fx.issuerKeys,
			VCVerifyOptions{AcceptAnyType: true, TypeMetadata: set}, WithAllowedAlgorithms(Ed25519), sdClock())
	})
}

func FuzzVerifyIntegrity(f *testing.F) {
	sum, _ := ComputeIntegrity([]byte("doc"), "sha256")

	f.Add([]byte("doc"), sum)
	f.Add([]byte("doc"), sum+" sha512-AAAA?opt")
	f.Add([]byte(""), "")
	f.Add([]byte("doc"), "sha256-")

	f.Fuzz(func(t *testing.T, doc []byte, integrity string) {
		err := VerifyIntegrity(doc, integrity)
		if err != nil && !errors.Is(err, ErrIntegrity) {
			t.Fatalf("error does not wrap ErrIntegrity: %v", err)
		}
	})
}
