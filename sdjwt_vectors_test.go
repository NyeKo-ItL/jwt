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
)

// Known-answer tests against the examples of RFC 9901 (spec §7.2.1). The
// SD-JWTs below were produced by the RFC's authors with their own
// implementation, so a mistake shared by this package's issuer and verifier
// cannot hide here.

type sdjwtVector struct {
	Source     string          `json:"source"`
	SDJWT      string          `json:"sd_jwt"`
	KeyBinding bool            `json:"key_binding"`
	Clock      int64           `json:"clock"`
	Payload    json.RawMessage `json:"payload"`
}

type sdjwtVectors struct {
	IssuerKey  json.RawMessage `json:"issuer_key"`
	KeyBinding struct {
		Audience string `json:"audience"`
		Nonce    string `json:"nonce"`
		IssuedAt int64  `json:"iat"`
	} `json:"key_binding"`
	Vectors []sdjwtVector `json:"vectors"`
}

func loadSDJWTVectors(t testing.TB) sdjwtVectors {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "sdjwt.json"))
	if err != nil {
		t.Fatal(err)
	}

	var v sdjwtVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	if len(v.Vectors) < 8 {
		t.Fatal("vector file is incomplete")
	}

	return v
}

func (v sdjwtVectors) issuerKeys(t testing.TB) KeyProvider {
	t.Helper()

	var k Key
	if err := json.Unmarshal(v.IssuerKey, &k); err != nil {
		t.Fatal(err)
	}

	return StaticKeyProvider(k)
}

func jsonEqual(t testing.TB, got, want []byte) {
	t.Helper()

	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("got is not JSON: %v", err)
	}

	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("want is not JSON: %v", err)
	}

	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)

	if string(gb) != string(wb) {
		t.Fatalf("payload mismatch\n got: %s\nwant: %s", gb, wb)
	}
}

func TestKnownAnswerSDJWT(t *testing.T) {
	vs := loadSDJWTVectors(t)
	keys := vs.issuerKeys(t)

	for _, v := range vs.Vectors {
		t.Run(v.Source, func(t *testing.T) {
			clock := WithClock(func() time.Time { return time.Unix(v.Clock, 0) })

			// The RFC's examples carry "example+sd-jwt", the SD-JWT VC ones
			// "dc+sd-jwt"; a Verifier pins the one it expects.
			typ := "example+sd-jwt"
			if strings.Contains(v.Source, "A.3") {
				typ = "dc+sd-jwt"
			}

			var claims map[string]any

			res, err := VerifySDJWT(context.Background(), v.SDJWT, &claims, keys,
				SDVerifyOptions{
					RequireKeyBinding:    v.KeyBinding,
					KeyBindingAudience:   vs.KeyBinding.Audience,
					KeyBindingNonce:      vs.KeyBinding.Nonce,
					KeyBindingAlgorithms: []Algorithm{ES256},
				},
				WithAllowedAlgorithms(ES256), WithRequiredType(typ), clock)
			if err != nil {
				t.Fatalf("VerifySDJWT: %v", err)
			}

			if res.HashAlgorithm != SDSHA256 {
				t.Fatalf("hash algorithm = %q", res.HashAlgorithm)
			}

			if len(res.Disclosures) != len(res.SDJWT.Disclosures) {
				t.Fatalf("matched %d of %d Disclosures", len(res.Disclosures), len(res.SDJWT.Disclosures))
			}

			if (res.KeyBinding != nil) != v.KeyBinding {
				t.Fatalf("key binding verified = %v, want %v", res.KeyBinding != nil, v.KeyBinding)
			}

			if len(v.Payload) > 0 {
				jsonEqual(t, res.Payload, v.Payload)
			}

			for _, k := range []string{"_sd", "_sd_alg"} {
				if _, ok := claims[k]; ok {
					t.Fatalf("processed payload still has %q", k)
				}
			}
		})
	}
}

// The digests of RFC 9901 §4.2.3 and §5.1 are fixed by the Disclosure bytes.
func TestSDDigestKnownAnswers(t *testing.T) {
	tests := []struct{ disclosure, digest string }{
		{"WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0", "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"},
		{"WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0", "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs"},
		{"WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd", "jsu9yVulwQQlhFlM_3JlzMaSFzglhQG0DpfayQwLUK4"},
	}

	for _, tt := range tests {
		got, err := SDSHA256.digest(tt.disclosure)
		if err != nil || got != tt.digest {
			t.Fatalf("digest(%s) = %q, %v; want %q", tt.disclosure, got, err, tt.digest)
		}
	}
}

// RFC 9901 §4.2.1 lists three encodings of the same Disclosure; each has its
// own digest and each is a valid Disclosure.
func TestSDDisclosureEncodingVariantsAreAccepted(t *testing.T) {
	variants := []string{
		"WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0",
		"WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNXHUwMGY2Yml1cyJd",
		"WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd",
		"WwoiXzI2YmM0TFQtYWM2cTJLSTZjQlc1ZXMiLAoiZmFtaWx5X25hbWUiLAoiTcO2Yml1cyIKXQ",
	}

	for _, enc := range variants {
		p, err := newSDProcessor(SDSHA256, []string{enc})
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}

		digest, _ := SDSHA256.digest(enc)
		payload := `{"_sd":["` + digest + `"]}`

		out, err := p.process([]byte(payload))
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}

		jsonEqual(t, out, []byte(`{"family_name":"Möbius"}`))
	}
}

func TestSDKnownAnswerKeyBindingFailures(t *testing.T) {
	vs := loadSDJWTVectors(t)
	keys := vs.issuerKeys(t)
	pres := vs.Vectors[1] // RFC 9901 §5.2: SD-JWT+KB

	if !pres.KeyBinding {
		t.Fatal("vector 1 must be the SD-JWT+KB of §5.2")
	}

	base := SDVerifyOptions{
		RequireKeyBinding:    true,
		KeyBindingAudience:   vs.KeyBinding.Audience,
		KeyBindingNonce:      vs.KeyBinding.Nonce,
		KeyBindingAlgorithms: []Algorithm{ES256},
	}
	clock := WithClock(func() time.Time { return time.Unix(pres.Clock, 0) })

	verify := func(sd string, o SDVerifyOptions, c ParseOption) error {
		var claims map[string]any

		_, err := VerifySDJWT(context.Background(), sd, &claims, keys, o, WithAllowedAlgorithms(ES256), c)

		return err
	}

	if err := verify(pres.SDJWT, base, clock); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	t.Run("wrong audience", func(t *testing.T) {
		o := base
		o.KeyBindingAudience = "https://other.example.org"

		if err := verify(pres.SDJWT, o, clock); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("wrong nonce", func(t *testing.T) {
		o := base
		o.KeyBindingNonce = "0987654321"

		if err := verify(pres.SDJWT, o, clock); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("stale iat", func(t *testing.T) {
		late := WithClock(func() time.Time { return time.Unix(pres.Clock+3600, 0) })
		if err := verify(pres.SDJWT, base, late); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("iat in the future", func(t *testing.T) {
		early := WithClock(func() time.Time { return time.Unix(pres.Clock-3600, 0) })
		if err := verify(pres.SDJWT, base, early); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a Disclosure added after the Key Binding JWT was signed", func(t *testing.T) {
		parts := strings.Split(pres.SDJWT, "~")
		// The "email" Disclosure of §5.1 is genuine (its digest is signed) but
		// the Holder never covered it with the Key Binding JWT.
		disc := strings.Split(vs.Vectors[0].SDJWT, "~")[3]
		tampered := strings.Join(append([]string{parts[0], disc}, parts[1:]...), "~")

		if err := verify(tampered, base, clock); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a Disclosure removed after the Key Binding JWT was signed", func(t *testing.T) {
		parts := strings.Split(pres.SDJWT, "~")
		tampered := strings.Join(append([]string{parts[0]}, parts[2:]...), "~")

		if err := verify(tampered, base, clock); !errors.Is(err, ErrInvalidKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("stripped Key Binding JWT", func(t *testing.T) {
		stripped := pres.SDJWT[:strings.LastIndex(pres.SDJWT, "~")+1]
		if err := verify(stripped, base, clock); !errors.Is(err, ErrMissingKeyBinding) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("not required, Key Binding JWT ignored", func(t *testing.T) {
		if err := verify(pres.SDJWT, SDVerifyOptions{}, clock); err != nil {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a Holder rejects an SD-JWT+KB", func(t *testing.T) {
		if err := verify(pres.SDJWT, SDVerifyOptions{AsHolder: true}, clock); !errors.Is(err, ErrInvalidSDJWT) {
			t.Fatalf("err = %v", err)
		}
	})
}
