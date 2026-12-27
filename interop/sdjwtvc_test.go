package interop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gosdjwt "github.com/MichaelFraser99/go-sd-jwt"
	jwt "github.com/NyeKo-ItL/jwt"
)

// SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28) interoperability. The profile is
// SD-JWT with a "dc+sd-jwt" type and the "vct" claims, so the SD-JWT
// implementations of sdjwt_test.go carry the credentials; what they cannot
// judge (the profile rules) is checked by this package against the draft's own
// examples (testdata/vectors/sdjwtvc.json), and the integrity metadata of
// section 6 is compared with an independent computation in Python.

const (
	vcType = "https://credentials.example.com/identity_credential"
	vcAKA  = "urn:example:eudi:pid"
)

// vcCases are the SD-JWT cases of sdjwt_test.go made into credentials.
func vcCases() []sdCase {
	cases := sdCases()
	for i := range cases {
		for _, m := range []map[string]any{cases[i].claims, cases[i].refClaims} {
			m["vct"] = vcType
			m["aka_vcts"] = []any{vcAKA}
		}
	}

	return cases
}

func verifyVCOurs(t *testing.T, sd string, issuer sdParty, opts jwt.VCVerifyOptions) (*jwt.VCResult, error) {
	t.Helper()

	var claims map[string]any

	return jwt.VerifySDJWTVC(context.Background(), sd, &claims, jwt.StaticKeyProvider(issuer.publicJWK), opts,
		jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithRequiredClaims("exp"))
}

func vcWithKeyBinding(types ...string) jwt.VCVerifyOptions {
	return jwt.VCVerifyOptions{AcceptedTypes: types, SDVerifyOptions: withKeyBinding()}
}

func TestSDJWTVC_OursIssuedThenReferenceHoldsAndVerifies(t *testing.T) {
	ref := newReferenceImpl(t)

	for _, c := range vcCases() {
		t.Run(c.name, func(t *testing.T) {
			issuer, holder := newSDParty(t), newSDParty(t)

			issued, err := jwt.SignSDJWTVC(c.claims, issuer.signer,
				jwt.SDOptions{Disclosable: c.disclosable, Decoys: c.decoys, HolderKey: &holder.publicJWK})
			if err != nil {
				t.Fatal(err)
			}

			head, err := base64.RawURLEncoding.DecodeString(strings.Split(issued.IssuerSigned, ".")[0])
			if err != nil || !strings.Contains(string(head), `"typ":"dc+sd-jwt"`) {
				t.Fatalf("header = %s (%v)", head, err)
			}

			full := ref.mustRun("verify", map[string]any{"sd_jwt": issued.String(), "issuer_key": issuer.publicMap})

			res, err := verifyVCOurs(t, issued.String(), issuer, jwt.VCVerifyOptions{
				AcceptedTypes: []string{vcAKA}, SDVerifyOptions: jwt.SDVerifyOptions{AsHolder: true},
			})
			if err != nil {
				t.Fatalf("our Holder processing: %v", err)
			}

			sameClaims(t, "claims of the full SD-JWT VC", res.Payload, full["claims"])

			pres := ref.mustRun("present", map[string]any{
				"sd_jwt": issued.String(), "disclose": c.refPresent,
				"nonce": sdNonce, "aud": sdAudience, "holder_key": holder.privateJWK,
			})

			ours, err := verifyVCOurs(t, pres["sd_jwt"].(string), issuer, vcWithKeyBinding(vcType))
			if err != nil {
				t.Fatalf("our Verifier on the reference presentation: %v", err)
			}

			theirs := ref.mustRun("verify", map[string]any{
				"sd_jwt": pres["sd_jwt"], "issuer_key": issuer.publicMap, "nonce": sdNonce, "aud": sdAudience,
			})

			sameClaims(t, "claims of the presentation", ours.Payload, theirs["claims"])

			if ours.VCT != vcType || !ours.IsType(vcAKA) || ours.KeyBinding == nil {
				t.Fatalf("result = %+v", ours)
			}
		})
	}
}

func TestSDJWTVC_ReferenceIssuedThenOursHoldsAndVerifies(t *testing.T) {
	ref := newReferenceImpl(t)

	for _, c := range vcCases() {
		t.Run(c.name, func(t *testing.T) {
			issuer, holder := newSDParty(t), newSDParty(t)

			issued := ref.mustRun("issue", map[string]any{
				"claims": c.refClaims, "issuer_key": issuer.privateJWK, "holder_key": holder.privateJWK,
				"decoys": len(c.decoys) > 0, "typ": "dc+sd-jwt",
			})["sd_jwt"].(string)

			res, err := verifyVCOurs(t, issued, issuer, jwt.VCVerifyOptions{
				AcceptedTypes: []string{vcType}, SDVerifyOptions: jwt.SDVerifyOptions{AsHolder: true},
			})
			if err != nil {
				t.Fatalf("our Holder processing: %v", err)
			}

			pres, err := res.Present(c.present...)
			if err != nil {
				t.Fatal(err)
			}

			bound, err := pres.WithKeyBinding(holder.signer, jwt.SDKeyBindingParams{Audience: sdAudience, Nonce: sdNonce})
			if err != nil {
				t.Fatal(err)
			}

			theirs, err := ref.run("verify", map[string]any{
				"sd_jwt": bound.String(), "issuer_key": issuer.publicMap, "nonce": sdNonce, "aud": sdAudience,
			})
			if err != nil {
				t.Fatalf("reference implementation rejected our presentation: %v", err)
			}

			ours, err := verifyVCOurs(t, bound.String(), issuer, vcWithKeyBinding(vcAKA))
			if err != nil {
				t.Fatal(err)
			}

			sameClaims(t, "claims of the presentation", ours.Payload, theirs["claims"])
		})
	}

	t.Run("a credential the reference issued with another type is not an SD-JWT VC", func(t *testing.T) {
		issuer := newSDParty(t)

		issued := ref.mustRun("issue", map[string]any{
			"claims": vcCases()[0].refClaims, "issuer_key": issuer.privateJWK, "typ": "example+sd-jwt",
		})["sd_jwt"].(string)

		if _, err := verifyVCOurs(t, issued, issuer, jwt.VCVerifyOptions{AcceptAnyType: true}); err == nil {
			t.Fatal("accepted a credential without the dc+sd-jwt type")
		}
	})
}

// The draft's examples are accepted by this package and by the reference
// implementation, and mean the same thing to both.
func TestSDJWTVC_DraftVectorsAgreeWithReference(t *testing.T) {
	ref := newReferenceImpl(t)

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "sdjwtvc.json"))
	if err != nil {
		t.Fatal(err)
	}

	var vs struct {
		IssuerKey  map[string]any `json:"issuer_key"`
		KeyBinding struct {
			Audience string `json:"audience"`
			Nonce    string `json:"nonce"`
		} `json:"key_binding"`
		Vectors []struct {
			Source     string `json:"source"`
			SDJWT      string `json:"sd_jwt"`
			KeyBinding bool   `json:"key_binding"`
			Clock      int64  `json:"clock"`
			VCT        string `json:"vct"`
		} `json:"vectors"`
	}

	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}

	keyJSON, _ := json.Marshal(vs.IssuerKey)

	var key jwt.Key
	if err := json.Unmarshal(keyJSON, &key); err != nil {
		t.Fatal(err)
	}

	for _, v := range vs.Vectors {
		t.Run(v.Source, func(t *testing.T) {
			req := map[string]any{"sd_jwt": v.SDJWT, "issuer_key": vs.IssuerKey}
			opts := jwt.VCVerifyOptions{AcceptedTypes: []string{v.VCT}}

			if v.KeyBinding {
				req["nonce"], req["aud"] = vs.KeyBinding.Nonce, vs.KeyBinding.Audience
				opts.SDVerifyOptions = jwt.SDVerifyOptions{
					RequireKeyBinding: true, KeyBindingAudience: vs.KeyBinding.Audience,
					KeyBindingNonce: vs.KeyBinding.Nonce, KeyBindingAlgorithms: []jwt.Algorithm{jwt.ES256},
				}
			}

			theirs := ref.mustRun("verify", req)

			var claims map[string]any

			res, err := jwt.VerifySDJWTVC(context.Background(), v.SDJWT, &claims, jwt.StaticKeyProvider(key), opts,
				jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithClock(func() time.Time { return time.Unix(v.Clock, 0) }))
			if err != nil {
				t.Fatal(err)
			}

			sameClaims(t, "claims", res.Payload, theirs["claims"])
		})
	}
}

func TestSDJWTVC_GoSDJWTReadsOurs(t *testing.T) {
	for _, c := range vcCases() {
		t.Run(c.name, func(t *testing.T) {
			if c.skipGoSDJWT != "" {
				t.Skip(c.skipGoSDJWT)
			}

			issuer, holder := newSDParty(t), newSDParty(t)

			issued, err := jwt.SignSDJWTVC(c.claims, issuer.signer,
				jwt.SDOptions{Disclosable: c.disclosable, Decoys: c.decoys, HolderKey: &holder.publicJWK})
			if err != nil {
				t.Fatal(err)
			}

			res, err := verifyVCOurs(t, issued.String(), issuer, jwt.VCVerifyOptions{
				AcceptedTypes: []string{vcType}, SDVerifyOptions: jwt.SDVerifyOptions{AsHolder: true},
			})
			if err != nil {
				t.Fatal(err)
			}

			theirs, err := gosdjwt.New(issued.String())
			if err != nil {
				t.Fatalf("go-sd-jwt rejected the credential: %v", err)
			}

			claims, err := theirs.GetDisclosedClaims()
			if err != nil {
				t.Fatal(err)
			}

			delete(claims, "_sd_alg")
			sameClaims(t, "claims of the full SD-JWT VC", res.Payload, claims)
		})
	}
}

// The integrity metadata of section 6 is the same string whoever computes it.
func TestSDJWTVC_IntegrityMatchesIndependentComputation(t *testing.T) {
	ref := newReferenceImpl(t)

	docs := [][]byte{
		{},
		[]byte("alert('Hello, world.');\n"),
		[]byte(`{"vct":"https://betelgeuse.example.com/education_credential/v42","name":"Betelgeuse Education Credential - Version 42"}`),
		[]byte("{\"vct\":\"urn:example:t\",\"name\":\"Bildungsnachweis für kohlenstoffbasierte Lebensformen\"}\r\n"),
		make([]byte, 100_000),
	}

	encoded := make([]string, len(docs))
	for i, d := range docs {
		encoded[i] = base64.StdEncoding.EncodeToString(d)
	}

	out := ref.mustRun("sri", map[string]any{"documents": encoded})

	list, ok := out["integrity"].([]any)
	if !ok || len(list) != len(docs) {
		t.Fatalf("reference output = %v", out)
	}

	for i, doc := range docs {
		byAlg := list[i].(map[string]any)

		for _, alg := range []string{"sha256", "sha384", "sha512"} {
			want := byAlg[alg].(string)

			got, err := jwt.ComputeIntegrity(doc, alg)
			if err != nil || got != want {
				t.Fatalf("doc %d %s: ComputeIntegrity = %q (%v), reference = %q", i, alg, got, err, want)
			}

			if err := jwt.VerifyIntegrity(doc, want); err != nil {
				t.Fatalf("doc %d %s: %v", i, alg, err)
			}

			if err := jwt.VerifyIntegrity(append(append([]byte{}, doc...), 'x'), want); err == nil {
				t.Fatalf("doc %d %s: a changed document verified", i, alg)
			}
		}

		// Several expressions, as in section 6: the strongest one decides.
		both := byAlg["sha256"].(string) + " " + byAlg["sha512"].(string)
		if err := jwt.VerifyIntegrity(doc, both); err != nil {
			t.Fatalf("doc %d multi: %v", i, err)
		}
	}
}
