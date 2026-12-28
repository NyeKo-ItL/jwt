package interop

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	gosdjwt "github.com/MichaelFraser99/go-sd-jwt"
	"github.com/MichaelFraser99/go-sd-jwt/disclosure"
	jwt "github.com/NyeKo-ItL/jwt"
)

// SD-JWT (RFC 9901) interoperability. Two independent implementations check
// this package in both directions:
//
//   - sd-jwt, the Python reference implementation the RFC's authors maintain,
//     driven through sdjwtref/ref.py (skipped when it is not installed unless
//     JWT_INTEROP_REQUIRE_REFERENCE=1, which CI sets);
//   - github.com/MichaelFraser99/go-sd-jwt, a Go implementation.
//
// The RFC's own examples (testdata/vectors/sdjwt.json) are replayed through
// the reference implementation too, so a vector this package accepts is one
// the reference accepts.

const (
	sdAudience = "https://verifier.example.org"
	sdNonce    = "n-0S6_WzA2Mj"
)

// sdParty is an EC P-256 key pair in every shape the implementations need.
type sdParty struct {
	signer     jwt.Signer
	key        *ecdsa.PrivateKey
	publicJWK  jwt.Key
	privateJWK map[string]any
	publicMap  map[string]any
}

func newSDParty(t *testing.T) sdParty {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := jwt.NewECDSASigner(jwt.ES256, priv)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}

	enc := base64.RawURLEncoding.EncodeToString
	pub := map[string]any{"kty": "EC", "crv": "P-256", "x": enc(raw[1:33]), "y": enc(raw[33:])}
	private := map[string]any{"d": enc(priv.D.FillBytes(make([]byte, 32)))}

	for k, v := range pub {
		private[k] = v
	}

	return sdParty{
		signer: signer, key: priv, publicJWK: jwt.FromECDSAPublicKey(&priv.PublicKey),
		privateJWK: private, publicMap: pub,
	}
}

// referenceImpl runs sdjwtref/ref.py.
type referenceImpl struct {
	t      *testing.T
	python string
}

func newReferenceImpl(t *testing.T) referenceImpl {
	t.Helper()

	python := os.Getenv("JWT_INTEROP_PYTHON")
	if python == "" {
		python = "python3"
	}

	out, err := exec.Command(python, "-c", "import sd_jwt").CombinedOutput() //nolint:gosec // test-only, interpreter chosen by the developer
	if err != nil {
		msg := "the SD-JWT reference implementation is not installed (python3 -m venv .venv && .venv/bin/pip install --require-hashes -r interop/sdjwtref/requirements.txt, then JWT_INTEROP_PYTHON=.venv/bin/python): " + strings.TrimSpace(string(out))
		if os.Getenv("JWT_INTEROP_REQUIRE_REFERENCE") == "1" {
			t.Fatal(msg)
		}

		t.Skip(msg)
	}

	return referenceImpl{t: t, python: python}
}

// run calls ref.py. A rejection by the reference implementation is returned
// as an error; any other failure fails the test.
func (r referenceImpl) run(cmd string, req any) (map[string]any, error) {
	r.t.Helper()

	in, err := json.Marshal(req)
	if err != nil {
		r.t.Fatal(err)
	}

	c := exec.Command(r.python, filepath.Join("sdjwtref", "ref.py"), cmd) //nolint:gosec // test-only
	c.Stdin = bytes.NewReader(in)

	var stdout, stderr bytes.Buffer

	c.Stdout, c.Stderr = &stdout, &stderr

	runErr := c.Run()

	var out map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		r.t.Fatalf("ref.py %s: unreadable output %q (%v): %s", cmd, stdout.String(), runErr, stderr.String())
	}

	if msg, ok := out["error"].(string); ok {
		return nil, errors.New(msg)
	}

	if runErr != nil {
		r.t.Fatalf("ref.py %s: %v: %s", cmd, runErr, stderr.String())
	}

	return out, nil
}

func (r referenceImpl) mustRun(cmd string, req any) map[string]any {
	r.t.Helper()

	out, err := r.run(cmd, req)
	if err != nil {
		r.t.Fatalf("reference implementation rejected %s: %v", cmd, err)
	}

	return out
}

func jsonValue(t *testing.T, raw []byte) any {
	t.Helper()

	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	return v
}

func sameClaims(t *testing.T, label string, got, want any) {
	t.Helper()

	if gb, ok := got.(json.RawMessage); ok {
		got = jsonValue(t, gb)
	}

	if wb, ok := want.(json.RawMessage); ok {
		want = jsonValue(t, wb)
	}

	if !reflect.DeepEqual(got, want) {
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		t.Fatalf("%s differ\n got: %s\nwant: %s", label, g, w)
	}
}

func verifyOurs(t *testing.T, sd string, issuer sdParty, opts jwt.SDVerifyOptions) (*jwt.SDResult, error) {
	t.Helper()

	var claims map[string]any

	return jwt.VerifySDJWT(context.Background(), sd, &claims, jwt.StaticKeyProvider(issuer.publicJWK), opts,
		jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithRequiredClaims("exp"))
}

func withKeyBinding() jwt.SDVerifyOptions {
	return jwt.SDVerifyOptions{
		RequireKeyBinding: true, KeyBindingAudience: sdAudience, KeyBindingNonce: sdNonce,
		KeyBindingAlgorithms: []jwt.Algorithm{jwt.ES256},
	}
}

// sdCase is one credential shape, written once for each implementation.
type sdCase struct {
	name string
	// claims is the credential as this package sees it, with the pointers to
	// hide; refClaims is the same credential in ref.py's marker syntax.
	claims      map[string]any
	disclosable []string
	decoys      map[string]int
	refClaims   map[string]any
	// present is what a Holder reveals: JSON Pointers for this package and
	// the matching structure for the reference implementation.
	present    []string
	refPresent any
	// skipGoSDJWT explains why go-sd-jwt cannot process the case.
	skipGoSDJWT string
}

func sdCases() []sdCase {
	exp := int64(4102444800) // 2100-01-01

	return []sdCase{
		{
			name: "flat claims and an array element",
			claims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp, "sub": "user_42",
				"given_name": "John", "email": "johndoe@example.com", "birthdate": "1940-01-01",
				"nationalities": []any{"US", "DE", "FR"},
			},
			disclosable: []string{"/given_name", "/email", "/birthdate", "/nationalities/1"},
			decoys:      map[string]int{"": 2},
			refClaims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp, "sub": "user_42",
				"!sd:given_name": "John", "!sd:email": "johndoe@example.com", "!sd:birthdate": "1940-01-01",
				"nationalities": []any{"US", map[string]any{"!sd": "DE"}, "FR"},
			},
			present:    []string{"/email", "/nationalities/1"},
			refPresent: map[string]any{"email": true, "nationalities": []any{nil, true, nil}},
		},
		{
			name: "structured object with unicode",
			claims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp,
				"address": map[string]any{"street_address": "東京都港区芝公園４丁目２−８", "locality": "東京都", "region": "港区", "country": "JP"},
			},
			disclosable: []string{"/address/street_address", "/address/locality", "/address/region", "/address/country"},
			decoys:      map[string]int{"/address": 3},
			refClaims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp,
				"address": map[string]any{"!sd:street_address": "東京都港区芝公園４丁目２−８", "!sd:locality": "東京都", "!sd:region": "港区", "!sd:country": "JP"},
			},
			present:    []string{"/address/region", "/address/country"},
			refPresent: map[string]any{"address": map[string]any{"region": true, "country": true}},
		},
		{
			name: "recursive Disclosures",
			claims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp,
				"verified_claims": map[string]any{
					"verification": map[string]any{"trust_framework": "de_aml", "time": "2012-04-23T18:25Z"},
					"claims":       map[string]any{"given_name": "Max", "nationalities": []any{"DE", "IS"}},
				},
			},
			disclosable: []string{
				"/verified_claims/verification", "/verified_claims/claims",
				"/verified_claims/claims/given_name", "/verified_claims/claims/nationalities",
				"/verified_claims/claims/nationalities/0", "/verified_claims/claims/nationalities/1",
			},
			refClaims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp,
				"verified_claims": map[string]any{
					"!sd:verification": map[string]any{"trust_framework": "de_aml", "time": "2012-04-23T18:25Z"},
					"!sd:claims": map[string]any{
						"!sd:given_name":    "Max",
						"!sd:nationalities": []any{map[string]any{"!sd": "DE"}, map[string]any{"!sd": "IS"}},
					},
				},
			},
			present: []string{"/verified_claims/claims/given_name", "/verified_claims/claims/nationalities/1"},
			refPresent: map[string]any{"verified_claims": map[string]any{
				"claims": map[string]any{"given_name": true, "nationalities": []any{nil, true}},
			}},
		},
		{
			name: "numbers, booleans and null",
			claims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp, "updated_at": 1570000000,
				"phone_number_verified": true, "middle_name": nil, "score": 0.5,
			},
			disclosable: []string{"/updated_at", "/phone_number_verified", "/middle_name", "/score"},
			refClaims: map[string]any{
				"iss": "https://issuer.example.com", "exp": exp, "!sd:updated_at": 1570000000,
				"!sd:phone_number_verified": true, "!sd:middle_name": nil, "!sd:score": 0.5,
			},
			present:     []string{"/phone_number_verified", "/score"},
			refPresent:  map[string]any{"phone_number_verified": true, "score": true},
			skipGoSDJWT: "go-sd-jwt v1.4.0 panics on a null Disclosure value",
		},
	}
}

// Credentials issued by this package are accepted by the reference
// implementation, which also holds them and builds the presentation this
// package verifies.
func TestSDJWT_OursIssuedThenReferenceHoldsAndVerifies(t *testing.T) {
	ref := newReferenceImpl(t)

	for _, c := range sdCases() {
		t.Run(c.name, func(t *testing.T) {
			issuer, holder := newSDParty(t), newSDParty(t)

			issued, err := jwt.SignSDJWT(c.claims, issuer.signer,
				jwt.SDOptions{Disclosable: c.disclosable, Decoys: c.decoys, HolderKey: &holder.publicJWK},
				jwt.WithType("example+sd-jwt"))
			if err != nil {
				t.Fatal(err)
			}

			// The reference implementation reads everything the Issuer sent.
			full := ref.mustRun("verify", map[string]any{"sd_jwt": issued.String(), "issuer_key": issuer.publicMap})

			res, err := verifyOurs(t, issued.String(), issuer, jwt.SDVerifyOptions{AsHolder: true})
			if err != nil {
				t.Fatalf("our Holder processing: %v", err)
			}

			sameClaims(t, "claims of the full SD-JWT", res.Payload, full["claims"])

			// The reference Holder presents with Key Binding; we verify it.
			pres := ref.mustRun("present", map[string]any{
				"sd_jwt": issued.String(), "disclose": c.refPresent,
				"nonce": sdNonce, "aud": sdAudience, "holder_key": holder.privateJWK,
			})

			ours, err := verifyOurs(t, pres["sd_jwt"].(string), issuer, withKeyBinding())
			if err != nil {
				t.Fatalf("our Verifier on the reference presentation: %v", err)
			}

			theirs := ref.mustRun("verify", map[string]any{
				"sd_jwt": pres["sd_jwt"], "issuer_key": issuer.publicMap, "nonce": sdNonce, "aud": sdAudience,
			})

			sameClaims(t, "claims of the presentation", ours.Payload, theirs["claims"])

			if ours.KeyBinding == nil || ours.KeyBinding.Header.Type != "kb+jwt" {
				t.Fatalf("key binding = %+v", ours.KeyBinding)
			}
		})
	}
}

// Credentials issued by the reference implementation are accepted by this
// package, which then holds them and builds the presentation the reference
// implementation verifies.
func TestSDJWT_ReferenceIssuedThenOursHoldsAndVerifies(t *testing.T) {
	ref := newReferenceImpl(t)

	for _, c := range sdCases() {
		t.Run(c.name, func(t *testing.T) {
			issuer, holder := newSDParty(t), newSDParty(t)

			issued := ref.mustRun("issue", map[string]any{
				"claims": c.refClaims, "issuer_key": issuer.privateJWK, "holder_key": holder.privateJWK,
				"decoys": len(c.decoys) > 0,
			})["sd_jwt"].(string)

			res, err := verifyOurs(t, issued, issuer, jwt.SDVerifyOptions{AsHolder: true, AllowedHashAlgorithms: []jwt.SDHashAlgorithm{jwt.SDSHA256}})
			if err != nil {
				t.Fatalf("our Holder processing: %v", err)
			}

			full := ref.mustRun("verify", map[string]any{"sd_jwt": issued, "issuer_key": issuer.publicMap})
			sameClaims(t, "claims of the full SD-JWT", res.Payload, full["claims"])

			// Everything the Issuer hid is reachable, nothing more.
			if len(res.Disclosures) != len(c.disclosable) {
				t.Fatalf("got %d Disclosures, want %d", len(res.Disclosures), len(c.disclosable))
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

			ours, err := verifyOurs(t, bound.String(), issuer, withKeyBinding())
			if err != nil {
				t.Fatal(err)
			}

			sameClaims(t, "claims of the presentation", ours.Payload, theirs["claims"])

			// The reference implementation must refuse a presentation whose
			// Disclosures changed after the Key Binding JWT was signed.
			tampered := strings.Replace(bound.String(), "~", "~"+res.SDJWT.Disclosures[0]+"~", 1)
			if tampered != bound.String() && !strings.Contains(bound.String(), res.SDJWT.Disclosures[0]) {
				if _, err := ref.run("verify", map[string]any{
					"sd_jwt": tampered, "issuer_key": issuer.publicMap, "nonce": sdNonce, "aud": sdAudience,
				}); err == nil {
					t.Fatal("reference implementation accepted a presentation altered after Key Binding")
				}

				if _, err := verifyOurs(t, tampered, issuer, withKeyBinding()); err == nil {
					t.Fatal("this package accepted a presentation altered after Key Binding")
				}
			}
		})
	}
}

// The RFC 9901 examples are accepted by both implementations and mean the
// same thing to both.
func TestSDJWT_RFCVectorsAgreeWithReference(t *testing.T) {
	ref := newReferenceImpl(t)

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "vectors", "sdjwt.json"))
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
			opts := jwt.SDVerifyOptions{}

			if v.KeyBinding {
				req["nonce"], req["aud"] = vs.KeyBinding.Nonce, vs.KeyBinding.Audience
				opts = jwt.SDVerifyOptions{
					RequireKeyBinding: true, KeyBindingAudience: vs.KeyBinding.Audience,
					KeyBindingNonce: vs.KeyBinding.Nonce, KeyBindingAlgorithms: []jwt.Algorithm{jwt.ES256},
				}
			}

			theirs := ref.mustRun("verify", req)

			var claims map[string]any

			res, err := jwt.VerifySDJWT(context.Background(), v.SDJWT, &claims, jwt.StaticKeyProvider(key), opts,
				jwt.WithAllowedAlgorithms(jwt.ES256), jwt.WithClock(func() time.Time { return time.Unix(v.Clock, 0) }))
			if err != nil {
				t.Fatal(err)
			}

			sameClaims(t, "claims", res.Payload, theirs["claims"])
		})
	}
}

// --- github.com/MichaelFraser99/go-sd-jwt ---

// rawSigner adapts a jwt.Signer to the crypto.Signer go-sd-jwt expects for its
// Key Binding JWT: it receives the JWS signing input and returns the raw
// R||S signature (it does not hash).
type rawSigner struct{ jwt.Signer }

func (rawSigner) Public() crypto.PublicKey { return nil }

func (s rawSigner) Sign(_ io.Reader, signingInput []byte, _ crypto.SignerOpts) ([]byte, error) {
	return s.Signer.Sign(signingInput)
}

func TestSDJWT_GoSDJWTReadsOurs(t *testing.T) {
	for _, c := range sdCases() {
		t.Run(c.name, func(t *testing.T) {
			if c.skipGoSDJWT != "" {
				t.Skip(c.skipGoSDJWT)
			}

			issuer, holder := newSDParty(t), newSDParty(t)

			issued, err := jwt.SignSDJWT(c.claims, issuer.signer,
				jwt.SDOptions{Disclosable: c.disclosable, Decoys: c.decoys, HolderKey: &holder.publicJWK})
			if err != nil {
				t.Fatal(err)
			}

			res, err := verifyOurs(t, issued.String(), issuer, jwt.SDVerifyOptions{AsHolder: true})
			if err != nil {
				t.Fatal(err)
			}

			theirs, err := gosdjwt.New(issued.String())
			if err != nil {
				t.Fatalf("go-sd-jwt rejected the issuance: %v", err)
			}

			claims, err := theirs.GetDisclosedClaims()
			if err != nil {
				t.Fatalf("go-sd-jwt GetDisclosedClaims: %v", err)
			}

			delete(claims, "_sd_alg")
			sameClaims(t, "claims of the full SD-JWT", res.Payload, claims)

			pres, err := res.Present(c.present...)
			if err != nil {
				t.Fatal(err)
			}

			bound, err := pres.WithKeyBinding(holder.signer, jwt.SDKeyBindingParams{Audience: sdAudience, Nonce: sdNonce})
			if err != nil {
				t.Fatal(err)
			}

			ours, err := verifyOurs(t, bound.String(), issuer, withKeyBinding())
			if err != nil {
				t.Fatal(err)
			}

			theirsPres, err := gosdjwt.New(bound.String())
			if err != nil {
				t.Fatalf("go-sd-jwt rejected the presentation: %v", err)
			}

			if theirsPres.KbJwt == nil || theirsPres.KbJwt.SdHash == nil || theirsPres.KbJwt.Aud == nil || *theirsPres.KbJwt.Aud != sdAudience {
				t.Fatalf("go-sd-jwt read the Key Binding JWT as %+v", theirsPres.KbJwt)
			}

			claims, err = theirsPres.GetDisclosedClaims()
			if err != nil {
				t.Fatal(err)
			}

			delete(claims, "_sd_alg")
			sameClaims(t, "claims of the presentation", ours.Payload, claims)
		})
	}
}

func TestSDJWT_OursReadsGoSDJWT(t *testing.T) {
	issuer, holder := newSDParty(t), newSDParty(t)
	exp := int64(4102444800)

	email, err := disclosure.NewFromObject("email", "johndoe@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}

	given, err := disclosure.NewFromObject("given_name", "Jöhn", nil)
	if err != nil {
		t.Fatal(err)
	}

	city, err := disclosure.NewFromObject("city", "Anytown", nil)
	if err != nil {
		t.Fatal(err)
	}

	address, err := disclosure.NewFromObject("address", map[string]any{"_sd": []string{string(city.Hash(sha256.New()))}, "country": "US"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	de, err := disclosure.NewFromArrayElement("DE", nil)
	if err != nil {
		t.Fatal(err)
	}

	body := map[string]any{
		"iss": "https://issuer.example.com", "exp": exp, "_sd_alg": "sha-256",
		"_sd": []string{
			string(email.Hash(sha256.New())), string(given.Hash(sha256.New())), string(address.Hash(sha256.New())),
		},
		"nationalities": []any{"US", map[string]any{"...": string(de.Hash(sha256.New()))}},
		"cnf":           map[string]any{"jwk": holder.publicMap},
	}

	head, _ := json.Marshal(map[string]string{"typ": "example+sd-jwt", "alg": "ES256"})
	payload, _ := json.Marshal(body)
	input := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(payload)

	sig, err := issuer.signer.Sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}

	all := []*disclosure.Disclosure{email, given, address, city, de}

	assemble := func(ds ...*disclosure.Disclosure) string {
		s := input + "." + base64.RawURLEncoding.EncodeToString(sig) + "~"
		for _, d := range ds {
			s += d.EncodedValue + "~"
		}

		return s
	}

	// The Holder (ours) receives all of it.
	full := assemble(all...)

	res, err := verifyOurs(t, full, issuer, jwt.SDVerifyOptions{AsHolder: true})
	if err != nil {
		t.Fatalf("our Holder processing of go-sd-jwt Disclosures: %v", err)
	}

	theirs, err := gosdjwt.New(full)
	if err != nil {
		t.Fatal(err)
	}

	claims, err := theirs.GetDisclosedClaims()
	if err != nil {
		t.Fatal(err)
	}

	delete(claims, "_sd_alg")
	sameClaims(t, "claims of the full SD-JWT", res.Payload, claims)

	// go-sd-jwt is the Holder: it keeps three Disclosures and binds the key.
	holderSide, err := gosdjwt.New(assemble(email, address, city))
	if err != nil {
		t.Fatal(err)
	}

	if err := holderSide.AddKeyBindingJwt(rawSigner{holder.signer}, crypto.SHA256, "ES256", sdAudience, sdNonce); err != nil {
		t.Fatal(err)
	}

	token, err := holderSide.Token()
	if err != nil {
		t.Fatal(err)
	}

	ours, err := verifyOurs(t, *token, issuer, withKeyBinding())
	if err != nil {
		t.Fatalf("our Verifier on go-sd-jwt's presentation: %v", err)
	}

	want, err := holderSide.GetDisclosedClaims()
	if err != nil {
		t.Fatal(err)
	}

	delete(want, "_sd_alg")
	sameClaims(t, "claims of the presentation", ours.Payload, want)

	// A Disclosure go-sd-jwt would not reveal stays hidden.
	if bytes.Contains(ours.Payload, []byte("Jöhn")) || bytes.Contains(ours.Payload, []byte("given_name")) {
		t.Fatalf("a withheld claim leaked: %s", ours.Payload)
	}

	// go-sd-jwt's Key Binding JWT covers its Disclosures: swapping one in
	// after the fact breaks the binding.
	swapped := strings.Replace(*token, email.EncodedValue, given.EncodedValue, 1)
	if _, err := verifyOurs(t, swapped, issuer, withKeyBinding()); !errors.Is(err, jwt.ErrInvalidKeyBinding) {
		t.Fatalf("swapped Disclosure: err = %v", err)
	}
}
