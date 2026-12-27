package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Tests of SD-JWT VC Type Metadata (draft-ietf-oauth-sd-jwt-vc-28 §5, §6, §7.4).

func TestParseTypeMetadata(t *testing.T) {
	m, err := ParseTypeMetadata([]byte(`{
		"vct": "https://betelgeuse.example.com/education_credential/v42",
		"name": "Betelgeuse Education Credential - Version 42",
		"description": "This is our education credential. Don't panic.",
		"extends": "https://galaxy.example.com/galactic-education-credential/v2",
		"extends#integrity": "sha256-ilOUJsTultOwLfz7QUcFALaRa3BP/jelX1ds04kB9yU=",
		"display": [{"locale": "en-US", "name": "Education"}],
		"unknown": {"ignored": true},
		"claims": [
			{"path": ["name"], "sd": "always", "mandatory": true, "display": [{"locale": "en-US", "label": "Name"}], "svg_id": "n"},
			{"path": ["degrees", null, "field_of_study"], "sd": "allowed"},
			{"path": ["degrees", 0], "mandatory": false, "future": 1}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	if m.VCT != "https://betelgeuse.example.com/education_credential/v42" || m.Extends == "" || m.ExtendsIntegrity == "" || len(m.Claims) != 3 || m.Display == nil {
		t.Fatalf("parsed = %+v", m)
	}

	if !m.Claims[0].Mandatory || m.Claims[0].SD != SDAlways || m.Claims[0].Display == nil {
		t.Fatalf("claim 0 = %+v", m.Claims[0])
	}

	if p := m.Claims[1].Path; len(p) != 3 || p[0] != "degrees" || p[1] != nil || p[2] != "field_of_study" {
		t.Fatalf("path = %#v", p)
	}

	if p := m.Claims[2].Path; len(p) != 2 || p[1] != 0 {
		t.Fatalf("path = %#v", p)
	}
}

func TestParseTypeMetadataRejects(t *testing.T) {
	cases := map[string]string{
		"not an object":        `[]`,
		"null":                 `null`,
		"empty":                ``,
		"duplicate member":     `{"vct":"urn:a:b","vct":"urn:a:c"}`,
		"no vct":               `{"name":"x"}`,
		"vct not a string":     `{"vct":1}`,
		"vct empty":            `{"vct":""}`,
		"name not a string":    `{"vct":"urn:a:b","name":3}`,
		"extends not a string": `{"vct":"urn:a:b","extends":[]}`,
		"integrity w/o extend": `{"vct":"urn:a:b","extends#integrity":"sha256-AAAA"}`,
		"bad extends#integr.":  `{"vct":"urn:a:b","extends":"urn:a:c","extends#integrity":"zzz"}`,
		"display not array":    `{"vct":"urn:a:b","display":{}}`,
		"claims not array":     `{"vct":"urn:a:b","claims":{}}`,
		"claims null":          `{"vct":"urn:a:b","claims":null}`,
		"claim not object":     `{"vct":"urn:a:b","claims":[1]}`,
		"no path":              `{"vct":"urn:a:b","claims":[{}]}`,
		"empty path":           `{"vct":"urn:a:b","claims":[{"path":[]}]}`,
		"path not array":       `{"vct":"urn:a:b","claims":[{"path":"a"}]}`,
		"negative index":       `{"vct":"urn:a:b","claims":[{"path":["a",-1]}]}`,
		"fractional index":     `{"vct":"urn:a:b","claims":[{"path":["a",1.5]}]}`,
		"exponent index":       `{"vct":"urn:a:b","claims":[{"path":["a",1e2]}]}`,
		"huge index":           `{"vct":"urn:a:b","claims":[{"path":["a",99999999999]}]}`,
		"bool in path":         `{"vct":"urn:a:b","claims":[{"path":[true]}]}`,
		"object in path":       `{"vct":"urn:a:b","claims":[{"path":[{}]}]}`,
		"mandatory not bool":   `{"vct":"urn:a:b","claims":[{"path":["a"],"mandatory":"yes"}]}`,
		"sd not a string":      `{"vct":"urn:a:b","claims":[{"path":["a"],"sd":1}]}`,
		"sd unknown value":     `{"vct":"urn:a:b","claims":[{"path":["a"],"sd":"sometimes"}]}`,
		"path too long":        `{"vct":"urn:a:b","claims":[{"path":[` + strings.Repeat(`"a",`, maxClaimPathLength) + `"a"]}]}`,
		"too many claims":      `{"vct":"urn:a:b","claims":[` + strings.Repeat(`{"path":["a"]},`, maxTypeMetadataClaims) + `{"path":["a"]}]}`,
		"too large":            `{"vct":"urn:a:b","x":"` + strings.Repeat("a", maxTypeMetadataBytes) + `"}`,
	}

	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTypeMetadata([]byte(doc))
			if !errors.Is(err, ErrTypeMetadata) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// docs builds a TypeMetadataSet from name -> document.
func docs(t testing.TB, m map[string]string) TypeMetadataSet {
	t.Helper()

	set := TypeMetadataSet{}
	for k, v := range m {
		set[k] = []byte(v)
	}

	return set
}

func TestResolveTypeMetadataExtendsExample(t *testing.T) {
	// Figures 20-22 of the draft.
	set := docs(t, map[string]string{
		"https://example.com/base-type-metadata": `{
			"vct": "https://example.com/base-type-metadata",
			"claims": [
				{"path": ["name"], "display": [{"label": "Full Name", "locale": "en"}]},
				{"path": ["address", "city"], "display": [{"label": "City", "locale": "en"}]}
			]
		}`,
		"https://example.com/custom-type-metadata": `{
			"vct": "https://example.com/custom-type-metadata",
			"extends": "https://example.com/base-type-metadata",
			"claims": [
				{"path": ["address", "city"], "display": [{"label": "Town", "locale": "en"}]},
				{"path": ["nationalities"], "display": [{"label": "Nationalities", "locale": "en"}]}
			]
		}`,
	})

	m, err := ResolveTypeMetadata(context.Background(), set, "https://example.com/custom-type-metadata", "", 0)
	if err != nil {
		t.Fatal(err)
	}

	if len(m.Claims) != 3 {
		t.Fatalf("claims = %+v", m.Claims)
	}

	want := []struct{ path, label string }{{`["name"]`, "Full Name"}, {`["address","city"]`, "Town"}, {`["nationalities"]`, "Nationalities"}}
	for i, w := range want {
		if describePath(m.Claims[i].Path) != w.path || !strings.Contains(string(m.Claims[i].Display), w.label) {
			t.Fatalf("claim %d = %s %s, want %v", i, describePath(m.Claims[i].Path), m.Claims[i].Display, w)
		}
	}

	if m.VCT != "https://example.com/custom-type-metadata" {
		t.Fatalf("effective vct = %q", m.VCT)
	}
}

func TestResolveTypeMetadataRules(t *testing.T) {
	ctx := context.Background()
	baseDoc := `{"vct":"https://t.example/base","display":[{"locale":"en","name":"Base"}],"claims":[{"path":["a"],"sd":"always","mandatory":true},{"path":["b"],"sd":"allowed"}]}`
	baseSum, _ := ComputeIntegrity([]byte(baseDoc), "sha256")

	childDoc := func(extra string) string {
		return `{"vct":"https://t.example/child","extends":"https://t.example/base","extends#integrity":"` + baseSum + `"` + extra + `}`
	}

	resolve := func(child string, integrity string) (*TypeMetadata, error) {
		set := docs(t, map[string]string{"https://t.example/base": baseDoc, "https://t.example/child": child})

		return ResolveTypeMetadata(ctx, set, "https://t.example/child", integrity, 0)
	}

	t.Run("child may tighten allowed", func(t *testing.T) {
		m, err := resolve(childDoc(`,"claims":[{"path":["b"],"sd":"never","mandatory":true}]`), "")
		if err != nil {
			t.Fatal(err)
		}

		if m.Claims[1].SD != SDNever || !m.Claims[1].Mandatory || m.Claims[0].SD != SDAlways {
			t.Fatalf("claims = %+v", m.Claims)
		}
	})

	t.Run("child restating the same values is fine, and mandatory is inherited", func(t *testing.T) {
		m, err := resolve(childDoc(`,"claims":[{"path":["a"],"sd":"always"}]`), "")
		if err != nil || !m.Claims[0].Mandatory {
			t.Fatalf("err = %v, claims = %+v", err, m)
		}
	})

	t.Run("display is replaced, not merged, and inherited when absent", func(t *testing.T) {
		m, err := resolve(childDoc(``), "")
		if err != nil || !strings.Contains(string(m.Display), "Base") {
			t.Fatalf("err = %v, display = %s", err, m.Display)
		}

		m, err = resolve(childDoc(`,"display":[{"locale":"de","name":"Kind"}]`), "")
		if err != nil || strings.Contains(string(m.Display), "Base") || !strings.Contains(string(m.Display), "Kind") {
			t.Fatalf("err = %v, display = %s", err, m.Display)
		}
	})

	reject := map[string]string{
		"sd always to never":      `,"claims":[{"path":["a"],"sd":"never"}]`,
		"sd always to allowed":    `,"claims":[{"path":["a"],"sd":"allowed"}]`,
		"mandatory to optional":   `,"claims":[{"path":["a"],"mandatory":false}]`,
		"mandatory with other sd": `,"claims":[{"path":["a"],"sd":"never","mandatory":true}]`,
	}

	for name, extra := range reject {
		t.Run(name, func(t *testing.T) {
			if _, err := resolve(childDoc(extra), ""); !errors.Is(err, ErrTypeMetadata) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	t.Run("sd never cannot become always", func(t *testing.T) {
		set := docs(t, map[string]string{
			"urn:t:base":  `{"vct":"urn:t:base","claims":[{"path":["a"],"sd":"never"}]}`,
			"urn:t:child": `{"vct":"urn:t:child","extends":"urn:t:base","claims":[{"path":["a"],"sd":"always"}]}`,
		})

		if _, err := ResolveTypeMetadata(ctx, set, "urn:t:child", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("integrity of the child document", func(t *testing.T) {
		child := childDoc(``)
		sum, _ := ComputeIntegrity([]byte(child), "sha384")

		if _, err := resolve(child, sum); err != nil {
			t.Fatal(err)
		}

		other, _ := ComputeIntegrity([]byte("other"), "sha384")
		if _, err := resolve(child, other); !errors.Is(err, ErrIntegrity) || !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("integrity of the extended document", func(t *testing.T) {
		set := docs(t, map[string]string{"https://t.example/base": baseDoc + " ", "https://t.example/child": childDoc(``)})

		_, err := ResolveTypeMetadata(ctx, set, "https://t.example/child", "", 0)
		if !errors.Is(err, ErrIntegrity) {
			t.Fatalf("a base document that changed passed: %v", err)
		}
	})
}

func TestResolveTypeMetadataStructuralFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("document describes another type", func(t *testing.T) {
		set := docs(t, map[string]string{"urn:t:a": `{"vct":"urn:t:b"}`})
		if _, err := ResolveTypeMetadata(ctx, set, "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("extended document describes another type", func(t *testing.T) {
		set := docs(t, map[string]string{"urn:t:a": `{"vct":"urn:t:a","extends":"urn:t:b"}`, "urn:t:b": `{"vct":"urn:t:c"}`})
		if _, err := ResolveTypeMetadata(ctx, set, "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a type extending itself", func(t *testing.T) {
		set := docs(t, map[string]string{"urn:t:a": `{"vct":"urn:t:a","extends":"urn:t:a"}`})
		if _, err := ResolveTypeMetadata(ctx, set, "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a cycle", func(t *testing.T) {
		set := docs(t, map[string]string{
			"urn:t:a": `{"vct":"urn:t:a","extends":"urn:t:b"}`,
			"urn:t:b": `{"vct":"urn:t:b","extends":"urn:t:c"}`,
			"urn:t:c": `{"vct":"urn:t:c","extends":"urn:t:a"}`,
		})

		_, err := ResolveTypeMetadata(ctx, set, "urn:t:a", "", 0)
		if !errors.Is(err, ErrTypeMetadata) || !strings.Contains(err.Error(), "§7.4") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a chain that is too deep", func(t *testing.T) {
		m := map[string]string{}

		for i := range 20 {
			m[fmt.Sprintf("urn:t:%d", i)] = fmt.Sprintf(`{"vct":"urn:t:%d","extends":"urn:t:%d"}`, i, i+1)
		}

		m["urn:t:20"] = `{"vct":"urn:t:20"}`

		if _, err := ResolveTypeMetadata(ctx, docs(t, m), "urn:t:0", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("default depth: %v", err)
		}

		if _, err := ResolveTypeMetadata(ctx, docs(t, m), "urn:t:0", "", 21); err != nil {
			t.Fatalf("explicit depth: %v", err)
		}

		if _, err := ResolveTypeMetadata(ctx, docs(t, m), "urn:t:0", "", 3); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("depth 3: %v", err)
		}
	})

	t.Run("missing document", func(t *testing.T) {
		if _, err := ResolveTypeMetadata(ctx, docs(t, nil), "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("source failure", func(t *testing.T) {
		boom := errors.New("boom")
		src := TypeMetadataSourceFunc(func(context.Context, string, string) ([]byte, error) { return nil, boom })

		if _, err := ResolveTypeMetadata(ctx, src, "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) || !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("no source", func(t *testing.T) {
		if _, err := ResolveTypeMetadata(ctx, nil, "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("invalid document", func(t *testing.T) {
		set := docs(t, map[string]string{"urn:t:a": `{`})
		if _, err := ResolveTypeMetadata(ctx, set, "urn:t:a", "", 0); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})
}

// vcIssued issues a VC with claims and the given SD options.
func vcIssued(t testing.TB, fx sdFixture, claims map[string]any, sd SDOptions) SDJWT {
	t.Helper()

	issued, err := SignSDJWTVC(claims, fx.issuer, sd)
	if err != nil {
		t.Fatal(err)
	}

	return issued
}

func typeClaims() map[string]any {
	return map[string]any{
		"iss": "https://issuer.example", "vct": "urn:t:type",
		"name":    "Zaphod",
		"email":   "z@example.com",
		"address": map[string]any{"city": "Betelgeuse", "country": "BG"},
		"degrees": []any{"BSc", "MSc", "PhD"},
		"scores":  []any{map[string]any{"v": 1}, map[string]any{"v": 2}},
	}
}

// validate verifies the credential with the metadata document as Holder
// (everything disclosed) or, when disclose is non-nil, as Verifier of a
// presentation of those paths.
func validateAgainst(t testing.TB, fx sdFixture, claims map[string]any, sd SDOptions, metadata string, disclose []string) error {
	t.Helper()

	issued := vcIssued(t, fx, claims, sd)
	set := docs(t, map[string]string{"urn:t:type": metadata})

	opts := VCVerifyOptions{AcceptedTypes: []string{"urn:t:type"}, TypeMetadata: set}

	if disclose != nil {
		opts.AsHolder = false

		pres := issued
		if len(disclose) > 0 {
			held, err := VerifySDJWT(context.Background(), issued.String(), new(map[string]any), fx.issuerKeys,
				SDVerifyOptions{AsHolder: true}, WithAllowedAlgorithms(Ed25519), sdClock())
			if err != nil {
				t.Fatal(err)
			}

			pres, err = held.Present(disclose...)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			pres.Disclosures = nil
		}

		issued = pres
	} else {
		opts.AsHolder = true
	}

	_, _, err := fx.verifyVC(issued.String(), opts)

	return err
}

func TestVerifySDJWTVCClaimMetadata(t *testing.T) {
	fx := newSDFixture(t)
	sd := SDOptions{Disclosable: []string{"/name", "/address/city", "/degrees/1", "/scores/0"}}
	meta := func(claims string) string {
		return `{"vct":"urn:t:type","claims":` + claims + `}`
	}

	type tc struct {
		name     string
		claims   string
		disclose []string // nil: Holder with everything
		want     error
	}

	cases := []tc{
		{name: "satisfied", claims: `[{"path":["name"],"mandatory":true,"sd":"always"},{"path":["email"],"sd":"never"},{"path":["address","city"],"sd":"always"},{"path":["address","country"],"sd":"never","mandatory":true},{"path":["degrees",1],"sd":"always"},{"path":["degrees",0],"sd":"never"}]`},
		{name: "no claim metadata", claims: `[]`},
		{name: "sd always but in the clear", claims: `[{"path":["email"],"sd":"always"}]`, want: ErrClaimConstraint},
		{name: "sd never but disclosable", claims: `[{"path":["name"],"sd":"never"}]`, want: ErrClaimConstraint},
		{name: "sd never on a disclosed element", claims: `[{"path":["degrees",1],"sd":"never"}]`, want: ErrClaimConstraint},
		{name: "sd always across an array where only some elements are", claims: `[{"path":["degrees",null],"sd":"always"}]`, want: ErrClaimConstraint},
		{name: "sd allowed anywhere", claims: `[{"path":["degrees",null],"sd":"allowed"},{"path":["name"]}]`},
		{name: "ancestor being disclosable does not make the child so", claims: `[{"path":["address","country"],"sd":"always"}]`, want: ErrClaimConstraint},
		{name: "mandatory claim never issued", claims: `[{"path":["phone"],"mandatory":true}]`, want: ErrClaimConstraint},
		{name: "mandatory index never issued", claims: `[{"path":["degrees",7],"mandatory":true}]`, want: ErrClaimConstraint},
		{name: "mandatory below a missing parent", claims: `[{"path":["nothing","deeper"],"mandatory":true}]`, want: ErrClaimConstraint},
		{name: "optional claim never issued", claims: `[{"path":["phone"],"sd":"always"},{"path":["degrees",7]}]`},
		{name: "null on an empty selection is fine", claims: `[{"path":["scores",null,"v"],"mandatory":true}]`},
		{name: "string component on a string", claims: `[{"path":["name","first"]}]`, want: ErrClaimConstraint},
		{name: "string component on an array", claims: `[{"path":["degrees","x"]}]`, want: ErrClaimConstraint},
		{name: "index on an object", claims: `[{"path":["address",0]}]`, want: ErrClaimConstraint},
		{name: "null on an object", claims: `[{"path":["address",null]}]`, want: ErrClaimConstraint},
		{name: "null at the root", claims: `[{"path":[null]}]`, want: ErrClaimConstraint},
		{name: "index at the root", claims: `[{"path":[0]}]`, want: ErrClaimConstraint},

		// Presentations: the Verifier cannot see what the Holder withheld.
		{name: "withheld mandatory claim is not a failure", claims: `[{"path":["name"],"mandatory":true,"sd":"always"}]`, disclose: []string{}},
		{name: "withheld mandatory nested claim", claims: `[{"path":["address","city"],"mandatory":true}]`, disclose: []string{}},
		{name: "withheld element", claims: `[{"path":["degrees",1],"mandatory":true}]`, disclose: []string{}},
		{name: "sd never on a hidden element still fails", claims: `[{"path":["degrees",1],"sd":"never"}]`, disclose: []string{}, want: ErrClaimConstraint},
		{name: "an element below a hidden one selects nothing", claims: `[{"path":["scores",0,"v"],"mandatory":true,"sd":"always"}]`, disclose: []string{}},
		{name: "a disclosed element below is checked", claims: `[{"path":["scores",0,"v"],"mandatory":true,"sd":"never"}]`, disclose: []string{"/scores/0"}},
		{name: "indices count undisclosed elements", claims: `[{"path":["degrees",2],"sd":"never"}]`, disclose: []string{}},
		{name: "past the issued length is still missing", claims: `[{"path":["degrees",3],"mandatory":true}]`, disclose: []string{}, want: ErrClaimConstraint},
		{name: "missing in a clear object is determinable", claims: `[{"path":["email","x"]}]`, disclose: []string{}, want: ErrClaimConstraint},
		{name: "missing where nothing is hidden", claims: `[{"path":["address","zip"],"mandatory":true}]`, disclose: []string{"/address/city"}, want: ErrClaimConstraint},
		{name: "missing where something may be hidden", claims: `[{"path":["address","zip"],"mandatory":true}]`, disclose: []string{}},
		{name: "top-level missing but digests remain", claims: `[{"path":["phone"],"mandatory":true}]`, disclose: []string{}},
		{name: "everything disclosed in a presentation", claims: `[{"path":["name"],"mandatory":true,"sd":"always"},{"path":["degrees",1],"sd":"always"}]`, disclose: []string{""}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateAgainst(t, fx, typeClaims(), sd, meta(c.claims), c.disclose)
			if c.want == nil && err != nil {
				t.Fatalf("err = %v", err)
			}

			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}

	t.Run("no digest anywhere makes a missing claim certain", func(t *testing.T) {
		err := validateAgainst(t, fx, typeClaims(), SDOptions{}, meta(`[{"path":["phone"],"mandatory":true}]`), []string{})
		if !errors.Is(err, ErrClaimConstraint) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestVerifySDJWTVCTypeMetadataEndToEnd(t *testing.T) {
	fx := newSDFixture(t)

	base := `{"vct":"urn:t:base","claims":[{"path":["name"],"mandatory":true,"sd":"always"}]}`
	baseSum, _ := ComputeIntegrity([]byte(base), "sha256")
	typ := `{"vct":"urn:t:type","extends":"urn:t:base","extends#integrity":"` + baseSum + `","claims":[{"path":["email"],"sd":"never"}]}`
	typSum, _ := ComputeIntegrity([]byte(typ), "sha256")

	set := docs(t, map[string]string{"urn:t:base": base, "urn:t:type": typ})

	claims := typeClaims()
	claims["vct#integrity"] = typSum

	issued := vcIssued(t, fx, claims, SDOptions{Disclosable: []string{"/name"}})
	opts := VCVerifyOptions{
		AcceptedTypes: []string{"urn:t:type"}, TypeMetadata: set, RequireTypeIntegrity: true,
		SDVerifyOptions: SDVerifyOptions{AsHolder: true},
	}

	_, res, err := fx.verifyVC(issued.String(), opts)
	if err != nil {
		t.Fatal(err)
	}

	if res.TypeMetadata == nil || len(res.TypeMetadata.Claims) != 2 || res.TypeMetadata.VCT != "urn:t:type" {
		t.Fatalf("metadata = %+v", res.TypeMetadata)
	}

	t.Run("integrity required but absent", func(t *testing.T) {
		noSum := vcIssued(t, fx, typeClaims(), SDOptions{Disclosable: []string{"/name"}})

		if _, _, err := fx.verifyVC(noSum.String(), opts); !errors.Is(err, ErrInvalidSDJWTVC) {
			t.Fatalf("err = %v", err)
		}

		opts2 := opts
		opts2.RequireTypeIntegrity = false

		if _, _, err := fx.verifyVC(noSum.String(), opts2); err != nil {
			t.Fatalf("without the requirement: %v", err)
		}
	})

	t.Run("document swapped after issuance", func(t *testing.T) {
		swapped := docs(t, map[string]string{"urn:t:base": base, "urn:t:type": strings.Replace(typ, `"sd":"never"`, `"sd":"allowed"`, 1)})
		o := opts
		o.TypeMetadata = swapped

		if _, _, err := fx.verifyVC(issued.String(), o); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("metadata unavailable rejects", func(t *testing.T) {
		o := opts
		o.TypeMetadata = TypeMetadataSet{}

		if _, _, err := fx.verifyVC(issued.String(), o); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("claims violate inherited metadata", func(t *testing.T) {
		bad := typeClaims()
		bad["vct#integrity"] = typSum
		inClear := vcIssued(t, fx, bad, SDOptions{}) // name is not disclosable: sd=always from the base type

		if _, _, err := fx.verifyVC(inClear.String(), opts); !errors.Is(err, ErrClaimConstraint) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("no source: metadata is not processed", func(t *testing.T) {
		o := opts
		o.TypeMetadata, o.RequireTypeIntegrity = nil, false

		_, res, err := fx.verifyVC(issued.String(), o)
		if err != nil || res.TypeMetadata != nil {
			t.Fatalf("err = %v, metadata = %v", err, res.TypeMetadata)
		}
	})
}

func FuzzParseTypeMetadata(f *testing.F) {
	for _, seed := range []string{
		`{"vct":"urn:a:b"}`,
		`{"vct":"urn:a:b","extends":"urn:a:c","claims":[{"path":["a",null,0],"sd":"always","mandatory":true}]}`,
		`{"vct":1}`, `[]`, ``,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseTypeMetadata(data)
		if err != nil {
			if !errors.Is(err, ErrTypeMetadata) {
				t.Fatalf("error does not wrap ErrTypeMetadata: %v", err)
			}

			return
		}

		if m.VCT == "" {
			t.Fatal("accepted a document without vct")
		}

		for _, c := range m.Claims {
			if len(c.Path) == 0 {
				t.Fatal("accepted an empty path")
			}
		}

		if _, err := json.Marshal(m.Claims); err != nil {
			t.Fatal(err)
		}
	})
}

func TestValidateClaimsWithoutLayout(t *testing.T) {
	// A result assembled by the application has no record of undisclosed
	// elements: arrays are taken as issued.
	res := &SDResult{Payload: json.RawMessage(`{"vct":"urn:a:b","l":["x","y"]}`)}

	m := &TypeMetadata{Claims: []ClaimMetadata{
		{Path: []any{"l", 1}, Mandatory: true},
		{Path: []any{"l", nil}, SD: SDNever},
	}}

	if err := m.ValidateClaims(res); err != nil {
		t.Fatal(err)
	}

	m.Claims[0].Path = []any{"l", 2}
	if err := m.ValidateClaims(res); !errors.Is(err, ErrClaimConstraint) {
		t.Fatalf("err = %v", err)
	}

	if err := (&TypeMetadata{Claims: []ClaimMetadata{{Path: []any{"a"}}}}).ValidateClaims(&SDResult{Payload: json.RawMessage(`nope`)}); !errors.Is(err, ErrClaimConstraint) {
		t.Fatalf("unparseable payload: %v", err)
	}

	if err := (&TypeMetadata{Claims: []ClaimMetadata{{Path: []any{1.5}}}}).ValidateClaims(res); !errors.Is(err, ErrClaimConstraint) {
		t.Fatalf("unsupported component: %v", err)
	}
}
