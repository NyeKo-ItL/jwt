// Command sdjwtvc issues an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28), checks
// it against its Type Metadata and shows how a Verifier would locate the
// Issuer's keys. Everything runs offline: the Type Metadata comes from a
// TypeMetadataSet, so no URL taken from the credential is ever fetched.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/NyeKo-ItL/jwt"
)

const (
	issuer   = "https://issuer.example.com"
	baseType = "https://credentials.example.com/person"
	vcType   = "https://credentials.example.com/identity_credential"
)

type credential struct {
	jwt.VCClaims
	GivenName string `json:"given_name"`
	Email     string `json:"email"`
	Birthdate string `json:"birthdate"`
}

func main() {
	ctx := context.Background()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)

	signer, err := jwt.NewEd25519Signer(priv, "issuer-key-1")
	check(err)

	// The Type Metadata the Issuer publishes. "extends" carries the integrity
	// of the type it builds on, and the credential carries the integrity of
	// its own type's document ("vct#integrity"), so that nobody can swap
	// either after the fact.
	base := []byte(`{"vct":"` + baseType + `","claims":[{"path":["given_name"],"mandatory":true,"sd":"always"}]}`)
	baseIntegrity, err := jwt.ComputeIntegrity(base, "sha256")
	check(err)

	identity := []byte(`{"vct":"` + vcType + `","extends":"` + baseType + `","extends#integrity":"` + baseIntegrity +
		`","claims":[{"path":["birthdate"],"sd":"always"},{"path":["email"],"sd":"allowed"}]}`)
	identityIntegrity, err := jwt.ComputeIntegrity(identity, "sha256")
	check(err)

	// 1. Issuer: hide every personal claim; "iss", "exp", "vct" stay in the
	// clear, as the profile requires.
	issued, err := jwt.SignSDJWTVC(credential{
		VCClaims: jwt.VCClaims{
			RegisteredClaims: jwt.RegisteredClaims{Issuer: issuer, ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour))},
			VCT:              vcType,
			VCTIntegrity:     identityIntegrity,
			AKAVCTs:          []string{"urn:example:eudi:pid"},
		},
		GivenName: "Ada", Email: "ada@example.com", Birthdate: "1815-12-10",
	}, signer, jwt.SDOptions{Disclosable: []string{"/given_name", "/email", "/birthdate"}})
	check(err)

	// 2. Holder: receives the credential, reveals one claim.
	keys := jwt.StaticKeyProvider(jwt.FromEd25519PublicKey(pub, "issuer-key-1"))
	typeMetadata := jwt.TypeMetadataSet{baseType: base, vcType: identity}

	held, err := jwt.VerifySDJWTVC(ctx, issued.String(), new(credential), keys, jwt.VCVerifyOptions{
		SDVerifyOptions: jwt.SDVerifyOptions{AsHolder: true},
		AcceptedTypes:   []string{vcType},
		TypeMetadata:    typeMetadata, RequireTypeIntegrity: true,
	}, jwt.WithAllowedAlgorithms(jwt.Ed25519), jwt.WithIssuer(issuer))
	check(err)

	presentation, err := held.Present("/given_name")
	check(err)

	// 3. Verifier: asks for the PID type, which the credential also claims
	// through "aka_vcts" (the claim is the Issuer's word: authorizing the
	// Issuer for that type is the Verifier's own check).
	var got credential

	res, err := jwt.VerifySDJWTVC(ctx, presentation.String(), &got, keys, jwt.VCVerifyOptions{
		AcceptedTypes: []string{"urn:example:eudi:pid"},
		TypeMetadata:  typeMetadata, RequireTypeIntegrity: true,
	}, jwt.WithAllowedAlgorithms(jwt.Ed25519), jwt.WithIssuer(issuer))
	check(err)

	fmt.Println("type:", res.VCT, "| is PID:", res.IsType("urn:example:eudi:pid"))
	fmt.Println("given_name:", got.GivenName, "| email revealed:", got.Email != "")
	fmt.Println("claims checked against", len(res.TypeMetadata.Claims), "claim metadata entries")

	// Where the Issuer's keys would come from with JWT VC Issuer Metadata
	// (§4): the Verifier decides which Issuers it contacts.
	where, err := jwt.IssuerMetadataURL(issuer)
	check(err)
	fmt.Println("issuer metadata:", where)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
