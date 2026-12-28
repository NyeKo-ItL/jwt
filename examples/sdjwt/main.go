// Command sdjwt issues an SD-JWT (RFC 9901), lets the Holder reveal only one
// claim, binds the presentation to a Verifier with a Key Binding JWT and
// verifies it.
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

type credential struct {
	jwt.RegisteredClaims
	GivenName string   `json:"given_name"`
	Email     string   `json:"email"`
	Birthdate string   `json:"birthdate"`
	Nationals []string `json:"nationalities"`
	Residence address  `json:"address"`
}

type address struct {
	Street   string `json:"street_address"`
	Locality string `json:"locality"`
	Country  string `json:"country"`
}

func main() {
	ctx := context.Background()

	// Issuer and Holder each have their own key pair.
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	holderPub, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	check(err)

	issuerSigner, err := jwt.NewEd25519Signer(issuerPriv)
	check(err)
	holderSigner, err := jwt.NewEd25519Signer(holderPriv)
	check(err)

	issuerKey := jwt.FromEd25519PublicKey(issuerPub)
	holderKey := jwt.FromEd25519PublicKey(holderPub)

	// 1. Issuer: hide the personal claims, add two decoys at the top level and
	// bind the credential to the Holder's key.
	issued, err := jwt.SignSDJWT(credential{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://issuer.example",
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
		},
		GivenName: "Ada",
		Email:     "ada@example.com",
		Birthdate: "1815-12-10",
		Nationals: []string{"GB"},
		Residence: address{Street: "1 Analytical Way", Locality: "London", Country: "GB"},
	}, issuerSigner, jwt.SDOptions{
		Disclosable: []string{"/given_name", "/email", "/birthdate", "/address/street_address", "/address/locality"},
		Decoys:      map[string]int{"": 2},
		HolderKey:   &holderKey,
	})
	check(err)

	// 2. Holder: check what it received, then reveal only the e-mail address
	// to this Verifier, with a Key Binding JWT for the Verifier's nonce.
	received, err := jwt.VerifySDJWT[map[string]any](ctx, issued.String(), new(map[string]any),
		jwt.StaticKeyProvider(issuerKey),
		jwt.SDVerifyOptions{AsHolder: true},
		jwt.WithAllowedAlgorithms(jwt.Ed25519), jwt.WithIssuer("https://issuer.example"))
	check(err)
	presentation, err := received.Present("/email")
	check(err)
	presentation, err = presentation.WithKeyBinding(holderSigner, jwt.SDKeyBindingParams{
		Audience: "https://verifier.example",
		Nonce:    "n-0S6_WzA2Mj",
	})
	check(err)

	// 3. Verifier: algorithms, audience and nonce are its policy, never the
	// Holder's choice.
	var claims map[string]any

	result, err := jwt.VerifySDJWT(ctx, presentation.String(), &claims,
		jwt.StaticKeyProvider(issuerKey),
		jwt.SDVerifyOptions{
			RequireKeyBinding:    true,
			KeyBindingAudience:   "https://verifier.example",
			KeyBindingNonce:      "n-0S6_WzA2Mj",
			KeyBindingAlgorithms: []jwt.Algorithm{jwt.Ed25519},
		},
		jwt.WithAllowedAlgorithms(jwt.Ed25519), jwt.WithIssuer("https://issuer.example"))
	check(err)

	fmt.Println("disclosures received:", len(result.Disclosures))
	fmt.Println("email:", claims["email"])
	_, leaked := claims["birthdate"]
	fmt.Println("birthdate revealed:", leaked)
	fmt.Println("key binding audience:", result.KeyBinding.Audience)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
