package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NyeKo-ItL/jwt"
)

func signingKey(t *testing.T, kid string) (jwt.Key, jwt.Signer) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	key := jwt.FromEd25519PublicKey(pub, kid)
	key.Use, key.Alg = "sig", string(jwt.Ed25519)

	signer, err := jwt.NewEd25519Signer(priv, kid)
	if err != nil {
		t.Fatal(err)
	}

	return key, signer
}

func TestPublicationAndVerification(t *testing.T) {
	old, oldSigner := signingKey(t, "old")
	next, nextSigner := signingKey(t, "next")
	keys := jwt.NewKeySet(old)
	mux := http.NewServeMux()
	mux.Handle("/keys", keys.JWKSHandler())
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": "https://" + r.Host, "jwks_uri": "https://" + r.Host + "/keys",
		})
	})

	server := httptest.NewTLSServer(mux)
	defer server.Close()

	// The test server is explicitly trusted; production should allow only
	// preconfigured HTTPS hosts (and any approved JWKS hosts).
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	policy := func(u *url.URL) error {
		if u.Scheme != "https" || u.Host != origin.Host || u.User != nil {
			return errors.New("unapproved origin")
		}

		return nil
	}
	ctx := context.Background()

	uri, err := jwt.DiscoverJWKSURI(ctx, server.URL, server.Client(), policy)
	if err != nil || uri != server.URL+"/keys" {
		t.Fatalf("discovery: %q, %v", uri, err)
	}

	resp, err := server.Client().Get(uri)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}

	if resp.Header.Get("Content-Type") != "application/jwk-set+json" || len(doc.Keys) != 1 {
		t.Fatalf("invalid JWKS response: %v, %v", resp.Header, doc)
	}

	for _, k := range doc.Keys {
		if k["kid"] != "old" || k["use"] != "sig" || k["alg"] != string(jwt.Ed25519) || k["x"] == nil {
			t.Fatalf("invalid public key: %v", k)
		}

		for _, secret := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, ok := k[secret]; ok {
				t.Fatalf("published private member %s", secret)
			}
		}
	}

	var hits atomic.Int32

	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer untrusted.Close()

	fetcher := jwt.NewKeyFetcher(uri, jwt.WithHTTPClient(server.Client()), jwt.WithURLPolicy(policy))
	claims := jwt.RegisteredClaims{Issuer: server.URL, Subject: "subject", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}
	sign := func(s jwt.Signer, opts ...jwt.SignOption) string {
		t.Helper()

		token, err := jwt.Sign(claims, s, opts...)
		if err != nil {
			t.Fatal(err)
		}

		return token
	}
	verify := func(token string) error {
		var got jwt.RegisteredClaims
		return jwt.Parse(ctx, token, &got, fetcher, jwt.WithAllowedAlgorithms(jwt.Ed25519), jwt.WithIssuer(server.URL))
	}
	token := sign(oldSigner, jwt.WithJWKSetURL(untrusted.URL))
	header, _, _ := strings.Cut(token, ".")

	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		t.Fatal(err)
	}

	var h jwt.Header
	if err := json.Unmarshal(raw, &h); err != nil || h.JWKSetURL != untrusted.URL {
		t.Fatalf("jku header: %+v, %v", h, err)
	}

	if err := verify(token); err != nil {
		t.Fatal(err)
	}

	if hits.Load() != 0 {
		t.Fatal("followed token supplied jku")
	}

	keys.Add(next)

	if err := fetcher.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	if err := verify(sign(nextSigner)); err != nil {
		t.Fatalf("new key: %v", err)
	}

	if err := verify(token); err != nil {
		t.Fatalf("retained key: %v", err)
	}

	_, unknown := signingKey(t, "unknown")
	if err := verify(sign(unknown)); err == nil {
		t.Fatal("accepted unknown kid")
	}

	_, forged := signingKey(t, "old")
	if err := verify(sign(forged)); err == nil {
		t.Fatal("accepted invalid signature")
	}

	if err := jwt.NewKeyFetcher(untrusted.URL, jwt.WithURLPolicy(policy)).Refresh(ctx); err == nil {
		t.Fatal("accepted unapproved URL")
	}

	if hits.Load() != 0 {
		t.Fatal("requested unapproved URL")
	}

	keys.Remove("old")

	if err := fetcher.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	if err := verify(token); err == nil {
		t.Fatal("accepted removed key")
	}
}

func TestHandlerRejectsSecrets(t *testing.T) {
	keys := jwt.NewKeySet(jwt.FromHMACSecret([]byte("secret")))
	rec := httptest.NewRecorder()
	keys.JWKSHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestJWKSetURLOptions(t *testing.T) {
	_, signer := signingKey(t, "key")
	for _, tc := range []struct {
		name string
		opts []jwt.SignOption
		want string
	}{
		{"default", nil, ""},
		{"struct", []jwt.SignOption{jwt.SignOptions{JWKSetURL: "https://issuer.example/keys"}}, "https://issuer.example/keys"},
		{"override", []jwt.SignOption{jwt.SignOptions{JWKSetURL: "https://issuer.example/keys"}, jwt.WithJWKSetURL("")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := jwt.Sign(map[string]string{"sub": "test"}, signer, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}

			header, _, _ := strings.Cut(token, ".")

			raw, err := base64.RawURLEncoding.DecodeString(header)
			if err != nil {
				t.Fatal(err)
			}

			var h jwt.Header
			if err := json.Unmarshal(raw, &h); err != nil || h.JWKSetURL != tc.want {
				t.Fatalf("header: %+v, %v", h, err)
			}
		})
	}
}
