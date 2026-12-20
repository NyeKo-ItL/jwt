package jwt

import (
	"encoding/json"
	"net/http"
)

// JWKSHandler returns an HTTP handler that serves the current public JWK Set.
// Mount it on an HTTPS endpoint, for example "/.well-known/jwks.json". For
// OpenID Connect discovery the issuer MUST publish that endpoint's absolute
// HTTPS URL as "jwks_uri" in "/.well-known/openid-configuration". The JWKS
// path itself is configurable; the discovery document defines its location.
//
// The handler supports GET and HEAD and observes changes made with Add and
// Remove. Publish only public signing keys with stable kids and matching alg
// and use values. Symmetric keys cause a 500 response without exposing key
// material. Keep old public keys until their tokens have expired.
func (s *KeySet) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

			return
		}

		if s == nil {
			http.Error(w, "cannot publish JWKS", http.StatusInternalServerError)

			return
		}

		body, err := json.Marshal(s)
		if err != nil {
			http.Error(w, "cannot publish JWKS", http.StatusInternalServerError)

			return
		}

		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("Cache-Control", "public, max-age=300")

		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	})
}
