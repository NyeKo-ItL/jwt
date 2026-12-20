// Command jwks demonstrates publishing public signing keys over HTTPS.
// Without flags it prints a sample JWKS; with -cert and -key it serves HTTPS.
// The generated key is ephemeral; production issuers should load persistent
// signing keys and publish the public keys for the full token validity window.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/NyeKo-ItL/jwt"
)

// jwksHandler serves a set containing only public signing keys. KeySet supports
// concurrent updates during rotation. Marshal before writing the response so
// that an accidentally supplied symmetric key fails closed.
func jwksHandler(keys *jwt.KeySet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

			return
		}

		body, err := json.Marshal(keys)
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

func main() {
	cert := flag.String("cert", "", "TLS certificate file")
	key := flag.String("key", "", "TLS private key file")
	addr := flag.String("addr", ":8443", "HTTPS listen address")

	flag.Parse()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	publicKey := jwt.FromEd25519PublicKey(pub)

	publicKey.Kid, err = jwt.Thumbprint(publicKey)
	if err != nil {
		log.Fatal(err)
	}

	publicKey.Use, publicKey.Alg = "sig", string(jwt.Ed25519)

	keys := jwt.NewKeySet(publicKey)
	if *cert == "" && *key == "" {
		if err := json.NewEncoder(os.Stdout).Encode(keys); err != nil {
			log.Fatal(err)
		}

		return
	}

	if *cert == "" || *key == "" {
		log.Fatal("provide both -cert and -key")
	}

	mux := http.NewServeMux()
	mux.Handle("/.well-known/jwks.json", jwksHandler(keys))
	server := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServeTLS(*cert, *key))
}
