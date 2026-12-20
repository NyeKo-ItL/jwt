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
	mux.Handle("/.well-known/jwks.json", keys.JWKSHandler())
	server := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServeTLS(*cert, *key))
}
