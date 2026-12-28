package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests of the HTTPS retrieval of SD-JWT VC documents (draft-ietf-oauth-sd-jwt-vc-28
// §3, §4, §7.1). The test server is on loopback, so the fixtures turn off the
// built-in host rules and use the server's own TLS client; separate tests
// prove those rules and the default client's dial guard.

func allowAll(*url.URL) error { return nil }

func testMetadataConfig(srv *httptest.Server, clock *time.Time) metadataConfig {
	cfg := newMetadataConfig([]MetadataFetcherOption{WithMetadataHTTPClient(srv.Client())})
	cfg.skipDefaultPolicy = true

	if clock != nil {
		cfg.now = func() time.Time { return *clock }
	}

	return cfg
}

func jsonHandler(hits *atomic.Int32, body string, headers map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)

		for k, v := range headers {
			w.Header().Set(k, v)
		}

		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}

		_, _ = w.Write([]byte(body))
	}
}

func TestTypeMetadataFetcher(t *testing.T) {
	const doc = `{"vct":"https://types.example/t","name":"T"}`

	t.Run("retrieves and processes", func(t *testing.T) {
		var hits atomic.Int32

		srv := httptest.NewTLSServer(jsonHandler(&hits, doc, nil))
		defer srv.Close()

		f := newTypeMetadataFetcher(allowAll, testMetadataConfig(srv, nil))

		got, err := f.TypeMetadata(context.Background(), srv.URL+"/t", "")
		if err != nil || string(got) != doc {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("resolves through ResolveTypeMetadata", func(t *testing.T) {
		var hits atomic.Int32

		mux := http.NewServeMux()

		srv := httptest.NewTLSServer(mux)
		defer srv.Close()

		mux.HandleFunc("/child", jsonHandler(&hits, `{"vct":"`+srv.URL+`/child","extends":"`+srv.URL+`/base"}`, nil))
		mux.HandleFunc("/base", jsonHandler(&hits, `{"vct":"`+srv.URL+`/base","claims":[{"path":["a"],"mandatory":true}]}`, nil))

		f := newTypeMetadataFetcher(allowAll, testMetadataConfig(srv, nil))

		m, err := ResolveTypeMetadata(context.Background(), f, srv.URL+"/child", "", 0)
		if err != nil || len(m.Claims) != 1 || hits.Load() != 2 {
			t.Fatalf("err = %v, metadata = %+v, hits = %d", err, m, hits.Load())
		}
	})

	t.Run("failures", func(t *testing.T) {
		var hits atomic.Int32

		mux := http.NewServeMux()

		srv := httptest.NewTLSServer(mux)
		defer srv.Close()

		mux.HandleFunc("/notfound", func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(doc)) // an error response is never the document (§3)
		})
		mux.HandleFunc("/html", jsonHandler(&hits, doc, map[string]string{"Content-Type": "text/html"}))
		mux.HandleFunc("/nocontenttype", func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)

			w.Header()["Content-Type"] = nil
			_, _ = w.Write([]byte(doc))
		})
		mux.HandleFunc("/big", jsonHandler(&hits, `{"vct":"urn:a:b","x":"`+strings.Repeat("a", 2<<10)+`"}`, nil))
		mux.HandleFunc("/charset", jsonHandler(&hits, doc, map[string]string{"Content-Type": "application/json; charset=utf-8"}))
		mux.HandleFunc("/redirect-http", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://types.example/t", http.StatusFound)
		})
		mux.HandleFunc("/redirect-elsewhere", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/t", http.StatusFound)
		})
		mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })

		cfg := testMetadataConfig(srv, nil)
		cfg.maxBytes = 1 << 10

		host := mustHost(t, srv.URL)
		f := newTypeMetadataFetcher(func(u *url.URL) error {
			if u.Host != host {
				return errors.New("host not approved")
			}

			return nil
		}, cfg)

		for path, wantErr := range map[string]bool{
			"/notfound": true, "/html": true, "/nocontenttype": true, "/big": true,
			"/redirect-http": true, "/redirect-elsewhere": true, "/loop": true, "/charset": false,
		} {
			_, err := f.TypeMetadata(context.Background(), srv.URL+path, "")
			if (err != nil) != wantErr {
				t.Errorf("%s: err = %v", path, err)
			}

			if err != nil && !errors.Is(err, ErrTypeMetadata) {
				t.Errorf("%s: error does not wrap ErrTypeMetadata: %v", path, err)
			}
		}
	})

	t.Run("the policy is consulted before any request", func(t *testing.T) {
		var hits atomic.Int32

		srv := httptest.NewTLSServer(jsonHandler(&hits, doc, nil))
		defer srv.Close()

		f := newTypeMetadataFetcher(func(*url.URL) error { return errors.New("not approved") }, testMetadataConfig(srv, nil))

		if _, err := f.TypeMetadata(context.Background(), srv.URL+"/t", ""); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}

		if hits.Load() != 0 {
			t.Fatal("the server was contacted")
		}
	})

	t.Run("no policy approves nothing", func(t *testing.T) {
		f := NewTypeMetadataFetcher(nil)

		if _, err := f.TypeMetadata(context.Background(), "https://types.example/t", ""); !errors.Is(err, ErrTypeMetadata) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("built-in rules apply even when the application approves everything", func(t *testing.T) {
		f := NewTypeMetadataFetcher(allowAll)

		for _, ref := range []string{
			"http://types.example/t",              // not https
			"https://127.0.0.1/t",                 // IP literal
			"https://[::1]/t",                     // IP literal
			"https://169.254.169.254/latest",      // cloud metadata
			"https://localhost/t",                 // local
			"https://intranet/t",                  // single label
			"https://db.internal/t",               // internal suffix
			"https://user:pass@types.example/t",   // userinfo
			"urn:example:eudi:pid",                // nothing to retrieve
			"types.example/t",                     // not absolute
			"ftp://types.example/t",               // not https
			"https:///t",                          // no host
			"file:///etc/passwd",                  // not https
			"data:application/json,{}",            // not https
			"https://xn--nxasmq6b.example/\x7f/t", // invalid URL
		} {
			if _, err := f.TypeMetadata(context.Background(), ref, ""); !errors.Is(err, ErrTypeMetadata) {
				t.Errorf("%q: err = %v", ref, err)
			}
		}
	})

	t.Run("the default client refuses non-global addresses", func(t *testing.T) {
		var hits atomic.Int32

		srv := httptest.NewTLSServer(jsonHandler(&hits, doc, nil))
		defer srv.Close()

		// Host rules off, default client on: only the dial guard stands
		// between the URL and the loopback server.
		cfg := newMetadataConfig(nil)
		cfg.skipDefaultPolicy = true

		f := newTypeMetadataFetcher(allowAll, cfg)

		_, err := f.TypeMetadata(context.Background(), srv.URL+"/t", "")
		if !errors.Is(err, ErrTypeMetadata) || !strings.Contains(err.Error(), "not globally reachable") {
			t.Fatalf("err = %v", err)
		}

		if hits.Load() != 0 {
			t.Fatal("the server was contacted")
		}
	})
}

func mustHost(t testing.TB, raw string) string {
	t.Helper()

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	return u.Host
}

func TestTypeMetadataFetcherCaching(t *testing.T) {
	const doc = `{"vct":"https://types.example/t"}`

	fetch := func(t *testing.T, headers map[string]string, integrity string, calls int, maxCache *time.Duration) int32 {
		t.Helper()

		var hits atomic.Int32

		srv := httptest.NewTLSServer(jsonHandler(&hits, doc, headers))
		defer srv.Close()

		now := time.Unix(1_800_000_000, 0)
		cfg := testMetadataConfig(srv, &now)

		if maxCache != nil {
			cfg.maxCache = *maxCache
		}

		f := newTypeMetadataFetcher(allowAll, cfg)

		for range calls {
			if _, err := f.TypeMetadata(context.Background(), srv.URL+"/t", integrity); err != nil {
				t.Fatal(err)
			}

			now = now.Add(time.Second)
		}

		return hits.Load()
	}

	zero := time.Duration(0)

	if n := fetch(t, map[string]string{"Cache-Control": "max-age=60"}, "", 3, nil); n != 1 {
		t.Errorf("max-age: %d requests, want 1", n)
	}

	if n := fetch(t, nil, "", 3, nil); n != 3 {
		t.Errorf("no cache headers: %d requests, want 3", n)
	}

	if n := fetch(t, map[string]string{"Cache-Control": "no-store, max-age=60"}, "", 3, nil); n != 3 {
		t.Errorf("no-store: %d requests, want 3", n)
	}

	if n := fetch(t, map[string]string{"Cache-Control": "max-age=60"}, "", 3, &zero); n != 3 {
		t.Errorf("caching disabled: %d requests, want 3", n)
	}

	// With integrity metadata the content is pinned: caching headers do not
	// matter (§5.3.4).
	if n := fetch(t, map[string]string{"Cache-Control": "no-store"}, "sha256-AAAA", 3, nil); n != 1 {
		t.Errorf("pinned: %d requests, want 1", n)
	}

	short := 2 * time.Second
	if n := fetch(t, map[string]string{"Cache-Control": "max-age=3600"}, "", 5, &short); n != 3 {
		t.Errorf("capped lifetime: %d requests, want 3", n)
	}
}

func TestMetadataCacheIsBounded(t *testing.T) {
	var c metadataCache

	now := time.Unix(1_800_000_000, 0)

	for i := range maxMetadataCacheEntries + 50 {
		c.put(string(rune('a'+i%26))+strings.Repeat("x", i), []byte("v"), now.Add(time.Hour))
	}

	if len(c.entries) != maxMetadataCacheEntries {
		t.Fatalf("%d entries", len(c.entries))
	}

	c.put("again", []byte("1"), now.Add(time.Hour))
	c.put("again", []byte("2"), now.Add(time.Hour)) // replacing does not evict

	if got, ok := c.get("again", now); !ok || string(got) != "2" {
		t.Fatal("replaced entry lost")
	}

	if _, ok := c.get("again", now.Add(2*time.Hour)); ok {
		t.Fatal("expired entry served")
	}
}

func TestIsGloballyReachable(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "93.184.216.34": true, "2606:4700:4700::1111": true, "::ffff:8.8.8.8": true,
		"127.0.0.1": false, "127.255.255.254": false, "10.0.0.1": false, "172.16.0.1": false, "172.31.255.255": false,
		"192.168.1.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "0.1.2.3": false,
		"224.0.0.1": false, "255.255.255.255": false, "198.18.0.1": false, "192.0.2.1": false, "198.51.100.7": false,
		"203.0.113.9": false, "240.0.0.1": false, "192.0.0.8": false,
		"::1": false, "::": false, "fe80::1": false, "fe80::1%eth0": false, "fc00::1": false, "fd12:3456::1": false,
		"ff02::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::7f00:1": false,
		"2001:db8::1": false, "2002:7f00:1::": false, "2001::1": false, "100::1": false, "fec0::1": false,
	} {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}

		if got := isGloballyReachable(a); got != want {
			t.Errorf("isGloballyReachable(%s) = %v, want %v", addr, got, want)
		}
	}

	if isGloballyReachable(netip.Addr{}) {
		t.Error("the zero address is reachable")
	}
}

func TestIssuerMetadataURL(t *testing.T) {
	ok := map[string]string{
		"https://example.com":                  "https://example.com/.well-known/jwt-vc-issuer",
		"https://example.com/":                 "https://example.com/.well-known/jwt-vc-issuer",
		"https://example.com/tenant/1234":      "https://example.com/.well-known/jwt-vc-issuer/tenant/1234",
		"https://example.com/tenant/1234/":     "https://example.com/.well-known/jwt-vc-issuer/tenant/1234",
		"https://example.com:8443/issuer":      "https://example.com:8443/.well-known/jwt-vc-issuer/issuer",
		"HTTPS://example.com/Issuer":           "https://example.com/.well-known/jwt-vc-issuer/Issuer",
		"https://example.com/a%2Fb":            "https://example.com/.well-known/jwt-vc-issuer/a%2Fb",
		"https://example.com/a/b.c/d..e/.f/g.": "https://example.com/.well-known/jwt-vc-issuer/a/b.c/d..e/.f/g.",
	}

	for iss, want := range ok {
		got, err := IssuerMetadataURL(iss)
		if err != nil || got != want {
			t.Errorf("IssuerMetadataURL(%q) = %q, %v; want %q", iss, got, err, want)
		}
	}

	for _, iss := range []string{
		"", "example.com", "http://example.com", "ftp://example.com", "https://", "https:///x", "urn:example:issuer",
		"https://example.com?x=1", "https://example.com/?", "https://example.com#f", "https://example.com/a#",
		"https://example.com/a/../b", "https://example.com/./a", "https://example.com/a/..", "https://example.com/%2e%2e/a",
		"https://example.com/a/%2E/b", "https://user@example.com", "https://exa mple.com", "\x7fhttps://example.com",
	} {
		if got, err := IssuerMetadataURL(iss); !errors.Is(err, ErrInvalidSDJWTVC) {
			t.Errorf("IssuerMetadataURL(%q) = %q, %v; want an error", iss, got, err)
		}
	}
}

// issuerServer serves JWT VC Issuer Metadata at the well-known path for the
// issuer path suffix, with the given metadata body builder.
type issuerServer struct {
	*httptest.Server
	hits    atomic.Int32
	jwksHit atomic.Int32
}

func newIssuerServer(t testing.TB, suffix string, metadata func(base string) string, jwks string, headers map[string]string) *issuerServer {
	t.Helper()

	s := &issuerServer{}
	mux := http.NewServeMux()
	s.Server = httptest.NewTLSServer(mux)

	t.Cleanup(s.Close)

	mux.HandleFunc("/.well-known/jwt-vc-issuer"+suffix, func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)

		for k, v := range headers {
			w.Header().Set(k, v)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(metadata(s.URL + suffix)))
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		s.jwksHit.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwks))
	})

	return s
}

func jwksJSON(t testing.TB, fx sdFixture) string {
	t.Helper()

	key, ok, err := fx.issuerKeys.Lookup(context.Background(), "issuer-1")
	if err != nil || !ok {
		t.Fatal("no issuer key")
	}

	raw, err := json.Marshal(NewKeySet(key))
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}

func TestIssuerMetadataResolver(t *testing.T) {
	fx := newSDFixture(t)
	jwks := jwksJSON(t, fx)

	for _, suffix := range []string{"", "/tenant/1"} {
		t.Run("inline jwks"+suffix, func(t *testing.T) {
			s := newIssuerServer(t, suffix, func(base string) string { return `{"issuer":"` + base + `","jwks":` + jwks + `}` }, "", nil)
			r := newIssuerMetadataResolver(allowAll, testMetadataConfig(s.Server, nil))

			claims := vcClaims()
			claims["iss"] = s.URL + suffix
			issued := vcIssued(t, fx, claims, SDOptions{Disclosable: []string{"/email"}})

			keys, iss, err := r.KeysFor(context.Background(), issued.String())
			if err != nil || iss != s.URL+suffix {
				t.Fatalf("KeysFor: iss = %q, err = %v", iss, err)
			}

			var got map[string]any

			_, err = VerifySDJWTVC(context.Background(), issued.String(), &got, keys,
				VCVerifyOptions{AcceptedTypes: []string{vcTestType}, SDVerifyOptions: SDVerifyOptions{AsHolder: true}},
				WithAllowedAlgorithms(Ed25519), WithIssuer(iss), sdClock())
			if err != nil {
				t.Fatalf("verify with the Issuer's own keys: %v", err)
			}
		})
	}

	t.Run("jwks_uri", func(t *testing.T) {
		s := newIssuerServer(t, "", func(base string) string { return `{"issuer":"` + base + `","jwks_uri":"` + base + `/jwks"}` }, jwks, nil)
		r := newIssuerMetadataResolver(allowAll, testMetadataConfig(s.Server, nil))

		keys, err := r.Keys(context.Background(), s.URL)
		if err != nil {
			t.Fatal(err)
		}

		if _, ok, err := keys.Lookup(context.Background(), "issuer-1"); err != nil || !ok {
			t.Fatalf("key lookup: %v %v", ok, err)
		}

		if s.jwksHit.Load() != 1 {
			t.Fatalf("jwks fetched %d times", s.jwksHit.Load())
		}
	})

	t.Run("jwks_uri is checked by the policy", func(t *testing.T) {
		s := newIssuerServer(t, "", func(base string) string {
			return `{"issuer":"` + base + `","jwks_uri":"https://attacker.example/jwks"}`
		}, jwks, nil)

		host := mustHost(t, s.URL)
		r := newIssuerMetadataResolver(func(u *url.URL) error {
			if u.Host != host {
				return errors.New("host not approved")
			}

			return nil
		}, testMetadataConfig(s.Server, nil))

		if _, err := r.Keys(context.Background(), s.URL); !errors.Is(err, ErrKeyFetch) {
			t.Fatalf("err = %v", err)
		}
	})

	bad := map[string]func(base string) string{
		"issuer differs":     func(base string) string { return `{"issuer":"https://other.example","jwks":` + jwks + `}` },
		"issuer has a slash": func(base string) string { return `{"issuer":"` + base + `/","jwks":` + jwks + `}` },
		"no issuer":          func(string) string { return `{"jwks":` + jwks + `}` },
		"both jwks and uri": func(base string) string {
			return `{"issuer":"` + base + `","jwks":` + jwks + `,"jwks_uri":"` + base + `/jwks"}`
		},
		"neither":           func(base string) string { return `{"issuer":"` + base + `"}` },
		"jwks is not a set": func(base string) string { return `{"issuer":"` + base + `","jwks":{"keys":"x"}}` },
		"not an object":     func(string) string { return `[]` },
		"duplicate issuer": func(base string) string {
			return `{"issuer":"` + base + `","issuer":"` + base + `","jwks":` + jwks + `}`
		},
		"jwks_uri not a url":  func(base string) string { return `{"issuer":"` + base + `","jwks_uri":"://"}` },
		"jwks_uri over http":  func(base string) string { return `{"issuer":"` + base + `","jwks_uri":"http://x.example/jwks"}` },
		"empty metadata body": func(string) string { return `` },
	}

	for name, metadata := range bad {
		t.Run(name, func(t *testing.T) {
			s := newIssuerServer(t, "", metadata, jwks, nil)
			r := newIssuerMetadataResolver(allowAll, testMetadataConfig(s.Server, nil))

			if _, err := r.Keys(context.Background(), s.URL); !errors.Is(err, ErrKeyFetch) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	t.Run("issuer rules and policy before any request", func(t *testing.T) {
		s := newIssuerServer(t, "", func(base string) string { return `{"issuer":"` + base + `","jwks":` + jwks + `}` }, "", nil)

		denied := newIssuerMetadataResolver(func(*url.URL) error { return errors.New("no") }, testMetadataConfig(s.Server, nil))
		if _, err := denied.Keys(context.Background(), s.URL); !errors.Is(err, ErrKeyFetch) {
			t.Fatalf("err = %v", err)
		}

		if _, err := denied.Keys(context.Background(), "http://example.com"); !errors.Is(err, ErrInvalidSDJWTVC) {
			t.Fatalf("err = %v", err)
		}

		if s.hits.Load() != 0 {
			t.Fatal("the server was contacted")
		}

		nothing := NewIssuerMetadataResolver(nil)
		if _, err := nothing.Keys(context.Background(), "https://issuer.example"); !errors.Is(err, ErrKeyFetch) {
			t.Fatalf("err = %v", err)
		}

		// The default rules reject an IP-literal issuer even if approved.
		builtin := NewIssuerMetadataResolver(allowAll)
		if _, err := builtin.Keys(context.Background(), "https://127.0.0.1"); !errors.Is(err, ErrKeyFetch) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("caching follows Cache-Control, capped", func(t *testing.T) {
		now := time.Unix(1_800_000_000, 0)

		s := newIssuerServer(t, "", func(base string) string { return `{"issuer":"` + base + `","jwks":` + jwks + `}` }, "", map[string]string{"Cache-Control": "max-age=30"})
		r := newIssuerMetadataResolver(allowAll, testMetadataConfig(s.Server, &now))

		for range 3 {
			if _, err := r.Keys(context.Background(), s.URL); err != nil {
				t.Fatal(err)
			}
		}

		if s.hits.Load() != 1 {
			t.Fatalf("%d requests within max-age", s.hits.Load())
		}

		now = now.Add(31 * time.Second)

		if _, err := r.Keys(context.Background(), s.URL); err != nil || s.hits.Load() != 2 {
			t.Fatalf("after expiry: err = %v, %d requests", err, s.hits.Load())
		}

		noCache := newIssuerServer(t, "", func(base string) string { return `{"issuer":"` + base + `","jwks":` + jwks + `}` }, "", nil)
		r = newIssuerMetadataResolver(allowAll, testMetadataConfig(noCache.Server, &now))

		for range 2 {
			if _, err := r.Keys(context.Background(), noCache.URL); err != nil {
				t.Fatal(err)
			}
		}

		if noCache.hits.Load() != 2 {
			t.Fatalf("without Cache-Control: %d requests", noCache.hits.Load())
		}
	})

	t.Run("wrong key does not verify", func(t *testing.T) {
		other := newSDFixture(t)
		s := newIssuerServer(t, "", func(base string) string { return `{"issuer":"` + base + `","jwks":` + jwksJSON(t, other) + `}` }, "", nil)
		r := newIssuerMetadataResolver(allowAll, testMetadataConfig(s.Server, nil))

		claims := vcClaims()
		claims["iss"] = s.URL
		issued := vcIssued(t, fx, claims, SDOptions{}) // signed by fx, not by the key the metadata lists

		keys, iss, err := r.KeysFor(context.Background(), issued.String())
		if err != nil {
			t.Fatal(err)
		}

		_, _, err = (sdFixture{issuerKeys: keys}).verifyVC(issued.String(), VCVerifyOptions{AcceptAnyType: true}, WithIssuer(iss))
		if err == nil {
			t.Fatal("a credential signed by another key was accepted")
		}
	})
}

func TestIssuerMetadataKeysForRejects(t *testing.T) {
	fx := newSDFixture(t)
	r := NewIssuerMetadataResolver(allowAll)

	forged := func(payload string) string {
		return fx.forgeVC(t, payload)
	}

	for name, sd := range map[string]string{
		"not an SD-JWT":     "a.b.c",
		"no iss":            forged(`{"vct":"` + vcTestType + `"}`),
		"iss not a string":  forged(`{"iss":1,"vct":"` + vcTestType + `"}`),
		"iss over http":     forged(`{"iss":"http://issuer.example","vct":"` + vcTestType + `"}`),
		"iss not a URL":     forged(`{"iss":"issuer","vct":"` + vcTestType + `"}`),
		"payload not JSON":  SDJWT{IssuerSigned: "e30.bm90IGpzb24.c2ln"}.String(),
		"payload not b64":   SDJWT{IssuerSigned: "e30.%%%.c2ln"}.String(),
		"not three parts":   SDJWT{IssuerSigned: "e30.e30"}.String(),
		"iss with fragment": forged(`{"iss":"https://issuer.example#x","vct":"` + vcTestType + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := r.KeysFor(context.Background(), sd); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestMetadataFetcherOptions(t *testing.T) {
	cfg := newMetadataConfig([]MetadataFetcherOption{
		WithMetadataMaxBytes(10), WithMetadataMaxCacheDuration(-time.Second), nil,
	})

	if cfg.maxBytes != 10 || cfg.maxCache != 0 || cfg.client == nil {
		t.Fatalf("config = %+v", cfg)
	}

	if cfg = newMetadataConfig([]MetadataFetcherOption{WithMetadataMaxBytes(-1), WithMetadataMaxCacheDuration(time.Minute)}); cfg.maxBytes != defaultMetadataMaxBytes || cfg.maxCache != time.Minute {
		t.Fatalf("config = %+v", cfg)
	}
}
