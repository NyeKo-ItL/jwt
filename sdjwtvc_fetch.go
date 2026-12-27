package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NyeKo-ItL/jwt/internal/b64"
)

// Retrieval of SD-JWT VC documents over HTTPS (draft-ietf-oauth-sd-jwt-vc-28
// §3, §4, §5.3, §7.1).
//
// The URLs come from untrusted input: the "iss" and "vct" of a credential and
// the "extends" and "jwks_uri" of documents it leads to. Three layers keep
// them from steering the Verifier:
//
//  1. Nothing is retrieved unless the application builds a fetcher, and the
//     fetcher asks the application's URLPolicy about every URL first. There is
//     no default that follows a URL from a token.
//  2. Each URL must be https, free of userinfo and not a local, internal or
//     IP-literal host: the same rules as KeyFetcher, applied on every
//     redirect.
//  3. The default HTTP client refuses to connect to any address that is not
//     globally reachable (loopback, private-use, link-local, carrier-grade
//     NAT, documentation and the other IANA special-purpose ranges). The check
//     runs on the address actually dialed, so DNS rebinding and names that
//     resolve to internal addresses cannot get past it.
//
// Retrievals are time- and size-bound, accept only 200 responses with an
// application/json body, and are cached by integrity metadata when there is
// one and by Cache-Control otherwise.

const (
	defaultMetadataMaxBytes = 256 << 10
	defaultMetadataMaxCache = time.Hour
	maxMetadataCacheEntries = 256
)

// MetadataFetcherOption configures TypeMetadataFetcher and
// IssuerMetadataResolver.
type MetadataFetcherOption func(*metadataConfig)

type metadataConfig struct {
	client   *http.Client
	maxBytes int64
	maxCache time.Duration
	now      func() time.Time
	// publicOnly is false only in tests, which talk to loopback servers.
	skipDefaultPolicy bool
}

// WithMetadataHTTPClient replaces the default HTTP client, which only connects
// to globally reachable addresses. A custom client must provide its own
// protection against connections to internal addresses (§7.1). The client is
// copied, and HTTPS and the URL policy are enforced on its redirects.
func WithMetadataHTTPClient(c *http.Client) MetadataFetcherOption {
	return func(cfg *metadataConfig) { cfg.client = c }
}

// WithMetadataMaxBytes bounds a retrieved document; the default is 256 KiB.
func WithMetadataMaxBytes(n int64) MetadataFetcherOption {
	return func(cfg *metadataConfig) {
		if n > 0 {
			cfg.maxBytes = n
		}
	}
}

// WithMetadataMaxCacheDuration caps how long a response is reused, whatever
// its Cache-Control says; the default is one hour. A document with integrity
// metadata is cached until evicted only up to this duration too, so that a
// server cannot pin it. Zero disables caching.
func WithMetadataMaxCacheDuration(d time.Duration) MetadataFetcherOption {
	return func(cfg *metadataConfig) { cfg.maxCache = max(d, 0) }
}

func newMetadataConfig(opts []MetadataFetcherOption) metadataConfig {
	cfg := metadataConfig{maxBytes: defaultMetadataMaxBytes, maxCache: defaultMetadataMaxCache, now: time.Now}

	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}

	if cfg.client == nil {
		cfg.client = newPublicOnlyClient()
	}

	return cfg
}

// metadataPolicy combines the application's approval with the SSRF rules of
// §7.1 that need no DNS: https, no userinfo, no local or IP-literal host.
func metadataPolicy(allow URLPolicy, skipDefault bool) URLPolicy {
	return func(u *url.URL) error {
		if !skipDefault {
			if err := defaultURLPolicy(u); err != nil {
				return err
			}
		}

		return allow(u)
	}
}

// newPublicOnlyClient returns an HTTP client that connects only to globally
// reachable addresses. The address is checked in the dialer's Control
// function, after name resolution and for the exact address about to be
// connected, so a hostname cannot be validated against one address and dialed
// at another. Environment proxies are ignored.
func newPublicOnlyClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("unparseable address %q", address)
			}

			if !isGloballyReachable(ap.Addr()) {
				return fmt.Errorf("address %s is not globally reachable", ap.Addr())
			}

			return nil
		},
	}

	return &http.Client{
		Timeout: defaultFetcherTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
			ForceAttemptHTTP2:     true,
		},
	}
}

// nonGlobalPrefixes are the IANA special-purpose ranges that are not globally
// reachable, beyond what netip's predicates already cover.
var nonGlobalPrefixes = mustPrefixes(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/32", "2001:2::/48", "2001:db8::/32", "2002::/16", "3fff::/20",
	"fc00::/7", "fe80::/10", "fec0::/10",
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}

	return out
}

// isGloballyReachable reports whether a is a unicast address that is not in an
// IANA special-purpose range. IPv4-mapped IPv6 addresses are judged as IPv4.
func isGloballyReachable(a netip.Addr) bool {
	a = a.Unmap().WithZone("")

	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}

	for _, p := range nonGlobalPrefixes {
		if p.Contains(a) {
			return false
		}
	}

	return true
}

// metadataCache is a small bounded cache of retrieved documents.
type metadataCache struct {
	mu      sync.Mutex
	entries map[string]metadataEntry
	order   []string
}

type metadataEntry struct {
	body    []byte
	expires time.Time
}

func (c *metadataCache) get(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[key]
	if !ok || !now.Before(e.expires) {
		return nil, false
	}

	return e.body, true
}

func (c *metadataCache) put(key string, body []byte, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries == nil {
		c.entries = map[string]metadataEntry{}
	}

	if _, exists := c.entries[key]; !exists {
		if len(c.order) >= maxMetadataCacheEntries {
			delete(c.entries, c.order[0])
			c.order = c.order[1:]
		}

		c.order = append(c.order, key)
	}

	c.entries[key] = metadataEntry{body: body, expires: expires}
}

// metadataGet retrieves one JSON document under policy and the cache rules.
// key identifies the document in the cache; an empty key disables caching. A
// pinned document has integrity metadata, which identifies its content, so it
// may be reused whatever its caching headers say (§5.3.4).
func metadataGet(ctx context.Context, cfg metadataConfig, client *http.Client, cache *metadataCache, policy URLPolicy, uri, key string, pinned bool) ([]byte, error) {
	now := cfg.now()

	if key != "" {
		if body, ok := cache.get(key, now); ok {
			return body, nil
		}
	}

	body, header, err := getCapped(ctx, client, uri, "application/json", cfg.maxBytes, policy)
	if err != nil {
		return nil, err
	}

	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return nil, fmt.Errorf("%w: the response is not application/json", ErrKeyFetch)
	}

	if key != "" && cfg.maxCache > 0 {
		cc := parseCacheControl(header.Values("Cache-Control"))

		switch {
		case pinned:
			cache.put(key, body, now.Add(cfg.maxCache))
		case !cc.noStore && !cc.noCache && cc.hasMaxAge && cc.maxAge > 0:
			cache.put(key, body, now.Add(min(cc.maxAge, cfg.maxCache)))
		}
	}

	return body, nil
}

// TypeMetadataFetcher retrieves Type Metadata documents over HTTPS from the
// URL a "vct" or "extends" value names (§5.3.1). It is a TypeMetadataSource.
//
// A "vct" is attacker-controlled input, so the fetcher only requests a URL
// that the application's policy approves, typically by listing the hosts of the
// ecosystems it trusts. A type that is not an approved HTTPS URL is not
// fetched and processing fails, which the Verifier may combine with a
// TypeMetadataSet for the types it knows (§5.3.2, §5.3.4).
type TypeMetadataFetcher struct {
	cfg    metadataConfig
	client *http.Client
	policy URLPolicy
	cache  metadataCache
}

// NewTypeMetadataFetcher returns a fetcher that requests only the URLs allow
// approves. allow is required and is applied after the built-in rules (https
// only, no userinfo, no local, internal or IP-literal host), for the first
// request and for every redirect. To approve hosts: return nil for them and an
// error otherwise.
func NewTypeMetadataFetcher(allow URLPolicy, opts ...MetadataFetcherOption) *TypeMetadataFetcher {
	return newTypeMetadataFetcher(allow, newMetadataConfig(opts))
}

func newTypeMetadataFetcher(allow URLPolicy, cfg metadataConfig) *TypeMetadataFetcher {
	if allow == nil {
		allow = func(*url.URL) error { return errors.New("no URL is approved") }
	}

	policy := metadataPolicy(allow, cfg.skipDefaultPolicy)

	return &TypeMetadataFetcher{cfg: cfg, policy: policy, client: safeHTTPClient(cfg.client, policy)}
}

// TypeMetadata implements TypeMetadataSource. The reference must be an
// absolute HTTPS URL that the policy approves.
func (f *TypeMetadataFetcher) TypeMetadata(ctx context.Context, reference, integrity string) ([]byte, error) {
	u, err := url.Parse(reference)
	if err != nil || u.Scheme == "" {
		return nil, fmt.Errorf("%w: %q is not a URL, so there is nothing to retrieve (§5.3.1)", ErrTypeMetadata, reference)
	}

	if err := validateURL(u, f.policy); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTypeMetadata, err)
	}

	// A document with integrity metadata is identified by its content, so
	// the cache is keyed by both (§5.3.4); otherwise HTTP caching decides.
	key := reference + "\x00" + integrity

	body, err := metadataGet(ctx, f.cfg, f.client, &f.cache, f.policy, reference, key, integrity != "")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTypeMetadata, err)
	}

	return body, nil
}

// IssuerMetadataURL returns the location of the JWT VC Issuer Metadata of
// issuer (§4): "/.well-known/jwt-vc-issuer" inserted between the host and the
// path, after removing a terminating "/". The issuer must be an HTTPS URL with
// no query, fragment or dot-segments in its path.
func IssuerMetadataURL(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return "", fmt.Errorf("%w: iss is not a URL: %w", ErrInvalidSDJWTVC, err)
	}

	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(issuer, "#") {
		return "", fmt.Errorf("%w: iss must be an https URL with host and optional port and path, without query or fragment (§4)", ErrInvalidSDJWTVC)
	}

	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "." || seg == ".." || strings.EqualFold(seg, "%2e") || strings.EqualFold(seg, "%2e%2e") {
			return "", fmt.Errorf("%w: iss has a dot-segment in its path (§4)", ErrInvalidSDJWTVC)
		}
	}

	path := strings.TrimSuffix(u.EscapedPath(), "/")

	return u.Scheme + "://" + u.Host + "/.well-known/jwt-vc-issuer" + path, nil
}

// IssuerMetadataResolver finds an Issuer's verification keys with the JWT VC
// Issuer Metadata mechanism (§2.5, §4): it retrieves the metadata of an HTTPS
// "iss", checks that its "issuer" is identical, and returns the keys of its
// "jwks" or "jwks_uri".
//
// Whether an Issuer may be contacted at all is the application's decision
// (§2.5, §7.3): the resolver requests only URLs the policy approves, which is
// where an application lists the Issuers it trusts. An "iss" taken from a token
// and a "jwks_uri" taken from metadata are untrusted until then.
type IssuerMetadataResolver struct {
	cfg    metadataConfig
	client *http.Client
	policy URLPolicy

	mu        sync.Mutex
	providers map[string]*issuerProvider
}

type issuerProvider struct {
	keys    KeyProvider
	expires time.Time
}

// NewIssuerMetadataResolver returns a resolver that contacts only the URLs
// allow approves, with the same built-in rules and options as
// NewTypeMetadataFetcher. The policy sees the well-known metadata URL and then
// the "jwks_uri".
func NewIssuerMetadataResolver(allow URLPolicy, opts ...MetadataFetcherOption) *IssuerMetadataResolver {
	return newIssuerMetadataResolver(allow, newMetadataConfig(opts))
}

func newIssuerMetadataResolver(allow URLPolicy, cfg metadataConfig) *IssuerMetadataResolver {
	if allow == nil {
		allow = func(*url.URL) error { return errors.New("no URL is approved") }
	}

	policy := metadataPolicy(allow, cfg.skipDefaultPolicy)

	return &IssuerMetadataResolver{
		cfg: cfg, policy: policy, client: safeHTTPClient(cfg.client, policy),
		providers: map[string]*issuerProvider{},
	}
}

// KeysFor returns the keys to verify serialization with, and the Issuer they
// belong to. It reads "iss" from the unverified payload only to know where to
// look: the keys come from that Issuer's own metadata, and the signature check
// that follows is what binds the token to them. Pass the returned issuer to
// WithIssuer so that the credential is rejected unless it names this Issuer.
func (r *IssuerMetadataResolver) KeysFor(ctx context.Context, serialization string) (KeyProvider, string, error) {
	sd, err := ParseSDJWT(serialization)
	if err != nil {
		return nil, "", err
	}

	iss, err := unverifiedIssuer(sd.IssuerSigned)
	if err != nil {
		return nil, "", err
	}

	keys, err := r.Keys(ctx, iss)
	if err != nil {
		return nil, "", err
	}

	return keys, iss, nil
}

func unverifiedIssuer(compact string) (string, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("%w: not a compact JWS", ErrMalformedToken)
	}

	raw, err := b64.Decode(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: payload: %w", ErrMalformedToken, err)
	}

	var claims struct {
		Issuer string `json:"iss"`
	}

	if err := decodeObject(raw, &claims); err != nil {
		return "", fmt.Errorf("%w: payload JSON: %w", ErrMalformedToken, err)
	}

	if claims.Issuer == "" {
		return "", fmt.Errorf("%w: the credential has no \"iss\", so its metadata cannot be located (§4)", ErrInvalidSDJWTVC)
	}

	return claims.Issuer, nil
}

// Keys returns a KeyProvider for issuer (§4.1-§4.3). The metadata is
// refetched when its Cache-Control expires, capped by
// WithMetadataMaxCacheDuration. Failures wrap ErrKeyFetch.
func (r *IssuerMetadataResolver) Keys(ctx context.Context, issuer string) (KeyProvider, error) {
	wellKnown, err := IssuerMetadataURL(issuer)
	if err != nil {
		return nil, err
	}

	now := r.cfg.now()

	r.mu.Lock()
	cached := r.providers[issuer]
	r.mu.Unlock()

	if cached != nil && now.Before(cached.expires) {
		return cached.keys, nil
	}

	u, err := url.Parse(wellKnown)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyFetch, err)
	}

	if err := validateURL(u, r.policy); err != nil {
		return nil, err
	}

	body, header, err := getCapped(ctx, r.client, wellKnown, "application/json", r.cfg.maxBytes, r.policy)
	if err != nil {
		return nil, err
	}

	if mt, _, perr := mime.ParseMediaType(header.Get("Content-Type")); perr != nil || !strings.EqualFold(mt, "application/json") {
		return nil, fmt.Errorf("%w: the issuer metadata response is not application/json", ErrKeyFetch)
	}

	keys, err := r.providerFromMetadata(body, issuer)
	if err != nil {
		return nil, err
	}

	ttl := time.Duration(0)

	if cc := parseCacheControl(header.Values("Cache-Control")); !cc.noStore && !cc.noCache && cc.hasMaxAge {
		ttl = min(cc.maxAge, r.cfg.maxCache)
	}

	r.mu.Lock()
	if len(r.providers) >= maxMetadataCacheEntries {
		clear(r.providers)
	}

	r.providers[issuer] = &issuerProvider{keys: keys, expires: now.Add(ttl)}
	r.mu.Unlock()

	return keys, nil
}

// providerFromMetadata validates a metadata document (§4.2, §4.3) and returns
// its keys.
func (r *IssuerMetadataResolver) providerFromMetadata(body []byte, issuer string) (KeyProvider, error) {
	var doc struct {
		Issuer  string          `json:"issuer"`
		JWKSURI string          `json:"jwks_uri"`
		JWKS    json.RawMessage `json:"jwks"`
	}

	if err := decodeObject(body, &doc); err != nil {
		return nil, fmt.Errorf("%w: issuer metadata: %w", ErrKeyFetch, err)
	}

	// §4.3: if "issuer" differs from "iss", the data MUST NOT be used.
	if doc.Issuer != issuer {
		return nil, fmt.Errorf("%w: the issuer metadata names issuer %q, not %q (§4.3)", ErrKeyFetch, doc.Issuer, issuer)
	}

	hasURI, hasJWKS := doc.JWKSURI != "", len(doc.JWKS) != 0

	switch {
	case hasURI == hasJWKS:
		return nil, fmt.Errorf("%w: the issuer metadata must have exactly one of jwks_uri and jwks (§4.2)", ErrKeyFetch)
	case hasJWKS:
		set, err := ParseKeySet(doc.JWKS)
		if err != nil {
			return nil, fmt.Errorf("%w: jwks: %w", ErrKeyFetch, err)
		}

		return set, nil
	}

	u, err := url.Parse(doc.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("%w: jwks_uri: %w", ErrKeyFetch, err)
	}

	if err := validateURL(u, r.policy); err != nil {
		return nil, err
	}

	return NewKeyFetcher(doc.JWKSURI, WithHTTPClient(r.client), WithURLPolicy(r.policy), WithMaxResponseBytes(r.cfg.maxBytes)), nil
}
