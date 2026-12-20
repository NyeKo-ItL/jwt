package jwt

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJWKSHandlerMethods(t *testing.T) {
	keys := NewKeySet()

	for _, tc := range []struct {
		method string
		status int
		body   string
	}{
		{http.MethodGet, http.StatusOK, `{"keys":[]}`},
		{http.MethodHead, http.StatusOK, ""},
		{http.MethodPost, http.StatusMethodNotAllowed, "method not allowed\n"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			rec := httptest.NewRecorder()
			keys.JWKSHandler().ServeHTTP(rec, httptest.NewRequest(tc.method, "/keys", nil))

			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Fatalf("response: %d %q", rec.Code, rec.Body.String())
			}

			if tc.status == http.StatusOK && rec.Header().Get("Content-Type") != "application/jwk-set+json" {
				t.Fatalf("content type: %s", rec.Header().Get("Content-Type"))
			}

			if tc.status == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("allow: %s", rec.Header().Get("Allow"))
			}
		})
	}
}

func TestJWKSHandlerNilSet(t *testing.T) {
	var keys *KeySet

	rec := httptest.NewRecorder()
	keys.JWKSHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/keys", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status: %d", rec.Code)
	}
}
