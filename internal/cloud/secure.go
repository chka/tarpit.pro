// This file enforces that the agent's bearer secret only ever travels over TLS.

package cloud

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"
)

// insecureURLsAllowed is a development-only escape hatch for pointing an agent
// at a local plain-HTTP platform. Production agents never set it.
func insecureURLsAllowed() bool {
	return os.Getenv("TARPIT_ALLOW_INSECURE_URLS") == "1"
}

// RequireSecureURL rejects any platform URL that would carry the agent's
// bearer secret in cleartext. It is applied to configured URLs, to the receiver
// list the platform supplies and, through secureTransport, to every request.
func RequireSecureURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid platform URL: %w", err)
	}
	if u.Scheme == "https" || u.Scheme == "wss" || insecureURLsAllowed() {
		return nil
	}
	return fmt.Errorf("refusing non-TLS platform URL %q (scheme %q)", u.Redacted(), u.Scheme)
}

type secureTransport struct {
	inner http.RoundTripper
}

// newSecureTransport wraps inner (or http.DefaultTransport) so every request,
// including redirects, is refused unless it goes over TLS. Checking in the
// transport rather than at call sites matters for redirects: net/http follows
// them internally and copies the Authorization header to same-host targets, so
// an https URL that redirected to http would otherwise leak the secret.
func newSecureTransport(inner http.RoundTripper) http.RoundTripper {
	if inner == nil {
		inner = http.DefaultTransport
	}
	return &secureTransport{inner: inner}
}

func (t *secureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := RequireSecureURL(req.URL.String()); err != nil {
		// The RoundTripper contract requires closing the body even on error.
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return t.inner.RoundTrip(req)
}

// NewSecureHTTPClient returns an HTTP client that refuses any request, including a
// redirect, that would leave TLS.
func NewSecureHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: newSecureTransport(nil)}
}
