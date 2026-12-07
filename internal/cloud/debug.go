// This file implements opt-in wire logging for troubleshooting. It is off
// unless TARPIT_DEBUG=1 is set in the agent's environment.

package cloud

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

const maxDebugBody = 4096 // 4KB max body in debug output

// DebugEnabled returns true when TARPIT_DEBUG=1 is set
func DebugEnabled() bool {
	return os.Getenv("TARPIT_DEBUG") == "1"
}

// debugLog prints a debug message with a [WS] prefix when TARPIT_DEBUG=1.
// Off by default: it logs full stream payloads (whitelists, bans, commands).
func debugLog(format string, args ...interface{}) {
	if !DebugEnabled() {
		return
	}
	log.Printf("[WS] "+format, args...)
}

// debugTransport wraps an http.RoundTripper and logs requests/responses.
// Credentials in headers are redacted; bodies are logged up to maxDebugBody
// bytes and can contain attack payloads and platform data.
type debugTransport struct {
	inner http.RoundTripper
}

// newDebugTransport wraps the given transport (or http.DefaultTransport) with debug logging
func newDebugTransport(inner http.RoundTripper) http.RoundTripper {
	if inner == nil {
		inner = http.DefaultTransport
	}
	return &debugTransport{inner: inner}
}

func (t *debugTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()

	// Log request
	t.logRequest(req)

	// Read and buffer the request body so it can still be sent. This holds the
	// whole body in memory, one more reason this is debug only.
	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
		if len(reqBody) > 0 {
			debugLog("HTTP REQ BODY: %s", truncate(string(reqBody), maxDebugBody))
		}
	}

	resp, err := t.inner.RoundTrip(req)
	elapsed := time.Since(start)

	if err != nil {
		debugLog("HTTP ERR [%s %s] after %s: %v", req.Method, req.URL, elapsed, err)
		return nil, err
	}

	// Log response
	t.logResponse(resp, elapsed)

	return resp, nil
}

func (t *debugTransport) logRequest(req *http.Request) {
	debugLog("HTTP >>> %s %s", req.Method, req.URL)

	for key, vals := range req.Header {
		for _, val := range vals {
			if isSensitiveHeader(key) {
				val = "[REDACTED]"
			}
			debugLog("HTTP >>> %s: %s", key, val)
		}
	}
}

func (t *debugTransport) logResponse(resp *http.Response, elapsed time.Duration) {
	debugLog("HTTP <<< %d %s (%s)", resp.StatusCode, resp.Status, elapsed)

	for key, vals := range resp.Header {
		for _, val := range vals {
			if isSensitiveHeader(key) {
				val = "[REDACTED]"
			}
			debugLog("HTTP <<< %s: %s", key, val)
		}
	}

	// Read response body, log it, then replace it so callers can still read it
	if resp.Body != nil {
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil && len(body) > 0 {
			debugLog("HTTP <<< BODY: %s", truncate(string(body), maxDebugBody))
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
}

func isSensitiveHeader(key string) bool {
	switch http.CanonicalHeaderKey(key) {
	case "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie":
		return true
	}
	return false
}

// truncate limits a string to maxLen, appending "...(truncated)" if needed
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}
