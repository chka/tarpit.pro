// This file uploads full payload files. Attack records carry at most a
// bounded inline payload; anything the honeypot captured beyond that is
// spilled to disk and sent here as a raw body, outside the attack message
// path, so one large capture cannot stall or overflow attack delivery.

package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// payloadUploadTimeout covers a large capture over a slow customer link; the
// API extends its own read deadline to match.
const payloadUploadTimeout = 10 * time.Minute

// ErrPayloadRejected means the platform refused the file for good (bad hash,
// too large, already stored by someone else); retrying cannot help.
type ErrPayloadRejected struct{ Status int }

func (e ErrPayloadRejected) Error() string {
	return fmt.Sprintf("platform rejected payload: HTTP %d", e.Status)
}

// UploadPayload sends a full payload file to the central API. A nil error
// means the platform has it on disk with a matching SHA-256.
//
// The file is read twice: once to hash it, so the platform can verify the body
// it received, and once to stream it. Streaming from the open file keeps memory
// flat however large the capture is.
func (c *Client) UploadPayload(ctx context.Context, attackID string, index int, name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, payloadUploadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/v1/agent/payloads/%s/%d", c.token.APIURL, attackID, index), f)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", c.authHeader())
	req.Header.Set("X-Payload-SHA256", hex.EncodeToString(h.Sum(nil)))
	req.Header.Set("X-Payload-Name", name)

	// The shared client's 30s timeout would cut large uploads off.
	client := &http.Client{Transport: c.httpClient.Transport}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drain a little of the body so the connection can be reused; the cap
	// stops a misbehaving server holding the uploader on a large reply.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	// A 4xx is final except for the statuses that describe the moment rather
	// than the file: rate limiting (429), an endpoint not deployed yet (404,
	// 405) and an expired or rotating credential (401). Those, and every 5xx,
	// are retried later; final rejections delete the local file.
	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
		return nil
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusUnauthorized:
		return ErrPayloadRejected{Status: resp.StatusCode}
	}
	return fmt.Errorf("payload upload: HTTP %d", resp.StatusCode)
}
