package token

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Validator asks the platform whether a token has been revoked. Nothing in
// this edition calls it. A revoked secret shows up instead as a 401 from the
// platform: the agent refuses to start with one, and a running agent's
// requests and reconnects fail until it is re-registered.
type Validator struct {
	httpClient *http.Client
}

// NewValidator creates a new token validator
func NewValidator() *Validator {
	return &Validator{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// RevocationResponse from the platform
type RevocationResponse struct {
	Revoked bool   `json:"revoked"`
	Reason  string `json:"reason,omitempty"`
}

// CheckRevocation checks if a token has been revoked on the platform.
// It fails open: a network error reports "not revoked" so that an agent cut
// off from the platform keeps protecting its host instead of stopping. Only an
// explicit 401 or a revoked=true answer counts as revocation.
func (v *Validator) CheckRevocation(ctx context.Context, tok *Token) (bool, error) {
	url := fmt.Sprintf("%s/v1/agent/validate", tok.APIURL)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return false, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+tok.CurrentSecret())
	req.Header.Set("Content-Type", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		// Network error: assume not revoked (offline mode).
		return false, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		// Token is invalid or revoked.
		return true, nil
	}

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var revResp RevocationResponse
	if err := json.NewDecoder(resp.Body).Decode(&revResp); err != nil {
		return false, fmt.Errorf("failed to decode response: %w", err)
	}

	return revResp.Revoked, nil
}

// ValidateWithPlatform performs full validation including the revocation check.
// Like CheckRevocation it fails open on any error from the platform.
func (v *Validator) ValidateWithPlatform(ctx context.Context, tok *Token) error {
	// First, local validation
	if err := tok.Validate(); err != nil {
		return err
	}

	// Then, check revocation with platform
	revoked, err := v.CheckRevocation(ctx, tok)
	if err != nil {
		// Fail open: an unreachable or misbehaving platform is not revocation.
		return nil
	}

	if revoked {
		return fmt.Errorf("token has been revoked")
	}

	return nil
}
