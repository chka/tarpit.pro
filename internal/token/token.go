package token

import (
	"errors"
	"sync"
	"time"
)

// Token is the agent's platform credential. The JSON tags are the platform's
// full token format; a running agent only fills the fields NewFromSecret sets.
type Token struct {
	Version     int    `json:"v"`              // Token version
	CompanyID   string `json:"cid"`            // Company ID
	UserID      string `json:"uid"`            // User ID
	TokenID     string `json:"tid"`            // Token ID (for revocation)
	Tier        string `json:"tier"`           // Pricing tier: free, starter, pro
	GroupID     string `json:"gid"`            // Group ID (Pro tier only, empty otherwise)
	APIURL      string `json:"api"`            // API endpoint URL
	Secret      string `json:"secret"`         // Secret for Bearer auth
	ReceiverURL string `json:"rurl,omitempty"` // Primary receiver endpoint
	FallbackURL string `json:"furl,omitempty"` // Secondary receiver endpoint
	ExpiresAt   int64  `json:"exp"`            // Expiration timestamp (Unix)
	IssuedAt    int64  `json:"iat"`            // Issued at timestamp

	// secretMu guards Secret once the agent is running: the platform can re-issue it
	// while HTTP and WebSocket clients read it concurrently.
	secretMu sync.RWMutex
}

// CurrentSecret returns the bearer secret, safe against a concurrent re-issue.
func (t *Token) CurrentSecret() string {
	t.secretMu.RLock()
	defer t.secretMu.RUnlock()
	return t.Secret
}

// SetSecret replaces the bearer secret after the platform re-issued it.
func (t *Token) SetSecret(secret string) {
	t.secretMu.Lock()
	t.Secret = secret
	t.secretMu.Unlock()
}

// Common errors
var (
	ErrInvalidToken = errors.New("invalid token format")
	ErrTokenExpired = errors.New("token has expired")
)

// Validate checks a full platform token: required IDs present, a known tier,
// an API URL and secret, and not expired. A Token built by NewFromSecret does
// not carry the IDs and so does not pass; Validate is for the full format only.
func (t *Token) Validate() error {
	if t.Version < 1 {
		return ErrInvalidToken
	}

	if t.CompanyID == "" || t.UserID == "" || t.TokenID == "" {
		return ErrInvalidToken
	}

	if t.Tier != "free" && t.Tier != "starter" && t.Tier != "pro" {
		return ErrInvalidToken
	}

	if t.APIURL == "" || t.Secret == "" {
		return ErrInvalidToken
	}

	// Check expiration
	if time.Now().Unix() > t.ExpiresAt {
		return ErrTokenExpired
	}

	return nil
}

// IsExpired returns true if the token has expired
func (t *Token) IsExpired() bool {
	return time.Now().Unix() > t.ExpiresAt
}

// ExpiresIn returns the duration until the token expires
func (t *Token) ExpiresIn() time.Duration {
	return time.Until(time.Unix(t.ExpiresAt, 0))
}

// IsPaid returns true if this is a paid tier (starter or pro)
func (t *Token) IsPaid() bool {
	return t.Tier == "starter" || t.Tier == "pro"
}

// IsPro returns true if this is the pro tier
func (t *Token) IsPro() bool {
	return t.Tier == "pro"
}

// HasGroup returns true if the token has a group assigned
func (t *Token) HasGroup() bool {
	return t.GroupID != ""
}

// NewFromSecret creates a Token from persisted secret and config values. This
// is how the agent builds its credential at every start: the secret file
// written by `tarpit-pro init` plus the tier and URLs from the configuration.
// FallbackURL stays empty; the failover logic in package cloud supplies
// alternatives.
func NewFromSecret(secret, tier, apiURL, receiverURL string) *Token {
	return &Token{
		Version:     1,
		Tier:        tier,
		APIURL:      apiURL,
		Secret:      secret,
		ReceiverURL: receiverURL,
	}
}
