// CVE signature distribution.
//
// The detector carries no CVE knowledge of its own. Signatures are curated on
// the platform, where they can be corrected and extended without shipping a
// new agent binary, and are pulled by the agent on demand. The local file is
// a cache: it lets the signatures survive a restart and lets the agent keep
// matching while the platform is unreachable.

package honeypot

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CVEUpdater fetches, caches and installs CVE signatures. Every change to its
// set is pushed into the detector with SetCVESignatures and written to disk,
// so the detector, the cache file and GetAllSignatures agree.
type CVEUpdater struct {
	dataDir    string
	updateURL  string
	lastUpdate time.Time
	mu         sync.RWMutex
	customSigs []CVESignature
	httpClient *http.Client
}

// NewCVEUpdater creates an updater that caches in dataDir. The 30 second
// client timeout bounds a CLI invocation against a stalled connection.
func NewCVEUpdater(dataDir string) *CVEUpdater {
	return &CVEUpdater{
		dataDir:   dataDir,
		updateURL: "https://api.tarpit.pro/v1/agent/cve/signatures",
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// LoadLocalSignatures installs the cached signatures from disk. A missing
// file is not an error: it only means `tarpit-pro cve update` has not run yet.
// A corrupt file is an error and leaves the current set in place.
func (u *CVEUpdater) LoadLocalSignatures() error {
	u.mu.Lock()
	defer u.mu.Unlock()

	path := u.signaturesPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No local signatures yet
		}
		return fmt.Errorf("failed to read signatures: %w", err)
	}

	var sigs signaturesFile
	if err := json.Unmarshal(data, &sigs); err != nil {
		return fmt.Errorf("failed to parse signatures: %w", err)
	}

	u.customSigs = sigs.Signatures
	u.lastUpdate = sigs.UpdatedAt

	// Update the detector's compiled signatures
	SetCVESignatures(u.customSigs)

	return nil
}

// UpdateSignatures fetches the latest CVE signatures from the platform,
// authenticating with the agent's token over HTTPS. The fetched set replaces
// the current one, including any local additions, because the platform is the
// source of truth. Nothing changes unless the response is a 200 with valid
// JSON, so a failed update keeps the previous signatures.
func (u *CVEUpdater) UpdateSignatures(token string) error {
	req, err := http.NewRequest("GET", u.updateURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch signatures: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	var sigs signaturesFile
	if err := json.Unmarshal(body, &sigs); err != nil {
		return fmt.Errorf("failed to parse signatures: %w", err)
	}

	u.mu.Lock()
	u.customSigs = sigs.Signatures
	u.lastUpdate = time.Now()
	u.mu.Unlock()

	// Update the detector's compiled signatures
	SetCVESignatures(sigs.Signatures)

	// Save to disk
	return u.saveSignatures(sigs.Signatures)
}

// GetAllSignatures returns a copy of the current signature set, fetched or
// added locally.
func (u *CVEUpdater) GetAllSignatures() []CVESignature {
	u.mu.RLock()
	defer u.mu.RUnlock()

	// Return a copy of the signatures
	all := make([]CVESignature, len(u.customSigs))
	copy(all, u.customSigs)
	return all
}

// LastUpdate returns the last update time
func (u *CVEUpdater) LastUpdate() time.Time {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.lastUpdate
}

// CustomSignatureCount returns the number of signatures in the current set.
// "Custom" is historical: the set holds fetched and locally added signatures
// alike.
func (u *CVEUpdater) CustomSignatureCount() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.customSigs)
}

// signaturesPath returns the path to the signatures file
func (u *CVEUpdater) signaturesPath() string {
	return filepath.Join(u.dataDir, "cve_signatures.json")
}

// saveSignatures writes the cache file. The signatures are not secret, so the
// file is world-readable like the rest of the configuration directory. The
// write is not atomic; a crash mid-write leaves a file that
// LoadLocalSignatures rejects, and the next update rewrites it.
func (u *CVEUpdater) saveSignatures(sigs []CVESignature) error {
	if err := os.MkdirAll(u.dataDir, 0755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	file := signaturesFile{
		Signatures: sigs,
		UpdatedAt:  time.Now(),
	}

	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal signatures: %w", err)
	}

	if err := os.WriteFile(u.signaturesPath(), data, 0644); err != nil {
		return fmt.Errorf("failed to write signatures: %w", err)
	}

	return nil
}

// signaturesFile is the on-disk format for signatures
type signaturesFile struct {
	Signatures []CVESignature `json:"signatures"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

// AddCustomSignature adds a signature, or replaces the one with the same
// CVEID. Local additions last until the next UpdateSignatures replaces the
// set.
func (u *CVEUpdater) AddCustomSignature(sig CVESignature) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	// Check if already exists
	for i, existing := range u.customSigs {
		if existing.CVEID == sig.CVEID {
			u.customSigs[i] = sig
			SetCVESignatures(u.customSigs)
			return u.saveSignatures(u.customSigs)
		}
	}

	u.customSigs = append(u.customSigs, sig)
	SetCVESignatures(u.customSigs)
	return u.saveSignatures(u.customSigs)
}

// RemoveCustomSignature removes the signature with the given CVEID.
func (u *CVEUpdater) RemoveCustomSignature(cveID string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	for i, sig := range u.customSigs {
		if sig.CVEID == cveID {
			u.customSigs = append(u.customSigs[:i], u.customSigs[i+1:]...)
			SetCVESignatures(u.customSigs)
			return u.saveSignatures(u.customSigs)
		}
	}

	return fmt.Errorf("signature not found: %s", cveID)
}

// defaultCVEUpdater is the process-wide updater, created on first use.
var defaultCVEUpdater *CVEUpdater
var cveUpdaterOnce sync.Once

// GetCVEUpdater returns the process-wide updater, creating it and loading the
// cache on first call. dataDir is honoured only on that first call. A cache
// load error is ignored here so a corrupt file cannot stop the CLI; the
// detector simply starts with no signatures.
func GetCVEUpdater(dataDir string) *CVEUpdater {
	cveUpdaterOnce.Do(func() {
		defaultCVEUpdater = NewCVEUpdater(dataDir)
		defaultCVEUpdater.LoadLocalSignatures()
	})
	return defaultCVEUpdater
}
