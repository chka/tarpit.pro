package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/signing"
)

// The upgrade endpoints are fixed rather than read from the configuration: the
// trust decision rests on the signature, not on where the bytes came from, and
// a fixed origin means a tampered config file cannot point upgrades elsewhere.
// See the package documentation for what this means when self-hosting.
const (
	releasesURL = "https://releases.tarpit.pro"
	apiURL      = "https://api.tarpit.pro"
)

// VersionResponse from API
type VersionResponse struct {
	Version      string `json:"version"`
	ReleaseDate  string `json:"release_date,omitempty"`
	ChangelogURL string `json:"changelog_url,omitempty"`
}

// GetLatestVersion fetches the latest available version from the API. The
// request is unauthenticated and its answer is only a hint: PerformUpgrade
// re-checks the version that is bound into the downloaded binary's signature.
func GetLatestVersion() (string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(apiURL + "/v1/agent/version")
	if err != nil {
		return "", fmt.Errorf("failed to connect to API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to get version: HTTP %d", resp.StatusCode)
	}

	var vr VersionResponse
	if err := json.NewDecoder(resp.Body).Decode(&vr); err != nil {
		return "", fmt.Errorf("failed to parse version response: %w", err)
	}

	if vr.Version == "" {
		return "", fmt.Errorf("empty version in response")
	}

	return vr.Version, nil
}

// IsUpToDate returns true if the current version is equal to or newer than the latest.
// Versions compare as three numeric fields; a leading "v" and any suffix after
// the patch number (such as "-rc1") are ignored.
func IsUpToDate(current, latest string) bool {
	current = strings.TrimPrefix(current, "v")
	latest = strings.TrimPrefix(latest, "v")

	currentParts := parseVersion(current)
	latestParts := parseVersion(latest)

	for i := 0; i < 3; i++ {
		if currentParts[i] > latestParts[i] {
			return true
		}
		if currentParts[i] < latestParts[i] {
			return false
		}
	}
	return true
}

// parseVersion reads MAJOR.MINOR.PATCH. Fields it cannot parse stay zero, so a
// malformed version sorts as old and can never block a genuine upgrade.
func parseVersion(v string) [3]int {
	var parts [3]int
	fmt.Sscanf(v, "%d.%d.%d", &parts[0], &parts[1], &parts[2])
	return parts
}

func sameVersion(a, b string) bool {
	return parseVersion(strings.TrimPrefix(a, "v")) == parseVersion(strings.TrimPrefix(b, "v"))
}

// checkTargetVersion refuses anything that is not strictly newer than the
// running version (or the same version when a reinstall was asked for).
func checkTargetVersion(target, current string, allowReinstall bool) error {
	if !IsUpToDate(current, target) {
		return nil
	}
	if allowReinstall && sameVersion(target, current) {
		return nil
	}
	return fmt.Errorf("refusing to install version %s: not newer than the running version %s", target, current)
}

// PerformUpgrade downloads and installs the specified version.
// The binary must carry a signature chained to the embedded CA that binds
// exactly this version; unsigned, unverifiable and downgrade binaries are refused.
func PerformUpgrade(version, currentVersion string, allowReinstall bool) error {
	if err := checkTargetVersion(version, currentVersion, allowReinstall); err != nil {
		return err
	}
	if signing.CAPublicKey == "" {
		return fmt.Errorf("SECURITY: this build has no embedded CA key, so downloaded binaries cannot be verified; self-upgrade is disabled. Reinstall from https://get.tarpit.pro")
	}

	// Release artifacts are named after Go's own GOOS and GOARCH values.
	goos := runtime.GOOS
	goarch := runtime.GOARCH

	arch := goarch
	if arch == "amd64" {
		arch = "amd64"
	} else if arch == "arm64" {
		arch = "arm64"
	}

	binaryName := fmt.Sprintf("tarpit-pro-%s-%s", goos, arch)
	if goos == "windows" {
		binaryName += ".exe"
	}

	downloadURL := fmt.Sprintf("%s/%s", releasesURL, binaryName)

	fmt.Printf("Downloading %s...\n", downloadURL)

	tmpFile, err := os.CreateTemp("", "tarpit-pro-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	// A whole binary over a slow link; long enough for that, short enough that a
	// stalled server does not hang a remote upgrade forever.
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(downloadURL)
	if err != nil {
		return fmt.Errorf("failed to download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	written, err := io.Copy(tmpFile, resp.Body)
	if err != nil {
		tmpFile.Close()
		return fmt.Errorf("failed to save download: %w", err)
	}
	tmpFile.Close()

	fmt.Printf("Downloaded %d bytes\n", written)

	// Cheap format check before the signature: an HTML error page or a captive
	// portal response fails here with a clear message. It is not a security
	// check; the signature below is.
	data := make([]byte, 4)
	f, err := os.Open(tmpPath)
	if err != nil {
		return fmt.Errorf("failed to verify download: %w", err)
	}
	f.Read(data)
	f.Close()

	if goos == "linux" || goos == "darwin" {
		if string(data[:4]) != "\x7fELF" && string(data[:4]) != "\xcf\xfa\xed\xfe" && string(data[:4]) != "\xfe\xed\xfa\xcf" {
			return fmt.Errorf("downloaded file is not a valid binary")
		}
	}

	if err := os.Chmod(tmpPath, 0755); err != nil {
		return fmt.Errorf("failed to set permissions: %w", err)
	}

	// The version requested above came from an unauthenticated request. Only the
	// version the release key signed together with this exact hash is trusted,
	// and it must both match the request and pass the downgrade check again.
	signedVersion, err := signing.VerifyReleaseVersion(tmpPath)
	switch {
	case errors.Is(err, signing.ErrNotSigned):
		return fmt.Errorf("SECURITY: downloaded binary is not signed, rejecting. Re-download from https://get.tarpit.pro")
	case errors.Is(err, signing.ErrNoVersion):
		return fmt.Errorf("SECURITY: downloaded binary's signature does not bind a version, rejecting")
	case err != nil:
		return fmt.Errorf("SECURITY ALERT: downloaded binary failed signature verification (%v). This could indicate a man-in-the-middle attack. Re-download from https://get.tarpit.pro", err)
	}
	if !sameVersion(signedVersion, version) {
		return fmt.Errorf("SECURITY: downloaded binary is signed as version %s, expected %s, rejecting", signedVersion, version)
	}
	if err := checkTargetVersion(signedVersion, currentVersion, allowReinstall); err != nil {
		return err
	}

	currentBinary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to find current binary: %w", err)
	}
	currentBinary, err = filepath.EvalSymlinks(currentBinary)
	if err != nil {
		return fmt.Errorf("failed to resolve binary path: %w", err)
	}

	// Replace the running binary using the rename trick. A running executable
	// cannot be opened for writing (ETXTBSY on Linux), but it can be renamed,
	// because the kernel tracks the open image by inode, not by path.
	// 1. Rename running binary to .old (frees the path, process keeps running)
	// 2. Copy new binary into the original path
	// 3. Clean up .old
	// EvalSymlinks above makes sure the real file is replaced, not a symlink to it.
	oldBinary := currentBinary + ".old"
	os.Remove(oldBinary) // clean up any previous .old

	if err := os.Rename(currentBinary, oldBinary); err != nil {
		// The rename failed; a direct copy can still succeed when the old
		// binary is not currently executing.
		if cpErr := copyFile(tmpPath, currentBinary); cpErr != nil {
			return fmt.Errorf("failed to replace binary: rename: %v, copy: %v", err, cpErr)
		}
	} else {
		// Path is free: copy the new binary in.
		if err := copyFile(tmpPath, currentBinary); err != nil {
			// Rollback: restore old binary
			os.Rename(oldBinary, currentBinary)
			return fmt.Errorf("failed to copy new binary: %w", err)
		}
		os.Remove(oldBinary)
	}

	fmt.Printf("Upgraded to version %s\n", version)
	return nil
}

// copyFile copies src to dst, replacing dst if it exists, and makes it
// executable. It copies rather than renames because the temporary file may be
// on a different filesystem from the install path.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}

	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, 0755)
}
