package service

// The host name every emulator presents. Protocols leak a name in many places
// (SMTP greeting, TLS certificate, NTLM target info, SMB and RDP negotiation,
// the shell prompt), and a decoy that gave a different name in each, or the
// machine's real one, would be identified by anyone who compared them.

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/service/shell"
)

// hostnamePath is a variable so tests can point it at a temporary directory.
var hostnamePath = func() string {
	return filepath.Join(config.ConfigDir(), "data", "hostname")
}

var (
	hostMu         sync.Mutex
	hostConfigured string
	hostName       string
)

func init() {
	shell.Hostname = Hostname
}

// SetHostname is the name the operator configured for the emulators to claim.
// One that is not a valid host name or gives the product away is ignored.
func SetHostname(h string) {
	hostMu.Lock()
	defer hostMu.Unlock()
	hostConfigured = validHostname(h)
	hostName = ""
}

// Hostname is the one name every emulator claims (SMTP banner, certificate,
// NTLM target info, shell prompt). The box's real name is never used: it
// leaks the customer's internal naming, and certificate search engines index
// it. Without a configured name a random one is made once and kept, since a
// name that changed between connections would give the box away.
func Hostname() string {
	hostMu.Lock()
	defer hostMu.Unlock()
	if hostConfigured != "" {
		return hostConfigured
	}
	if hostName != "" {
		return hostName
	}
	p := hostnamePath()
	if raw, err := os.ReadFile(p); err == nil {
		if h := validHostname(string(raw)); h != "" {
			hostName = h
			return h
		}
	}
	// "srv-" and four hex digits is the shape of a name a provisioning
	// script or cloud image assigns, unremarkable among real servers.
	var b [2]byte
	rand.Read(b[:])
	hostName = "srv-" + hex.EncodeToString(b[:])
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		log.Printf("Collectors: host name not saved, it will change on restart: %v", err)
	} else if err := os.WriteFile(p, []byte(hostName+"\n"), 0o600); err != nil {
		log.Printf("Collectors: host name not saved, it will change on restart: %v", err)
	}
	return hostName
}

// hostnameShort is the first label, which is what NetBIOS and a shell prompt
// show.
func hostnameShort() string {
	h := Hostname()
	if i := strings.IndexByte(h, '.'); i >= 0 {
		return h[:i]
	}
	return h
}

// hostLabel is one DNS label as RFC 1123 allows it: letters, digits and
// hyphens, at most 63 characters, not starting or ending with a hyphen.
var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// giveaways are words that mark a honeypot to anyone reading the name.
var giveaways = []string{"tarpit", "honey", "canary", "decoy", "trap", "sensor"}

// validHostname returns h normalised, or "" when it is not a usable name.
func validHostname(h string) string {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if h == "" || len(h) > 253 || h == "localhost" || strings.HasPrefix(h, "localhost.") {
		return ""
	}
	for _, g := range giveaways {
		if strings.Contains(h, g) {
			return ""
		}
	}
	labels := strings.Split(h, ".")
	// NetBIOS names are at most 15 characters, and the NTLM target info that
	// SMB and RDP send presents the first label as one; a longer label would
	// have to be cut and the two names would no longer agree.
	if len(labels[0]) > 15 {
		return ""
	}
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return ""
		}
	}
	return h
}
