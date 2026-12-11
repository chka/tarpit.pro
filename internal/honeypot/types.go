package honeypot

import (
	"context"
	"net"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// Attack is the record of one hostile session: one TCP connection, one UDP
// source's session or one flood event. It is the only thing the honeypot
// hands to the rest of the agent, which stores it, syncs it to the platform
// and bans SourceIP when WasBanned is true.
//
// Payload-derived fields (PayloadHex through CVEMatches) are filled only on
// the tiers that include them; see BuildAttackRecord.
type Attack struct {
	ID           string    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	SourceIP     string    `json:"source_ip"`
	SourcePort   int       `json:"source_port,omitempty"`
	TargetPort   int       `json:"target_port"`
	Service      string    `json:"service"`
	AttackType   string    `json:"attack_type,omitempty"`
	PayloadHex   string    `json:"payload_hex,omitempty"`
	PayloadASCII string    `json:"payload_ascii,omitempty"`
	PayloadSize  int       `json:"payload_size,omitempty"`
	// PayloadTotal is set when the operator's capture limit kept more than
	// PayloadHex carries. The full stream waits in PayloadFile until the agent
	// has uploaded it to the platform, then the file is deleted.
	PayloadTotal int64          `json:"payload_total,omitempty"`
	PayloadFile  string         `json:"-"`
	Credentials  *Credentials   `json:"credentials,omitempty"`
	Commands     []string       `json:"commands,omitempty"`
	Exploits     []string       `json:"exploits,omitempty"`
	BannerSent   string         `json:"banner_sent,omitempty"`
	CVEMatches   []CVESignature `json:"cve_matches,omitempty"`
	Duration     float64        `json:"duration,omitempty"`
	WasBanned    bool           `json:"was_banned"`
	IsTest       bool           `json:"is_test,omitempty"`
	// SourceUnverified marks a datagram session whose source never proved it
	// owns its address. WasBanned=false alone cannot say so (observe and
	// collector modes send it too), and the platform must keep a forgeable
	// address out of fleet and AI bans.
	SourceUnverified bool `json:"source_unverified,omitempty"`
	// Files lists what a collector session captured, by upload index; index 0
	// is the transcript. Files up to 1 MiB ride in FileData, larger ones wait
	// on disk at Path for the payload upload.
	Files    []PayloadFileRef `json:"files,omitempty"`
	FileData map[int][]byte   `json:"file_data,omitempty"`
	// BaitFrom is the address the web maze handed the captured credentials
	// to: reuse ties a rotated address to the same actor.
	BaitFrom string `json:"bait_from,omitempty"`
	// AuthorizedScanner marks a web detection of a commercial scanner the
	// customer likely runs on purpose; it is recorded, not banned.
	AuthorizedScanner bool `json:"authorized_scanner,omitempty"`
	// DenyRule is the operator's deny rule (dny_...) a web detection
	// matched; its ban reason is then deny:<id>, so removing the rule can
	// find and lift every ban it caused.
	DenyRule string `json:"deny_rule,omitempty"`

	// release returns the payload's capture budget reservation. It is held
	// until the handler has finished with the record, because the hex and
	// ASCII copies of the payload stay in memory until then.
	release func()
}

// releaseCapture returns the budget reservation at most once. It is safe to
// call on records that never held one.
func (a *Attack) releaseCapture() {
	if a.release != nil {
		a.release()
		a.release = nil
	}
}

// PayloadFileRef describes one file a collector session captured, such as a
// transcript or a dropped binary. SHA256 lets the platform deduplicate samples
// that many bots download from the same URL; Path is local only and never
// leaves the agent.
type PayloadFileRef struct {
	Index  int    `json:"index"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Path   string `json:"-"`
}

// Collector serves a connection on a collector-mode port and returns the
// attack it recorded, or nil when it has no handler for the persona and has
// not touched conn, so the tarpit path can take over.
//
// The "not touched" half of the contract matters: the fallback path sends the
// port's banner and reads the payload from byte zero, so a Collector that had
// already written or read would leave the client with a garbled session.
type Collector func(ctx context.Context, conn net.Conn, port int, persona string) *Attack

// Credentials captured during an attack. Either field may be empty: some
// protocols send only a password (Redis AUTH) and some sessions end after the
// username.
type Credentials struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// AttackType values. They are labels for reporting and filtering on the
// dashboard; every type is banned alike, because the connection to a decoy is
// itself the evidence.
const (
	AttackTypeUnknown       = "unknown"
	AttackTypeScan          = "scan"
	AttackTypeProbe         = "probe"
	AttackTypeBruteforce    = "bruteforce"
	AttackTypeExploit       = "exploit"
	AttackTypeMalware       = "malware"
	AttackTypeWebShell      = "webshell"
	AttackTypeSQLi          = "sqli"
	AttackTypeRCE           = "rce"
	AttackTypePathTraversal = "path_traversal"
)

// Config holds honeypot configuration. Ports, PortModes, TarpitEnabled,
// TarpitDelay and CaptureMaxBytes can change at runtime (UpdatePorts,
// SetTarpitDelay, SetCaptureMaxBytes); connections already in progress keep
// the values they started with.
type Config struct {
	Ports         []int
	TarpitEnabled bool
	// TarpitDelay is the interval between single-byte reads once the tarpit
	// takes over. Zero disables the tarpit even when TarpitEnabled is set.
	TarpitDelay time.Duration
	// MaxResponse is carried from the agent configuration but not read by
	// this package.
	MaxResponse int
	// Tier gates which payload analysis the banner and tarpit path stores
	// (collector sessions apply their own gating): "free" keeps none,
	// "starter" adds payload, type, credentials, commands and exploits, and
	// "pro" adds CVE matches.
	Tier string
	// PortModes holds per-port overrides; absent ports are tarpit.
	PortModes map[int]config.PortMode
	Collector Collector

	// CaptureIdle ends payload capture once the client has been quiet this long.
	CaptureIdle time.Duration
	// CaptureMaxBytes caps the payload kept per connection, clamped to
	// [captureFloorBytes, MaxCaptureMaxBytes].
	CaptureMaxBytes int
	// CaptureBudgetBytes bounds payload bytes above the floor held across all
	// connections at once.
	CaptureBudgetBytes int
	// CaptureLimit is the operator's cap (start --capture); 0 means none.
	// It overrides CaptureMaxBytes. Memory and the platform still get at most
	// MaxCaptureMaxBytes; the rest of the stream is written to CaptureSpillDir.
	CaptureLimit    int64
	CaptureSpillDir string
}

// Stats holds honeypot statistics. TotalAttacks counts records queued for the
// handler, not records dropped because the queue was full.
type Stats struct {
	StartTime      time.Time
	TotalAttacks   int64
	BannedIPs      int64
	ActivePorts    int
	ConnectionsNow int64
}
