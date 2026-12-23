package ban

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"time"
)

// Names of the nftables objects the agent owns. Everything lives in one
// table of family inet (which sees both IPv4 and IPv6), so the agent never
// edits a table another tool manages and Cleanup can remove it whole.
const (
	nftTableName = "tarpit-pro"
	nftChainName = "input"
	// Ports Docker publishes are forwarded to the container and never pass
	// the input hook.
	nftForwardChain = "forward"
	nftSetName      = "banned"
	nftSet6Name     = "banned6"
)

// NftablesBackend implements banning via nftables on Linux. A ban is an
// element of a timeout set rather than a rule of its own, so lookup cost
// does not grow with the number of bans and the kernel expires elements by
// itself. The backend shells out to the nft tool instead of speaking netlink
// directly, which keeps the agent free of cgo and of a netlink dependency.
type NftablesBackend struct {
	initialized bool
	mazeActive  bool
	mazeExempt  mazeExemptList
}

// NewNftablesBackend creates a new nftables backend
func NewNftablesBackend() *NftablesBackend {
	return &NftablesBackend{}
}

func (n *NftablesBackend) expiresNatively() {}

// Init creates the table, both sets, the base chain and one drop rule per
// set. "nft add" of a table, set or chain that already exists succeeds
// without change, so those steps are idempotent and their errors ignored.
// "nft add rule" is not idempotent (it appends a second copy), so the drop
// rules are added only after checking the chain listing for a reference to
// the set.
//
// The chain hooks input at priority -150, ahead of the usual filter
// priority 0. A drop in any base chain is final in nftables, so an accept
// in another table cannot override a ban; the early priority only spares
// later chains the work.
//
// initialized is not protected by a lock. The Manager calls Ban under its own
// lock; the one exception, RestoreBans, runs on Linux once at startup before
// any other ban path is live.
func (n *NftablesBackend) Init() error {
	if n.initialized {
		return nil
	}

	// Errors are ignored for objects that may already exist.
	_ = exec.Command("nft", "add", "table", "inet", nftTableName).Run()
	_ = exec.Command("nft", "add", "set", "inet", nftTableName, nftSetName,
		"{ type ipv4_addr; flags timeout; comment \"TarPit.pro banned IPs\"; }").Run()
	_ = exec.Command("nft", "add", "set", "inet", nftTableName, nftSet6Name,
		"{ type ipv6_addr; flags timeout; comment \"TarPit.pro banned IPv6\"; }").Run()
	if err := n.initChain(nftChainName); err != nil {
		return err
	}
	if err := n.initChain(nftForwardChain); err != nil {
		// The server itself is protected; its containers are not.
		log.Printf("Bans do not cover ports published by Docker: %v", err)
	}
	n.initialized = true
	return nil
}

func (n *NftablesBackend) initChain(chain string) error {
	_ = exec.Command("nft", "add", "chain", "inet", nftTableName, chain,
		"{ type filter hook "+chain+" priority -150; policy accept; }").Run()

	output, _ := exec.Command("nft", "list", "chain", "inet", nftTableName, chain).Output()
	rules := string(output)
	if !containsSetRef(rules, nftSetName) {
		if err := exec.Command("nft", "add", "rule", "inet", nftTableName, chain,
			"ip", "saddr", "@"+nftSetName, "drop", "comment", "\"TarPit.pro: drop banned IPs\"").Run(); err != nil {
			return fmt.Errorf("failed to add drop rule: %w", err)
		}
	}
	if !containsSetRef(rules, nftSet6Name) {
		if err := exec.Command("nft", "add", "rule", "inet", nftTableName, chain,
			"ip6", "saddr", "@"+nftSet6Name, "drop", "comment", "\"TarPit.pro: drop banned IPv6\"").Run(); err != nil {
			return fmt.Errorf("failed to add IPv6 drop rule: %w", err)
		}
	}
	return nil
}

// containsSetRef reports whether a chain listing references @name as a whole
// token (so "@banned" does not match "@banned6").
func containsSetRef(listing, name string) bool {
	for _, f := range strings.Fields(listing) {
		if f == "@"+name {
			return true
		}
	}
	return false
}

// setFor returns the set that holds the given address family.
func setFor(ip net.IP) string {
	if ip.To4() != nil {
		return nftSetName
	}
	return nftSet6Name
}

// Ban adds ip to the set for its family with a per-element timeout. The
// Manager does not call Ban for an address it already holds, so how nft
// treats a duplicate element does not matter here.
func (n *NftablesBackend) Ban(ip string, duration time.Duration, reason string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}

	if err := n.Init(); err != nil {
		return err
	}

	element := fmt.Sprintf("{ %s timeout %s comment \"%s\" }", parsed.String(), formatDuration(duration), sanitizeComment(reason))
	cmd := exec.Command("nft", "add", "element", "inet", nftTableName, setFor(parsed), element)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to ban IP %s: %w", ip, err)
	}

	return nil
}

// Unban deletes ip from its set. A missing element is the expected case
// after the kernel expired it, so the result is ignored.
func (n *NftablesBackend) Unban(ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}

	element := fmt.Sprintf("{ %s }", parsed.String())
	exec.Command("nft", "delete", "element", "inet", nftTableName, setFor(parsed), element).Run() // Ignore error if IP not in set
	return nil
}

// IsBanned checks if an IP is in the banned set, comparing parsed addresses
// exactly (a substring check would report 1.2.3.4 as banned when 11.2.3.45 is).
func (n *NftablesBackend) IsBanned(ip string) (bool, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false, nil
	}
	banned, err := n.listSet(setFor(parsed))
	if err != nil {
		return false, nil
	}
	for _, b := range banned {
		if parsed.Equal(net.ParseIP(b)) {
			return true, nil
		}
	}
	return false, nil
}

// ListBanned returns every element of both sets. A set that cannot be
// listed (the table does not exist before the first ban) contributes
// nothing.
func (n *NftablesBackend) ListBanned() ([]string, error) {
	v4, _ := n.listSet(nftSetName)
	v6, _ := n.listSet(nftSet6Name)
	return append(v4, v6...), nil
}

// listSet reads one set in JSON form, which is simpler to parse reliably
// than the human-oriented text listing.
func (n *NftablesBackend) listSet(set string) ([]string, error) {
	output, err := exec.Command("nft", "-j", "list", "set", "inet", nftTableName, set).Output()
	if err != nil {
		return nil, err
	}
	return parseNftSetJSON(output)
}

// parseNftSetJSON extracts element addresses from `nft -j list set` output.
// Elements appear either as bare strings or, when they carry a timeout or
// comment, as {"elem": {"val": "1.2.3.4", ...}}.
func parseNftSetJSON(data []byte) ([]string, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var banned []string
	for _, obj := range doc.Nftables {
		if obj.Set == nil {
			continue
		}
		for _, raw := range obj.Set.Elem {
			var plain string
			if json.Unmarshal(raw, &plain) == nil {
				if net.ParseIP(plain) != nil {
					banned = append(banned, plain)
				}
				continue
			}
			var wrapped struct {
				Elem struct {
					Val json.RawMessage `json:"val"`
				} `json:"elem"`
			}
			if json.Unmarshal(raw, &wrapped) != nil {
				continue
			}
			var val string
			if json.Unmarshal(wrapped.Elem.Val, &val) == nil && net.ParseIP(val) != nil {
				banned = append(banned, val)
			}
		}
	}
	return banned, nil
}

// Cleanup removes the nftables table (call on shutdown if desired)
func (n *NftablesBackend) Cleanup() error {
	// Delete the entire table (removes chain and set too)
	cmd := exec.Command("nft", "delete", "table", "inet", nftTableName)
	cmd.Run() // Ignore errors
	return nil
}

// formatDuration renders d in the nft timeout syntax ("24h", "8760h",
// "5m30s"). Sub-second precision is dropped. Hours are not folded into days
// because nft accepts arbitrarily large hour counts.
func formatDuration(d time.Duration) string {
	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	if hours > 0 {
		if minutes > 0 {
			return fmt.Sprintf("%dh%dm", hours, minutes)
		}
		return fmt.Sprintf("%dh", hours)
	}
	if minutes > 0 {
		if seconds > 0 {
			return fmt.Sprintf("%dm%ds", minutes, seconds)
		}
		return fmt.Sprintf("%dm", minutes)
	}
	return fmt.Sprintf("%ds", seconds)
}

// sanitizeComment makes a reason safe to embed in a quoted nft or iptables
// comment. No shell is involved (arguments go straight to exec), but nft
// parses its own argument as a small language, where a quote or brace would
// end the comment and start new syntax. The length cap keeps comments short
// and well inside the limits of both tools.
func sanitizeComment(s string) string {
	// Remove quotes, shell metacharacters and other special characters
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, ";", "")
	s = strings.ReplaceAll(s, "{", "")
	s = strings.ReplaceAll(s, "}", "")
	s = strings.ReplaceAll(s, "$", "")
	s = strings.ReplaceAll(s, "`", "")
	s = strings.ReplaceAll(s, "|", "")
	s = strings.ReplaceAll(s, "&", "")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	// Limit length
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}
