package ban

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// pf objects owned by the agent. Bans live in a table inside a dedicated
// anchor, so loading or flushing them never touches the system ruleset.
const (
	anchorName = "tarpit-pro"
	anchorFile = "/etc/pf.anchors/tarpit-pro"
	tableName  = "tarpit_banned"
)

// PfctlBackend implements banning via pf on macOS. A ban is an address in a
// pf table, which pf looks up in constant time, referenced by a single
// "block drop in quick" rule; "quick" stops evaluation at the first match so
// later pass rules cannot override it. Table entries carry no timeout, so the
// Manager removes them when the cached ban expires.
//
// pf evaluates an anchor only when the main ruleset refers to it, so the
// "tarpit-pro" anchor takes effect only on systems whose pf.conf includes it.
type PfctlBackend struct {
	initialized bool
}

// NewPfctlBackend creates a new pfctl backend
func NewPfctlBackend() *PfctlBackend {
	return &PfctlBackend{}
}

// Init writes the anchor file and loads it. The table is declared persist so
// pf keeps it even while no rule refers to it.
func (p *PfctlBackend) Init() error {
	// Create anchor file
	anchorContent := fmt.Sprintf(`table <%s> persist
block drop in quick from <%s>
`, tableName, tableName)

	if err := os.WriteFile(anchorFile, []byte(anchorContent), 0644); err != nil {
		return fmt.Errorf("failed to write anchor file: %w", err)
	}

	// Load anchor
	cmd := exec.Command("pfctl", "-a", anchorName, "-f", anchorFile)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to load anchor: %w", err)
	}

	p.initialized = true
	return nil
}

// Ban adds ip to the table, loading the anchor first if this process has not.
func (p *PfctlBackend) Ban(ip string, duration time.Duration, reason string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}

	if !p.initialized {
		if err := p.Init(); err != nil {
			return err
		}
	}

	cmd := exec.Command("pfctl", "-a", anchorName, "-t", tableName, "-T", "add", ip)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to add IP to table: %w", err)
	}

	return nil
}

// Unban deletes ip from the table.
func (p *PfctlBackend) Unban(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}

	cmd := exec.Command("pfctl", "-a", anchorName, "-t", tableName, "-T", "delete", ip)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to remove IP from table: %w", err)
	}
	return nil
}

// IsBanned reports whether ip is in the table, by exact string comparison
// with the listing.
func (p *PfctlBackend) IsBanned(ip string) (bool, error) {
	banned, err := p.ListBanned()
	if err != nil {
		return false, err
	}

	for _, bannedIP := range banned {
		if bannedIP == ip {
			return true, nil
		}
	}

	return false, nil
}

// ListBanned returns the table's addresses, one per line of "pfctl -T show".
func (p *PfctlBackend) ListBanned() ([]string, error) {
	cmd := exec.Command("pfctl", "-a", anchorName, "-t", tableName, "-T", "show")
	output, err := cmd.Output()
	if err != nil {
		// Table might not exist yet
		return nil, nil
	}

	var banned []string
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		ip := strings.TrimSpace(scanner.Text())
		if ip != "" {
			banned = append(banned, ip)
		}
	}

	return banned, nil
}
