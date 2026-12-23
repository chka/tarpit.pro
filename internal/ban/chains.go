package ban

import (
	"encoding/json"
	"strings"
)

// Chain is one firewall chain TarPit.pro owns, as the dashboard shows it.
type Chain struct {
	Name   string `json:"name"`
	Policy string `json:"policy,omitempty"`
}

// Chains lists the firewall chains TarPit.pro has on this server, from the
// nftables table and from iptables, where dashboard rules live. Backends
// without chains (pf, Windows) report none.
func (m *Manager) Chains() []Chain {
	out := []Chain{}
	switch m.backend.(type) {
	case *NftablesBackend, *IptablesBackend, *Fail2banBackend:
	default:
		return out
	}
	if data, err := fwExec("nft", "-j", "list", "chains", "inet"); err == nil {
		out = append(out, parseNftChains(data)...)
	}
	seen := map[string]bool{}
	for _, bin := range []string{"iptables", "ip6tables"} {
		data, err := fwExec(bin, "-S")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			name, ok := strings.CutPrefix(strings.TrimSpace(line), "-N ")
			if ok && strings.HasPrefix(name, chainName) && !seen[name] {
				seen[name] = true
				out = append(out, Chain{Name: name})
			}
		}
	}
	return out
}

func parseNftChains(data []byte) []Chain {
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Table  string `json:"table"`
				Name   string `json:"name"`
				Policy string `json:"policy"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []Chain
	for _, o := range doc.Nftables {
		if o.Chain != nil && o.Chain.Table == nftTableName {
			out = append(out, Chain{Name: nftTableName + " " + o.Chain.Name, Policy: strings.ToUpper(o.Chain.Policy)})
		}
	}
	return out
}
