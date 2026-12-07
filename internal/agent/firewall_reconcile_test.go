package agent

import (
	"context"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/firewall"
)

func strp(s string) *string { return &s }
func boolp(b bool) *bool    { return &b }

// H3 + H2: the fetch uses the server ID and the result is the full set.
func TestReconcileFirewallUsesServerIDAndRemovesStale(t *testing.T) {
	b := firewall.NewNoopBackend()
	a := &Agent{agentID: "agent-1", serverID: "srv-9", firewallManager: firewall.NewManagerWithBackend(b)}
	b.AddRule(&firewall.Rule{ID: "stale"})
	var asked string
	a.firewallRules = func(_ context.Context, serverID string) ([]cloud.FirewallRule, error) {
		asked = serverID
		return []cloud.FirewallRule{
			{ID: "srv-rule", Action: "block", SourceIP: strp("198.51.100.4")},
			{RuleID: "off", Action: "allow", SourceIP: strp("10.1.2.3"), Enabled: boolp(false)},
		}, nil
	}
	a.reconcileFirewall(context.Background(), true)

	if asked != "srv-9" {
		t.Fatalf("fetched with %q, want the server ID", asked)
	}
	rules, _ := b.ListRules()
	if len(rules) != 1 || rules[0].ID != "srv-rule" {
		t.Fatalf("applied = %+v", rules)
	}
}

func TestReconcileFirewallWithoutServerIDKeepsOthers(t *testing.T) {
	b := firewall.NewNoopBackend()
	a := &Agent{agentID: "agent-1", firewallManager: firewall.NewManagerWithBackend(b)}
	b.AddRule(&firewall.Rule{ID: "server-scoped"})
	a.firewallRules = func(context.Context, string) ([]cloud.FirewallRule, error) { return nil, nil }
	a.reconcileFirewall(context.Background(), true)
	if rules, _ := b.ListRules(); len(rules) != 1 {
		t.Fatal("removed rules although the platform could only return fleet-wide ones")
	}
}

func TestFirewallPushHonoursRemoveAndDisabled(t *testing.T) {
	b := firewall.NewNoopBackend()
	a := &Agent{firewallManager: firewall.NewManagerWithBackend(b)}
	if err := a.onFirewallRuleAdd(cloud.FirewallRuleMessage{ID: "x", Action: "block", SourceIP: "198.51.100.5"}); err != nil {
		t.Fatal(err)
	}
	if err := a.onFirewallRuleModify(cloud.FirewallRuleMessage{ID: "x", Action: "block", SourceIP: "198.51.100.5", IsActive: boolp(false)}); err != nil {
		t.Fatal(err)
	}
	if rules, _ := b.ListRules(); len(rules) != 0 {
		t.Fatal("is_active=false did not remove the rule")
	}
	a.onFirewallRuleAdd(cloud.FirewallRuleMessage{ID: "y", Action: "block", SourceIP: "198.51.100.6"})
	if err := a.onFirewallRuleModify(cloud.FirewallRuleMessage{Action: "remove", RuleID: "y"}); err != nil {
		t.Fatal(err)
	}
	if rules, _ := b.ListRules(); len(rules) != 0 {
		t.Fatal("explicit remove command ignored")
	}
	if err := a.onFirewallRuleAdd(cloud.FirewallRuleMessage{ID: "z", Action: "block", Protocol: "all"}); err == nil {
		t.Fatal("criteria-less block applied")
	}
}
