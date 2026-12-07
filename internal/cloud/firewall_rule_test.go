package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

type refusedErr struct{}

func (refusedErr) Error() string { return "refused: would block management port 22 from every source" }
func (refusedErr) Refused() bool { return true }

func TestFirewallRemovalAndAcks(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	var acks []FirewallRuleAck
	s.firewallAckHook = func(a FirewallRuleAck) { acks = append(acks, a) }
	var removed []string
	var added []FirewallRuleMessage
	addErr := error(nil)
	s.SetFirewallRuleCallbacks(
		func(m FirewallRuleMessage) error { added = append(added, m); return addErr },
		func(m FirewallRuleMessage) error { added = append(added, m); return addErr },
		func(id string) error { removed = append(removed, id); return nil },
	)
	send := func(typ, payload string) {
		s.handleMessage(WSMessage{Type: typ, Data: json.RawMessage(`{}`), Sig: k.sign(t, typ, "srv-1", payload)})
	}

	send("firewall_rule_modify", `{"action":"remove","rule_id":"r1"}`)
	send("firewall_rule_remove", `{"id":"r2"}`)
	send("firewall_rule_remove", `{"action":"remove","rule_id":"r3"}`)
	if len(removed) != 3 || removed[0] != "r1" || removed[1] != "r2" || removed[2] != "r3" {
		t.Fatalf("removed = %v", removed)
	}

	send("firewall_rule_add", `{"id":"r4","action":"allow","source_ip":"10.1.2.3","enabled":false}`)
	if len(added) != 1 || added[0].IsEnabled() {
		t.Fatalf("disabled flag lost: %+v", added)
	}
	addErr = refusedErr{}
	send("firewall_rule_add", `{"id":"r5","action":"block","protocol":"tcp","local_port":22}`)

	if len(acks) != 5 {
		t.Fatalf("acks = %+v", acks)
	}
	for i := 0; i < 4; i++ {
		if acks[i].Status != "removed" || acks[i].Result != "removed" {
			t.Errorf("ack %d = %+v, want removed", i, acks[i])
		}
	}
	last := acks[4]
	if last.RuleID != "r5" || last.Status != "failed" || last.Result != "failed" || !last.Refused ||
		last.Reason != "would block management port 22 from every source" || last.Error == "" || last.Trigger != "push" {
		t.Fatalf("refusal ack = %+v", last)
	}

	data, _ := json.Marshal(NewFirewallRuleAck("r6", "applied", "", false, "reconcile"))
	var wire map[string]interface{}
	json.Unmarshal(data, &wire)
	if wire["status"] != "synced" || wire["result"] != "applied" || wire["rule_id"] != "r6" {
		t.Fatalf("wire = %s", data)
	}
}

func TestUnsignedFirewallRemovalIgnored(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	s.firewallAckHook = func(FirewallRuleAck) {}
	called := false
	s.SetFirewallRuleCallbacks(nil, nil, func(string) error { called = true; return nil })
	s.handleMessage(WSMessage{Type: "firewall_rule_remove", Data: json.RawMessage(`{"id":"r1"}`)})
	if called {
		t.Fatal("unsigned removal executed")
	}
}

// H3: the fetch carries the server ID and reads enabled and rule_id.
func TestGetFirewallRulesUsesServerID(t *testing.T) {
	var gotServer string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotServer = r.URL.Query().Get("server_id")
		w.Write([]byte(`[{"id":"a","action":"block"},{"rule_id":"b","action":"allow","enabled":false},{"id":"c","action":"allow","is_active":false}]`))
	}))
	defer srv.Close()
	c := NewClient(token.NewFromSecret("s3cret", "pro", srv.URL, ""))
	c.httpClient = srv.Client()

	rules, err := c.GetFirewallRules(context.Background(), "srv 9&x")
	if err != nil {
		t.Fatal(err)
	}
	if gotServer != "srv 9&x" {
		t.Fatalf("server_id = %q", gotServer)
	}
	if len(rules) != 3 || !rules[0].IsEnabled() || rules[1].EffectiveID() != "b" || rules[1].IsEnabled() || rules[2].IsEnabled() {
		t.Fatalf("rules = %+v", rules)
	}
}
