package whitelist

import "testing"

func TestNormalize(t *testing.T) {
	ok := map[string]string{
		"203.0.113.50":    "203.0.113.50",
		" 203.0.113.50 ":  "203.0.113.50",
		"::ffff:10.0.0.1": "10.0.0.1",
		"10.1.2.3/8":      "10.0.0.0/8",
		"192.0.2.7/32":    "192.0.2.7",
		"2001:DB8::1":     "2001:db8::1",
		"2001:db8::9/64":  "2001:db8::/64",
		"2001:db8::9/128": "2001:db8::9",
	}
	for in, want := range ok {
		if got, err := Normalize(in); err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "example.com", "10.0.0.0/33", "0.0.0.0/0", "::/0", "1.2.3"} {
		if got, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) = %q, want error", bad, got)
		}
	}
}

func TestLocalCachePersistsAndFeedsChecker(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir)
	if !c.Add(Entry{IPNetwork: "10.0.0.0/8", Description: "Internal network"}) {
		t.Fatal("first add refused")
	}
	if c.Add(Entry{IPNetwork: "10.0.0.0/8"}) {
		t.Fatal("duplicate add accepted")
	}
	c.Add(Entry{IPNetwork: "203.0.113.50", Description: "Monitoring server"})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}

	loaded := NewCache(dir)
	if err := loaded.Load(); err != nil {
		t.Fatal(err)
	}
	if got := loaded.Entries(); len(got) != 2 || got[0].Description != "Internal network" {
		t.Fatalf("reloaded %+v", got)
	}

	chk := NewChecker()
	chk.Update(loaded.Entries())
	for ip, want := range map[string]bool{"10.200.1.1": true, "203.0.113.50": true, "203.0.113.51": false} {
		if chk.IsWhitelisted(ip) != want {
			t.Errorf("IsWhitelisted(%s) = %v", ip, !want)
		}
	}

	if !loaded.Remove("203.0.113.50") || loaded.Remove("203.0.113.50") {
		t.Fatal("remove did not report correctly")
	}
	if len(loaded.Entries()) != 1 {
		t.Fatalf("entries after remove: %+v", loaded.Entries())
	}
}
