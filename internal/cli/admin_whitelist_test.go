package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

func TestSplitAddressList(t *testing.T) {
	got := splitAddressList([]string{"203.0.113.7,198.51.100.0/24", " 2001:db8::1 ", "192.0.2.1, 192.0.2.2"})
	want := []string{"203.0.113.7", "198.51.100.0/24", "2001:db8::1", "192.0.2.1", "192.0.2.2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("splitAddressList = %q, want %q", got, want)
	}
}

func TestRequireAdminWhitelist(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if configDirIsSystem() {
		t.Skip("a system-wide config directory exists on this host")
	}
	if err := requireAdminWhitelist(true); err != nil {
		t.Fatalf("observe mode must not need a whitelist: %v", err)
	}
	if err := requireAdminWhitelist(false); err != errNoAdminWhitelist {
		t.Fatalf("empty whitelist: got %v, want errNoAdminWhitelist", err)
	}
	if _, err := addToWhitelist([]string{"127.0.0.1"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := requireAdminWhitelist(false); err != errNoAdminWhitelist {
		t.Fatalf("loopback only: got %v, want errNoAdminWhitelist", err)
	}
	if _, err := addToWhitelist([]string{"203.0.113.7", "not-an-ip"}, ""); err == nil {
		t.Fatal("an invalid address must reject the whole list")
	}
	if err := requireAdminWhitelist(false); err != errNoAdminWhitelist {
		t.Fatalf("rejected list must not be half applied: got %v", err)
	}
	if _, err := addToWhitelist([]string{"203.0.113.7"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := requireAdminWhitelist(false); err != nil {
		t.Fatalf("with a management address: %v", err)
	}
}

// configDirIsSystem is true where /etc/tarpit-pro exists, which takes
// precedence over XDG_CONFIG_HOME and would make the test touch it.
func configDirIsSystem() bool {
	return strings.HasPrefix(config.ConfigDir(), "/etc/")
}
