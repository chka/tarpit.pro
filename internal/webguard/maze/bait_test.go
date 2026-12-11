package maze

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestBaitDeterministicPerIP(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	a1, a2 := b.For("203.0.113.7"), b.For("203.0.113.7")
	if a1 != a2 {
		t.Fatalf("same IP got different bait:\n%+v\n%+v", a1, a2)
	}
	if b.For("::ffff:203.0.113.7") != a1 {
		t.Fatal("IPv4-mapped spelling got different bait")
	}

	reopened, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.For("203.0.113.7") != a1 {
		t.Fatal("bait changed after reopening with the stored key")
	}

	info, err := os.Stat(filepath.Join(dir, baitKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() != baitKeyLen {
		t.Fatalf("key file mode %v size %d", info.Mode().Perm(), info.Size())
	}
}

func TestBaitUniqueAcrossIPs(t *testing.T) {
	b, err := OpenBait(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for i := 0; i < 2000; i++ {
		ip := "198.51." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256)
		for _, tok := range b.derive(ip).tokens() {
			if prev, ok := seen[tok]; ok {
				t.Fatalf("token %q shared by %s and %s", tok, prev, ip)
			}
			seen[tok] = ip
		}
	}
}

func TestBaitFormats(t *testing.T) {
	b, err := OpenBait(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	akia := regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)
	secret := regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
	pass := regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{11,21}$`)
	for _, ip := range []string{"192.0.2.1", "2001:db8::1", "10.0.0.9"} {
		c := b.derive(ip)
		if !akia.MatchString(c.AWSKeyID) {
			t.Errorf("AWS key id %q", c.AWSKeyID)
		}
		if !secret.MatchString(c.AWSSecret) {
			t.Errorf("AWS secret %q", c.AWSSecret)
		}
		for _, p := range []string{c.DBPass, c.SMTPPass, c.AdminPass} {
			if !pass.MatchString(p) {
				t.Errorf("password %q", p)
			}
		}
		if !strings.HasPrefix(c.GitToken, "glpat-") || len(c.GitToken) != 26 {
			t.Errorf("git token %q", c.GitToken)
		}
		if strings.Contains(strings.ToLower(c.AWSKeyID+c.AWSSecret), "canary") {
			t.Error("bait looks like a canary token")
		}
	}
}

func TestBaitLookupRoundTrip(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := b.For("203.0.113.50")
	other := b.derive("203.0.113.51") // derived but never served

	for _, tc := range []struct{ user, pass string }{
		{c.DBUser, c.DBPass},
		{c.AdminUser, c.AdminPass},
		{"noreply", c.SMTPPass},
		{c.AWSKeyID, ""},
		{"deploy", c.GitToken},
	} {
		if ip, ok := b.Lookup(tc.user, tc.pass); !ok || ip != "203.0.113.50" {
			t.Errorf("Lookup(%q,%q) = %q,%v", tc.user, tc.pass, ip, ok)
		}
	}
	if _, ok := b.Lookup(c.DBUser, "wrong"); ok {
		t.Error("shared DB user name alone matched")
	}
	if _, ok := b.Lookup("admin", other.AdminPass); ok {
		t.Error("bait never served matched")
	}

	texts := []string{
		"aws s3 ls --profile x # key " + c.AWSKeyID + " leaked",
		"GET /?k=" + c.AWSKeyID + "&s=1 HTTP/1.1",
		"aws_secret_access_key=" + c.AWSSecret + "\n",
		"x" + c.AWSSecret + "AAAA",
		"mysql -u app -p" + "'" + c.DBPass + "'",
		"DB_PASSWORD=" + c.DBPass,
	}
	for _, s := range texts {
		if ip, ok := b.LookupText(s); !ok || ip != "203.0.113.50" {
			t.Errorf("LookupText(%q) = %q,%v", s, ip, ok)
		}
	}
	if _, ok := b.LookupText("AKIAIOSFODNN7EXAMPLE and nothing else"); ok {
		t.Error("unrelated AKIA key matched")
	}

	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := reopened.LookupText(c.AWSKeyID); !ok || ip != "203.0.113.50" {
		t.Fatalf("index not persisted: %q %v", ip, ok)
	}
}

func TestBaitIndexBounded(t *testing.T) {
	b, err := OpenBait(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := b.For("192.0.2.1")
	for i := 0; i < maxBaitIPs+5; i++ {
		b.issued["fill-"+strconv.Itoa(i)] = int64(1000 + i) // newer than nothing, older than now
	}
	b.issued["192.0.2.1"] = 1
	b.For("192.0.2.2")
	if len(b.issued) > maxBaitIPs {
		t.Fatalf("index holds %d addresses, cap %d", len(b.issued), maxBaitIPs)
	}
	if _, ok := b.Lookup("", first.AdminPass); ok {
		t.Fatal("oldest address not evicted")
	}
	if _, ok := b.issued["192.0.2.2"]; !ok {
		t.Fatal("newest address evicted")
	}
}

func TestBaitRejectsBadKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, baitKeyFile), bytes.Repeat([]byte{1}, 7), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBait(dir); err == nil {
		t.Fatal("short key accepted; a silently replaced key would orphan issued bait")
	}
}

func TestBaitIssuedCount(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b.Issued() != 0 {
		t.Fatalf("fresh index reports %d", b.Issued())
	}
	b.For("192.0.2.1")
	b.For("192.0.2.1")
	b.For("::ffff:192.0.2.1")
	b.For("192.0.2.2")
	if b.Issued() != 2 {
		t.Fatalf("Issued() = %d, want 2 distinct addresses", b.Issued())
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Issued() != 2 {
		t.Fatalf("persisted index reports %d, want 2", reopened.Issued())
	}
}
