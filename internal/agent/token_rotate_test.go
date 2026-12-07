package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

func TestOnTokenRotatePersistsBeforeSwitching(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("config dir override via XDG_CONFIG_HOME is Linux only")
	}
	if _, err := os.Stat("/etc/tarpit-pro"); err == nil {
		t.Skip("a real install exists; refusing to touch its secret")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := config.SaveSecret("old-secret-old-secret-old-secret"); err != nil {
		t.Fatal(err)
	}

	tok := token.NewFromSecret("old-secret-old-secret-old-secret", "pro", "https://api.example", "")
	a := &Agent{token: tok}
	if err := a.onTokenRotate("new-secret-new-secret-new-secret"); err != nil {
		t.Fatal(err)
	}

	onDisk, err := config.LoadSecret()
	if err != nil || onDisk != "new-secret-new-secret-new-secret" {
		t.Fatalf("persisted secret = %q, %v", onDisk, err)
	}
	if tok.CurrentSecret() != "new-secret-new-secret-new-secret" {
		t.Fatal("in-memory secret not switched")
	}
	info, err := os.Stat(config.SecretPath())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secret file mode = %v, %v", info.Mode().Perm(), err)
	}
	entries, _ := os.ReadDir(filepath.Dir(config.SecretPath()))
	if len(entries) != 1 {
		t.Fatalf("unexpected files next to the secret: %v", entries)
	}
}

func TestOnTokenRotateKeepsOldSecretWhenSaveFails(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("needs a non-root Linux user so a read-only directory blocks writes")
	}
	if _, err := os.Stat("/etc/tarpit-pro"); err == nil {
		t.Skip("a real install exists; refusing to touch its secret")
	}
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	if err := config.SaveSecret("old-secret-old-secret-old-secret"); err != nil {
		t.Fatal(err)
	}
	dir := config.ConfigDir()
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)

	tok := token.NewFromSecret("old-secret-old-secret-old-secret", "pro", "https://api.example", "")
	a := &Agent{token: tok}
	if err := a.onTokenRotate("new-secret-new-secret-new-secret"); err == nil {
		t.Fatal("expected the save to fail")
	}
	if tok.CurrentSecret() != "old-secret-old-secret-old-secret" {
		t.Fatal("switched to a secret that was not stored")
	}
	if onDisk, _ := config.LoadSecret(); onDisk != "old-secret-old-secret-old-secret" {
		t.Fatalf("on-disk secret = %q", onDisk)
	}
}
