package osservice

import (
	"os"
	"strings"
	"testing"
)

// heredoc returns the body of the `cat > <target> << EOF` block in install.sh,
// with the script's variables filled in as the script would.
func heredoc(t *testing.T, target string) string {
	t.Helper()
	data, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	start := strings.Index(script, "cat > "+target+" << EOF\n")
	if start < 0 {
		t.Fatalf("install.sh has no heredoc for %s", target)
	}
	body := script[start+len("cat > "+target+" << EOF\n"):]
	end := strings.Index(body, "\nEOF\n")
	if end < 0 {
		t.Fatalf("unterminated heredoc for %s", target)
	}
	return strings.NewReplacer(
		"${INSTALL_DIR}", UnixInstallDir,
		"${BINARY_NAME}", Name,
		"${DATA_DIR}", UnixDataDir,
		"${LOG_DIR}", UnixLogDir,
		"${CONFIG_DIR}", UnixConfigDir,
	).Replace(body[:end+1])
}

func TestSystemdUnitMatchesInstallScript(t *testing.T) {
	want := heredoc(t, SystemdUnitPath)
	if got := SystemdUnit(UnixInstallDir); got != want {
		t.Errorf("unit differs from install.sh\n--- got\n%s\n--- install.sh\n%s", got, want)
	}
}

func TestLaunchdPlistMatchesInstallScript(t *testing.T) {
	want := heredoc(t, `"$PLIST_FILE"`)
	if got := LaunchdPlist(UnixInstallDir); got != want {
		t.Errorf("plist differs from install.sh\n--- got\n%s\n--- install.sh\n%s", got, want)
	}
}

func TestParseSystemctlShow(t *testing.T) {
	st := ParseSystemctlShow("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\nUnitFileState=enabled\n")
	if !st.Installed || !st.Running || !st.AutoStart || st.PID != 4242 || st.State != "active (running)" {
		t.Errorf("running unit parsed as %+v", st)
	}
	st = ParseSystemctlShow("LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nUnitFileState=disabled\n")
	if !st.Installed || st.Running || st.AutoStart || st.PID != 0 {
		t.Errorf("stopped unit parsed as %+v", st)
	}
	if st := ParseSystemctlShow("LoadState=not-found\nActiveState=inactive\n"); st.Installed {
		t.Errorf("missing unit parsed as installed: %+v", st)
	}
}

func TestParseLaunchctlList(t *testing.T) {
	running := "{\n\t\"LimitLoadToSessionType\" = \"System\";\n\t\"Label\" = \"pro.tarpit.agent\";\n\t\"PID\" = 812;\n\t\"LastExitStatus\" = 0;\n};\n"
	if st := ParseLaunchctlList(running); !st.Running || st.PID != 812 {
		t.Errorf("running job parsed as %+v", st)
	}
	stopped := "{\n\t\"Label\" = \"pro.tarpit.agent\";\n\t\"LastExitStatus\" = 256;\n};\n"
	if st := ParseLaunchctlList(stopped); st.Running || !st.Installed {
		t.Errorf("loaded, stopped job parsed as %+v", st)
	}
}
