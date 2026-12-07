//go:build windows

package osservice

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

func binaryPath() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "TarPit.pro", Name+".exe")
}

// Supported reports whether this process can manage services: that needs an
// elevated (Administrator) token.
func Supported() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("administrator rights required: run PowerShell as Administrator")
	}
	return nil
}

// Install registers an auto-start service running "<binPath> start" as
// LocalSystem, restarted by the SCM whenever it fails. An existing
// registration is updated in place.
func Install(binPath string) error {
	if err := Supported(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to the service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(Name)
	if err == nil {
		cfg, cerr := s.Config()
		if cerr != nil {
			s.Close()
			return fmt.Errorf("failed to read the existing service: %w", cerr)
		}
		// The path lies under "Program Files", so it must be quoted: the SCM
		// splits an unquoted command line at the first space and would try
		// "C:\Program" first, the classic unquoted service path weakness.
		// CreateService below quotes for itself; UpdateConfig takes the
		// command line verbatim.
		cfg.BinaryPathName = syscall.EscapeArg(binPath) + " start"
		cfg.StartType = mgr.StartAutomatic
		cfg.DisplayName = DisplayName
		cfg.Description = Description
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return fmt.Errorf("failed to update the service: %w", err)
		}
	} else {
		s, err = m.CreateService(Name, binPath, mgr.Config{
			DisplayName:  DisplayName,
			Description:  Description,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		}, "start")
		if err != nil {
			return fmt.Errorf("failed to create the service: %w", err)
		}
	}
	defer s.Close()

	// Matches systemd's Restart=always: restart after a crash and after an
	// error exit alike, and keep retrying.
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, uint32((24 * time.Hour).Seconds())); err != nil {
		return fmt.Errorf("failed to set restart on failure: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("failed to set restart on error exit: %w", err)
	}

	// Fails harmlessly when an earlier install already registered the source;
	// the service logs to its file either way.
	_ = eventlog.InstallAsEventCreate(Name, eventlog.Error|eventlog.Warning|eventlog.Info)
	return nil
}

// Uninstall stops the service, deletes it and removes its event log source.
func Uninstall() error {
	if err := Supported(); err != nil {
		return err
	}
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()

	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if err := stopAndWait(s); err != nil {
			return err
		}
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("failed to delete the service: %w", err)
	}
	_ = eventlog.Remove(Name)
	return nil
}

func Start() error {
	if err := Supported(); err != nil {
		return err
	}
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	return startAndWait(s)
}

func Stop() error {
	if err := Supported(); err != nil {
		return err
	}
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	return stopAndWait(s)
}

func Restart() error {
	if err := Supported(); err != nil {
		return err
	}
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	if err := stopAndWait(s); err != nil {
		return err
	}
	return startAndWait(s)
}

// Query reports the service state. Reading state needs no elevation.
func Query() (Status, error) {
	m, err := mgr.Connect()
	if err != nil {
		// Unelevated processes can still open the SCM for read; fall back below.
		h, oerr := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
		if oerr != nil {
			return Status{}, fmt.Errorf("failed to connect to the service manager: %w", err)
		}
		m = &mgr.Mgr{Handle: h}
	}
	defer m.Disconnect()

	h, err := windows.OpenService(m.Handle, windows.StringToUTF16Ptr(Name), windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return Status{}, nil
		}
		return Status{}, fmt.Errorf("failed to open the service: %w", err)
	}
	s := &mgr.Service{Name: Name, Handle: h}
	defer s.Close()

	st := Status{Installed: true}
	q, err := s.Query()
	if err != nil {
		return st, fmt.Errorf("failed to query the service: %w", err)
	}
	st.State = stateName(q.State)
	st.Running = q.State == svc.Running
	st.PID = int(q.ProcessId)
	if cfg, err := s.Config(); err == nil {
		st.AutoStart = cfg.StartType == mgr.StartAutomatic
	}
	return st, nil
}

func open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to the service manager: %w", err)
	}
	s, err := m.OpenService(Name)
	if err != nil {
		m.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil, ErrNotInstalled
		}
		return nil, nil, fmt.Errorf("failed to open the service: %w", err)
	}
	return m, s, nil
}

// startAndWait and stopAndWait make the SCM's asynchronous control calls
// synchronous, so a CLI command only reports success once the service has
// actually reached the new state.
func startAndWait(s *mgr.Service) error {
	if q, err := s.Query(); err == nil && q.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("failed to start the service: %w", err)
	}
	return waitFor(s, svc.Running, 30*time.Second)
}

func stopAndWait(s *mgr.Service) error {
	q, err := s.Query()
	if err != nil {
		return fmt.Errorf("failed to query the service: %w", err)
	}
	if q.State == svc.Stopped {
		return nil
	}
	if q.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("failed to stop the service: %w", err)
		}
	}
	// Longer than the 25 seconds the service handler allows the agent to
	// shut down, so a slow but orderly stop is not reported as a timeout.
	return waitFor(s, svc.Stopped, 40*time.Second)
}

func waitFor(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		q, err := s.Query()
		if err != nil {
			return fmt.Errorf("failed to query the service: %w", err)
		}
		if q.State == want {
			return nil
		}
		// A service that fails during start goes straight back to Stopped;
		// without this check the caller would wait out the full timeout.
		if want == svc.Running && q.State == svc.Stopped {
			return fmt.Errorf("the service stopped right after starting (exit code %d); see the Windows Event Log (source %s) and the log in %%ProgramData%%\\tarpit-pro\\logs", q.ServiceSpecificExitCode, Name)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for the service to reach %s (now %s)", stateName(want), stateName(q.State))
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func stateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "resuming"
	case svc.PausePending:
		return "pausing"
	case svc.Paused:
		return "paused"
	}
	return fmt.Sprintf("state %d", s)
}

// LogHint tells the user where the service's output goes.
func LogHint() string {
	return `Get-Content -Wait "$env:ProgramData\tarpit-pro\logs\tarpit-pro.log"`
}
