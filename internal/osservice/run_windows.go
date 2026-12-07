//go:build windows

package osservice

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// IsWindowsService reports whether the SCM started this process.
func IsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// RunService hands the process to the SCM and runs fn until the SCM asks the
// service to stop (fn's context is then cancelled) or fn returns. An error
// from fn is reported as a service-specific exit code, which the recovery
// actions set by Install treat as a failure to restart from.
func RunService(fn func(ctx context.Context) error) error {
	return svc.Run(Name, &handler{fn: fn})
}

type handler struct {
	fn func(ctx context.Context) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	// The Event Log source is registered by Install; when it is missing the
	// service still runs and logs only to its file.
	elog, _ := eventlog.Open(Name)
	if elog != nil {
		defer elog.Close()
	}

	// The agent's own start-up (configuration, listeners, first platform
	// contact) can take a while, so it runs in a goroutine and the SCM is
	// told Running at once. Waiting for it here would risk the SCM's start
	// timeout and error 1053; see the package documentation.
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.fn(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	if elog != nil {
		elog.Info(1, "TarPit.pro agent started")
	}

	for {
		select {
		case err := <-done:
			if err != nil {
				if elog != nil {
					elog.Error(1, fmt.Sprintf("TarPit.pro agent stopped with an error: %v", err))
				}
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				select {
				case <-done:
				case <-time.After(25 * time.Second):
				}
				if elog != nil {
					elog.Info(1, "TarPit.pro agent stopped")
				}
				return false, 0
			}
		}
	}
}
