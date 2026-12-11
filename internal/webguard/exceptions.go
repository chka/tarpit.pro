package webguard

import (
	"strings"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// exceptionCovers reports whether x makes a request to rawPath with status,
// judged by family, normal for this site. Secret files are never covered by
// an exception that does not name them: one broad prefix must not let .env
// probes through.
func exceptionCovers(x config.WebException, rawPath string, status int, family string) bool {
	if x.Family == "" && family == FamilySecretFiles {
		return false
	}
	if x.Family != "" && x.Family != family {
		return false
	}
	if x.Status != 0 && x.Status != status {
		return false
	}
	p := stripQuery(rawPath)
	switch x.Match {
	case config.WebExceptionExact:
		return p == x.Path
	case config.WebExceptionPrefix:
		if !strings.HasPrefix(p, x.Path) {
			return false
		}
		// A segment boundary, so /admin does not cover /administrator.
		return strings.HasSuffix(x.Path, "/") || len(p) == len(x.Path) || p[len(x.Path)] == '/'
	}
	return false
}

func excepted(xs []config.WebException, rawPath string, status int, family string) bool {
	for _, x := range xs {
		if exceptionCovers(x, rawPath, status, family) {
			return true
		}
	}
	return false
}

// recomputeExcepted takes back the detecting and false-alarm addresses whose
// every recorded detection of a family is now covered by an exception, so
// confidence reflects what the operator taught is normal traffic.
func (s *state) recomputeExcepted(xs []config.WebException, now time.Time) {
	for _, v := range s.Visitors {
		if v.Detected == 0 {
			continue
		}
		for i, f := range LogFamilies {
			bit := uint16(1) << i
			if v.Detected&bit == 0 || v.Overflow&bit != 0 {
				continue
			}
			all, any := true, false
			for _, h := range v.Hits {
				if h.F != f {
					continue
				}
				any = true
				if !excepted(xs, h.P, h.S, f) {
					all = false
					break
				}
			}
			if !any || !all {
				continue
			}
			fs := s.Families[f]
			// The operator just said a detection was normal traffic: a
			// false positive, which restarts this family's streak.
			s.falsePositive(f, "exception added for "+v.hitPath(f), now)
			fs.DetectingIPs = max(0, fs.DetectingIPs-1)
			if v.FalseAlarm&bit != 0 {
				fs.FalseAlarmIPs = max(0, fs.FalseAlarmIPs-1)
			}
			v.Detected &^= bit
			v.FalseAlarm &^= bit
			kept := v.Hits[:0]
			for _, h := range v.Hits {
				if h.F != f {
					kept = append(kept, h)
				}
			}
			v.Hits = kept
		}
	}
}
