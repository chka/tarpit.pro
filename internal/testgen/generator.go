package testgen

import (
	"math/rand"
	"time"

	"github.com/google/uuid"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// TestRequest contains parameters for generating test attacks. Count is not
// capped here; the 50 ms spacing in Run bounds the rate, not the length of
// the run.
type TestRequest struct {
	IPs          []string `json:"ips"`           // Real attacker IPs from platform
	Count        int      `json:"count"`         // Number of attacks to generate
	DurationSecs int      `json:"duration_secs"` // Spread attacks over this duration
}

// testPorts are common decoy ports, so test records look like the traffic an
// operator will see in practice.
var testPorts = []int{21, 22, 23, 25, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017}

// testAttackTypes are the labels a test record may carry.
var testAttackTypes = []string{
	honeypot.AttackTypeScan,
	honeypot.AttackTypeBruteforce,
	honeypot.AttackTypeExploit,
	honeypot.AttackTypeSQLi,
	honeypot.AttackTypeRCE,
}

// Run generates req.Count test attacks spread over req.DurationSecs and calls
// sendFunc for each, blocking until the last one is sent. It does nothing
// when there are no source addresses or the count is not positive.
func Run(req TestRequest, sendFunc func(*honeypot.Attack)) {
	if len(req.IPs) == 0 || req.Count == 0 {
		return
	}

	if req.DurationSecs <= 0 {
		req.DurationSecs = 10
	}

	// Even spacing over the duration, with a 50 ms floor so a large count
	// stretches the run instead of bursting.
	intervalMs := (req.DurationSecs * 1000) / req.Count
	if intervalMs < 50 {
		intervalMs = 50 // Minimum 50ms between attacks
	}
	interval := time.Duration(intervalMs) * time.Millisecond

	for i := 0; i < req.Count; i++ {
		ip := req.IPs[rand.Intn(len(req.IPs))]

		port := testPorts[rand.Intn(len(testPorts))]

		attackType := testAttackTypes[rand.Intn(len(testAttackTypes))]

		attack := &honeypot.Attack{
			ID:         uuid.New().String(),
			Timestamp:  time.Now(),
			SourceIP:   ip,
			SourcePort: 40000 + rand.Intn(20000), // within common ephemeral port ranges
			TargetPort: port,
			Service:    honeypot.GetServiceName(port),
			AttackType: attackType,
			Duration:   float64(rand.Intn(5)) + 0.5,
			WasBanned:  false, // test addresses must never reach a firewall
			IsTest:     true,  // marks the record transient end to end
		}

		sendFunc(attack)

		if i < req.Count-1 {
			time.Sleep(interval)
		}
	}
}
