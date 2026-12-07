package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// ScanResult contains the results of a port scan. Both lists are sorted.
// TotalScanned is the number of ports requested, which exceeds the sum of the
// two lists when the scan was cancelled.
type ScanResult struct {
	AvailablePorts []int         `json:"available_ports"`
	InUsePorts     []int         `json:"in_use_ports"`
	ScanDuration   time.Duration `json:"scan_duration"`
	TotalScanned   int           `json:"total_scanned"`
}

// Scanner checks which ports are available for the honeypot to use, by
// trying to bind each one locally (see the package documentation).
type Scanner struct {
	timeout     time.Duration
	concurrency int
}

// NewScanner creates a port scanner with 50 workers.
func NewScanner() *Scanner {
	return &Scanner{
		timeout:     100 * time.Millisecond, // not used by the bind test; see WithTimeout
		concurrency: 50,
	}
}

// WithTimeout sets the scan timeout per port. The bind test is a local
// system call that returns at once, so the value is currently stored but not
// used.
func (s *Scanner) WithTimeout(timeout time.Duration) *Scanner {
	s.timeout = timeout
	return s
}

// WithConcurrency sets the number of concurrent port checks. A value below 1
// starts no workers, and the scan then reports no ports in either list.
func (s *Scanner) WithConcurrency(concurrency int) *Scanner {
	s.concurrency = concurrency
	return s
}

// ScanProfile scans all ports in a named profile (minimal, standard or full).
func (s *Scanner) ScanProfile(profile string) (*ScanResult, error) {
	ports := config.GetPortsForProfile(profile)
	return s.ScanPorts(ports)
}

// ScanPorts scans a specific list of ports
func (s *Scanner) ScanPorts(ports []int) (*ScanResult, error) {
	return s.ScanPortsWithContext(context.Background(), ports)
}

// ScanPortsWithContext scans ports with a fixed worker pool. The work channel
// is filled and closed up front, so workers stop either when it drains or
// when ctx is cancelled. The error result is always nil at present.
func (s *Scanner) ScanPortsWithContext(ctx context.Context, ports []int) (*ScanResult, error) {
	start := time.Now()

	available := make([]int, 0)
	inUse := make([]int, 0)
	var mu sync.Mutex

	portChan := make(chan int, len(ports))
	for _, p := range ports {
		portChan <- p
	}
	close(portChan)

	var wg sync.WaitGroup
	for i := 0; i < s.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case port, ok := <-portChan:
					if !ok {
						return
					}
					if s.isPortAvailable(port) {
						mu.Lock()
						available = append(available, port)
						mu.Unlock()
					} else {
						mu.Lock()
						inUse = append(inUse, port)
						mu.Unlock()
					}
				}
			}
		}()
	}

	wg.Wait()

	// Workers finish in any order; sort so output is stable.
	sort.Ints(available)
	sort.Ints(inUse)

	return &ScanResult{
		AvailablePorts: available,
		InUsePorts:     inUse,
		ScanDuration:   time.Since(start),
		TotalScanned:   len(ports),
	}, nil
}

// ScanAll scans all ports from the full profile.
func (s *Scanner) ScanAll() (*ScanResult, error) {
	return s.ScanProfile("full")
}

// isPortAvailable reports whether this process can bind port, and for common
// UDP service ports also bind it on UDP.
//
// ":port" with network "tcp" asks for the unspecified address. Where the host
// supports IPv6, Go opens a dual-stack socket for it, so a service holding
// the port on either IPv4 or IPv6 makes the bind fail. Any bind error counts
// as "in use", including permission errors on privileged ports.
func (s *Scanner) isPortAvailable(port int) bool {
	addr := fmt.Sprintf(":%d", port)

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	listener.Close()

	// A real UDP service on this port rules out a TCP decoy too; see the
	// package documentation.
	if isCommonUDPPort(port) {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return true // ":port" always resolves; this is defensive
		}
		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return false
		}
		conn.Close()
	}

	return true
}

// isCommonUDPPort reports whether the port's usual real service runs on UDP,
// where a TCP-only check would miss it.
func isCommonUDPPort(port int) bool {
	udpPorts := map[int]bool{
		53:   true, // DNS
		67:   true, // DHCP
		68:   true, // DHCP
		69:   true, // TFTP
		123:  true, // NTP
		161:  true, // SNMP
		162:  true, // SNMP Trap
		500:  true, // IKE
		514:  true, // Syslog
		1194: true, // OpenVPN
		1900: true, // SSDP
		5353: true, // mDNS
	}
	return udpPorts[port]
}

// QuickScan scans the minimal profile, the smallest set of common ports.
func (s *Scanner) QuickScan() (*ScanResult, error) {
	return s.ScanProfile("minimal")
}

// GetServiceName returns a display name for a port in scan output. It is a
// separate, capitalised table from honeypot.GetServiceName, which produces the
// lowercase identifiers stored in attack records; the two are not kept in
// sync.
func GetServiceName(port int) string {
	services := map[int]string{
		21:    "FTP",
		22:    "SSH",
		23:    "Telnet",
		25:    "SMTP",
		53:    "DNS",
		80:    "HTTP",
		110:   "POP3",
		111:   "RPC",
		135:   "MSRPC",
		139:   "NetBIOS",
		143:   "IMAP",
		161:   "SNMP",
		389:   "LDAP",
		443:   "HTTPS",
		445:   "SMB",
		465:   "SMTPS",
		500:   "IKE",
		514:   "Syslog",
		587:   "Submission",
		636:   "LDAPS",
		993:   "IMAPS",
		995:   "POP3S",
		1080:  "SOCKS",
		1433:  "MSSQL",
		1521:  "Oracle",
		1883:  "MQTT",
		2049:  "NFS",
		2181:  "Zookeeper",
		2222:  "SSH-Alt",
		2375:  "Docker",
		3000:  "Dev",
		3306:  "MySQL",
		3389:  "RDP",
		4443:  "HTTPS-Alt",
		5000:  "Flask",
		5432:  "PostgreSQL",
		5672:  "RabbitMQ",
		5900:  "VNC",
		5984:  "CouchDB",
		6379:  "Redis",
		6443:  "K8s",
		7001:  "WebLogic",
		8000:  "HTTP-Alt",
		8080:  "HTTP-Proxy",
		8443:  "HTTPS-Alt",
		8888:  "HTTP-Alt",
		9000:  "SonarQube",
		9090:  "Prometheus",
		9200:  "Elasticsearch",
		9300:  "ES-Transport",
		10000: "Webmin",
		10250: "Kubelet",
		11211: "Memcached",
		15672: "RabbitMQ-UI",
		27017: "MongoDB",
		28017: "MongoDB-HTTP",
		50000: "SAP",
		50070: "Hadoop-NN",
	}
	if name, ok := services[port]; ok {
		return name
	}
	return "Unknown"
}

// PrintResult prints a formatted scan result to stdout.
func (r *ScanResult) PrintResult() {
	fmt.Printf("Port Scan Results (scanned %d ports in %v)\n", r.TotalScanned, r.ScanDuration)
	fmt.Println()

	if len(r.AvailablePorts) > 0 {
		fmt.Printf("Available ports (%d) - can be used for honeypot:\n", len(r.AvailablePorts))
		for _, port := range r.AvailablePorts {
			fmt.Printf("  %5d  %s\n", port, GetServiceName(port))
		}
	} else {
		fmt.Println("No available ports found.")
	}

	if len(r.InUsePorts) > 0 {
		fmt.Println()
		fmt.Printf("In-use ports (%d) - already occupied:\n", len(r.InUsePorts))
		for _, port := range r.InUsePorts {
			fmt.Printf("  %5d  %s\n", port, GetServiceName(port))
		}
	}
}

// FilterAvailable returns the requested ports that passed the scan, in the
// order requested. Ports that were not part of the scan are dropped.
func (r *ScanResult) FilterAvailable(requested []int) []int {
	availableSet := make(map[int]bool)
	for _, p := range r.AvailablePorts {
		availableSet[p] = true
	}

	result := make([]int, 0)
	for _, p := range requested {
		if availableSet[p] {
			result = append(result, p)
		}
	}
	return result
}
