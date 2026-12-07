package network

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// IPInfo contains the detected addresses, as sent to the platform at
// registration. Only PublicIP is required.
type IPInfo struct {
	PublicIP   string `json:"public_ip"`
	InternalIP string `json:"internal_ip,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
}

// DetectIPs detects the public, internal and IPv6 addresses. Only the public
// address is mandatory; the other two are best effort and left empty when
// not found.
func DetectIPs() (*IPInfo, error) {
	info := &IPInfo{}

	// Detect public IP
	publicIP, err := DetectPublicIP()
	if err != nil {
		return nil, fmt.Errorf("failed to detect public IP: %w", err)
	}
	info.PublicIP = publicIP

	// Detect internal IP (non-fatal if it fails)
	internalIP, err := DetectInternalIP()
	if err == nil {
		info.InternalIP = internalIP
	}

	// Detect IPv6 (non-fatal if it fails)
	ipv6, err := DetectIPv6()
	if err == nil {
		info.IPv6 = ipv6
	}

	return info, nil
}

// DetectPublicIP asks external echo services for the address this host's
// outbound HTTPS traffic appears from. Services are tried in order and the
// first answer that parses as an IP address wins. Each failure is logged so
// an operator behind a restrictive egress policy can see which hosts to
// allow.
func DetectPublicIP() (string, error) {
	// ipify answers in JSON; the others answer with the bare address.
	services := []struct {
		url    string
		parser func([]byte) (string, error)
	}{
		{
			url:    "https://api.ipify.org?format=json",
			parser: parseIPifyResponse,
		},
		{
			url:    "https://ifconfig.me/ip",
			parser: parsePlainTextIP,
		},
		{
			url:    "https://icanhazip.com",
			parser: parsePlainTextIP,
		},
		{
			url:    "https://api.ip.sb/ip",
			parser: parsePlainTextIP,
		},
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	var lastErr error
	for _, svc := range services {
		ip, err := fetchIP(client, svc.url, svc.parser)
		if err == nil && ip != "" {
			if parsed := net.ParseIP(ip); parsed != nil {
				return ip, nil
			}
		}
		if err != nil {
			log.Printf("IP detection service %s failed: %v", svc.url, err)
		}
		lastErr = err
	}

	if lastErr != nil {
		return "", fmt.Errorf("all IP detection services failed: %w", lastErr)
	}
	return "", fmt.Errorf("all IP detection services failed")
}

// fetchIP performs one lookup. The body is read in full; the services return
// a few bytes, and the client timeout bounds a server that never finishes.
func fetchIP(client *http.Client, url string, parser func([]byte) (string, error)) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	return parser(body)
}

// parseIPifyResponse reads {"ip":"..."} from api.ipify.org.
func parseIPifyResponse(body []byte) (string, error) {
	var result struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}
	return result.IP, nil
}

// parsePlainTextIP strips the trailing line ending the plain-text services
// append. Validation happens in the caller with net.ParseIP.
func parsePlainTextIP(body []byte) (string, error) {
	ip := string(body)
	for len(ip) > 0 && (ip[len(ip)-1] == '\n' || ip[len(ip)-1] == '\r') {
		ip = ip[:len(ip)-1]
	}
	return ip, nil
}

// ipCandidate holds an IP address with its interface name for prioritization.
type ipCandidate struct {
	ip    string
	iface string
}

// detectIPFromInterfaces returns the addresses on up, non-loopback interfaces
// that satisfy filter, in interface order. An interface whose addresses cannot
// be read is skipped rather than failing the whole scan. The two address
// types cover what the standard library returns on Linux, macOS and Windows.
func detectIPFromInterfaces(filter func(net.IP) bool) ([]ipCandidate, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var candidates []ipCandidate
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			if filter(ip) {
				candidates = append(candidates, ipCandidate{ip: ip.String(), iface: iface.Name})
			}
		}
	}
	return candidates, nil
}

// preferredCandidate returns the address on en0 (macOS) or eth0 (Linux with
// traditional naming) if present, otherwise the first candidate. Callers
// guarantee candidates is not empty.
func preferredCandidate(candidates []ipCandidate) string {
	for _, c := range candidates {
		if c.iface == "en0" || c.iface == "eth0" {
			return c.ip
		}
	}
	return candidates[0].ip
}

// DetectInternalIP returns an RFC 1918 IPv4 address from the local
// interfaces. Container and VPN bridges (docker0, wg0) also carry private
// addresses, which is why a conventional primary interface is preferred.
func DetectInternalIP() (string, error) {
	candidates, err := detectIPFromInterfaces(func(ip net.IP) bool {
		return ip.To4() != nil && isPrivateIP(ip)
	})
	if err != nil {
		return "", err
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no internal IP found")
	}
	return preferredCandidate(candidates), nil
}

// DetectIPv6 returns a global unicast IPv6 address from the local
// interfaces. Link-local addresses are excluded because they are only
// meaningful on one segment; unique local addresses (fc00::/7) count as
// global unicast to the standard library and are not excluded.
func DetectIPv6() (string, error) {
	candidates, err := detectIPFromInterfaces(func(ip net.IP) bool {
		return ip.To4() == nil && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && ip.IsGlobalUnicast()
	})
	if err != nil {
		return "", err
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no IPv6 address found")
	}
	return preferredCandidate(candidates), nil
}

// isPrivateIP reports whether ip is in one of the RFC 1918 IPv4 ranges. It
// matches net.IP.IsPrivate for IPv4 but, unlike it, rejects IPv6 unique local
// addresses.
func isPrivateIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}

	// 10.0.0.0/8
	if ip4[0] == 10 {
		return true
	}
	// 172.16.0.0/12
	if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	// 192.168.0.0/16
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	return false
}
