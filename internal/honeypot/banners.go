// Service banners for the default (non-emulated) path.
//
// A banner is the first thing many protocols send after the TCP handshake
// (SSH, FTP, SMTP, POP3, IMAP, Redis errors, VNC). Scanners fingerprint the
// service from it, so a decoy that stays silent where a real server would
// speak is easy to skip. The defaults imitate common Ubuntu packages because
// that is what a scanner expects to find on an ordinary Linux server.
//
// Ports whose protocol has the client speak first get no banner. Sending one
// there would be more suspicious than silence.

package honeypot

import (
	"fmt"
	"sync"
	"time"
)

// CustomBanner is a banner override for one port, set from the platform so an
// operator can match the decoy to the rest of their estate (a different SSH
// version, their own mail hostname).
type CustomBanner struct {
	Port        int    `json:"port"`
	ServiceName string `json:"service_name"`
	BannerText  string `json:"banner_text"`
}

// BannerManager holds the custom banner overrides. It is a package-level
// singleton because GetBanner is called from every connection goroutine and
// the overrides apply to the whole process.
type BannerManager struct {
	mu            sync.RWMutex
	customBanners map[int]CustomBanner
}

// Global banner manager instance
var bannerManager = &BannerManager{
	customBanners: make(map[int]CustomBanner),
}

// SetCustomBanners replaces the custom banners. The map is rebuilt rather
// than merged so a banner removed on the platform stops being served. When
// two entries name the same port the later one wins.
func SetCustomBanners(banners []CustomBanner) {
	bannerManager.mu.Lock()
	defer bannerManager.mu.Unlock()

	// Clear and rebuild the map
	bannerManager.customBanners = make(map[int]CustomBanner)
	for _, b := range banners {
		bannerManager.customBanners[b.Port] = b
	}
}

// GetCustomBannerCount returns the number of custom banners loaded
func GetCustomBannerCount() int {
	bannerManager.mu.RLock()
	defer bannerManager.mu.RUnlock()
	return len(bannerManager.customBanners)
}

// GetCustomBanners returns a copy of all custom banners
func GetCustomBanners() []CustomBanner {
	bannerManager.mu.RLock()
	defer bannerManager.mu.RUnlock()

	banners := make([]CustomBanner, 0, len(bannerManager.customBanners))
	for _, b := range bannerManager.customBanners {
		banners = append(banners, b)
	}
	return banners
}

// GetBanner returns the banner for a port: the custom override if one is set,
// otherwise the built-in default, otherwise "" (send nothing).
func GetBanner(port int) string {
	// Check for custom banner first
	bannerManager.mu.RLock()
	if custom, ok := bannerManager.customBanners[port]; ok {
		bannerManager.mu.RUnlock()
		return custom.BannerText
	}
	bannerManager.mu.RUnlock()

	// Fall back to default banners
	switch port {
	case 21:
		return ftpBanner()
	case 22:
		return sshBanner()
	case 23:
		return telnetBanner()
	case 25, 465, 587:
		return smtpBanner()
	case 80, 8080, 8000, 8008, 8081, 8888:
		return "" // HTTP doesn't send banner first
	case 110:
		return pop3Banner()
	case 143:
		return imapBanner()
	case 443, 8443, 4443:
		return "" // TLS handshake, no banner
	case 445:
		return "" // SMB binary protocol
	case 993:
		return imapsBanner()
	case 995:
		return pop3sBanner()
	case 1433:
		return "" // MSSQL binary protocol
	case 1521:
		return "" // Oracle binary protocol
	case 2222:
		return sshBanner()
	case 3306:
		return mysqlBanner()
	case 3389:
		return "" // RDP binary protocol
	case 5432:
		return "" // PostgreSQL binary protocol
	case 5900:
		return vncBanner()
	case 6379:
		return redisBanner()
	case 6667, 6666:
		return ircBanner()
	case 9200:
		return "" // Elasticsearch HTTP
	case 11211:
		return "" // Memcached binary
	case 27017:
		return "" // MongoDB binary protocol
	default:
		return ""
	}
}

// GetServiceName returns the conventional service name for a port, used as
// Attack.Service. A port with no entry is named "tcp-<port>" so reports stay
// groupable. The names follow common assignments, including some informal
// ones (4444 is Metasploit's default listener, 5555 is Android Debug Bridge)
// that are scanned because of what usually listens there.
func GetServiceName(port int) string {
	services := map[int]string{
		21:    "ftp",
		22:    "ssh",
		23:    "telnet",
		25:    "smtp",
		53:    "dns",
		80:    "http",
		110:   "pop3",
		111:   "rpc",
		135:   "msrpc",
		139:   "netbios",
		143:   "imap",
		161:   "snmp",
		389:   "ldap",
		443:   "https",
		445:   "smb",
		465:   "smtps",
		500:   "ike",
		512:   "rexec",
		513:   "rlogin",
		514:   "syslog",
		515:   "lpd",
		523:   "db2",
		587:   "submission",
		636:   "ldaps",
		873:   "rsync",
		993:   "imaps",
		995:   "pop3s",
		1080:  "socks",
		1099:  "rmi",
		1194:  "openvpn",
		1433:  "mssql",
		1434:  "mssql-browser",
		1521:  "oracle",
		1723:  "pptp",
		1883:  "mqtt",
		2049:  "nfs",
		2181:  "zookeeper",
		2222:  "ssh-alt",
		2375:  "docker",
		2376:  "docker-tls",
		3000:  "dev-server",
		3268:  "ldap-gc",
		3306:  "mysql",
		3389:  "rdp",
		3690:  "svn",
		4443:  "https-alt",
		4444:  "metasploit",
		4505:  "salt",
		4506:  "salt-ret",
		5000:  "flask",
		5432:  "postgresql",
		5555:  "adb",
		5672:  "amqp",
		5900:  "vnc",
		5984:  "couchdb",
		6000:  "x11",
		6379:  "redis",
		6443:  "kubernetes",
		6666:  "irc",
		6667:  "irc",
		7001:  "weblogic",
		7002:  "weblogic-tls",
		8000:  "http-alt",
		8008:  "http-alt",
		8080:  "http-proxy",
		8081:  "http-alt",
		8443:  "https-alt",
		8888:  "http-alt",
		9000:  "sonarqube",
		9001:  "tor",
		9042:  "cassandra",
		9090:  "prometheus",
		9200:  "elasticsearch",
		9300:  "elasticsearch-transport",
		9418:  "git",
		9999:  "abyss",
		10000: "webmin",
		10250: "kubelet",
		10255: "kubelet-ro",
		11211: "memcached",
		11214: "memcached",
		11215: "memcached",
		15672: "rabbitmq-mgmt",
		27017: "mongodb",
		27018: "mongodb",
		27019: "mongodb",
		28017: "mongodb-http",
		50000: "sap",
		50070: "hadoop-nn",
		50075: "hadoop-dn",
		61616: "activemq",
	}

	if name, ok := services[port]; ok {
		return name
	}
	return fmt.Sprintf("tcp-%d", port)
}

// Service-specific banner generators.

func ftpBanner() string {
	return "220 vsFTPd 3.0.5 ready...\r\n"
}

func sshBanner() string {
	return "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"
}

func telnetBanner() string {
	return "\r\n\r\nUbuntu 22.04.3 LTS\r\nlogin: "
}

func smtpBanner() string {
	hostname := "mail.example.com"
	return fmt.Sprintf("220 %s ESMTP Postfix (Ubuntu)\r\n", hostname)
}

func pop3Banner() string {
	return "+OK Dovecot ready.\r\n"
}

func imapBanner() string {
	return "* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ AUTH=PLAIN] Dovecot ready.\r\n"
}

func imapsBanner() string {
	return imapBanner()
}

func pop3sBanner() string {
	return pop3Banner()
}

func mysqlBanner() string {
	// The start of a MySQL protocol 10 greeting: the protocol version byte and
	// the NUL-terminated server version. A real greeting is a framed packet
	// (3-byte length, sequence number) followed by a connection id and auth
	// plugin data; this prefix is enough for banner-grabbing scanners that
	// only read the version string, not for a real client.
	version := "8.0.35"
	return fmt.Sprintf("\x0a%s\x00", version)
}

func vncBanner() string {
	return "RFB 003.008\n"
}

func redisBanner() string {
	return "-NOAUTH Authentication required.\r\n"
}

func ircBanner() string {
	return fmt.Sprintf(":irc.example.com NOTICE * :*** Looking up your hostname...\r\n")
}

// HTTPResponse renders a complete HTTP/1.1 response with an Apache server
// header, for code that answers an HTTP request without a full emulator.
// Connection: close keeps the exchange to one request, so a client cannot
// pipeline more work through the decoy.
func HTTPResponse(statusCode int, body string) string {
	now := time.Now().UTC().Format(time.RFC1123)
	return fmt.Sprintf(
		"HTTP/1.1 %d %s\r\n"+
			"Date: %s\r\n"+
			"Server: Apache/2.4.54 (Ubuntu)\r\n"+
			"Content-Length: %d\r\n"+
			"Content-Type: text/html; charset=UTF-8\r\n"+
			"Connection: close\r\n"+
			"\r\n"+
			"%s",
		statusCode, httpStatusText(statusCode),
		now,
		len(body),
		body,
	)
}

// httpStatusText covers only the status codes the decoy sends; anything else
// reads "Unknown".
func httpStatusText(code int) string {
	switch code {
	case 200:
		return "OK"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 500:
		return "Internal Server Error"
	default:
		return "Unknown"
	}
}
