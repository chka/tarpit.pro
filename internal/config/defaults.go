package config

// Port profiles define which ports the honeypot listens on. The lists are
// ordered by port number and contain no duplicates; GetPortsForProfile
// returns them directly, so callers must not modify the slices.

// MinimalPorts - 10 most commonly attacked ports
// For low-resource servers or minimal deployments
var MinimalPorts = []int{
	22,    // SSH
	23,    // Telnet
	80,    // HTTP
	443,   // HTTPS
	3306,  // MySQL
	3389,  // RDP
	5432,  // PostgreSQL
	6379,  // Redis
	8080,  // HTTP Alt
	27017, // MongoDB
}

// StandardPorts - 30 commonly attacked ports
// Recommended default for most deployments
var StandardPorts = []int{
	21,    // FTP
	22,    // SSH
	23,    // Telnet
	25,    // SMTP
	80,    // HTTP
	110,   // POP3
	143,   // IMAP
	443,   // HTTPS
	445,   // SMB
	465,   // SMTPS
	587,   // Submission
	993,   // IMAPS
	995,   // POP3S
	1433,  // MSSQL
	1521,  // Oracle
	2222,  // SSH Alt
	3306,  // MySQL
	3389,  // RDP
	5432,  // PostgreSQL
	5900,  // VNC
	6379,  // Redis
	8080,  // HTTP Alt
	8443,  // HTTPS Alt
	9200,  // Elasticsearch
	9300,  // Elasticsearch
	11211, // Memcached
	27017, // MongoDB
	27018, // MongoDB
	50000, // SAP
	50070, // Hadoop
}

// FullPorts - about 90 ports covering most services
// Maximum coverage for high-security environments
var FullPorts = []int{
	// Core services
	21,    // FTP
	22,    // SSH
	23,    // Telnet
	25,    // SMTP
	53,    // DNS
	80,    // HTTP
	110,   // POP3
	111,   // RPC
	135,   // MSRPC
	139,   // NetBIOS
	143,   // IMAP
	161,   // SNMP
	389,   // LDAP
	443,   // HTTPS
	445,   // SMB
	465,   // SMTPS
	500,   // IKE
	512,   // rexec
	513,   // rlogin
	514,   // rsh/syslog
	515,   // LPD
	523,   // IBM DB2
	587,   // Submission
	636,   // LDAPS
	873,   // rsync
	993,   // IMAPS
	995,   // POP3S
	1080,  // SOCKS
	1099,  // Java RMI
	1194,  // OpenVPN
	1433,  // MSSQL
	1434,  // MSSQL Browser
	1521,  // Oracle
	1723,  // PPTP
	1883,  // MQTT
	2049,  // NFS
	2181,  // Zookeeper
	2222,  // SSH Alt
	2375,  // Docker
	2376,  // Docker TLS
	3000,  // Dev servers
	3268,  // LDAP GC
	3306,  // MySQL
	3389,  // RDP
	3690,  // SVN
	4443,  // HTTPS Alt
	4444,  // Metasploit
	4505,  // Salt
	4506,  // Salt
	5000,  // Flask/UPnP
	5432,  // PostgreSQL
	5555,  // Android ADB
	5672,  // RabbitMQ
	5900,  // VNC
	5984,  // CouchDB
	6000,  // X11
	6379,  // Redis
	6443,  // Kubernetes
	6666,  // IRC
	6667,  // IRC
	7001,  // WebLogic
	7002,  // WebLogic
	8000,  // HTTP Alt
	8008,  // HTTP Alt
	8080,  // HTTP Alt
	8081,  // HTTP Alt
	8443,  // HTTPS Alt
	8888,  // HTTP Alt
	9000,  // SonarQube
	9001,  // Tor
	9042,  // Cassandra
	9090,  // Prometheus
	9200,  // Elasticsearch
	9300,  // Elasticsearch
	9418,  // Git
	9999,  // Various
	10000, // Webmin
	10250, // Kubelet
	10255, // Kubelet RO
	11211, // Memcached
	11214, // Memcached
	11215, // Memcached
	15672, // RabbitMQ Mgmt
	27017, // MongoDB
	27018, // MongoDB
	27019, // MongoDB
	28017, // MongoDB HTTP
	50000, // SAP
	50070, // Hadoop NN
	50075, // Hadoop DN
	61616, // ActiveMQ
}

// GetPortsForProfile returns the ports for a profile name. An unknown name,
// including "custom", yields the standard list; callers handle "custom"
// themselves.
func GetPortsForProfile(profile string) []int {
	switch profile {
	case "minimal":
		return MinimalPorts
	case "full":
		return FullPorts
	case "standard":
		fallthrough
	default:
		return StandardPorts
	}
}

// GetProfilePortCount returns the number of ports in a profile.
func GetProfilePortCount(profile string) int {
	return len(GetPortsForProfile(profile))
}
