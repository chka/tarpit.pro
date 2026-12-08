package cli

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/network"
	"github.com/tarpit-pro/tarpit-agent/internal/osservice"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Set up TarPit.pro standalone or with a registration code",
	Long: `Set up TarPit.pro on this server, in one of two ways.

Standalone, with no account:
  tarpit-pro init --local --whitelist 203.0.113.7,198.51.100.0/24

The agent traps, records and bans attackers on this server only. Attack
history, captured credentials, commands and payloads stay in local storage
and nothing is sent anywhere.

Linked to a TarPit.pro account:
  tarpit-pro init --code ABCD-1234-EFGH --whitelist 203.0.113.7

The registration code comes from your TarPit.pro dashboard. The agent
registers itself with the platform, which adds bans across all your servers, the
dashboard, reports and AI ban decisions. A standalone server can be linked
later with 'tarpit-pro activate <code>'.

--whitelist takes the addresses you manage this server from (home, office,
VPN), comma separated. They are never banned. A standalone server will not
start until at least one is whitelisted, because a single connection from
your own computer to a decoy port would otherwise lock you out of it. A
linked server can always be unbanned from the dashboard. Addresses can also
be added at any time with 'tarpit-pro whitelist add'.`,
	RunE: runInit,
}

var initCode string
var noAutoStart bool
var initLocal bool
var initWhitelist string

func init() {
	initCmd.Flags().StringVarP(&initCode, "code", "c", "", "Registration code from dashboard (e.g., ABCD-1234-EFGH)")
	// Keep --token as alias for backwards compatibility
	initCmd.Flags().StringVarP(&initCode, "token", "t", "", "Registration code (alias for --code)")
	initCmd.Flags().BoolVar(&noAutoStart, "no-start", false, "Don't start the agent automatically after initialization")
	initCmd.Flags().BoolVar(&initLocal, "local", false, "Run standalone on this server, without a TarPit.pro account")
	initCmd.Flags().StringVarP(&initWhitelist, "whitelist", "w", "", "Addresses you manage this server from, comma separated; they are never banned")
	rootCmd.AddCommand(initCmd)
}

func runInit(cmd *cobra.Command, args []string) error {
	// The whitelist is settled before anything else: a registration code is
	// single use, so failing after registering would waste it.
	if initWhitelist != "" {
		added, err := addToWhitelist(splitAddressList([]string{initWhitelist}), "added by init")
		if err != nil {
			return err
		}
		if len(added) > 0 {
			printSuccess("Whitelisted %s", strings.Join(added, ", "))
		}
	}
	if initLocal && !noAutoStart {
		if err := requireAdminWhitelist(config.LoadOrDefault().Observe); err != nil {
			return err
		}
	}
	if initLocal {
		if initCode != "" {
			return fmt.Errorf("use either --local or --code, not both")
		}
		return runInitLocal()
	}
	if initCode == "" {
		return fmt.Errorf("a registration code is required (--code), or use --local to run without an account")
	}

	// Registration codes with trp_reg_ prefix are passed as-is: they are
	// signed tokens, and changing their case or dashes would break the
	// signature.
	if strings.HasPrefix(initCode, "trp_reg_") {
		return runSelfRegistration(cmd, initCode)
	}

	// Legacy short codes: normalize by removing dashes, uppercase
	code := strings.ToUpper(strings.ReplaceAll(initCode, "-", ""))
	return runSelfRegistration(cmd, code)
}

// registrationResponse holds the API response from server registration
type registrationResponse struct {
	ServerID    string `json:"server_id"`
	Secret      string `json:"secret"`
	Tier        string `json:"tier"`
	CompanyID   string `json:"company_id"`
	APIURL      string `json:"api_url"`
	ReceiverURL string `json:"receiver_url"`
}

// runSelfRegistration handles server registration with a simple code
// The API returns a plain secret - no decryption needed
func runSelfRegistration(cmd *cobra.Command, registrationCode string) error {
	// Show banner with version
	printBanner(Version)

	// Check for iptables/nftables on Linux (required for banning)
	if runtime.GOOS == "linux" {
		if err := checkFirewallForInit(); err != nil {
			return err
		}
	}
	// The secret goes to the machine-wide %ProgramData% folder, which only
	// Administrators may write.
	if runtime.GOOS == "windows" {
		if err := osservice.Supported(); err != nil {
			return err
		}
	}

	printStep("Detecting server IP addresses...")

	// Detect IPs
	ipInfo, err := network.DetectIPs()
	if err != nil {
		return fmt.Errorf("failed to detect IP addresses: %w", err)
	}

	fmt.Printf("  %s   %s\n", dim("Public IP:"), green(ipInfo.PublicIP))
	if ipInfo.InternalIP != "" {
		fmt.Printf("  %s %s\n", dim("Internal IP:"), ipInfo.InternalIP)
	}
	if ipInfo.IPv6 != "" {
		fmt.Printf("  %s       %s\n", dim("IPv6:"), ipInfo.IPv6)
	}
	fmt.Println()

	// Get hostname
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	printStep("Registering server with TarPit.pro...")

	// Call the registration API - returns plain secret, no encryption
	regResp, err := registerServer(registrationCode, ipInfo, hostname)
	if err != nil {
		return fmt.Errorf("failed to register server: %w", err)
	}

	fmt.Printf("  %s %s\n", dim("Server ID:"), regResp.ServerID)
	fmt.Printf("  %s      %s\n", dim("Tier:"), bold(regResp.Tier))
	fmt.Println()

	// The receiver returns the secret in plain form over the TLS-protected
	// WebSocket, so it is stored as is, in a file only its owner can read.
	if err := config.SaveSecret(regResp.Secret); err != nil {
		return fmt.Errorf("failed to save secret: %w", err)
	}

	// An unreadable config.yaml is replaced with defaults rather than
	// failing the registration, which has already succeeded on the platform.
	cfg, err := config.Load()
	if err != nil {
		cfg = config.Default()
	}

	// Update config with registration info
	cfg.License.Tier = regResp.Tier
	cfg.Cloud.APIURL = regResp.APIURL
	cfg.Cloud.ReceiverURL = regResp.ReceiverURL
	cfg.Cloud.Disabled = false

	// Save updated config
	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	printSuccess("TarPit.pro initialized successfully!")
	fmt.Println()
	fmt.Printf("  %s  %s\n", dim("Tier:"), bold(regResp.Tier))
	fmt.Printf("  %s  %s\n", dim("Company:"), regResp.CompanyID)
	fmt.Printf("  %s  %s\n", dim("API:"), regResp.APIURL)
	fmt.Println()

	// Hint about CVE signatures for paid tiers
	if regResp.Tier != "free" {
		printInfo("Run 'tarpit-pro cve update' to fetch the latest CVE signatures.")
		fmt.Println()
	}

	return startAfterInit()
}

// runInitLocal writes a standalone configuration: cloud sync off and the
// local tier, which keeps everything it captures on this machine. A server
// that is already linked is left alone, because switching it here would
// leave it registered in the dashboard; deactivate is the command that
// unlinks it properly.
func runInitLocal() error {
	if config.IsInitialized() {
		return fmt.Errorf("this server is linked to a TarPit.pro account; run 'tarpit-pro deactivate' to switch it to standalone")
	}
	cfg := config.LoadOrDefault()
	deactivateConfig(cfg)
	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	printSuccess("TarPit.pro set up standalone")
	fmt.Println()
	fmt.Printf("  %s  %s\n", dim("Config:"), config.ConfigPath())
	fmt.Printf("  %s   %s profile (see 'tarpit-pro ports list')\n", dim("Ports:"), cfg.Ports.Profile)
	fmt.Println()
	fmt.Println("  Attackers are trapped, recorded and banned on this server; nothing is")
	fmt.Println("  sent to TarPit.pro. To ban attackers on all your servers and add reports,")
	fmt.Printf("  link it to an account later with %s.\n", cyan("tarpit-pro activate <code>"))
	fmt.Println()
	return startAfterInit()
}

// startAfterInit starts the agent once init has written its configuration,
// unless --no-start was given.
func startAfterInit() error {
	// Auto-start by default (use --no-start to skip)
	if !noAutoStart {
		// An installed service is restarted onto the new registration; a
		// foreground agent beside it would fight it for the ports.
		if st, err := osservice.Query(); err == nil && st.Installed {
			printInfo("Restarting the TarPit.pro service with this registration...")
			if err := osservice.Restart(); err != nil {
				return fmt.Errorf("registered, but the service did not restart: %w", err)
			}
			printSuccess("TarPit.pro service running")
			return nil
		}
		// Windows runs the agent as a service; the next step installs it.
		if runtime.GOOS == "windows" {
			fmt.Printf("Next, install and start the Windows service: %s\n", cyan(`.\tarpit-pro.exe install`))
			fmt.Println()
			return nil
		}
		fmt.Println()
		printInfo("Starting TarPit.pro agent...")
		fmt.Println()
		return runStart(startCmd, nil)
	}

	// Show useful commands if not auto-starting
	printUsefulCommands()

	return nil
}

// Regional receiver URLs for WebSocket registration
var receiverURLs = []string{
	"wss://receiver-eu02.tarpit.pro",
	"wss://receiver-us-east.tarpit.pro",
	"wss://receiver-asia.tarpit.pro",
}

// registerServer exchanges the registration code for this server's
// credentials. It asks each regional receiver in turn over a WebSocket and
// the receiver forwards the request to the platform; the first receiver
// that answers wins, so one region being down does not block a new install.
func registerServer(registrationToken string, ipInfo *network.IPInfo, hostname string) (*registrationResponse, error) {
	var lastErr error
	for _, receiverURL := range receiverURLs {
		resp, err := registerServerViaWebSocket(receiverURL, registrationToken, ipInfo, hostname)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		fmt.Printf("  %s Registration via %s failed: %v\n", dim("⚠"), receiverURL, err)
	}

	return nil, fmt.Errorf("all receivers failed: %w", lastErr)
}

// registerServerViaWebSocket registers via a regional receiver's WebSocket endpoint
func registerServerViaWebSocket(receiverURL string, registrationToken string, ipInfo *network.IPInfo, hostname string) (*registrationResponse, error) {
	// Parse URL and change path to /v1/register (outside /v1/agent/ to avoid auth)
	u, err := url.Parse(receiverURL)
	if err != nil {
		return nil, fmt.Errorf("invalid receiver URL: %w", err)
	}
	u.Path = "/v1/register"

	// Connect with 5 second timeout (server has same timeout)
	// Force HTTP/1.1 for WebSocket (nginx may offer HTTP/2 on shared port 443)
	dialer := websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"http/1.1"},
		},
	}
	conn, _, err := dialer.Dial(u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("WebSocket connect failed: %w", err)
	}
	defer conn.Close()
	// The reply is a few hundred bytes; the limit stops a misbehaving or
	// spoofed endpoint from making the CLI buffer an unbounded message.
	conn.SetReadLimit(1 << 20)

	// Set read deadline for registration response
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	// Send registration request
	regReq := map[string]interface{}{
		"type": "register",
		"data": map[string]string{
			"registration_code": registrationToken,
			"hostname":          hostname,
			"os":                runtime.GOOS,
			"arch":              runtime.GOARCH,
			"os_version":        getOSVersionShort(),
			"version":           Version,
			"public_ip":         ipInfo.PublicIP,
			"internal_ip":       ipInfo.InternalIP,
			"ipv6":              ipInfo.IPv6,
		},
	}

	if err := conn.WriteJSON(regReq); err != nil {
		return nil, fmt.Errorf("failed to send registration: %w", err)
	}

	// Read response
	var resp struct {
		Type string `json:"type"`
		Data struct {
			Success     bool   `json:"success"`
			Error       string `json:"error"`
			Message     string `json:"message"`
			ServerID    string `json:"server_id"`
			AgentToken  string `json:"agent_token"`
			Tier        string `json:"tier"`
			CompanyID   string `json:"company_id"`
			ReceiverURL string `json:"receiver_url"`
		} `json:"data"`
	}

	if err := conn.ReadJSON(&resp); err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.Type != "register_response" {
		return nil, fmt.Errorf("unexpected response type: %s", resp.Type)
	}

	if !resp.Data.Success {
		errMsg := resp.Data.Message
		if errMsg == "" {
			errMsg = resp.Data.Error
		}
		return nil, fmt.Errorf("%s", errMsg)
	}

	// The receiver's reply carries no API URL; the public API is the same
	// for every region.
	return &registrationResponse{
		ServerID:    resp.Data.ServerID,
		Secret:      resp.Data.AgentToken,
		Tier:        resp.Data.Tier,
		CompanyID:   resp.Data.CompanyID,
		APIURL:      "https://api.tarpit.pro",
		ReceiverURL: resp.Data.ReceiverURL,
	}, nil
}

// getOSVersionShort returns a short OS version string
func getOSVersionShort() string {
	switch runtime.GOOS {
	case "linux":
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			lines := strings.Split(string(data), "\n")
			for _, line := range lines {
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				}
			}
		}
	case "darwin":
		if out, err := exec.Command("sw_vers", "-productVersion").Output(); err == nil {
			return "macOS " + strings.TrimSpace(string(out))
		}
	case "windows":
		if out, err := exec.Command("cmd", "/c", "ver").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return runtime.GOOS + "/" + runtime.GOARCH
}

// checkFirewallForInit verifies iptables/nftables is available before init
func checkFirewallForInit() error {
	// Check for iptables first (most common)
	if _, err := exec.LookPath("iptables"); err == nil {
		return nil
	}

	// Check for nftables as alternative
	if _, err := exec.LookPath("nft"); err == nil {
		return nil
	}

	return fmt.Errorf("iptables not found. TarPit.pro requires iptables (or nftables) to ban attackers.\n\nInstall with:\n  apt-get install iptables    # Debian/Ubuntu\n  yum install iptables         # RHEL/CentOS\n  apk add iptables             # Alpine\n\nThen run 'tarpit-pro init --code <CODE>' again.")
}

// checkInitialized returns an error if TarPit.pro has not been initialized
func checkInitialized() error {
	if !config.IsInitialized() {
		return fmt.Errorf("TarPit.pro not initialized. Run 'tarpit-pro init --local' (standalone) or 'tarpit-pro init --code <CODE>' first")
	}
	return nil
}
