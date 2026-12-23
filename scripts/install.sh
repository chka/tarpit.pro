#!/bin/sh
# TarPit.pro Installation Script
# Usage: curl -fsSL https://get.tarpit.pro | sudo sh
# With registration code: curl -fsSL https://get.tarpit.pro | sudo sh -s -- --code "XXXX-XXXX-XXXX"
#
# This script installs the TarPit.pro agent binary and optionally
# registers the server with your account using a registration code.
#
# WHAT IT INSTALLS
#
# This script installs the official, signed release build published at
# https://releases.tarpit.pro. It does not build anything. If you built the
# agent from source, do not use this script: run `make install` from the
# source tree, or copy your binary into place yourself and run
# `sudo tarpit-pro install`, which registers the same system service this
# script writes. A source build carries no release signature, and step 4
# below would reject it.
#
# HOW IT WORKS
#
#  1. Check privileges. The agent binds ports below 1024 and edits the host
#     firewall, and the script writes to /usr/local/bin, /etc and the service
#     manager's directories, so it must run as root.
#
#  2. Detect the platform. `uname -s` and `uname -m` are mapped to the Go
#     names used in release file names (linux or darwin; amd64, arm64 or
#     arm), giving for example tarpit-pro-linux-amd64.
#
#  3. Download. The binary is fetched over HTTPS from releases.tarpit.pro
#     into a fresh temporary directory, never straight into place, so a
#     failed or tampered download cannot replace a working install. Only the
#     latest release is published there; there are no per-version paths.
#
#  4. Verify, in three layers, before the downloaded file is ever executed:
#       a. The first bytes must be an ELF or Mach-O header. This catches an
#          HTML error page or a truncated file early, with a clear message.
#       b. The file's SHA-256 must match the published <file>.sha256, and
#          that checksum file must name this exact file. When the release
#          signing key is pinned in this script and OpenSSL supports Ed25519,
#          the checksum file's detached signature (<file>.sha256.sig) is
#          checked first, so the checksum itself cannot have been swapped on
#          the server.
#       c. Only then is the binary run, as `tarpit-pro verify`, which checks
#          the signature embedded in the binary against the certificate
#          authority key compiled into it. Any non-zero exit, including
#          "not signed", aborts the install.
#
#  5. Install the binary to /usr/local/bin/tarpit-pro, and create
#     /etc/tarpit-pro (configuration and credentials), /var/lib/tarpit-pro
#     and /var/log/tarpit-pro. An existing config.yaml is never overwritten.
#
#  6. Register a system service so the agent starts at boot and restarts
#     after a failure or a self-upgrade: a systemd unit on Linux, a launchd
#     LaunchDaemon on macOS. The unit and plist text must stay identical to
#     the ones the agent generates for `tarpit-pro install`
#     (internal/osservice); a test in that package compares them.
#
#  7. Register with a code, if --code was given. The agent does this itself
#     (`tarpit-pro init --no-start --code ...`): it detects the server's
#     addresses, exchanges the code for a per-server secret and stores it in
#     /etc/tarpit-pro. Without a code the agent can be registered later with
#     `tarpit-pro init --code <code>`.
#
#  8. Start the service, unless registration was attempted and failed, and
#     print a summary.
#
# Windows is installed by install.ps1, not by this script.

# Stop at the first failing command, so a half-finished install is never
# left behind silently.
set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
BINARY_NAME="tarpit-pro"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/tarpit-pro"
DATA_DIR="/var/lib/tarpit-pro"
LOG_DIR="/var/log/tarpit-pro"
DOWNLOAD_BASE="https://releases.tarpit.pro"
API_URL="https://api.tarpit.pro"
VERSION="latest"

# Release signing public key (Ed25519, SPKI base64). The placeholder below is
# replaced with the real key when the script is published at get.tarpit.pro;
# a copy with the placeholder still in place falls back to checking the
# HTTPS-served checksum only. Used to check the signed checksum of the
# download before the binary is ever executed.
RELEASE_PUBKEY_B64="__TARPIT_RELEASE_PUBKEY__"

# Parse arguments
REGISTRATION_CODE=""
LOCAL_MODE=""
WHITELIST=""
while [ $# -gt 0 ]; do
    case $1 in
        --code|-c)
            REGISTRATION_CODE="$2"
            shift 2
            ;;
        --local)
            LOCAL_MODE="1"
            shift
            ;;
        --whitelist|-w)
            WHITELIST="$2"
            shift 2
            ;;
        --init|--token)
            # Backwards compatibility aliases
            REGISTRATION_CODE="$2"
            shift 2
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --help|-h)
            echo "TarPit.pro Installation Script"
            echo ""
            echo "Usage: curl -fsSL https://get.tarpit.pro | sudo sh -s -- [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --code <code>     Registration code to automatically register this server"
            echo "  --local           Run standalone, without a TarPit.pro account"
            echo "  --whitelist <ips> Addresses you manage this server from, comma separated;"
            echo "                    never banned. Required to start a standalone server"
            echo "  --version <ver>   Install specific version (default: latest)"
            echo "  --help            Show this help message"
            echo ""
            echo "Examples:"
            echo "  # Install latest version"
            echo "  curl -fsSL https://get.tarpit.pro | sudo sh"
            echo ""
            echo "  # Install and register with code"
            echo "  curl -fsSL https://get.tarpit.pro | sudo sh -s -- --code \"XXXX-XXXX-XXXX\""
            echo ""
            echo "  # Install standalone, no account"
            echo "  curl -fsSL https://get.tarpit.pro | sudo sh -s -- --local --whitelist \"203.0.113.7,198.51.100.0/24\""
            exit 0
            ;;
        *)
            printf "${RED}Unknown option: %s${NC}\n" "$1"
            exit 1
            ;;
    esac
done

# Functions
log_info() {
    printf "${BLUE}[INFO]${NC} %s\n" "$1"
}

log_success() {
    printf "${GREEN}[OK]${NC} %s\n" "$1"
}

log_warn() {
    printf "${YELLOW}[WARN]${NC} %s\n" "$1"
}

log_error() {
    printf "${RED}[ERROR]${NC} %s\n" "$1"
}

# Check if running as root
check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log_error "This script must be run as root (use sudo)"
        exit 1
    fi
}

# Detect OS and architecture
detect_platform() {
    OS=$(uname -s | tr '[:upper:]' '[:lower:]')
    ARCH=$(uname -m)

    case "$OS" in
        linux)
            OS="linux"
            ;;
        darwin)
            OS="darwin"
            ;;
        mingw*|msys*|cygwin*)
            OS="windows"
            ;;
        *)
            log_error "Unsupported operating system: $OS"
            exit 1
            ;;
    esac

    case "$ARCH" in
        x86_64|amd64)
            ARCH="amd64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            ;;
        armv7l|armv6l)
            ARCH="arm"
            ;;
        *)
            log_error "Unsupported architecture: $ARCH"
            exit 1
            ;;
    esac

    PLATFORM="${OS}-${ARCH}"
    log_info "Detected platform: $PLATFORM"
}

# Get the download URL for the binary
get_download_url() {
    if [ "$OS" = "windows" ]; then
        BINARY_FILE="${BINARY_NAME}-${PLATFORM}.exe"
    else
        BINARY_FILE="${BINARY_NAME}-${PLATFORM}"
    fi

    # All binaries are at the root of the releases server (no version directories)
    DOWNLOAD_URL="${DOWNLOAD_BASE}/${BINARY_FILE}"

    log_info "Download URL: $DOWNLOAD_URL"
}

# Check for existing installation
check_existing() {
    if command -v $BINARY_NAME >/dev/null 2>&1; then
        # Informational only: the version shown is not used for any decision.
        EXISTING_VERSION=$($BINARY_NAME version 2>/dev/null | grep -o 'v[0-9.]*' | head -1 || echo "unknown")
        log_warn "TarPit.pro is already installed (version: $EXISTING_VERSION)"
        log_info "Upgrading to version $VERSION..."

        # Stopped so the old binary is not running while it is replaced and
        # cannot hold the honeypot ports when the new one starts.
        if systemctl is-active --quiet tarpit-pro 2>/dev/null; then
            log_info "Stopping existing service..."
            systemctl stop tarpit-pro || true
        fi
    fi
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        return 1
    fi
}

# Ed25519 verification of a raw file needs `openssl pkeyutl -rawin`, which
# appeared in OpenSSL 3.0; older OpenSSL and the LibreSSL that macOS ships
# lack it, and the script then checks the checksum only.
openssl_has_ed25519() {
    command -v openssl >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'
}

# verify_download checks a downloaded release file against its published
# checksum, and the checksum against the release signature, before anything
# from the download is executed.
verify_download() {
    vd_file="$1"
    vd_name="$2"
    vd_dir=$(dirname "$vd_file")

    if ! curl -fsSL "${DOWNLOAD_BASE}/${vd_name}.sha256" -o "${vd_dir}/${vd_name}.sha256"; then
        log_error "Could not download checksum for ${vd_name}; refusing to install"
        return 1
    fi

    case "$RELEASE_PUBKEY_B64" in
        __*)
            log_warn "Release signing key not pinned in this script; checking checksum only"
            ;;
        *)
            if openssl_has_ed25519; then
                if ! curl -fsSL "${DOWNLOAD_BASE}/${vd_name}.sha256.sig" -o "${vd_dir}/${vd_name}.sha256.sig"; then
                    log_error "Could not download checksum signature for ${vd_name}; refusing to install"
                    return 1
                fi
                # Wrap the pinned base64 key in PEM armour so openssl can read it.
                printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$RELEASE_PUBKEY_B64" > "${vd_dir}/release.pem"
                if ! openssl pkeyutl -verify -pubin -inkey "${vd_dir}/release.pem" -rawin \
                        -in "${vd_dir}/${vd_name}.sha256" -sigfile "${vd_dir}/${vd_name}.sha256.sig" >/dev/null 2>&1; then
                    log_error "Checksum signature verification FAILED for ${vd_name}; refusing to install"
                    return 1
                fi
                log_success "Release signature verified"
            else
                log_warn "OpenSSL with Ed25519 support not found; checking HTTPS-served checksum only"
            fi
            ;;
    esac

    # The checksum file is "<hash>  <file name>". Requiring the name to match
    # stops a valid checksum for a different release file from being reused.
    vd_listed=$(awk '{print $2}' "${vd_dir}/${vd_name}.sha256")
    vd_expected=$(awk '{print $1}' "${vd_dir}/${vd_name}.sha256")
    if [ "$vd_listed" != "$vd_name" ]; then
        log_error "Checksum file names ${vd_listed}, expected ${vd_name}; refusing to install"
        return 1
    fi
    if ! vd_actual=$(sha256_of "$vd_file"); then
        log_error "No SHA-256 tool (sha256sum, shasum or openssl) available; refusing to install"
        return 1
    fi
    if [ -z "$vd_expected" ] || [ "$vd_actual" != "$vd_expected" ]; then
        log_error "Checksum mismatch for ${vd_name}; refusing to install"
        return 1
    fi
    log_success "Checksum verified"
}

# Download and install binary
install_binary() {
    log_info "Downloading TarPit.pro..."

    TMP_DIR=$(mktemp -d)
    TMP_FILE="${TMP_DIR}/${BINARY_NAME}"

    # Download binary
    if ! curl -fsSL "$DOWNLOAD_URL" -o "$TMP_FILE"; then
        log_error "Failed to download binary from $DOWNLOAD_URL"
        rm -rf "$TMP_DIR"
        exit 1
    fi

    # Verify download (check it's not an error page)
    # Use head + grep instead of 'file' command which may not be installed
    if head -c 100 "$TMP_FILE" 2>/dev/null | grep -qE '(<!DOCTYPE|<html|404|Not Found|Error)'; then
        log_error "Downloaded file appears to be an error page"
        head -20 "$TMP_FILE"
        rm -rf "$TMP_DIR"
        exit 1
    fi

    # Check if it's a valid binary (ELF for Linux, Mach-O for macOS). xxd is
    # not installed everywhere, so od is the fallback.
    MAGIC_BYTES=$(head -c 4 "$TMP_FILE" 2>/dev/null | xxd -p 2>/dev/null || head -c 4 "$TMP_FILE" | od -A n -t x1 | tr -d ' \n')
    IS_VALID=false

    # ELF magic: 7f454c46 (Linux)
    if echo "$MAGIC_BYTES" | grep -qi "7f454c46"; then
        IS_VALID=true
    fi
    # Mach-O magic: cffa edfe (macOS ARM64) or cefa edfe (macOS x86_64) or feedface/feedfacf
    if echo "$MAGIC_BYTES" | grep -qiE "(cffaedfe|cefaedfe|feedface|feedfacf)"; then
        IS_VALID=true
    fi

    if [ "$IS_VALID" = "false" ]; then
        log_error "Downloaded file is not a valid binary"
        log_error "First 100 bytes:"
        head -c 100 "$TMP_FILE" | xxd 2>/dev/null || head -c 100 "$TMP_FILE"
        rm -rf "$TMP_DIR"
        exit 1
    fi

    log_info "Verifying download..."
    if ! verify_download "$TMP_FILE" "$BINARY_FILE"; then
        rm -rf "$TMP_DIR"
        exit 1
    fi

    # Make executable
    chmod +x "$TMP_FILE"

    # Only now, after the checksum matched, run the binary's own CA-chained
    # signature check. Unsigned builds are not accepted.
    log_info "Verifying binary signature..."
    VERIFY_EXIT=0
    "$TMP_FILE" verify 2>/dev/null || VERIFY_EXIT=$?
    if [ "$VERIFY_EXIT" -ne 0 ]; then
        log_error "Binary signature verification FAILED (exit $VERIFY_EXIT); refusing to install"
        rm -rf "$TMP_DIR"
        exit 1
    fi
    log_success "Binary signature verified"

    # Install to system directory
    log_info "Installing to $INSTALL_DIR..."
    mv "$TMP_FILE" "${INSTALL_DIR}/${BINARY_NAME}"

    # Clean up
    rm -rf "$TMP_DIR"

    log_success "Binary installed successfully"
}

# Create necessary directories
create_directories() {
    log_info "Creating directories..."

    mkdir -p "$CONFIG_DIR"
    mkdir -p "$DATA_DIR"
    mkdir -p "$LOG_DIR"

    # Set permissions
    chmod 755 "$CONFIG_DIR"
    chmod 755 "$DATA_DIR"
    chmod 755 "$LOG_DIR"

    log_success "Directories created"
}

# Create default configuration if it doesn't exist. An existing file is kept
# so a reinstall or upgrade never discards the operator's settings.
create_config() {
    CONFIG_FILE="${CONFIG_DIR}/config.yaml"

    if [ -f "$CONFIG_FILE" ]; then
        log_info "Configuration file already exists, preserving..."
        return
    fi

    log_info "Creating default configuration..."

    cat > "$CONFIG_FILE" << 'EOF'
# TarPit.pro Configuration
# Documentation: https://tarpit.pro/docs

# Ports to monitor: a profile (minimal, standard or full), plus custom
# additions and exclusions. See: tarpit-pro ports list
ports:
  profile: standard

# Tarpit settings
tarpit:
  enabled: true
  delay: 3s
  max_response_bytes: 1024

# How long an attacker stays banned
ban:
  duration: 24h

# Cloud sync (configured automatically with --init)
cloud:
  enabled: false
  api_url: https://api.tarpit.pro
  # token: <set by tarpit-pro init>

# Local storage
storage:
  db_path: /var/lib/tarpit-pro/attacks.db
  max_attacks: 10000

# Logging
logging:
  level: info
  file: /var/log/tarpit-pro/tarpit-pro.log
EOF

    chmod 644 "$CONFIG_FILE"
    log_success "Configuration created at $CONFIG_FILE"
}

# Older installers wrote a platform key here that the agent never used.
remove_legacy_token_key() {
    rm -f "${CONFIG_DIR}/token.key"
}

# Check if systemd is running as init (PID 1). systemctl can be installed
# without systemd being the init system (containers, some minimal images);
# /run/systemd/system exists only when systemd actually booted the host.
is_systemd_running() {
    # Check if systemctl exists and systemd is PID 1
    if ! command -v systemctl >/dev/null 2>&1; then
        return 1
    fi
    # Check if systemd is the init system
    if [ ! -d /run/systemd/system ]; then
        return 1
    fi
    return 0
}

# Install systemd service (Linux only)
install_service_linux() {
    if [ "$OS" != "linux" ]; then
        return
    fi

    if ! is_systemd_running; then
        log_warn "systemd not running, skipping service installation"
        log_info "You can start TarPit.pro manually with: tarpit-pro start"
        return
    fi

    log_info "Installing systemd service..."

    cat > /etc/systemd/system/tarpit-pro.service << EOF
[Unit]
Description=TarPit.pro Honeypot Agent
Documentation=https://tarpit.pro/docs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/${BINARY_NAME} start
Restart=always
RestartSec=5
User=root
LimitNOFILE=65536

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${INSTALL_DIR} ${DATA_DIR} ${LOG_DIR} ${CONFIG_DIR}
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

    # systemd caches unit files; reload so it sees the new or changed unit.
    systemctl daemon-reload
    log_success "Systemd service installed"
}

# Install launchd service (macOS only)
install_service_darwin() {
    if [ "$OS" != "darwin" ]; then
        return
    fi

    log_info "Installing launchd service..."

    PLIST_FILE="/Library/LaunchDaemons/pro.tarpit.agent.plist"

    cat > "$PLIST_FILE" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>pro.tarpit.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>${INSTALL_DIR}/${BINARY_NAME}</string>
        <string>start</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/tarpit-pro.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/tarpit-pro.error.log</string>
</dict>
</plist>
EOF

    chmod 644 "$PLIST_FILE"
    log_success "Launchd service installed"
}

# Detect public IP. Not called by main: `tarpit-pro init` detects the
# server's addresses itself.
detect_public_ip() {
    PUBLIC_IP=""

    # Try multiple services
    for service in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com"; do
        PUBLIC_IP=$(curl -fsSL --connect-timeout 5 "$service" 2>/dev/null | tr -d '\n' || echo "")
        if [ -n "$PUBLIC_IP" ] && echo "$PUBLIC_IP" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
            break
        fi
    done

    if [ -z "$PUBLIC_IP" ]; then
        log_warn "Could not detect public IP address"
    else
        log_info "Detected public IP: $PUBLIC_IP"
    fi
}

# Detect internal IP. Not called by main, for the same reason.
detect_internal_ip() {
    INTERNAL_IP=""

    if [ "$OS" = "linux" ]; then
        INTERNAL_IP=$(ip route get 1 2>/dev/null | awk '{print $7; exit}' || hostname -I 2>/dev/null | awk '{print $1}' || echo "")
    elif [ "$OS" = "darwin" ]; then
        INTERNAL_IP=$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || echo "")
    fi

    if [ -n "$INTERNAL_IP" ]; then
        log_info "Detected internal IP: $INTERNAL_IP"
    fi
}

# Register server with code
# Addresses passed with --whitelist go in before init, so that a standalone
# server can start and a test from the operator's own computer never bans it.
apply_whitelist() {
    if [ -z "$WHITELIST" ]; then
        return
    fi
    if ! "${INSTALL_DIR}/${BINARY_NAME}" whitelist add "$WHITELIST" --reason "added by installer"; then
        log_error "Could not whitelist: $WHITELIST"
        exit 1
    fi
}

# A standalone server refuses to start without a management whitelist; the
# agent checks that itself, so ask it instead of guessing from files.
setup_local() {
    log_info "Setting up TarPit.pro standalone (no account)..."
    if "${INSTALL_DIR}/${BINARY_NAME}" init --local --no-start; then
        log_success "Standalone setup done"
        SERVER_ID="local"
    else
        log_error "Standalone setup failed"
        return 1
    fi
}

register_server() {
    if [ -z "$REGISTRATION_CODE" ]; then
        return
    fi

    log_info "Registering server with TarPit.pro..."
    echo ""

    # Let the agent handle IP detection, registration and secret storage.
    # --no-start: init would otherwise run the agent in the foreground and this
    # script would never return; the service manager starts it below.
    if "${INSTALL_DIR}/${BINARY_NAME}" init --no-start --code "$REGISTRATION_CODE"; then
        log_success "Server registered successfully!"
        SERVER_ID="registered"  # Mark as registered for start_service logic

        # Get tier from config for display only
        TIER=$(grep 'tier:' "${CONFIG_DIR}/config.yaml" 2>/dev/null | awk '{print $2}' || echo "")
    else
        log_error "Failed to register server"
        log_warn "You can manually register later with: tarpit-pro init --code \"$REGISTRATION_CODE\""
        return 1
    fi
}

# Start the service
start_service() {
    if [ "$OS" = "linux" ] && is_systemd_running; then
        log_info "Starting TarPit.pro service..."
        systemctl enable tarpit-pro
        systemctl start tarpit-pro

        # With Type=simple, `systemctl start` returns as soon as the process
        # is spawned; a short wait lets an immediate failure (bad config,
        # missing registration) show up in is-active.
        sleep 2
        if systemctl is-active --quiet tarpit-pro; then
            log_success "Service started successfully"
        else
            log_error "Service failed to start. Check logs with: journalctl -u tarpit-pro -f"
        fi
    elif [ "$OS" = "darwin" ]; then
        log_info "Starting TarPit.pro service..."
        # load fails harmlessly when the job is already loaded (a reinstall);
        # the loaded job keeps running on the binary it started with until
        # it next restarts.
        launchctl load /Library/LaunchDaemons/pro.tarpit.agent.plist 2>/dev/null || true
        log_success "Service started"
    else
        log_warn "No init system detected. Start manually with: tarpit-pro start"
    fi
}

# Print success message
print_success() {
    # Get actual version from installed binary
    INSTALLED_VERSION=$("${INSTALL_DIR}/${BINARY_NAME}" version 2>/dev/null | head -1 | awk '{print $3}' || echo "$VERSION")

    echo ""
    printf "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}\n"
    printf "${GREEN}║                                                              ║${NC}\n"
    printf "${GREEN}║   TarPit.pro installed successfully!                         ║${NC}\n"
    printf "${GREEN}║                                                              ║${NC}\n"
    printf "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}\n"
    echo ""
    printf "Binary:        ${BLUE}%s/${BINARY_NAME}${NC}\n" "$INSTALL_DIR"
    printf "Config:        ${BLUE}%s/config.yaml${NC}\n" "$CONFIG_DIR"
    printf "Logs:          ${BLUE}%s/${NC}\n" "$LOG_DIR"
    printf "Version:       ${BLUE}%s${NC}\n" "$INSTALLED_VERSION"
    echo ""

    if [ -n "$REGISTRATION_CODE" ] && [ -n "$SERVER_ID" ]; then
        printf "Registered:    ${GREEN}Yes${NC}\n"
        if [ -n "$TIER" ]; then
            printf "Tier:          ${GREEN}%s${NC}\n" "$TIER"
        fi
        echo ""
    fi

    echo "Useful commands:"
    printf "  ${BLUE}tarpit-pro status${NC}       - Check status\n"
    printf "  ${BLUE}tarpit-pro ports list${NC}   - List monitored ports\n"
    printf "  ${BLUE}tarpit-pro attacks list${NC} - View recent attacks\n"
    echo ""

    if [ -n "$NEEDS_WHITELIST" ]; then
        printf "${YELLOW}Not started yet: whitelist the computers you manage this server from first.${NC}\n"
        echo "TarPit.pro bans any address that touches a decoy port, yours included."
        printf "  ${BLUE}sudo tarpit-pro whitelist add <your IPs, comma separated>${NC}\n"
        printf "  ${BLUE}sudo tarpit-pro service start${NC}\n"
        echo ""
    elif [ "$SERVER_ID" = "local" ]; then
        printf "Mode:          ${GREEN}standalone${NC} (link it later with: tarpit-pro activate <code>)\n"
        echo ""
    elif [ -z "$REGISTRATION_CODE" ]; then
        printf "${YELLOW}Installed but not set up yet. Choose one:${NC}\n"
        printf "  ${BLUE}sudo tarpit-pro init --code <your-code>${NC}                 linked to your TarPit.pro account\n"
        printf "  ${BLUE}sudo tarpit-pro init --local --whitelist <your IPs>${NC}     standalone, no account\n"
        echo ""
    fi

    echo "Documentation: https://tarpit.pro/docs"
    echo "Support:       https://tarpit.pro/support"
}

# Main installation flow
main() {
    echo ""
    printf "${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}\n"
    printf "${BLUE}║                                                              ║${NC}\n"
    printf "${BLUE}║   TarPit.pro Installation Script                             ║${NC}\n"
    printf "${BLUE}║   \"Waste Their Time, Protect Yours\"                          ║${NC}\n"
    printf "${BLUE}║                                                              ║${NC}\n"
    printf "${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}\n"
    echo ""

    check_root
    detect_platform
    get_download_url
    check_existing
    install_binary
    create_directories
    create_config
    remove_legacy_token_key

    if [ "$OS" = "linux" ]; then
        install_service_linux
    elif [ "$OS" = "darwin" ]; then
        install_service_darwin
    fi

    if [ -n "$LOCAL_MODE" ] && [ -n "$REGISTRATION_CODE" ]; then
        log_error "Use either --local or --code, not both"
        exit 1
    fi

    apply_whitelist

    if [ -n "$REGISTRATION_CODE" ]; then
        register_server
    elif [ -n "$LOCAL_MODE" ]; then
        setup_local
    fi

    # The service starts only once the server is set up. After a failed
    # registration, or on a standalone server with no management whitelist,
    # the agent would refuse to run and the service manager would restart it
    # in a loop.
    if [ "$SERVER_ID" = "registered" ]; then
        start_service
    elif [ "$SERVER_ID" = "local" ] && [ -n "$WHITELIST" ]; then
        start_service
    elif [ "$SERVER_ID" = "local" ]; then
        NEEDS_WHITELIST="1"
    fi

    print_success
}

# Run main
main "$@"
