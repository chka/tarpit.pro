# Makefile for the open-source TarPit.pro agent.
#
# Everything here is plain `go build`; the Makefile only exists to pass the
# right linker flags and to name the cross-compiled binaries consistently.
# The agent is pure Go (the SQLite driver is modernc.org/sqlite), so every
# target cross-compiles from any host without a C toolchain.

BINARY   := tarpit-pro
DIST_DIR := dist

# CA_PUBKEY is the hex Ed25519 public key of the TarPit.pro release and
# platform CA. It is public, not a secret: an agent uses it to check that
# upgrades are signed releases and that the server it talks to really is the
# TarPit.pro platform. A build without it still runs, but it accepts any
# platform identity and refuses every platform command, so the official key
# is the default. Override it only if you run your own platform with your
# own CA.
CA_PUBKEY ?= 9f2907f62477b4d5fea2512cab1cb14ca40d0ccc2ea3837fc8745a5fc00ec763

LDFLAGS := -X github.com/tarpit-pro/tarpit-agent/internal/signing.CAPublicKey=$(CA_PUBKEY)

PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: all build release dist test vet fmt-check check install uninstall clean

all: build

# A binary for the machine you are on.
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/tarpit-pro

# The same, stripped of debug information (about 30% smaller).
release:
	go build -trimpath -ldflags "$(LDFLAGS) -s -w" -o $(BINARY) ./cmd/tarpit-pro

# Stripped binaries for every supported platform, in dist/.
dist:
	@mkdir -p $(DIST_DIR)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "building $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS) -s -w" \
			-o $(DIST_DIR)/$(BINARY)-$$os-$$arch$$ext ./cmd/tarpit-pro || exit 1; \
	done

test:
	go test ./... -count=1

vet:
	go vet ./...
	GOOS=windows go vet ./...
	GOOS=darwin go vet ./...

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# What a pull request must pass.
check: fmt-check vet test

# `tarpit-pro install` copies the running binary to /usr/local/bin and
# registers it as a system service (systemd on Linux, launchd on macOS), so
# the Makefile only has to build it first. Needs root. On Windows run
# `.\tarpit-pro.exe install` from an elevated prompt; it copies itself to
# Program Files.
install: build
	./$(BINARY) install

# Removes the service. The binary and configuration are left in place.
uninstall:
	/usr/local/bin/$(BINARY) uninstall

clean:
	rm -f $(BINARY) $(BINARY).exe
	rm -f $(DIST_DIR)/$(BINARY)-*
