GO ?= go
CLANG ?= clang
GO_BIN := $(shell $(GO) env GOPATH)/bin
BUF ?= $(GO_BIN)/buf
BUF_VERSION ?= v1.65.0
PROTOC_GEN_GO_VERSION ?= v1.36.11
PROTOC_GEN_GO_GRPC_VERSION ?= v1.6.0
NFPM ?= $(GO_BIN)/nfpm
# Git ref the proto-breaking check compares api/proto against.
PROTO_AGAINST_REF ?= origin/main
NFPM_VERSION ?= v2.41.1

BPF_SRC := pkg/collector/ebpf/c/protector.bpf.c
BPF_OBJ := pkg/collector/ebpf/c/protector.bpf.o
BPF_ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
BPF_CFLAGS ?= -I/usr/include/$(shell gcc -dumpmachine 2>/dev/null)

# Linux 6.6 added the SYN cookie helpers as uapi ids 204-207. libbpf headers
# older than 1.3 do not declare them; with such headers clang compiled the
# syncookie calls as unresolved extern symbols and cilium/ebpf rejected the
# object at load time on every kernel (the ubuntu-22.04 runner ships
# libbpf 1.0.1). Probe the headers we compile against and leave the helpers
# out when they are missing, so the object always loads; the loader then
# refuses -scrub-syn-cookies for such objects (scrub_syncookie_helpers).
BPF_HELPERS_DEF := $(firstword $(wildcard /usr/include/$(shell gcc -dumpmachine 2>/dev/null)/bpf/bpf_helper_defs.h /usr/include/bpf/bpf_helper_defs.h))
HAVE_SYNCOOKIE_HELPERS ?= $(shell test -n "$(BPF_HELPERS_DEF)" && grep -qs bpf_tcp_raw_gen_syncookie_ipv4 $(BPF_HELPERS_DEF) && echo 1 || echo 0)
ifeq ($(HAVE_SYNCOOKIE_HELPERS),0)
BPF_CFLAGS += -DYEET_NO_SYNCOOKIE=1
endif

DIST_DIR := dist

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PKG_VERSION := $(patsubst v%,%,$(VERSION))
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X PacketYeeter/pkg/buildinfo.Version=$(VERSION) \
	-X PacketYeeter/pkg/buildinfo.Commit=$(COMMIT) \
	-X PacketYeeter/pkg/buildinfo.BuildDate=$(BUILD_DATE)

.PHONY: all proto proto-lint proto-breaking bpf bpf-load-test collector analyzer yeetctl clean install-buf install-nfpm deps lint test portable-test e2e-test e2e-ebpf-test e2e-scrub-test bench-scrub-veth scrub-regress linux install-services run-collector run-analyzer dist-binaries packages

# Default target
all: proto collector analyzer

# Generate protobuf code
proto:
	@echo "Generating protobuf code..."
	cd api/proto && PATH="$(GO_BIN):$$PATH" $(BUF) generate
	@echo "Verifying generated files exist..."
	ls -la api/proto/v1/*.pb.go

# Lint api/proto with buf (rules and v1 exceptions in api/proto/buf.yaml).
proto-lint:
	cd api/proto && $(BUF) lint

# Fail if api/proto has wire, JSON or generated-code breaking changes
# compared with PROTO_AGAINST_REF (default origin/main).
proto-breaking:
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	git archive "$(PROTO_AGAINST_REF)" api/proto | tar -x -C "$$tmp" && \
	cd api/proto && $(BUF) breaking --against "$$tmp/api/proto"

# Compile the eBPF object embedded by pkg/collector/ebpf/loader.go.
bpf: $(BPF_OBJ)

$(BPF_OBJ): $(BPF_SRC)
	@echo "Compiling eBPF object..."
	@if [ "$(HAVE_SYNCOOKIE_HELPERS)" = 0 ]; then echo "WARNING: libbpf headers lack the Linux 6.6 SYN cookie helpers; compiling without -scrub-syn-cookies support (needs libbpf >= 1.3 to build it in)"; fi
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(BPF_CFLAGS) -c $< -o $@

# Build collector daemon (eBPF, SPOE, HAProxy)
collector: proto bpf
	@echo "Building packetyeeter-collector..."
	$(GO) build -ldflags="$(LDFLAGS)" -o packetyeeter-collector ./cmd/collector

# Build analyzer daemon (AI/ML, JA4DB, Reputation)
analyzer: proto
	@echo "Building packetyeeter-analyzer..."
	$(GO) build -ldflags="$(LDFLAGS)" -o packetyeeter-analyzer ./cmd/analyzer

# Build CLI tool
yeetctl: proto
	@echo "Building yeetctl..."
	$(GO) build -ldflags="$(LDFLAGS)" -o yeetctl ./cmd/yeetctl

# Install buf for proto generation
install-buf:
	$(GO) install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)
	$(GO) install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	$(GO) install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)

# Install nfpm for building .deb packages
install-nfpm:
	$(GO) install github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)

# Install dependencies
deps:
	$(GO) mod download
	$(GO) mod tidy

# Run tests
test: proto
	$(GO) test -v ./...

# Run portable tests that do not require Linux eBPF support.
portable-test: proto
	$(GO) test -v ./pkg/analyzer/... ./pkg/ml/... ./pkg/integration_test ./pkg/collector ./pkg/collector/hwdrop ./pkg/grpctls/... ./pkg/nic ./pkg/metrics ./pkg/collector/ebpf ./cmd/yeetctl

# Run end-to-end tests that spawn a real haproxy binary to validate the
# collector's SPOE agent against actual haproxy wire behavior. Requires
# `haproxy` on PATH. Does not require Linux eBPF support since these tests
# exercise the HAProxy integration layer behind a test double instead of the
# real kernel maps.
e2e-test: proto
	$(GO) test -tags e2e -v ./pkg/collector/haproxy/...

# Run the Linux/eBPF kernel-enforcement, XDP verdict, fragment and scrub check e2e tests. Requires root (to
# load/attach the real XDP program) and a Linux kernel with BPF support;
# not runnable on macOS/portable environments. See pkg/collector/ebpf_e2e_test.go,
# xdp_verdict_e2e_test.go, fragment_e2e_test.go, scrub_checks_e2e_test.go
# and source_verified_e2e_test.go for what this verifies. PATH is passed through
# because sudo's secure_path would otherwise pick the system go, not the
# toolchain setup-go installed.
e2e-ebpf-test: proto bpf
	sudo -E env "PATH=$$PATH" $(GO) test -tags e2e_ebpf -run 'TestKernelBlockEnforcement|TestScrubSourceVerified|TestXDPVerdicts|Fragment|ScrubChecks|AllowlistRules|TestScrubConnections|TCPTime|TCVlanExtension|TestAllProgramsLoad|TestScrubChecksStackFitsOldKernels' -v ./pkg/collector/...

# Load-test the compiled programs on this kernel (needs root + BPF).
# CI runs this target on GitHub runner kernels (logged with `uname -r` in
# the bpf-load-matrix job); hosted runners currently ship no 5.15 kernel,
# so a genuine 5.15 check needs a self-hosted runner or a lab host.
bpf-load-test: bpf
	sudo -E env "PATH=$$PATH" $(GO) test -tags e2e_ebpf -count=1 -run 'TestAllProgramsLoad|TestScrubChecksStackFitsOldKernels' -v ./pkg/collector

# Check against the real kernel maps that a collector whose -dry-run,
# -allowlist or -policy cannot be applied does not attach. Same requirements as
# e2e-ebpf-test, which runs it too.
.PHONY: e2e-startup-test
e2e-startup-test: proto bpf
	sudo -E env "PATH=$$PATH" $(GO) test -tags e2e_ebpf -run TestSafetySettings -v ./pkg/collector/

e2e-ebpf-test: e2e-startup-test

# Check that the kernel's tc flower filters match what -scrub-hw-predrop expects.
# Requires root and the sch_ingress, cls_flower and act_gact modules. Matches in
# software on a veth pair; with HWDROP_TX and HWDROP_RX set to two connected
# ports, in the card of HWDROP_RX (mlx5_core, hw-tc-offload on).
.PHONY: e2e-hwdrop-test
e2e-hwdrop-test: proto
	sudo -E env "PATH=$$PATH" $(GO) test -tags e2e_hwdrop -count=1 -run TestKernel -v ./pkg/collector/hwdrop

# Run the scrub-mode end-to-end test across three network namespaces. Requires
# root, Linux 5.15+, curl, python3, ethtool and bpftool; the SYN cookie checks
# need Linux 6.0+, and trafgen (netsniff-ng) for the spoofed-flood part.
e2e-scrub-test: proto bpf
	sudo -E ./scripts/xdp_scrub_test.sh

# Informational scrub-mode forwarding benchmark on veth pairs (not pass/fail).
# Requires the e2e-scrub-test dependencies plus tc and trafgen (netsniff-ng).
bench-scrub-veth: proto bpf
	sudo -E ./scripts/xdp_scrub_bench.sh

# Check that the XDP programs, as compiled by $(CLANG), fit the stack of Linux
# 6.8 and older. Loads nothing into the kernel, so it needs no root.
.PHONY: bpf-stack-test
bpf-stack-test: bpf
	$(GO) test -tags e2e_ebpf -count=1 -run '^TestScrubChecksStackFitsOldKernels$$' -v ./pkg/collector

# Run every xdp_scrub test (TestScrub*) on the running kernel, without network
# interfaces. Requires root and Linux 6.0+. The tests that need forwarding skip
# here and run in scrub-regress.
.PHONY: e2e-scrub-kernel-test
e2e-scrub-kernel-test: bpf
	sudo -E env "PATH=$$PATH" $(GO) test -tags e2e_ebpf -count=1 -run '^TestScrub' -v ./pkg/collector

# Compare xdp_scrub with SCRUB_REGRESS_BASE: same verdicts, not much slower.
# Requires root, Linux 6.0+ and iproute2; see docs/scrub-throughput.md.
SCRUB_REGRESS_BASE ?= origin/main
scrub-regress: proto
	sudo -E env "PATH=$$PATH" ./scripts/scrub_regress.sh all "$(SCRUB_REGRESS_BASE)"

# Run linter
lint:
	golangci-lint run ./...

# Clean build artifacts
clean:
	rm -f packetyeeter packetyeeter-collector packetyeeter-analyzer yeetctl
	rm -f packetyeeter-collector-linux packetyeeter-analyzer-linux
	rm -f $(BPF_OBJ)
	rm -rf $(DIST_DIR)

# Build for Linux (cross-compile from macOS)
linux: proto bpf
	GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o packetyeeter-collector-linux ./cmd/collector
	GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o packetyeeter-analyzer-linux ./cmd/analyzer

# Install systemd service files
install-services:
	sudo cp packetyeeter-collector.service /etc/systemd/system/
	sudo cp packetyeeter-analyzer.service /etc/systemd/system/
	sudo systemctl daemon-reload

# Development: run collector locally
run-collector: collector
	sudo ./packetyeeter-collector -i lo -analyzer-addr localhost:9100

# Development: run analyzer locally
run-analyzer: analyzer
	./packetyeeter-analyzer -listen-addr 0.0.0.0:9100

# Cross-compile release binaries into dist/. The collector's eBPF object
# is built for the host architecture (see BPF_ARCH above) and the
# analyzer links against onnxruntime via cgo, so neither can be easily
# cross-compiled without a matching cross toolchain + arch-specific
# onnxruntime library; both are built amd64-only here (matching the
# linux/amd64 CI runner). yeetctl, yeetexplorer, and labeler are pure Go
# (CGO_ENABLED=0) and cross-compile cleanly for both amd64 and arm64.
dist-binaries: proto bpf
	@mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/packetyeeter-collector-linux-amd64 ./cmd/collector
	GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/packetyeeter-analyzer-linux-amd64 ./cmd/analyzer
	for arch in amd64 arm64; do \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 $(GO) build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/yeetctl-linux-$$arch ./cmd/yeetctl; \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 $(GO) build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/yeetexplorer-linux-$$arch ./cmd/yeetexplorer; \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 $(GO) build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/labeler-linux-$$arch ./cmd/labeler; \
	done
	cd $(DIST_DIR) && sha256sum packetyeeter-* yeetctl-* yeetexplorer-* labeler-* > SHA256SUMS

# Build .deb packages for the collector and analyzer daemons (amd64
# only, see dist-binaries for why). Requires the binaries to be built
# natively at the repo root first and nfpm installed (`make install-nfpm`).
packages: collector analyzer
	@mkdir -p $(DIST_DIR)
	VERSION=$(PKG_VERSION) ARCH=amd64 $(NFPM) package --config packaging/nfpm/collector.yaml --packager deb --target $(DIST_DIR)/
	VERSION=$(PKG_VERSION) ARCH=amd64 $(NFPM) package --config packaging/nfpm/analyzer.yaml --packager deb --target $(DIST_DIR)/
