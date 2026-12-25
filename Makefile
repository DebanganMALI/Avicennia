# Avicennia build entry points; run `make help` for the list.
SHELL := /bin/bash
ROLE ?= all
IFACE ?= eth1
CLANG ?= clang
BPF_OUT := target/bpf
BPF_OBJ := $(BPF_OUT)/avicennia.bpf.o
BPF_SRC := $(wildcard bpf/*.c)
BPF_HDR := $(wildcard bpf/*.h)
ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null)
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -mcpu=v3 -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(MULTIARCH) -Ibpf
SH_FILES := $(shell find lab -name '*.sh')
PIN_TEST := /sys/fs/bpf/avicennia_verify

.PHONY: help setup net check build bpf rust test test-c verify fmt lint lint-rust lint-sh e2e floods redteam fuzz install clean

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

setup: ## Install toolchain (ROLE=target|gen|all|ci)
	sudo bash lab/vm/setup-toolchain.sh $(ROLE)

net: ## Configure lab network (ROLE=target|gen, IFACE=eth1)
	sudo bash lab/vm/net-setup.sh $(ROLE) $(IFACE)

check: ## Check lab VM readiness (ROLE=target|gen)
	bash lab/vm/check-lab.sh $(ROLE) $(IFACE)

build: bpf rust ## Build BPF object and Rust binaries

bpf: $(BPF_OBJ) ## Build BPF object

$(BPF_OBJ): $(BPF_SRC) $(BPF_HDR)
	@mkdir -p $(BPF_OUT)
	$(CLANG) $(BPF_CFLAGS) -c bpf/avicennia.bpf.c -o $@

rust: ## Build release binaries
	cargo build --release --locked

test: ## Run Rust unit tests
	cargo test --workspace --locked

test-c: ## Run userspace tests of the datapath headers
	$(CLANG) -O1 -g -I/usr/include/$(MULTIARCH) -Ibpf -o $(BPF_OUT)/parse_test tests/bpf/parse_test.c
	$(BPF_OUT)/parse_test
	$(CLANG) -O1 -g -I/usr/include/$(MULTIARCH) -Ibpf -o $(BPF_OUT)/window_test tests/bpf/window_test.c
	$(BPF_OUT)/window_test
	$(CLANG) -O1 -g -I/usr/include/$(MULTIARCH) -Ibpf -o $(BPF_OUT)/siphash_test tests/bpf/siphash_test.c
	$(BPF_OUT)/siphash_test

e2e: build ## Single-host netns smoke test (needs root)
	sudo bash lab/netns/e2e.sh

floods: build ## Run every flood shape against the live controller (needs root)
	sudo bash lab/netns/floods.sh

redteam: build ## Red-team the proof path: cookie flood, pinned spoof, stale cookie (needs root)
	sudo bash lab/redteam/redteam.sh

fuzz: ## Fuzz the parser (needs clang; runs 60s)
	clang -O1 -g -fsanitize=fuzzer -I/usr/include/$(MULTIARCH) -Ibpf -o $(BPF_OUT)/fuzz_parse tests/bpf/fuzz_parse.c
	$(BPF_OUT)/fuzz_parse -max_total_time=60

verify: $(BPF_OBJ) ## Load the BPF object through the kernel verifier
	sudo bpftool prog load $(BPF_OBJ) $(PIN_TEST)
	sudo bpftool prog show pinned $(PIN_TEST)
	sudo rm -f $(PIN_TEST)

fmt: ## Format Rust sources
	cargo fmt --all

lint: lint-rust lint-sh ## Run every linter

lint-rust: ## Check Rust formatting and clippy
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings

lint-sh: ## Check shell scripts
	shellcheck $(SH_FILES)

install: ## Install avi, its policy and the systemd unit (run make build first)
	install -Dm755 target/release/avi $(DESTDIR)/usr/local/sbin/avi
	test -e $(DESTDIR)/etc/avicennia.toml || install -Dm644 configs/avicennia.toml $(DESTDIR)/etc/avicennia.toml
	install -Dm644 packaging/avicennia@.service $(DESTDIR)/etc/systemd/system/avicennia@.service

clean: ## Remove build output
	cargo clean
