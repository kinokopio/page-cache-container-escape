GO           ?= go
GOOS         ?= linux
GOARCH       ?= amd64

ifdef CROSS_PREFIX
CC := $(CROSS_PREFIX)gcc
LD := $(CROSS_PREFIX)ld
else
ifeq ($(origin CC),default)
CC := $(shell command -v x86_64-linux-gnu-gcc 2>/dev/null || command -v gcc)
endif
ifeq ($(origin LD),default)
LD := $(shell command -v x86_64-linux-gnu-ld 2>/dev/null || command -v ld)
endif
endif

CMD_DIR       := ./cmd/pcce
INJECTOR_SRC  := injector/injector.c
INJECTOR_DIR  := internal/injector/assets/linux_amd64
INJECTOR_DW   := $(INJECTOR_DIR)/injector_dirtywrap.bin
INJECTOR_CF   := $(INJECTOR_DIR)/injector_copyfail.bin
INJECTOR_BINS := $(INJECTOR_DW) $(INJECTOR_CF)
TRIM_TOOL     := ./internal/injector/elftrim
PCCE_BIN      := pcce
GO_SOURCES    := $(shell find cmd internal pkg -type f -name '*.go')
GO_BUILD_FLAGS ?= -trimpath -buildvcs=false
GO_LDFLAGS     ?= -s -w

.PHONY: all pcce-debug verify check-artifacts test clean

all: $(INJECTOR_BINS) $(PCCE_BIN)

$(INJECTOR_DIR)/injector_%.bin: $(INJECTOR_SRC) $(TRIM_TOOL)/main.go
	@mkdir -p $(INJECTOR_DIR) injector
	@case "$*" in \
		dirtywrap) FLAG="-DINJECTOR_ONLY_DIRTYWRAP" ;; \
		copyfail)  FLAG="-DINJECTOR_ONLY_COPYFAIL" ;; \
		*) echo "unknown injector variant: $*"; exit 1 ;; \
	esac; \
	$(CC) -c -Os -fPIC -nostdlib -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -ffunction-sections -fdata-sections $$FLAG -o injector/injector_$*.o $(INJECTOR_SRC) && \
	$(LD) -N -shared -nostdlib -e _start -s --gc-sections -o injector/injector_$*.raw injector/injector_$*.o && \
	$(GO) run $(TRIM_TOOL) -in injector/injector_$*.raw -out $@ && \
	rm -f injector/injector_$*.o injector/injector_$*.raw

$(PCCE_BIN): $(INJECTOR_BINS) $(GO_SOURCES) go.mod go.sum
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(GO_BUILD_FLAGS) -ldflags='$(GO_LDFLAGS)' -o $@ $(CMD_DIR)

pcce-debug: $(INJECTOR_BINS) $(GO_SOURCES) go.mod go.sum
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build -o $(PCCE_BIN) $(CMD_DIR)

verify: | check-artifacts
	@echo "[+] All artifact checks passed"

test: $(INJECTOR_BINS)
	GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) test ./...

check-artifacts:
	@MARKER="PAGE_CACHE_INJECTOR_PAYLOAD_MARKER_V01"; \
	for BIN in $(INJECTOR_BINS); do \
		if [ ! -f $$BIN ]; then echo "[-] $$BIN not found; run 'make' first"; exit 1; fi; \
		echo "[*] Verifying $$BIN..."; \
		OFF=$$(strings -t d $$BIN | grep "$$MARKER" | awk '{print $$1}'); \
		if [ -z "$$OFF" ]; then echo "[-] FAIL: marker not found"; exit 1; fi; \
		echo "    Marker offset: $$OFF"; \
		SIZE=$$(wc -c < $$BIN | tr -d ' '); \
		echo "    Binary size:   $$SIZE"; \
		LEN_OFF=$$((OFF + $${#MARKER})); \
		LEN_VAL=$$(od -An -tu8 -j$$LEN_OFF -N8 $$BIN | tr -d ' '); \
		if [ "$$LEN_VAL" != "0" ]; then echo "[-] FAIL: payload len = $$LEN_VAL (expected 0)"; exit 1; fi; \
		echo "    Payload len:   0 (ok)"; \
		if command -v readelf >/dev/null 2>&1; then \
			LOADS=$$(readelf -l $$BIN 2>/dev/null | grep -c LOAD); \
			echo "    LOAD segments: $$LOADS"; \
			if [ "$$LOADS" -ne 1 ]; then echo "[-] WARN: expected 1 LOAD segment, got $$LOADS"; fi; \
		else \
			echo "    (readelf not available, skipping ELF segment check)"; \
		fi; \
		if command -v file >/dev/null 2>&1; then \
			printf "    ELF type:      "; file -b $$BIN; \
		fi; \
	done
	@if [ ! -f $(PCCE_BIN) ]; then echo "[!] $(PCCE_BIN) not found; skipping pcce check"; else \
		echo "[*] Verifying $(PCCE_BIN)..."; \
		if command -v file >/dev/null 2>&1; then \
			printf "    Binary type:   "; file -b $(PCCE_BIN); \
		fi; \
	fi
	@echo "[+] Artifact checks complete"

clean:
	rm -f injector/injector*.o injector/injector*.raw $(INJECTOR_BINS) $(PCCE_BIN)
