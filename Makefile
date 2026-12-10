CC        = clang
PYTHON   ?= python3
SANFLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer
CFLAGS   := -O1 -Wall -Wextra -Werror -Wno-misleading-indentation $(SANFLAGS)
ASAN_ENV := ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
BUILD_DIR := build/tests
DIST_DIR  := dist
NONCE_ARG := $(if $(NONCE),--nonce $(NONCE),)

.PHONY: all test build-fw release-fw verify-fw clean

all: test

test:
	@mkdir -p $(BUILD_DIR)
	@echo "==> [1/10] Python synthetic ELF32 libIMDB.so PT_LOAD table-extension test"
	$(PYTHON) tests/test_imdb_synthetic.py
	@echo "==> [2/10] Python dual-slot 256B journal, two-stage header sync & A7PBM001 manifest sealer test"
	$(PYTHON) tests/test_decode.py
	@echo "==> [3/10] Host Clang ASan/UBSan: SENSER ProductInfo canary (libproFA) & minimal payload ABI"
	$(CC) $(CFLAGS) -DCANARY_HOST_TEST loader-canary/canary.c -o $(BUILD_DIR)/test_canary
	$(ASAN_ENV) ./$(BUILD_DIR)/test_canary
	$(CC) $(CFLAGS) -DPAYLOAD_HOST_TEST examples/minimal-payload/payload.c -o $(BUILD_DIR)/test_minimal_payload
	$(ASAN_ENV) ./$(BUILD_DIR)/test_minimal_payload
	@echo "==> [4/10] Host Clang ASan/UBSan: Boot-Guard 35-scenario transaction & fault injection"
	$(CC) $(CFLAGS) -Iboot-guard tests/test_guard_original.c -o $(BUILD_DIR)/test_guard_original
	$(ASAN_ENV) ./$(BUILD_DIR)/test_guard_original
	@echo "==> [5/10] Host Clang ASan/UBSan: Boot-Guard narrow 1-boot cold battery-pull retry suite"
	$(CC) $(CFLAGS) -Iboot-guard tests/test_guard_retry.c -o $(BUILD_DIR)/test_guard_retry
	$(ASAN_ENV) ./$(BUILD_DIR)/test_guard_retry
	@echo "==> [6/10] Host Clang ASan/UBSan: Generic N-slot cold battery-pull pre-start LO_INACT gate"
	$(CC) $(CFLAGS) \
		tests/test_gate.c \
		boot-owner/bootstrap/bootstrap_gate.c \
		boot-owner/bootstrap/ingress.c \
		boot-owner/lifecycle/owner.c \
		boot-owner/lifecycle/power_lifecycle.c \
		boot-owner/lifecycle/admission.c \
		-o $(BUILD_DIR)/test_gate
	$(ASAN_ENV) ./$(BUILD_DIR)/test_gate
	@echo "==> [7/10] Host Clang ASan/UBSan: Built-in runtime_host & dynamic payload lifecycle hooks"
	$(CC) $(CFLAGS) \
		tests/test_runtime_host.c \
		boot-owner/core/runtime_host.c \
		boot-owner/autoload/payload_gate.c \
		boot-owner/bootstrap/bootstrap_gate.c \
		boot-owner/bootstrap/ingress.c \
		boot-owner/lifecycle/owner.c \
		boot-owner/lifecycle/power_lifecycle.c \
		boot-owner/lifecycle/admission.c \
		-o $(BUILD_DIR)/test_runtime_host
	$(ASAN_ENV) ./$(BUILD_DIR)/test_runtime_host
	@echo "==> [8/10] Host Clang ASan/UBSan: A7PBM001 manifest, NO_MANIFEST idle & 48 KiB autoloader"
	$(CC) $(CFLAGS) \
		tests/test_payload_loader.c \
		boot-owner/autoload/payload_loader.c \
		boot-owner/autoload/payload_manifest.c \
		-o $(BUILD_DIR)/test_payload_loader
	$(ASAN_ENV) ./$(BUILD_DIR)/test_payload_loader
	@echo "==> [9/10] Host Clang ASan/UBSan: Zero-reference cleanup engine & post-dlopen exit-bridge loader"
	$(CC) $(CFLAGS) tests/test_cleanup_engine.c -o $(BUILD_DIR)/test_cleanup_engine
	$(ASAN_ENV) ./$(BUILD_DIR)/test_cleanup_engine
	$(CC) $(CFLAGS) tests/test_exit_loader.c -o $(BUILD_DIR)/test_exit_loader
	$(ASAN_ENV) ./$(BUILD_DIR)/test_exit_loader
	@echo "==> [10/10] Host Clang ASan/UBSan: Runtime recovery monitor, 8 KiB seqlock cache & BF10 query"
	$(CC) $(CFLAGS) -Iboot-guard tests/test_monitor_and_cache.c boot-guard/transaction.c -o $(BUILD_DIR)/test_monitor_and_cache
	$(ASAN_ENV) ./$(BUILD_DIR)/test_monitor_and_cache
	@echo "==> All 10 offline host unit test suites passed (zero firmware blobs required)."

build-fw:
	@if [ -z "$(A7R3_FW_ROOT)" ]; then \
		echo "ERROR: Set A7R3_FW_ROOT=/path/to/verified-3.10/filesystems" >&2; \
		exit 2; \
	fi
	@mkdir -p $(DIST_DIR)
	cp boot-guard/profile $(DIST_DIR)/profile
	$(PYTHON) imdb-registry/build_imdb.py --fw-root "$(A7R3_FW_ROOT)" --output $(DIST_DIR)/libIMDB.candidate.so --report $(DIST_DIR)/imdb-report.json
	$(PYTHON) boot-owner/build.py --fw-root "$(A7R3_FW_ROOT)" --out-dir $(DIST_DIR)
	$(PYTHON) exit-bridge/build.py --fw-root "$(A7R3_FW_ROOT)" --owner-so $(DIST_DIR)/liba7r_boot_owner.so --output $(DIST_DIR)/liba7r_exit_bridge.so
	$(PYTHON) loader-canary/build.py --output $(DIST_DIR)/libproFA.so
	$(PYTHON) examples/minimal-payload/build.py --fw-root "$(A7R3_FW_ROOT)" --output $(DIST_DIR)/liba7r_payload.so
	$(PYTHON) boot-guard/build.py --output $(DIST_DIR)/a7r-boot-guard.elf
	$(PYTHON) publishers/build.py --out-dir $(DIST_DIR)
	$(PYTHON) publishers/seal_manifest.py --payload-so $(DIST_DIR)/liba7r_payload.so --owner-so $(DIST_DIR)/liba7r_boot_owner.so --output $(DIST_DIR)/a7r_payload_manifest.bin

release-fw:
	@if [ -z "$(A7R3_FW_ROOT)" ]; then \
		echo "ERROR: Set A7R3_FW_ROOT=/path/to/verified-3.10/filesystems" >&2; \
		exit 2; \
	fi
	@mkdir -p $(DIST_DIR)
	cp boot-guard/profile $(DIST_DIR)/profile
	$(PYTHON) imdb-registry/build_imdb.py --fw-root "$(A7R3_FW_ROOT)" --output $(DIST_DIR)/libIMDB.candidate.so --report $(DIST_DIR)/imdb-report.json
	$(PYTHON) publishers/configure_release.py --stage pre-build --artifacts-dir $(DIST_DIR) $(NONCE_ARG)
	$(PYTHON) boot-owner/build.py --fw-root "$(A7R3_FW_ROOT)" --out-dir $(DIST_DIR)
	$(PYTHON) exit-bridge/build.py --fw-root "$(A7R3_FW_ROOT)" --owner-so $(DIST_DIR)/liba7r_boot_owner.so --output $(DIST_DIR)/liba7r_exit_bridge.so
	$(PYTHON) loader-canary/build.py --output $(DIST_DIR)/libproFA.so
	$(PYTHON) examples/minimal-payload/build.py --fw-root "$(A7R3_FW_ROOT)" --output $(DIST_DIR)/liba7r_payload.so
	$(PYTHON) boot-guard/build.py --output $(DIST_DIR)/a7r-boot-guard.elf
	$(PYTHON) publishers/seal_manifest.py --payload-so $(DIST_DIR)/liba7r_payload.so --owner-so $(DIST_DIR)/liba7r_boot_owner.so --output $(DIST_DIR)/a7r_payload_manifest.bin
	$(PYTHON) publishers/configure_release.py --stage publishers --artifacts-dir $(DIST_DIR)
	$(PYTHON) publishers/build.py --out-dir $(DIST_DIR)

verify-fw:
	@if [ -z "$(A7R3_FW_ROOT)" ]; then \
		echo "ERROR: Set A7R3_FW_ROOT=/path/to/verified-3.10/filesystems" >&2; \
		exit 2; \
	fi
	$(PYTHON) tests/verify_firmware.py --fw-root "$(A7R3_FW_ROOT)"

clean:
	rm -rf build dist out *.dSYM
	find . -name '__pycache__' -exec rm -rf {} +
	find . -name '*.pyc' -delete
