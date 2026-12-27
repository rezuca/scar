CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Werror -O2

UNAME_S := $(shell uname -s 2>/dev/null || echo Unknown)
ifeq ($(UNAME_S),Darwin)
  LIBEXT = dylib
  SHFLAGS = -dynamiclib -fPIC
else ifneq (,$(findstring MINGW,$(UNAME_S)))
  LIBEXT = dll
  SHFLAGS = -shared
else ifneq (,$(findstring MSYS,$(UNAME_S)))
  LIBEXT = dll
  SHFLAGS = -shared
else
  LIBEXT = so
  SHFLAGS = -fPIC -shared
endif
LIBSCAR = libscar.$(LIBEXT)

.PHONY: all shared test test-c test-py test-native bench fuzz crash clean

all: shared test

shared:
	$(CC) $(CFLAGS) $(SHFLAGS) scar_ffi.c scar_file.c scar_sec_fast.c -o $(LIBSCAR)

test: test-c test-py test-native

test-c:
	$(CC) $(CFLAGS) -DSCAR_FFI_SELFTEST scar_ffi.c -o scar_ffi_test
	./scar_ffi_test
	$(CC) $(CFLAGS) -DSCAR_FILE_SELFTEST scar_ffi.c scar_file.c -o scar_file_test
	./scar_file_test
	$(CC) $(CFLAGS) -DSCAR_ADAPTER_SELFTEST scar_ffi.c scar_mneme_adapter.c -o scar_adapter_test
	./scar_adapter_test
	$(CC) $(CFLAGS) -DSCAR_SEC_FAST_SELFTEST scar_sec_fast.c -o scar_sec_fast_test
	./scar_sec_fast_test
	$(MAKE) crash
	$(MAKE) fuzz

crash:
	$(CC) $(CFLAGS) scar_crash_test.c scar_ffi.c scar_file.c -o scar_crash_test
	./scar_crash_test

fuzz:
	$(CC) $(CFLAGS) scar_fuzz.c scar_ffi.c scar_sec_fast.c -o scar_fuzz_test
	./scar_fuzz_test

test-native: shared
	python3 scar_native.py

bench:
	$(CC) $(CFLAGS) scar_ffi.c scar_bench.c -o scar_bench
	./scar_bench

test-py:
	python3 scar_engine.py
	python3 scar_patch.py
	python3 scar_gate.py
	python3 scar_packs.py
	python3 scar_sim.py
	python3 scar_hardening.py
	python3 scar_taint.py
	python3 scar_agent_hook.py
	python3 scar_server.py --selftest
	python3 scar_mcp.py --selftest

clean:
	rm -f scar_ffi_test scar_file_test scar_adapter_test scar_sec_fast_test scar_crash_test scar_fuzz_test scar_bench libscar.so libscar.dylib libscar.dll
