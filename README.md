<p align="center">
  <img src="scar_logo.svg" width="128" height="128" alt="Scar" />
</p>

<h1 align="center">Scar</h1>

<p align="center">
  Deterministic, DB-free void-carving safety and policy runtime for AI agents.
</p>

<p align="center">
  <img alt="Core C11" src="https://img.shields.io/badge/core-C11-050505?style=flat-square&labelColor=050505&color=e62243" />
  <img alt="Policy Kernel Titanium" src="https://img.shields.io/badge/policy-Titanium%20(.ti)-050505?style=flat-square&labelColor=050505&color=e62243" />
  <img alt="Python 3 stdlib" src="https://img.shields.io/badge/python-3%20stdlib-050505?style=flat-square&labelColor=050505&color=222222" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/dependencies-zero-050505?style=flat-square&labelColor=050505&color=222222" />
  <img alt="Storage DB-free" src="https://img.shields.io/badge/storage-DB--free-050505?style=flat-square&labelColor=050505&color=222222" />
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-050505?style=flat-square&labelColor=050505&color=222222" /></a>
</p>

Scar implements **Subtractive Intelligence (Void-Carving)** as a lightweight enforcement layer for tool-using AI agents and autonomous systems. Instead of re-evaluating probabilistic safety prompts on every action, Scar records confirmed failures as permanent or TTL-scoped **scars** inside an `O(1)` lookup table. Once a transition is carved, subsequent attempts are blocked deterministically without invoking a model, querying an external database, or repeating the failure.

## Contents

- [Overview & Design Goals](#overview--design-goals)
- [Evaluation Model](#evaluation-model)
- [Titanium Policy Kernel](#titanium-policy-kernel)
- [Benchmarks & Verification](#benchmarks--verification)
- [Installation & Quick Start](#installation--quick-start)
- [Integration Modes](#integration-modes)
- [C11 API Reference](#c11-api-reference)
- [Security & Integrity Properties](#security--integrity-properties)
- [Persistence Model](#persistence-model)
- [Starter Safety Packs](#starter-safety-packs)
- [Repository Layout](#repository-layout)
- [Operational Notes & Limitations](#operational-notes--limitations)
- [License](#license)

## Overview & Design Goals

- **Deterministic enforcement**: Identical inputs produce identical `ALLOW` or `DENY` decisions with structured attribution (`WhyTrail`).
- **Zero external dependencies**: Written in portable C11 and Python 3 standard library only.
- **No database required**: Persists state via atomic binary snapshots (`.bin`), append-only write-ahead logs (`.wal`), and POSIX `mmap()` shared memory.
- **Monotonic safety**: Permanent scars cannot be downgraded to temporary scars or overwritten by unsigned or lower-privilege updates.
- **Composable knowledge**: Separate agents can merge learned voids losslessly via bitwise union (`A ∩ B` surviving action space).
- **Embedded and mobile readiness**: Verified on Linux and Android / Termux without root privileges or background daemons.

## Evaluation Model

Each action request `(prev_action, state, action)` is evaluated in strict precedence order:

1. **Capability gate**: Deny immediately if `cap_granted != 1`.
2. **Emergency stop**: Deny immediately if `estop_active != 0`.
3. **Direct scar**: Deny if `state::action` is carved.
4. **Wildcard scar**: Deny if `*::action` is carved (automatically promoted once 3 or more distinct states fail with the same `(action, cause)`).
5. **Sequence scar**: Deny if `prev_action->state::action` or `prev_action->*::action` is carved.
6. **Allow & execute**: Permit execution. If the underlying call fails, record a new scar (direct or sequence) with its failure cause, timestamp, and observed latency.

## Titanium Policy Kernel

Policy gating and bitmask void operations are authored in **Titanium** inside [`scar_policy.ti`](scar_policy.ti). The kernel is freestanding, integer-only, IR-safe, and free of libc, heap allocation, and floating-point arithmetic, matching the conventions of `std_cap.ti` and `std_bitset.ti`.

| Function | Signature / Role |
| :--- | :--- |
| `ti_policy_allows` | `(cap_granted, scar_flag, estop_active) -> int` — returns `1` only when capability is granted, no scar applies, and E-stop is inactive |
| `scar_cause_*` | Returns canonical integer cause codes: `none (0)`, `physics (1)`, `resource (2)`, `policy (3)`, `estop (4)` |
| `scar_mask_has` | `(void_mask, action_bit) -> int` — IR-safe arithmetic membership test for bits `0..30` |
| `scar_mask_carve` | `(void_mask, action_bit) -> int` — idempotently sets `action_bit` in `void_mask` |
| `scar_fuse_masks` | `(mask_a, mask_b) -> int` — computes lossless Mind Fusion as the union of carved voids |
| `scar_surviving_count` | `(void_mask, width) -> int` — counts open (uncarved) actions across `[0..width-1]` |
| `scar_priority` | `(cause_code, is_permanent) -> int` — computes retention priority (`+10` for permanent entries) |
| `ti_scar_selftest` | `() -> int` — verifies core invariants; returns `1` on pass |

The C11 runtime (`scar_ffi.c`) mirrors `ti_policy_allows` directly so standard builds and tests run without requiring the Titanium compiler to be installed.

## Benchmarks & Verification

### Measured Performance

Results below are reproduced by `make test` on x86_64 Linux (`gcc -std=c11 -O2`, Python 3):

| Metric | Measured Result |
| :--- | :--- |
| Fast-path evaluation (`scar_sec_fast.c`, `10,000,000` evals, L1 256-bit Bloom + `uint64_t` keys) | `29.29 ms` (`2.93 ns/eval`, `341,390,152 evals/sec`) |
| 800-episode comparison — Naive probabilistic agent (`96` pairs, `30` hazards) | `66` failures, `36` repeat failures (`54.5%` repeat rate) |
| 800-episode comparison — Fused void-carving agent (`30` scars) | `0` failures, `0` repeat failures (`0.0%` repeat rate) |
| Mind Fusion (`A ∩ B`, `30` scars) | `0.0125 ms` (`31.2%` search-space reduction) |
| Randomized invariant & corruption fuzzer (`scar_fuzz.c`) | `2,000` ops, `981` permanent checks, `100/100` corrupt `.bin` caught, `64/64` audit tampers caught |

### Build & Test Matrix

- **Compiler warnings**: Clean under `-std=c11 -Wall -Wextra -Wshadow -Wundef -Werror -O2`.
- **Sanitizers**: `scar_ffi.c` and `scar_fuzz.c` pass with `-fsanitize=address,undefined`.
- **Android / Termux**: Full `make test` suite (C11 core, DB-free persistence, optional adapter, security fast path, fuzzer, `libscar.so` + Python `ctypes` bridge, and all Python self-tests) verified live on device.

## Installation & Quick Start

```bash
git clone https://github.com/rezuca/scar.git
cd scar
make test
```

### Make Targets

| Target | Action |
| :--- | :--- |
| `make all` | Build `libscar.so` and run the full test suite |
| `make shared` | Build the shared C11 library (`libscar.so`) |
| `make test` | Run C11 tests, fuzzer, Python self-tests, and `ctypes` bridge verification |
| `make test-c` | Run C11 unit tests and `scar_fuzz` |
| `make fuzz` | Compile and run `scar_fuzz.c` |
| `make test-py` | Run all Python self-tests (`engine`, `patch`, `gate`, `packs`, `sim`, `server`, `mcp`) |
| `make test-native` | Build `libscar.so` and run `scar_native.py` |
| `make bench` | Compile and run `scar_bench.c` |
| `make clean` | Remove compiled binaries and `libscar.so` |

## Integration Modes

### Command-Line Interface (`scar_cli.py`)

```bash
python3 scar_cli.py carve termux rm_root --cause policy --perm --note "blocked"
python3 scar_cli.py check termux rm_root   # exit 0 = ALLOW, exit 2 = DENY
python3 scar_cli.py snap pre_update
python3 scar_cli.py diff pre_update post_update
python3 scar_cli.py stats
```

### Python Middleware (`scar_gate.py`)

```python
from scar_gate import ScarGate
from scar_packs import apply_all_packs

gate = ScarGate(ledger_path="scar_ledger.json")
apply_all_packs(gate)

why, scar = gate.evaluate(state="termux", action="upload_ext", prev_action="read_secret")
if why.verdict == 0:
    print(f"DENY rule={why.rule_type} key={why.matched_key} cause={why.cause}")
```

`ScarGate` tracks total calls, carved failures, blocked repeats, wildcard promotions, estimated saved tokens, and estimated saved latency (`avg_fail_ms`, inherited automatically by wildcard-promoted rules).

### Plan Dry-Run Simulator (`scar_sim.py`)

Validates multi-step action sequences prior to execution. On violation, reports the failing step index, matched rule type (`direct`, `wildcard`, or `sequence`), cause, and surviving safe alternatives.

### Signed Fleet Patch Sync (`scar_patch.py`)

Exports and imports HMAC-SHA256 authenticated scar patch bundles with monotonic permanent-scar enforcement, signature verification, and rollback support.

### Network & Tool Servers

- **MCP stdio server**: `python3 scar_mcp.py` — exposes `scar_check`, `scar_carve`, and `scar_stats` over JSON-RPC stdio with starter packs pre-loaded.
- **HTTP micro-server**: `python3 scar_server.py` — stdlib server exposing `/health`, `/stats`, `/check`, `/carve`, and `/estop`.
- **Offline inspector console**: Open `scar_raw.html` directly in any desktop or mobile browser. No external requests or CDN assets are used.

## C11 API Reference

### Core (`scar_ffi.h`)

| Function | Description |
| :--- | :--- |
| `ti_policy_allows` | Evaluates capability, scar flag, and E-stop state |
| `mneme_scar_set_tick` | Updates logical clock tick for TTL expiration |
| `mneme_scar_check` / `mneme_scar_check_seq` | Checks direct or sequence scar presence |
| `mneme_scar_carve` / `mneme_scar_carve_ttl` / `mneme_scar_carve_seq` | Carves permanent, TTL-expiring, or sequence scars |
| `mneme_scar_eval` | Full policy + scar evaluation returning structured `ScarWhy` attribution |
| `mneme_mask_get` / `mneme_mask_fuse` | Reads or merges 64-bit action void masks |
| `mneme_snapshot_save` / `mneme_snapshot_restore` / `mneme_scar_diff_count` | Manages named snapshots and computes deltas |
| `mneme_scar_export_bin` / `mneme_scar_import_bin` | Serializes and verifies checksummed `"SCAR"` binary archives |
| `mneme_scar_fnv1a64` / `mneme_scar_total_count` / `mneme_scar_reset` | Hashing, counting, and state reset utilities |

### DB-Free Persistence (`scar_file.h`)

| Function | Description |
| :--- | :--- |
| `scar_file_save` / `scar_file_load` | Atomic `.bin` snapshot persistence (`write` -> `fsync` -> `rename`) |
| `scar_wal_append` / `scar_wal_replay` | Append-only tab-separated WAL write and crash recovery replay |
| `scar_shm_map` / `scar_shm_unmap` | POSIX `mmap()` shared memory mapping with `MS_SYNC` flush |

### Security & Fast Path (`scar_sec_fast.h`)

| Function | Description |
| :--- | :--- |
| `scar_siphash24` / `scar_ct_eq_u64` | Keyed SipHash-2-4 MAC and branchless constant-time comparison |
| `scar_sf_init` / `scar_sf_bump_epoch` | Initializes fast-path state and performs `O(1)` epoch revocation |
| `scar_sf_audit_log` / `scar_sf_audit_verify` | Appends to and verifies the hash-chained audit log |
| `scar_sf_carve_u64` / `scar_sf_eval_u64` / `scar_sf_eval_batch` | Pre-hashed `uint64_t` Bloom-filtered evaluation and batch filtering |
| `scar_sf_record_deny_burst` / `scar_sf_is_quarantined` | Detects deny bursts and applies temporary agent quarantine |

## Security & Integrity Properties

- **No heap allocation in core**: Fixed-size static tables eliminate dynamic allocation failures and fragmentation in `scar_ffi.c`.
- **Tamper-evident archives**: `"SCAR"` binary exports include an FNV-1a payload checksum verified prior to import.
- **Hash-chained audit log**: Modifying any historical audit record invalidates downstream chain hashes in `scar_sf_audit_verify`.
- **Constant-time verification**: MAC comparisons avoid data-dependent branches via `scar_ct_eq_u64`.
- **Signed fleet distribution**: `scar_patch.py` rejects unsigned or modified patch payloads before applying changes.
- **Monotonic enforcement**: Permanent scars resist downgrade attempts during local writes, WAL replay, and patch application.

## Persistence Model

The core runtime is intentionally **DB-free**:

- **Atomic snapshots (`.bin`)**: Full table export written to a temporary file, flushed with `fsync()`, and atomically renamed into place.
- **Write-ahead log (`.wal`)**: Incremental append-only durability for high-frequency carving with deterministic replay on startup.
- **Shared memory (`mmap()`)**: Zero-copy bitmask sharing between co-located processes.
- **Optional KV adapter**: `scar_mneme_adapter.{h,c}` defines a pluggable backend interface for deployments that wish to attach an external key-value store.

## Starter Safety Packs

`scar_packs.py` bundles 4 Day-0 packs containing 14 baseline scars:

| Pack | Scope |
| :--- | :--- |
| `shell_safety` | Blocks destructive shell and filesystem operations |
| `secret_exfil` | Blocks credential read-to-upload exfiltration chains |
| `network_guard` | Blocks unauthorized outbound and listener transitions |
| `robotics_safety` | Blocks unsafe actuator transitions and E-stop bypasses |

## Repository Layout

| File(s) | Purpose |
| :--- | :--- |
| `scar_policy.ti` | Freestanding Titanium policy kernel |
| `scar_ffi.h`, `scar_ffi.c` | Zero-heap C11 core, `O(1)` hash table, TTL, snapshots, binary archive |
| `scar_file.h`, `scar_file.c` | DB-free `.bin`, `.wal`, and `mmap()` persistence |
| `scar_sec_fast.h`, `scar_sec_fast.c` | SipHash-2-4, audit chain, epoch revocation, quarantine, Bloom fast path |
| `scar_lock.h` | Zero-dependency C11 `<stdatomic.h>` spinlock |
| `scar_mneme_adapter.h`, `scar_mneme_adapter.c` | Optional pluggable KV backend interface |
| `scar_fuzz.c`, `scar_bench.c` | Invariant/corruption fuzzer and C11 stress benchmark |
| `scar_gate.py` | Tool-call enforcement middleware and savings accounting |
| `scar_packs.py` | Day-0 safety packs |
| `scar_sim.py` | Multi-step plan dry-run simulator |
| `scar_patch.py` | HMAC-SHA256 signed patch sync protocol |
| `scar_cli.py` | Termux / Linux command-line interface |
| `scar_native.py` | Python `ctypes` wrapper for `libscar.so` |
| `scar_server.py`, `scar_mcp.py` | HTTP micro-server and MCP stdio JSON-RPC server |
| `scar_engine.py` | Head-to-head benchmark harness |
| `scar_raw.html` | Standalone offline HTML console |
| `scar_logo.svg`, `scar_logo.png` | Vector and raster brand marks |
| `scar_schema.md`, `PITCH.md`, `LAUNCH.md` | Schema contract and project documentation |
| `Makefile`, `LICENSE`, `.gitignore` | Build automation, MIT license, and ignore rules |

## Operational Notes & Limitations

- **`scar_policy.ti` execution**: Standard `make test` validates the C11 mirror of the policy gate. To verify the `.ti` module directly, run `ti_scar_selftest()` using your Titanium toolchain.
- **Static table bounds**: `SCAR_MAX_ENTRIES` is currently fixed at `512` in `scar_ffi.h`, and `SCAR_BIN_BUF_CAP` is `256 * 1024` bytes in `scar_file.c`. If you increase `SCAR_MAX_ENTRIES`, raise `SCAR_BIN_BUF_CAP` accordingly.
- **Temporary file handling**: Test harnesses honor `TMPDIR` and fall back to `.` (or `tempfile.gettempdir()` in Python) to maintain compatibility with restricted environments such as Android / Termux.

## License

MIT License — Copyright (c) 2026 Rishad Alam (`rezuca`). See [LICENSE](LICENSE) for full terms.
