# Scar

**Every failure becomes a permanent compiled rule. Specialist minds merge in microseconds without retraining.**

Scar (Subtractive Intelligence) flips the default assumption of modern AI. Instead of adding more weights, longer context, and soft penalties while repeating the same mistakes, it maintains a **carved possibility void** in zero-dependency C11 with **no database required**—persisted via atomic `.bin` snapshots, append-only WAL, or zero-copy `mmap()`, protected by built-in keyed cryptography, and mirrored in integer-only **Titanium** (`scar_policy.ti`).

## Core Capabilities

- **Permanent Scars & Wildcard Auto-Promotion:** Every failed transition is etched out with a cause code, FNV-1a checksum, and optional TTL. After 3 distinct states fail with the same `(action, cause)`, Scar auto-promotes `(*, action)`.
- **Sequence Scars:** Blocks dangerous multi-step chains `prev_action -> (state, action)` even when individual actions are safe alone.
- **Instant Lossless Mind Fusion:** Independent specialist minds merge by unioning carved voids (`void_a | void_b`) in microseconds with zero retraining.
- **Zero-DB Persistence (`scar_file.c`):** Atomic `.bin` snapshots (`"SCAR"` magic + FNV-1a whole-file checksum), crash-safe append-only WAL replay, and multi-process `mmap()` shared memory.
- **Built-in Security (`scar_sec_fast.c`):** SipHash-2-4 keyed MAC with constant-time compare, tamper-evident hash-chained audit log, O(1) owner epoch revocation, and runaway-agent burst auto-quarantine.
- **Signed Fleet Sync (`scar_patch.py` / `scar_cli.py`):** HMAC-SHA256 signed snapshot diffs with monotonic safety checks and rollback.

## Verified Performance (`make test && make bench`)

| Benchmark | Measured Result |
| :--- | :--- |
| Fast path (`scar_sec_fast.c`, `uint64_t` + L1 256-bit Bloom, 10M evals) | **`2.79 ns/eval`** — **`358,033,555` evals/sec** (`27.93 ms` total) |
| String path (`scar_ffi.c`, O(1) FNV-1a hash, 1M evals) | **`78.7 ns/eval`** — **`12,712,213` evals/sec** (`78.66 ms` total) |
| Initial linear scan baseline (1M evals) | `367.0 ns/eval` — `2,724,464` evals/sec (`367.04 ms` total) |
| Head-to-head (800 episodes, 96 pairs, 30 combined hazards) | Naive: **66 fails, 36 repeats (54.5%)** vs. Scar fused: **0 fails, 0 repeats (0.0%)** |
| Mind Fusion (`A ∩ B`, 12 + 18 scars) | **30 scars merged in `0.0125 ms`**, shrinking search space by **31.2%** |
| Security & persistence self-tests | SipHash-2-4 audit tamper caught, epoch revocation ok, auto-quarantine ok, atomic `.bin`/WAL/`mmap` ok |

## Kit Map

- `scar_sec_fast.h` / `scar_sec_fast.c` — SipHash-2-4 MAC, hash-chained audit log, owner epoch, burst auto-quarantine, `uint64_t` Bloom fast path, batch filter, 10M-eval benchmark.
- `scar_ffi.h` / `scar_ffi.c` — O(1) FNV-1a string hash engine, direct/sequence/wildcard scars, structured why-trail, TTL auto-heal, `"SCAR"` binary export/import.
- `scar_file.h` / `scar_file.c` — DB-free atomic `.bin` snapshots, append-only WAL ledger, `mmap()` shared memory.
- `scar_policy.ti` — Freestanding IR-safe integer-only Titanium policy kernel (matches `std_cap.ti` / `std_bitset.ti`).
- `scar_gate.py` — Drop-in middleware wrapping Kerykon/Zeux tool calls.
- `scar_patch.py` — HMAC-SHA256 signed fleet patch protocol.
- `scar_cli.py` — Unified Termux/Linux CLI for 2-node sync.
- `scar_engine.py` — Head-to-head benchmark runner.
- `scar_bench.c` — Native C11 1M-eval benchmark.
- `scar_raw.html` — Offline standalone raw console (mobile-friendly, zero external deps).
- `scar_mneme_adapter.h` / `scar_mneme_adapter.c` — Optional pluggable KV adapter if you ever choose to bind an external store later.
- `scar_schema.md` — Key namespace, causal graph, and sync contract.
- `Makefile` / `README.md` / `LAUNCH.md`

## Quickstart

```bash
make test
make bench
```

Open `scar_raw.html` in any browser for the offline visual console and simulator.
