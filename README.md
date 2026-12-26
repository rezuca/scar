<p align="center">
  <img src="scar_logo.svg" width="128" height="128" alt="Scar Logo" />
</p>

<h1 align="center">Scar</h1>

<p align="center">
  <strong>Subtractive Intelligence — Void-Carving Safety & Policy Runtime for AI Agents</strong>
</p>

<p align="center">
  <img alt="C11" src="https://img.shields.io/badge/core-C11-050505?style=flat-square&labelColor=050505&color=e62243" />
  <img alt="Python" src="https://img.shields.io/badge/python-3%20stdlib-050505?style=flat-square&labelColor=050505&color=222222" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/dependencies-zero-050505?style=flat-square&labelColor=050505&color=e62243" />
  <img alt="DB-Free" src="https://img.shields.io/badge/storage-DB--free-050505?style=flat-square&labelColor=050505&color=222222" />
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-050505?style=flat-square&labelColor=050505&color=222222" /></a>
</p>

Most AI guardrails try to *predict* what's safe on every call. **Scar** does the opposite: whenever an action or sequence fails, Scar **permanently carves that transition out of the agent's possibility space**—turning repeated failures into deterministic `O(1)` blocks with zero repeat errors, zero database required, and zero external dependencies.

---

## Benchmarks

Measured on the zero-dependency C11 core and Python harness (`make test`):

| Benchmark | Result |
| :--- | :--- |
| Fast-path pre-hashed `uint64_t` + L1 256-bit Bloom (`scar_sec_fast.c`, 10M evals) | **2.93 ns/eval** (~341M evals/sec, `29.29 ms`) |
| 800-episode head-to-head — Naive Probabilistic Agent | `66` failures, **`36` repeat failures (`54.5%`)** |
| 800-episode head-to-head — Fused Void-Carving Agent (`30` scars) | **`0` failures, `0` repeat failures (`0.0%`)** |
| Mind Fusion (`A ∩ B`, `30` scars across `96` state-action pairs) | `0.0125 ms` (search space shrank `31.2%`) |
| Fuzzer & tamper audit (`scar_fuzz.c`) | `2000` ops, `981` permanent checks, `100/100` corrupt `.bin` caught, `64/64` audit tampers caught |

Verified with `-std=c11 -Wall -Wextra -Wshadow -Wundef -Werror -O2`, **AddressSanitizer + UndefinedBehaviorSanitizer**, and live on **Android / Termux**.

---

## Quick Start

```bash
git clone https://github.com/rezuca/scar.git
cd scar
make test
```

`make test` builds and verifies the C11 core, DB-free persistence, optional adapter, security fast path, fuzzer, shared library (`libscar.so` + Python `ctypes` bridge), and all Python self-tests.

### CLI

```bash
python3 scar_cli.py carve termux rm_root --cause policy --perm --note "blocked"
python3 scar_cli.py check termux rm_root   # exit 0 = ALLOW, exit 2 = DENY
python3 scar_cli.py stats
```

### Drop-in Python Middleware

```python
from scar_gate import ScarGate
from scar_packs import load_all_packs

gate = ScarGate()
load_all_packs(gate)

decision = gate.evaluate(state="termux", action="upload_ext", prev_action="read_secret")
```

### Servers

- **MCP stdio server** (`scar_check`, `scar_carve`, `scar_stats`): `python3 scar_mcp.py`
- **HTTP micro-server** (`/health`, `/stats`, `/check`, `/carve`, `/estop`): `python3 scar_server.py`
- **Offline console**: open `scar_raw.html` directly in any desktop or mobile browser (zero CDN calls).

---

## Architecture & Files

### DB-Free C11 Core
- `scar_ffi.h` / `scar_ffi.c` — Zero-heap C11 core with `O(1)` open-addressed FNV-1a table, direct & sequence scars (`prev_action->state::action`), wildcard auto-promotion (`3+` states → `*::action`), TTL auto-heal, monotonic permanent-scar protection, snapshots/diff/restore, and checksummed `"SCAR"` binary export/import.
- `scar_file.h` / `scar_file.c` — DB-free persistence: atomic `.bin` snapshot save/load (`fsync` + `rename`), append-only WAL replay, and zero-copy `mmap()` shared memory.
- `scar_sec_fast.h` / `scar_sec_fast.c` — SipHash-2-4 keyed MAC, constant-time compare, hash-chained tamper-evident audit log, `O(1)` epoch revocation, burst auto-quarantine, L1 256-bit Bloom filter, and batch candidate evaluation.
- `scar_lock.h` — Zero-dependency C11 `<stdatomic.h>` spinlock.
- `scar_fuzz.c` / `scar_bench.c` — Randomized invariant/corruption fuzzer and native C11 stress benchmark.
- `scar_policy.ti` — Integer-only Titanium policy kernel (verify locally with `ti_scar_selftest()`).
- `scar_mneme_adapter.h` / `scar_mneme_adapter.c` — Optional pluggable KV backend interface (the core remains strictly DB-free).

### Python Tooling & Interfaces
- `scar_gate.py` — Drop-in tool-call middleware (`evaluate -> run -> carve on failure`) with wildcard promotion, `WhyTrail` audits, JSON ledger persistence, and saved token/latency tracking.
- `scar_packs.py` — 4 Day-0 starter packs (`14` scars: `shell_safety`, `secret_exfil`, `network_guard`, `robotics_safety`).
- `scar_sim.py` — Multi-step plan dry-run simulator returning the failing step and surviving safe detours.
- `scar_patch.py` — HMAC-SHA256 signed scar patch export/import with monotonic safety checks and rollback.
- `scar_cli.py` — Unified Termux/Linux CLI.
- `scar_native.py` — Zero-dependency `ctypes` bridge for `libscar.so`.
- `scar_server.py` / `scar_mcp.py` — Stdlib HTTP micro-server and stdio JSON-RPC MCP tool server.
- `scar_engine.py` — Head-to-head benchmark (Naive Probabilistic vs. Fused Void-Carving).

### Assets & Docs
- `scar_raw.html` — Standalone offline console (obsidian `#050505`, crimson `#e62243`, mobile-friendly).
- `scar_logo.svg` / `scar_logo.png` — Vector and `1024×1024` brand marks.
- `scar_schema.md`, `PITCH.md`, `LAUNCH.md` — Architecture contract, pitch, and launch notes.

---

## License

Released under the [MIT License](LICENSE) — Copyright (c) 2026 Rishad Alam (`rezuca`).
