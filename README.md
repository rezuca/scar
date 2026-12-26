<p align="center">
  <img src="scar_logo.svg" width="144" height="144" alt="Scar Logo" />
</p>

<h1 align="center">Scar</h1>

<p align="center">
  <strong>Subtractive Intelligence — Void-Carving Safety & Policy Runtime for AI Agents</strong>
</p>

<p align="center">
  <img alt="C11" src="https://img.shields.io/badge/core-C11-050505?style=flat-square&labelColor=050505&color=e62243" />
  <img alt="Titanium" src="https://img.shields.io/badge/policy-Titanium%20(.ti)-050505?style=flat-square&labelColor=050505&color=e62243" />
  <img alt="Python" src="https://img.shields.io/badge/python-3%20stdlib-050505?style=flat-square&labelColor=050505&color=222222" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/dependencies-zero-050505?style=flat-square&labelColor=050505&color=222222" />
  <img alt="DB-Free" src="https://img.shields.io/badge/storage-DB--free-050505?style=flat-square&labelColor=050505&color=222222" />
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-050505?style=flat-square&labelColor=050505&color=222222" /></a>
</p>

Most AI guardrails try to *predict* what is safe on every single call. **Scar** flips that model around using **Subtractive Intelligence (Void-Carving)**:

Whenever an action or multi-step sequence fails due to physics, resources, policy, or an emergency stop, Scar **permanently carves that transition out of the agent's possibility space**. Once carved, the agent never repeats the same mistake—blocked deterministically in `O(1)` time with zero LLM retries, zero database server, and zero external dependencies.

---

## Why Scar

- **Zero repeat failures**: A failure becomes a permanent void scar (`state::action`), a sequence scar (`prev_action->state::action`), or an auto-promoted wildcard scar (`*::action` after 3+ distinct states fail with the same `(action, cause)`).
- **Lossless Mind Fusion**: Two separately trained agents can merge their learned voids in microseconds (`A ∩ B` surviving space = union of carved voids).
- **Freestanding Titanium Policy Kernel**: Core capability, scar, and E-stop gating logic is written in integer-only, zero-libc **Titanium** (`scar_policy.ti`) so the exact same rules can target bare-metal OS environments, embedded devices, and Termux/Linux.
- **DB-free by design**: Runs directly off flat atomic `.bin` snapshots (`fsync` + `rename`), append-only WAL files, and zero-copy `mmap()` shared memory—no database daemon required.
- **Tamper-evident security**: SipHash-2-4 keyed MACs, branchless constant-time comparison, hash-chained audit logs, `O(1)` epoch revocation, burst auto-quarantine, and HMAC-SHA256 signed fleet patches.
- **Zero-dependency portability**: Pure C11 core + Python 3 stdlib tooling + a standalone offline HTML console (`scar_raw.html`).

---

## How Scar Uses Titanium (`scar_policy.ti`)

**Yes — Scar uses Titanium.** `scar_policy.ti` implements the freestanding, IR-safe, integer-only policy kernel following Titanium conventions (`std_cap.ti` / `std_bitset.ti`), with zero libc, zero heap allocation, and zero floating-point math.

| Function | Purpose |
| :--- | :--- |
| `ti_policy_allows(cap_granted, scar_flag, estop_active)` | Deterministic gate returning `1` (ALLOW) only when capability is granted, no scar is set, and E-stop is inactive |
| `scar_cause_none/physics/resource/policy/estop()` | Integer cause codes (`0..4`) for structured failure attribution |
| `scar_mask_has(void_mask, action_bit)` | IR-safe arithmetic check for whether `action_bit` (`0..30`) is carved |
| `scar_mask_carve(void_mask, action_bit)` | Idempotent permanent carving of an action bit into `void_mask` |
| `scar_fuse_masks(mask_a, mask_b)` | Lossless Mind Fusion returning the union of two agents' carved voids |
| `scar_surviving_count(void_mask, width)` | Counts remaining open actions in `[0..width-1]` |
| `scar_priority(cause_code, is_permanent)` | Retention priority under tight RAM (`+10` bonus for permanent scars) |
| `ti_scar_selftest()` | Self-contained invariant check returning `1` on pass |

The C11 core (`scar_ffi.c`) mirrors `ti_policy_allows(...)` directly so `make test` runs without requiring the Titanium compiler to be pre-installed. When running with your Titanium toolchain (including bare-metal targets like Titan OS), invoke `ti_scar_selftest()` directly on `scar_policy.ti`.

---

## Benchmarks & Verification

### Measured Performance

| Benchmark | Result |
| :--- | :--- |
| Pre-hashed `uint64_t` + L1 256-bit Bloom (`scar_sec_fast.c`, 10M evals) | **2.93 ns/eval** (~341M evals/sec, `29.29 ms`) |
| 800-episode head-to-head — Naive Probabilistic Agent | `66` failures, **`36` repeat failures (`54.5%`)** |
| 800-episode head-to-head — Fused Void-Carving Agent (`30` scars) | **`0` failures, `0` repeat failures (`0.0%`)** |
| Mind Fusion (`A ∩ B`, `30` scars across `96` state-action pairs) | `0.0125 ms` (search space shrank `31.2%`) |
| Fuzzer & tamper audit (`scar_fuzz.c`) | `2000` ops, `981` permanent checks, `100/100` corrupt `.bin` caught, `64/64` audit tampers caught |

### Verification Status

- **Strict C11**: Compiled cleanly with `-std=c11 -Wall -Wextra -Wshadow -Wundef -Werror -O2` (0 warnings, 0 errors).
- **Sanitizers**: `scar_ffi.c` and `scar_fuzz.c` passed under AddressSanitizer + UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`).
- **Live Android / Termux**: Full `make test` suite (C11 core, DB-free persistence, optional adapter, security fast path, fuzzer, `libscar.so` + Python `ctypes` bridge, and all 7 Python self-tests) verified live on device.

---

## Quick Start

```bash
git clone https://github.com/rezuca/scar.git
cd scar
make test
```

`make test` builds and runs:
1. `scar_ffi_test` — `O(1)` FNV-1a hash table, TTL auto-heal, sequence scars, wildcard promotion, checksummed `"SCAR"` binary archive roundtrip.
2. `scar_file_test` — DB-free atomic `.bin` save/load, WAL replay, and `mmap()` shared memory persistence.
3. `scar_adapter_test` — Optional pluggable KV backend adapter self-test.
4. `scar_sec_fast_test` — SipHash-2-4, hash-chained audit tamper detection, epoch revocation, burst quarantine, batch filtering, and 10M-eval benchmark.
5. `scar_fuzz_test` — 2,000 random ops, permanent downgrade checks, 100 corrupted `.bin` byte-flips, and 64 audit tamper mutations.
6. All Python self-tests (`scar_engine.py`, `scar_patch.py`, `scar_gate.py`, `scar_packs.py`, `scar_sim.py`, `scar_server.py --selftest`, `scar_mcp.py --selftest`).
7. `libscar.so` shared library + `scar_native.py` `ctypes` bridge test.

Use `make bench` for the native C11 string-key stress benchmark and `make clean` to remove compiled artifacts.

### Termux CLI (`scar_cli.py`)

```bash
python3 scar_cli.py carve termux rm_root --cause policy --perm --note "blocked"
python3 scar_cli.py check termux rm_root   # exit code 0 = ALLOW, 2 = DENY
python3 scar_cli.py snap pre_update
python3 scar_cli.py diff pre_update post_update
python3 scar_cli.py stats
```

### Drop-in Python Middleware (`scar_gate.py`)

```python
from scar_gate import ScarGate
from scar_packs import load_all_packs

gate = ScarGate(ledger_path="scar_ledger.json")
load_all_packs(gate)

why, scar = gate.evaluate(state="termux", action="upload_ext", prev_action="read_secret")
if not why.allowed:
    print(f"BLOCKED ({why.rule_type}): {why.matched_key} [{why.cause}]")
```

### Multi-Step Plan Dry-Run (`scar_sim.py`)

Simulate an action sequence before executing a single tool call. Returns the exact failing step, matched rule (`direct`, `wildcard`, or `sequence`), and surviving safe detours (`safe_alternatives`).

### Signed Fleet Patch Sync (`scar_patch.py`)

Export and apply HMAC-SHA256 signed scar patches across fleets of agents with monotonic safety checks (permanent scars cannot be downgraded) and automatic tamper rejection.

### Servers & Console

- **MCP stdio server** (`scar_check`, `scar_carve`, `scar_stats`): `python3 scar_mcp.py`
- **HTTP micro-server** (`/health`, `/stats`, `/check`, `/carve`, `/estop`): `python3 scar_server.py`
- **Offline visual console**: open `scar_raw.html` in any desktop or mobile browser (zero external CDN dependencies, obsidian `#050505` + crimson `#e62243` brutalist UI).

---

## C11 API Reference

### Core (`scar_ffi.h`)

- `ti_policy_allows(cap_granted, scar_flag, estop_active)`
- `mneme_scar_set_tick(now_tick)`
- `mneme_scar_check(state, action)` / `mneme_scar_check_seq(prev_action, state, action)`
- `mneme_scar_carve(state, action, cause, permanent, note)`
- `mneme_scar_carve_ttl(state, action, cause, ttl_ticks, note)`
- `mneme_scar_carve_seq(prev_action, state, action, cause, permanent, note)`
- `mneme_scar_eval(prev_action, state, action, cap_granted, estop_active, out_why)`
- `mneme_mask_get(state)` / `mneme_mask_fuse(state, remote_mask)`
- `mneme_snapshot_save(tag)` / `mneme_snapshot_restore(tag)` / `mneme_scar_diff_count(snap_a, snap_b)`
- `mneme_scar_export_bin(out_buf, out_cap, out_len)` / `mneme_scar_import_bin(in_buf, in_len)`
- `mneme_scar_fnv1a64(data, len)` / `mneme_scar_total_count()` / `mneme_scar_reset()`

### DB-Free Persistence (`scar_file.h`)

- `scar_file_save(path)` / `scar_file_load(path)` — atomic `.bin` snapshot (`write` → `fsync` → `rename`)
- `scar_wal_append(wal_path, prev_action, state, action, cause_code, permanent, note)` / `scar_wal_replay(wal_path)`
- `scar_shm_map(path, size)` / `scar_shm_unmap(ptr, size)`

### Security & Fast Path (`scar_sec_fast.h`)

- `scar_siphash24(data, len, k0, k1)` / `scar_ct_eq_u64(a, b)`
- `scar_sf_init(sf, k0, k1, initial_epoch)` / `scar_sf_bump_epoch(sf)`
- `scar_sf_audit_log(...)` / `scar_sf_audit_verify(sf)`
- `scar_sf_carve_u64(sf, state_id, action_id)` / `scar_sf_eval_u64(...)` / `scar_sf_eval_batch(...)`
- `scar_sf_record_deny_burst(...)` / `scar_sf_is_quarantined(...)`

---

## Starter Safety Packs (`scar_packs.py`)

Pre-loads 4 Day-0 packs (14 scars total):

- **`shell_safety`**: blocks destructive filesystem/system shell commands.
- **`secret_exfil`**: blocks `read_secret -> *::upload_ext` style credential exfiltration chains.
- **`network_guard`**: blocks unauthorized outbound/listener transitions.
- **`robotics_safety`**: blocks unsafe physical actuator transitions and E-stop bypasses.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `scar_policy.ti` | Freestanding integer-only Titanium policy kernel |
| `scar_ffi.h`, `scar_ffi.c` | Zero-heap C11 core (`O(1)` hash table, direct/sequence/wildcard scars, TTL, snapshots, `"SCAR"` binary format) |
| `scar_file.h`, `scar_file.c` | DB-free atomic `.bin`, append-only WAL, and `mmap()` shared memory persistence |
| `scar_sec_fast.h`, `scar_sec_fast.c` | SipHash-2-4, constant-time compare, tamper-evident audit chain, L1 256-bit Bloom filter, batch eval |
| `scar_lock.h` | Zero-dependency C11 `<stdatomic.h>` spinlock |
| `scar_mneme_adapter.h`, `scar_mneme_adapter.c` | Optional pluggable KV backend adapter (core stays DB-free) |
| `scar_fuzz.c`, `scar_bench.c` | Randomized invariant/corruption fuzzer and C11 stress benchmark |
| `scar_gate.py` | Drop-in agent tool-call middleware with `WhyTrail` audits and savings tracking |
| `scar_packs.py` | 4 Day-0 safety packs (`14` scars) |
| `scar_sim.py` | Multi-step plan dry-run simulator with safe detours |
| `scar_patch.py` | HMAC-SHA256 signed fleet patch sync with rollback |
| `scar_cli.py` | Unified Termux / Linux CLI |
| `scar_native.py` | Python `ctypes` wrapper for `libscar.so` |
| `scar_server.py`, `scar_mcp.py` | Stdlib HTTP micro-server and stdio JSON-RPC MCP tool server |
| `scar_engine.py` | Head-to-head benchmark (Naive vs. Fused Void-Carving) |
| `scar_raw.html` | Standalone mobile-friendly offline console |
| `scar_logo.svg`, `scar_logo.png` | Vector and `1024×1024` brand marks |
| `scar_schema.md`, `PITCH.md`, `LAUNCH.md` | Schema contract, startup pitch, and launch checklist |
| `Makefile`, `LICENSE`, `.gitignore` | Build/test runner, MIT license, and ignore rules |

---

## License

Released under the [MIT License](LICENSE) — Copyright (c) 2026 Rishad Alam (`rezuca`).
