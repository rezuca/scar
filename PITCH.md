# Scar — Launch & Pitch Pack

## One-Liner
**Scar** is a zero-dependency C11 void-carving runtime for AI agents: every failure becomes a permanent compiled rule, specialist minds fuse in microseconds without retraining, and nothing touches a database or the cloud.

## Why It Matters (Startup One-Pager)
- **The wound:** Probabilistic AI agents repeat the same expensive mistakes, burn cloud tokens retrying dead paths, and can't merge two specialized minds without retraining.
- **The flip:** Existing guardrails (NeMo Guardrails, OPA, Cedar) are *author-first*—humans have to guess and hand-write rules ahead of time. **Scar** is *experience-first*: failures carve permanent scars automatically, dangerous multi-step tool chains are blocked by **Sequence Scars**, and repeated failures across 3+ states auto-promote into wildcard rules (`*::action`).
- **Proof you can reproduce (`make test && make bench`):**
  - **`2.79–2.90 ns/eval`** (**`344M–358M evals/sec`**) on the `uint64_t` + L1 256-bit Bloom fast path.
  - **`78.7–79.5 ns/eval`** (**`12.5M–12.7M evals/sec`**) on the O(1) FNV-1a string hash path.
  - **0 repeat failures** across 800-episode combined-hazard runs vs. **54.5% repeat rate** for a naive probabilistic baseline.
  - **Zero DB, zero external crypto libs:** atomic `.bin` snapshots, append-only WAL, zero-copy `mmap()`, SipHash-2-4 keyed MAC, hash-chained tamper-evident audit log, O(1) owner epoch revocation, and burst auto-quarantine.
- **Wedge / Business Model:** Open-core local C11 runtime + Python/CLI wrapper for fast developer adoption; paid Fleet Sync for signed patch distribution, audit trails, and pre-carved domain scar packs.

## Short Social Launch Post (X / Instagram / GitHub)
Mainstream AI is additive: more weights, more tokens, same repeat mistakes.

I built **Scar** — a Subtractive Intelligence runtime written in zero-dependency C11 with no database required:
- Every failure carves a permanent void (zero repeat errors)
- Sequence scars block dangerous multi-step tool chains
- 3+ state failures auto-promote to wildcard rules
- Two specialist minds fuse in microseconds (`A | B`)
- SipHash-2-4 + tamper-evident hash-chained audit + owner epoch lock
- **`2.79–2.90 ns/eval`** (**`344M–358M evals/sec`**) on a single CPU thread

Runs natively in C11, Python (`libscar.so`), Termux, bare-metal **Titanium**, and includes an offline mobile console (`scar_raw.html`).

## GitHub Release Intro
Scar ships as a self-contained, DB-free runtime with zero external dependencies. Build and verify everything locally with:

```bash
make test
make bench
make shared
```
