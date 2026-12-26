# MnemeDB Scar Storage & Fusion Schema

Maps Scar directly onto MnemeDB's existing C11 core (O(1) hash directory, 4 KB LRU pages, FNV-1a checksums, per-key TTL, directed knowledge graph, and named snapshots).

## Key Namespace

| Namespace | Key Pattern | Value Payload | TTL Policy |
| :--- | :--- | :--- | :--- |
| Scar record | `scar:<state_id>:<action_id>` | Packed bytes: `cause_code` (u8), `permanent` (u8), `timestamp` (u64), `checksum` (u64 FNV-1a), `note_len` (u16), `note` (utf-8) | `NULL` (permanent) for policy/physics invariants; finite seconds for transient environment hazards |
| State void mask | `mask:<state_id>` | Bitmask of carved `action_bit` slots (`u64` / array of `u64` for >64 actions) | Mirrors longest-lived constituent scar |
| Mind metadata | `mind:<mind_id>` | Owner tag, total carved count, latest snapshot tag, digest hash | Permanent |

## Directed Causal Graph Edges

Use `link_memories` / `neighbors` so every scar stays explainable and auditable:

- `cause:<cause_code>` -> `scar:<state_id>:<action_id>` (instant audit: *"which failures came from unauthorized network?"*)
- `scar:<state_id>:<action_id>` -> `policy:<rule_id>` (links a carved void back to the Titanium capability rule that enforced it)
- `mind:<fused_id>` -> `mind:<source_id>` (tracks provenance whenever two specialist minds are fused)

## Snapshot & Fleet Sync Loop

1. **Before run:** `snapshot("base")`
2. **During run:** Every failure writes a `scar:*` record and flips the matching bit in `mask:*`.
3. **Export patch:** `diff_snapshot("base", "current")` emits only newly carved scars (minimal wire size).
4. **Fleet Fusion:** Remote nodes validate each scar's FNV-1a checksum, upsert `scar:*`, and call `ti_fuse_mask(local_mask, patch_mask)` inside Titanium.
5. **Rollback:** If a bad transient scar enters a node, `restore_snapshot("base")` reverts the entire void cleanly.

## Titanium FFI Bridge Surface

Minimal C symbols to expose from `libmnemedb.so` into Titanium:

- `int mneme_scar_check(const char *state, const char *action)` -> returns `1` if scarred (blocked), `0` if clear.
- `int mneme_scar_carve(const char *state, const char *action, int cause_code, int permanent, const char *note)` -> writes record + updates `mask:*`.
- `uint64_t mneme_mask_get(const char *state)` -> returns the fast O(1) bitmask for `ti_fuse_mask` / `ti_mask_is_scarred`.
- `int mneme_mask_fuse(const char *state, uint64_t remote_mask)` -> commits `ti_fuse_mask(local, remote)` atomically inside a batch write.
- `int mneme_scar_diff_count(const char *snap_a, const char *snap_b)` -> counts patch deltas before sync.

## Invariants

- **Zero repeat execution:** `ti_policy_allows(cap_granted, mneme_scar_check(s, a), estop_active)` must return `0` on any previously carved transition.
- **Monotonic safety under fusion:** Fusing two minds may only *add* carved bits (`OR`), never silently erase a permanent scar.
- **Auditability:** Every denied action maps back to either `cap_granted == 0`, `estop_active == 1`, or a specific `scar:*` record with its FNV-1a checksum and causal edge.
