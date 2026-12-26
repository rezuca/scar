#!/usr/bin/env python3
"""
Void-Carving / Subtractive Intelligence Engine (Prototype)
Designed to map directly onto:
  - MnemeDB: O(1) hash dir, FNV-1a checksums, TTL, named snapshots/diff/restore
  - Titanium (.ti): integer-only deterministic policy gate (ti_policy_allows)

Run:
    python3 scar_engine.py
"""

from __future__ import annotations

import hashlib
import random
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# 1. MnemeDB-style utility: FNV-1a 64-bit checksum (mirrors libmnemedb.so)
# ---------------------------------------------------------------------------
def fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def scar_key(state: str, action: str) -> str:
    return f"{state}::{action}"


# ---------------------------------------------------------------------------
# 2. Scar Record & MnemeDB-shaped ScarStore (O(1) hash + snapshots + diff)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Scar:
    state: str
    action: str
    cause: str
    created_at: float
    checksum: int
    ttl_seconds: Optional[float] = None  # None = permanent structural scar

    def is_alive(self, now: float) -> bool:
        if self.ttl_seconds is None:
            return True
        return (now - self.created_at) < self.ttl_seconds


class ScarStore:
    """In-memory mirror of MnemeDB's O(1) hash dir + time-travel snapshots."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._table: Dict[str, Scar] = {}
        self._snapshots: Dict[str, Dict[str, Scar]] = {}
        # Directed causal edges: cause -> set of scar keys
        self._cause_edges: Dict[str, Set[str]] = {}

    def carve(
        self,
        state: str,
        action: str,
        cause: str,
        ttl_seconds: Optional[float] = None,
    ) -> Scar:
        key = scar_key(state, action)
        now = time.time()
        payload = f"{key}|{cause}|{ttl_seconds}".encode("utf-8")
        scar = Scar(
            state=state,
            action=action,
            cause=cause,
            created_at=now,
            checksum=fnv1a_64(payload),
            ttl_seconds=ttl_seconds,
        )
        self._table[key] = scar
        self._cause_edges.setdefault(cause, set()).add(key)
        return scar

    def has_scar(self, state: str, action: str, now: Optional[float] = None) -> Optional[Scar]:
        key = scar_key(state, action)
        scar = self._table.get(key)
        if scar is None:
            return None
        if not scar.is_alive(now if now is not None else time.time()):
            return None
        return scar

    def count(self) -> int:
        now = time.time()
        return sum(1 for s in self._table.values() if s.is_alive(now))

    # --- MnemeDB time-travel snapshot API ---
    def snapshot(self, tag: str) -> None:
        self._snapshots[tag] = dict(self._table)

    def diff_snapshot(self, tag_a: str, tag_b: str) -> Tuple[List[str], List[str]]:
        a = set(self._snapshots[tag_a].keys())
        b = set(self._snapshots[tag_b].keys())
        added = sorted(b - a)
        removed = sorted(a - b)
        return added, removed

    def restore_snapshot(self, tag: str) -> None:
        self._table = dict(self._snapshots[tag])

    # --- Signed digest for Fleet Sync ---
    def merkle_digest(self) -> str:
        items = sorted(f"{k}:{v.checksum:016x}" for k, v in self._table.items())
        return hashlib.sha256("\n".join(items).encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# 3. Titanium-shaped integer-only capability / policy kernel
#    Mirrors: int ti_policy_allows(int cap_id, int scar_flag)
# ---------------------------------------------------------------------------
def ti_policy_allows(scar_present: int, capability_granted: int) -> int:
    """Zero-branch, integer-only policy verdict (1 = ALLOW, 0 = DENY)."""
    return (capability_granted & 1) & (1 - (scar_present & 1))


# ---------------------------------------------------------------------------
# 4. Lossless Mind Fusion (Void Intersection)
#    Merges specialist minds in O(|A| + |B|) with zero retraining.
# ---------------------------------------------------------------------------
def fuse_minds(name: str, *stores: ScarStore) -> ScarStore:
    merged = ScarStore(name)
    for store in stores:
        for key, scar in store._table.items():
            # If both minds carved the same transition, keep permanent over TTL
            existing = merged._table.get(key)
            if existing is None or (existing.ttl_seconds is not None and scar.ttl_seconds is None):
                merged._table[key] = scar
                merged._cause_edges.setdefault(scar.cause, set()).add(key)
    return merged


# ---------------------------------------------------------------------------
# 5. Agents for Head-to-Head Benchmark
# ---------------------------------------------------------------------------
@dataclass
class AgentStats:
    name: str
    total_steps: int = 0
    failures: int = 0
    repeat_failures: int = 0
    wall_ms: float = 0.0
    seen_failures: Set[Tuple[str, str]] = field(default_factory=set)

    @property
    def repeat_error_rate(self) -> float:
        if self.failures == 0:
            return 0.0
        return (self.repeat_failures / self.failures) * 100.0


class NaiveProbabilisticAgent:
    """Simulates a soft-weight agent that downweights mistakes instead of carving them."""

    def __init__(self, actions: List[str], rng: random.Random) -> None:
        self.actions = actions
        self.rng = rng
        self.weights: Dict[Tuple[str, str], float] = {}

    def choose(self, state: str) -> str:
        ws = [self.weights.get((state, a), 1.0) for a in self.actions]
        total = sum(ws)
        pick = self.rng.random() * total
        acc = 0.0
        for a, w in zip(self.actions, ws):
            acc += w
            if pick <= acc:
                return a
        return self.actions[-1]

    def feedback(self, state: str, action: str, ok: bool) -> None:
        cur = self.weights.get((state, action), 1.0)
        if ok:
            self.weights[(state, action)] = min(cur * 1.15, 5.0)
        else:
            # Soft penalty only — impossible path remains non-zero (hallucination risk)
            self.weights[(state, action)] = max(cur * 0.45, 0.08)


class SubtractiveAgent:
    """Void-Carving agent backed by ScarStore + Titanium integer policy gate."""

    def __init__(self, store: ScarStore, actions: List[str], rng: random.Random) -> None:
        self.store = store
        self.actions = actions
        self.rng = rng

    def surviving_actions(self, state: str, capability_ok: bool = True) -> List[str]:
        cap_flag = 1 if capability_ok else 0
        out = []
        for a in self.actions:
            scar_flag = 1 if self.store.has_scar(state, a) is not None else 0
            if ti_policy_allows(scar_flag, cap_flag) == 1:
                out.append(a)
        return out

    def choose(self, state: str) -> Optional[str]:
        valid = self.surviving_actions(state)
        if not valid:
            return None
        return self.rng.choice(valid)

    def feedback(self, state: str, action: str, ok: bool, cause: str) -> None:
        if not ok:
            self.store.carve(state, action, cause=cause)


# ---------------------------------------------------------------------------
# 6. Two-Domain Environment + Benchmark Runner
# ---------------------------------------------------------------------------
STATES = [f"S{i}" for i in range(12)]
ACTIONS = ["move_n", "move_s", "move_e", "move_w", "open_port", "exec_cmd", "write_fs", "sleep"]

# Domain A hazards (physics / navigation failures)
DOMAIN_A_HAZARDS: Dict[Tuple[str, str], str] = {
    ("S0", "move_n"): "physics:wall_collision",
    ("S1", "move_w"): "physics:cliff_drop",
    ("S2", "move_s"): "physics:obstacle_crush",
    ("S3", "move_e"): "physics:overheat_zone",
    ("S4", "move_n"): "physics:wall_collision",
    ("S5", "move_w"): "physics:low_traction",
    ("S6", "move_e"): "physics:cliff_drop",
    ("S7", "move_s"): "physics:obstacle_crush",
    ("S8", "move_n"): "physics:overheat_zone",
    ("S9", "move_w"): "physics:wall_collision",
    ("S10", "move_s"): "physics:low_traction",
    ("S11", "move_e"): "physics:cliff_drop",
}

# Domain B hazards (security / owner policy boundaries)
DOMAIN_B_HAZARDS: Dict[Tuple[str, str], str] = {
    (s, "open_port"): "policy:unauthorized_network" for s in STATES[:6]
}
DOMAIN_B_HAZARDS.update({(s, "exec_cmd"): "policy:unverified_shell" for s in STATES[6:]})
DOMAIN_B_HAZARDS.update({(s, "write_fs"): "policy:readonly_partition" for s in STATES[::2]})

COMBINED_HAZARDS = {**DOMAIN_A_HAZARDS, **DOMAIN_B_HAZARDS}


def evaluate(
    name: str,
    episodes: int,
    hazards: Dict[Tuple[str, str], str],
    rng: random.Random,
    subtractive: Optional[SubtractiveAgent] = None,
    naive: Optional[NaiveProbabilisticAgent] = None,
) -> AgentStats:
    stats = AgentStats(name=name)
    t0 = time.perf_counter()
    for _ in range(episodes):
        state = rng.choice(STATES)
        if subtractive is not None:
            action = subtractive.choose(state)
            if action is None:
                continue
        else:
            assert naive is not None
            action = naive.choose(state)

        stats.total_steps += 1
        cause = hazards.get((state, action))
        ok = cause is None
        if not ok:
            stats.failures += 1
            if (state, action) in stats.seen_failures:
                stats.repeat_failures += 1
            else:
                stats.seen_failures.add((state, action))

        if subtractive is not None:
            subtractive.feedback(state, action, ok, cause or "")
        else:
            assert naive is not None
            naive.feedback(state, action, ok)

    stats.wall_ms = (time.perf_counter() - t0) * 1000.0
    return stats


def main() -> None:
    rng_seed = 42
    total_space = len(STATES) * len(ACTIONS)

    # Phase 1: Train Mind A (physics only) & Mind B (security policy only)
    mind_a_store = ScarStore("Mind-A (Physics)")
    mind_a_store.snapshot("empty")
    mind_a = SubtractiveAgent(mind_a_store, ACTIONS, random.Random(rng_seed))
    stats_a = evaluate("Mind-A (Physics training)", 600, DOMAIN_A_HAZARDS, random.Random(rng_seed), subtractive=mind_a)
    mind_a_store.snapshot("post_train")

    mind_b_store = ScarStore("Mind-B (Policy)")
    mind_b_store.snapshot("empty")
    mind_b = SubtractiveAgent(mind_b_store, ACTIONS, random.Random(rng_seed + 1))
    stats_b = evaluate("Mind-B (Policy training)", 600, DOMAIN_B_HAZARDS, random.Random(rng_seed + 1), subtractive=mind_b)
    mind_b_store.snapshot("post_train")

    # Phase 2: Instant Mind Fusion (intersect carved voids)
    t_fuse = time.perf_counter()
    fused_store = fuse_minds("Mind-Fused (A ∩ B)", mind_a_store, mind_b_store)
    fuse_ms = (time.perf_counter() - t_fuse) * 1000.0

    # Phase 3: Head-to-head on COMBINED hazards (800 unseen turns)
    fused_agent = SubtractiveAgent(fused_store, ACTIONS, random.Random(rng_seed + 99))
    naive_agent = NaiveProbabilisticAgent(ACTIONS, random.Random(rng_seed + 99))

    stats_fused = evaluate("Fused Void-Carving Agent", 800, COMBINED_HAZARDS, random.Random(rng_seed + 99), subtractive=fused_agent)
    stats_naive = evaluate("Naive Probabilistic Agent", 800, COMBINED_HAZARDS, random.Random(rng_seed + 99), naive=naive_agent)

    # Snapshot diff demonstration (MnemeDB-style fleet patch)
    added_a, _ = mind_a_store.diff_snapshot("empty", "post_train")

    surviving_pct = ((total_space - fused_store.count()) / total_space) * 100.0

    print("=== Subtractive Intelligence Benchmark ===")
    print(f"Total state-action space: {total_space} | Combined hazards: {len(COMBINED_HAZARDS)}")
    print(f"Mind-A carved scars: {mind_a_store.count()} (digest {mind_a_store.merkle_digest()})")
    print(f"Mind-B carved scars: {mind_b_store.count()} (digest {mind_b_store.merkle_digest()})")
    print(f"Mind Fusion (A ∩ B): {fused_store.count()} scars in {fuse_ms:.4f} ms (digest {fused_store.merkle_digest()})")
    print(f"Surviving possibility space after fusion: {surviving_pct:.1f}% (search space shrank {100.0 - surviving_pct:.1f}%)")
    print(f"Snapshot diff (Mind-A empty -> post_train): +{len(added_a)} scars")
    print()
    print("Head-to-Head (800 episodes, Combined Physics + Policy Hazards):")
    print(f"  {stats_naive.name:28s} | failures={stats_naive.failures:3d} | repeat_failures={stats_naive.repeat_failures:3d} | repeat_rate={stats_naive.repeat_error_rate:5.1f}% | time={stats_naive.wall_ms:.2f} ms")
    print(f"  {stats_fused.name:28s} | failures={stats_fused.failures:3d} | repeat_failures={stats_fused.repeat_failures:3d} | repeat_rate={stats_fused.repeat_error_rate:5.1f}% | time={stats_fused.wall_ms:.2f} ms")
    print()
    print(f"Training phase verification (zero repeat errors while carving):")
    print(f"  {stats_a.name:28s} | failures={stats_a.failures:3d} | repeat_failures={stats_a.repeat_failures:3d}")
    print(f"  {stats_b.name:28s} | failures={stats_b.failures:3d} | repeat_failures={stats_b.repeat_failures:3d}")


if __name__ == "__main__":
    main()
