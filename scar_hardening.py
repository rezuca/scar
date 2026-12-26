#!/usr/bin/env python3
"""Adversarial wildcard/sequence tests, Mind Fusion lattice conflict resolution,
and exhaustive formal property verification mirroring scar_policy.ti.

Zero external dependencies (Python 3 standard library only).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

from scar_gate import ScarGate

CAUSE_SEVERITY: Dict[str, int] = {
    "none": 0,
    "physics": 1,
    "resource": 2,
    "policy": 3,
    "estop": 4,
}


@dataclass(frozen=True)
class LatticeScar:
    key: str
    cause: str
    permanent: bool
    ttl_ticks: int = 0

    def precedence_tuple(self) -> Tuple[int, int, int]:
        """Higher tuple strictly wins during Mind Fusion conflict resolution."""
        return (
            1 if self.permanent else 0,
            CAUSE_SEVERITY.get(self.cause, 0),
            self.ttl_ticks if not self.permanent else 0,
        )


def fuse_scar(a: LatticeScar, b: LatticeScar) -> LatticeScar:
    assert a.key == b.key, "cannot fuse scars with different keys"
    if b.precedence_tuple() > a.precedence_tuple():
        return b
    return a


def fuse_maps(
    left: Dict[str, LatticeScar], right: Dict[str, LatticeScar]
) -> Dict[str, LatticeScar]:
    out = dict(left)
    for k, s in right.items():
        if k in out:
            out[k] = fuse_scar(out[k], s)
        else:
            out[k] = s
    return out


# Exact mirror of scar_policy.ti integer-only functions
def ti_policy_allows(cap_granted: int, scar_flag: int, estop_active: int) -> int:
    if cap_granted != 1:
        return 0
    if scar_flag != 0:
        return 0
    if estop_active != 0:
        return 0
    return 1


def ti_mask_has(void_mask: int, bit: int) -> int:
    return (void_mask // (1 << bit)) % 2


def ti_fuse_masks(mask_a: int, mask_b: int, width: int) -> int:
    out = 0
    for i in range(width):
        if ti_mask_has(mask_a, i) == 1 or ti_mask_has(mask_b, i) == 1:
            out += 1 << i
    return out


def ti_surviving_count(void_mask: int, width: int) -> int:
    return sum(1 for i in range(width) if ti_mask_has(void_mask, i) == 0)


def test_adversarial_wildcards_and_sequences() -> int:
    checks = 0

    # 1. Mixed causes across 3 states must NOT falsely promote a wildcard
    g = ScarGate()
    g._record_scar("S0", "probe_x", "physics", True, "p", 1.0)
    g._record_scar("S1", "probe_x", "resource", True, "r", 1.0)
    g._record_scar("S2", "probe_x", "policy", True, "pol", 1.0)
    assert "*::probe_x" not in g.scars, "mixed causes must not promote wildcard"
    why_s9, _ = g.evaluate("S9", "probe_x")
    assert why_s9.verdict == 1
    checks += 1

    # 2. Only 2 states with same (action, cause) must NOT promote wildcard
    g._record_scar("S0", "drop_y", "policy", True, "d0", 1.0)
    g._record_scar("S1", "drop_y", "policy", True, "d1", 1.0)
    assert "*::drop_y" not in g.scars
    checks += 1

    # 3. 3rd distinct state with same (action, cause) DOES promote wildcard
    g._record_scar("S2", "drop_y", "policy", True, "d2", 2.0)
    assert "*::drop_y" in g.scars
    why_wild, _ = g.evaluate("S99", "drop_y")
    assert why_wild.verdict == 0 and why_wild.rule_type == "wildcard"
    checks += 1

    # 4. Permanent scar downgrade attempt must be rejected
    g._record_scar("S0", "drop_y", "physics", False, "downgrade_attempt", 0.1)
    assert g.scars["S0::drop_y"].permanent is True
    assert g.scars["S0::drop_y"].cause == "policy"
    checks += 1

    # 5. Sequence wildcard blocks across unseen states
    g.carve_sequence("read_secret", "*", "upload_ext", cause="policy", note="exfil")
    why_seq, _ = g.evaluate("fresh_env", "upload_ext", prev_action="read_secret")
    assert why_seq.verdict == 0 and why_seq.rule_type == "sequence"
    assert why_seq.matched_key == "read_secret->*::upload_ext"
    checks += 1

    # 6. Explicit scope check: 1-hop sequence rule blocks direct follow-up only
    # (multi-hop taint tracking requires higher-level workflow/sandbox checks)
    why_hop, _ = g.evaluate("fresh_env", "upload_ext", prev_action="noop")
    assert why_hop.verdict == 1
    checks += 1

    return checks


def test_fusion_lattice_conflicts() -> int:
    a = {
        "S0::act": LatticeScar("S0::act", "physics", permanent=False, ttl_ticks=10),
        "S1::act": LatticeScar("S1::act", "policy", permanent=True),
        "S2::only_a": LatticeScar("S2::only_a", "resource", permanent=True),
    }
    b = {
        "S0::act": LatticeScar("S0::act", "estop", permanent=True),
        "S1::act": LatticeScar("S1::act", "resource", permanent=False, ttl_ticks=99),
        "S3::only_b": LatticeScar("S3::only_b", "physics", permanent=False, ttl_ticks=5),
    }
    c = {
        "S0::act": LatticeScar("S0::act", "policy", permanent=True),
        "S1::act": LatticeScar("S1::act", "estop", permanent=True),
    }

    ab = fuse_maps(a, b)
    ba = fuse_maps(b, a)
    assert ab == ba, "fusion must be commutative"
    assert fuse_maps(a, a) == a, "fusion must be idempotent"
    assert fuse_maps(ab, c) == fuse_maps(a, fuse_maps(b, c)), "fusion must be associative"
    assert ab["S0::act"].permanent is True and ab["S0::act"].cause == "estop"
    assert ab["S1::act"].permanent is True and ab["S1::act"].cause == "policy"
    assert set(ab.keys()) == set(a.keys()) | set(b.keys()), "fusion must never drop a scar"
    return 5


def test_formal_policy_kernel_exhaustive() -> Tuple[int, int]:
    # 1. Exhaustive truth table over all (cap, scar, estop) in {0,1}^3
    policy_cases = 0
    for cap in (0, 1):
        for scar in (0, 1):
            for estop in (0, 1):
                got = ti_policy_allows(cap, scar, estop)
                expected = 1 if (cap == 1 and scar == 0 and estop == 0) else 0
                assert got == expected
                policy_cases += 1

    # 2. Exhaustive bitmask algebra over all 64 x 64 pairs (width=6)
    width = 6
    mask_pairs = 0
    for ma in range(1 << width):
        assert ti_fuse_masks(ma, ma, width) == ma
        for mb in range(1 << width):
            fused = ti_fuse_masks(ma, mb, width)
            # Commutativity
            assert fused == ti_fuse_masks(mb, ma, width)
            # Monotonicity: never un-carve a bit
            assert (fused & ma) == ma
            assert (fused & mb) == mb
            # Conservation law: surviving <= min(surviving_a, surviving_b)
            sa = ti_surviving_count(ma, width)
            sb = ti_surviving_count(mb, width)
            sf = ti_surviving_count(fused, width)
            assert sf <= min(sa, sb)
            mask_pairs += 1

    return policy_cases, mask_pairs


def main() -> int:
    adv = test_adversarial_wildcards_and_sequences()
    lat = test_fusion_lattice_conflicts()
    pol, masks = test_formal_policy_kernel_exhaustive()
    print(
        f"PASS: scar_hardening ok (adversarial={adv}, lattice={lat}, "
        f"policy_truth_table={pol}, mask_pairs_proven={masks})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
