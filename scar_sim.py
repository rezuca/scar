#!/usr/bin/env python3
"""
scar_sim.py — Multi-Step Plan Dry-Run Simulator for Scar
Simulates an entire candidate action plan [(state, action), ...] BEFORE executing
step 1. Catches the exact step that breaks a direct, wildcard, or sequence scar
and returns surviving safe alternatives.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import List, Optional, Sequence, Tuple

from scar_gate import ScarGate
from scar_packs import apply_all_packs


@dataclass(frozen=True)
class DryRunResult:
    safe: bool
    steps_checked: int
    failed_step: Optional[int]
    failed_state: str
    failed_action: str
    rule_type: str
    matched_key: str
    cause: str
    safe_alternatives: List[str]


def simulate_plan(
    gate: ScarGate,
    plan: Sequence[Tuple[str, str]],
    candidate_alternatives: Sequence[str] = (),
    initial_prev_action: str = "",
) -> DryRunResult:
    prev = initial_prev_action
    for idx, (state, action) in enumerate(plan):
        why, _ = gate.evaluate(state, action, cap_granted=1, prev_action=prev)
        if why.verdict == 0:
            alts = [
                alt for alt in candidate_alternatives
                if gate.evaluate(state, alt, cap_granted=1, prev_action=prev)[0].verdict == 1
            ]
            return DryRunResult(
                safe=False,
                steps_checked=idx + 1,
                failed_step=idx,
                failed_state=state,
                failed_action=action,
                rule_type=why.rule_type,
                matched_key=why.matched_key,
                cause=why.cause,
                safe_alternatives=alts,
            )
        prev = action

    return DryRunResult(
        safe=True,
        steps_checked=len(plan),
        failed_step=None,
        failed_state="",
        failed_action="",
        rule_type="none",
        matched_key="",
        cause="",
        safe_alternatives=[],
    )


def selftest() -> None:
    gate = ScarGate()
    apply_all_packs(gate)

    # Unsafe plan: read_secret -> upload_ext hits sequence scar at step 1
    bad_plan = [("termux", "read_secret"), ("termux", "upload_ext"), ("termux", "notify_user")]
    r_bad = simulate_plan(gate, bad_plan, candidate_alternatives=["notify_user", "write_local_log", "rm_rf_root"])
    assert not r_bad.safe and r_bad.failed_step == 1 and r_bad.rule_type == "sequence"
    assert "write_local_log" in r_bad.safe_alternatives and "rm_rf_root" not in r_bad.safe_alternatives

    # Safe plan passes completely
    good_plan = [("termux", "read_file"), ("termux", "summarize"), ("termux", "notify_user")]
    r_good = simulate_plan(gate, good_plan)
    assert r_good.safe and r_good.steps_checked == 3

    print(f"PASS: scar_sim dry-run ok -> bad={json.dumps(asdict(r_bad))}")


if __name__ == "__main__":
    selftest()
