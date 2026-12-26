#!/usr/bin/env python3
"""Drop-in agent tool-call hook combining ScarGate + ScarTaint + telemetry.

Works with any Python agent loop (Kerykon, Zeux, MCP wrappers, custom runners)
using only the Python 3 standard library.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any, Callable, Dict, Optional, Tuple

from scar_gate import ScarGate
from scar_packs import apply_all_packs
from scar_taint import ScarTaint


class ScarAgentHook:
    def __init__(
        self,
        ledger_path: Optional[str] = None,
        telemetry_path: Optional[str] = None,
        load_packs: bool = True,
        load_default_taints: bool = True,
    ) -> None:
        self.gate = ScarGate(ledger_path=ledger_path)
        self.taint = ScarTaint()
        self.telemetry_path = telemetry_path
        if load_packs:
            apply_all_packs(self.gate)
        if load_default_taints:
            self.taint.load_defaults()
        self.events_total = 0
        self.taint_blocks = 0
        self.gate_blocks = 0
        self.tool_runs = 0
        self.tool_failures = 0

    def _log(self, rec: Dict[str, Any]) -> None:
        if not self.telemetry_path:
            return
        with open(self.telemetry_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    def execute_tool(
        self,
        state: str,
        action: str,
        fn: Callable[..., Any],
        *args: Any,
        cap_granted: int = 1,
        permanent_on_fail: bool = True,
        cause_on_fail: str = "physics",
        **kwargs: Any,
    ) -> Tuple[bool, Any, Dict[str, Any]]:
        """Run a tool call behind ScarTaint + ScarGate enforcement.

        Returns (ok, result_or_reason, audit_record).
        """
        self.events_total += 1
        ts = round(time.time(), 3)

        # 1. Multi-hop taint check
        t_dec = self.taint.check(action)
        if t_dec.verdict == 0:
            self.taint.blocked_count += 1
            self.taint_blocks += 1
            rec = {
                "ts": ts,
                "verdict": "DENY",
                "layer": "taint",
                "state": state,
                "action": action,
                "taint": t_dec.taint,
                "source_action": t_dec.source_action,
                "hops": t_dec.hops,
                "cause": t_dec.cause,
            }
            self._log(rec)
            return False, f"blocked_by_taint:{t_dec.source_action}->{t_dec.taint}->{action}", rec

        # 2. ScarGate check (cap, E-stop, direct, wildcard, 1-hop sequence)
        why, scar = self.gate.evaluate(state=state, action=action, cap_granted=cap_granted)
        if why.verdict == 0:
            self.gate_blocks += 1
            self.gate.calls_blocked_by_scar += 1
            if scar is not None:
                self.gate.saved_ms += scar.avg_fail_ms
            rec = {
                "ts": ts,
                "verdict": "DENY",
                "layer": "gate",
                "state": state,
                "action": action,
                "rule_type": why.rule_type,
                "matched_key": why.matched_key,
                "cause": why.cause,
            }
            self._log(rec)
            return False, f"blocked_by_scar:{why.matched_key}", rec

        # 3. Execute tool and carve on exception
        t0 = time.perf_counter()
        self.tool_runs += 1
        try:
            result = fn(*args, **kwargs)
            self.taint.record(action)
            self.gate.last_action = action
            rec = {
                "ts": ts,
                "verdict": "ALLOW",
                "layer": "run",
                "state": state,
                "action": action,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
            self._log(rec)
            return True, result, rec
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.tool_failures += 1
            self.gate._record_scar(
                state=state,
                action=action,
                cause=cause_on_fail,
                permanent=permanent_on_fail,
                note=str(exc)[:80],
                fail_ms=elapsed_ms,
            )
            self.gate.last_action = action
            rec = {
                "ts": ts,
                "verdict": "FAIL_CARVED",
                "layer": "run",
                "state": state,
                "action": action,
                "cause": cause_on_fail,
                "elapsed_ms": elapsed_ms,
                "error": str(exc)[:80],
            }
            self._log(rec)
            return False, f"tool_failed_carved:{exc}", rec

    def summary(self) -> Dict[str, Any]:
        return {
            "events_total": self.events_total,
            "tool_runs": self.tool_runs,
            "tool_failures": self.tool_failures,
            "taint_blocks": self.taint_blocks,
            "gate_blocks": self.gate_blocks,
            "active_scars": len(self.gate.scars),
            "active_taints": sorted(self.taint.active.keys()),
        }


def selftest() -> None:
    tel_path = os.path.join(tempfile.gettempdir(), "scar_hook_selftest.jsonl")
    if os.path.exists(tel_path):
        os.remove(tel_path)

    hook = ScarAgentHook(telemetry_path=tel_path)

    # 1. Multi-hop taint block across intermediate noop step
    ok1, _, _ = hook.execute_tool("termux", "read_secret", lambda: "TOKEN")
    ok2, _, _ = hook.execute_tool("termux", "noop", lambda: "ok")
    ok3, reason3, _ = hook.execute_tool("termux", "upload_ext", lambda: "sent")
    assert ok1 is True and ok2 is True and ok3 is False
    assert "blocked_by_taint" in reason3

    # 2. Failure auto-carve followed by instant repeat block
    def bad_tool() -> None:
        raise RuntimeError("disk_readonly")

    ok4, _, _ = hook.execute_tool("sandbox", "write_sys", bad_tool)
    ok5, reason5, _ = hook.execute_tool("sandbox", "write_sys", bad_tool)
    assert ok4 is False and ok5 is False and "blocked_by_scar" in reason5

    # Verify telemetry written (5 JSONL lines)
    with open(tel_path, "r", encoding="utf-8") as f:
        lines = [ln for ln in f if ln.strip()]
    os.remove(tel_path)
    assert len(lines) == 5

    print(f"PASS: scar_agent_hook ok -> {json.dumps(hook.summary())}")


if __name__ == "__main__":
    selftest()
