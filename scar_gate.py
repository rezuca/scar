#!/usr/bin/env python3
"""
scar_gate.py — Drop-in Scar Middleware
Wraps any agent tool call (Kerykon, Zeux, or Python callable):
    pre-check (direct -> wildcard -> sequence) -> ti_policy_allows -> execute -> carve on failure

Features:
    - Direct scars: (state, action)
    - Sequence scars: prev_action -> (state, action) to block dangerous multi-step chains
    - Wildcard auto-promotion: 3+ distinct states failing with same (action, cause) -> (*, action)
    - Structured why-trail returned/logged on every DENY
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

WILDCARD_THRESHOLD = 3


def fnv1a_64(data: bytes) -> str:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def ti_policy_allows(cap_granted: int, scar_flag: int, estop_active: int) -> int:
    """Zero-branch integer gate matching scar_policy.ti / scar_ffi.c."""
    return (cap_granted & 1) & (1 - (scar_flag & 1)) & (1 - (estop_active & 1))


@dataclass
class GateScar:
    state: str
    action: str
    cause: str
    permanent: bool
    note: str
    checksum: str
    created_at: float
    prev_action: str = ""
    avg_fail_ms: float = 0.0
    blocked_count: int = 0

    @property
    def key(self) -> str:
        if self.prev_action:
            return f"{self.prev_action}->{self.state}::{self.action}"
        return f"{self.state}::{self.action}"


@dataclass(frozen=True)
class WhyTrail:
    verdict: int
    rule_type: str   # "none" | "direct" | "wildcard" | "sequence" | "policy"
    matched_key: str
    cause: str
    checksum: str


class ScarGateBlocked(RuntimeError):
    """Raised when Scar denies a tool call."""

    def __init__(self, reason: str, why: WhyTrail) -> None:
        super().__init__(reason)
        self.reason = reason
        self.why = why


class ScarGate:
    """Production-ready middleware for wrapping real agent tool calls."""

    def __init__(
        self,
        ledger_path: Optional[str] = None,
        est_tokens_per_retry: int = 450,
    ) -> None:
        self.ledger_path = ledger_path
        self.est_tokens_per_retry = est_tokens_per_retry
        self.estop = 0
        self.last_action = ""
        self.scars: Dict[str, GateScar] = {}
        self.calls_total = 0
        self.calls_executed = 0
        self.calls_failed = 0
        self.calls_blocked_by_scar = 0
        self.calls_blocked_by_policy = 0
        self.wildcards_promoted = 0
        self.saved_ms = 0.0
        self.events: List[Dict[str, Any]] = []
        if ledger_path and os.path.exists(ledger_path):
            self.load()

    def _maybe_promote_wildcard(self, action: str, cause: str) -> None:
        wk = f"*::{action}"
        if wk in self.scars:
            return
        matching = [
            s
            for s in self.scars.values()
            if not s.prev_action and s.state != "*" and s.action == action and s.cause == cause
        ]
        states: Set[str] = {s.state for s in matching}
        if len(states) >= WILDCARD_THRESHOLD:
            avg_ms = (
                sum(s.avg_fail_ms for s in matching) / len(matching)
                if matching
                else 0.0
            )
            raw = f"*|{action}|{cause}|1|auto_wildcard_promoted".encode("utf-8")
            self.scars[wk] = GateScar(
                state="*",
                action=action,
                cause=cause,
                permanent=True,
                note="auto_wildcard_promoted",
                checksum=fnv1a_64(raw),
                created_at=time.time(),
                avg_fail_ms=round(avg_ms, 3),
            )
            self.wildcards_promoted += 1

    def _record_scar(
        self,
        state: str,
        action: str,
        cause: str,
        permanent: bool,
        note: str,
        fail_ms: float,
        prev_action: str = "",
    ) -> GateScar:
        key = f"{prev_action}->{state}::{action}" if prev_action else f"{state}::{action}"
        existing = self.scars.get(key)
        if existing is not None and existing.permanent and not permanent:
            return existing
        raw = f"{prev_action}|{state}|{action}|{cause}|{int(permanent)}|{note}".encode("utf-8")
        scar = GateScar(
            state=state,
            action=action,
            cause=cause,
            permanent=permanent,
            note=note[:120],
            checksum=fnv1a_64(raw),
            created_at=time.time(),
            prev_action=prev_action,
            avg_fail_ms=round(fail_ms, 3),
        )
        self.scars[key] = scar
        if not prev_action and state != "*":
            self._maybe_promote_wildcard(action, cause)
        if self.ledger_path:
            self.save()
        return scar

    def carve_sequence(
        self,
        prev_action: str,
        state: str,
        action: str,
        cause: str = "policy",
        note: str = "blocked_chain",
    ) -> GateScar:
        return self._record_scar(state, action, cause, True, note, 0.0, prev_action=prev_action)

    def evaluate(
        self,
        state: str,
        action: str,
        cap_granted: int = 1,
        prev_action: Optional[str] = None,
    ) -> Tuple[WhyTrail, Optional[GateScar]]:
        if not cap_granted or self.estop:
            key = "ESTOP" if self.estop else "CAP_DENIED"
            return WhyTrail(0, "policy", key, "estop" if self.estop else "policy", ""), None

        pa = self.last_action if prev_action is None else prev_action

        # 1. Direct scar
        dk = f"{state}::{action}"
        if dk in self.scars:
            s = self.scars[dk]
            return WhyTrail(0, "direct", dk, s.cause, s.checksum), s

        # 2. Wildcard promoted scar
        wk = f"*::{action}"
        if wk in self.scars:
            s = self.scars[wk]
            return WhyTrail(0, "wildcard", wk, s.cause, s.checksum), s

        # 3. Sequence scar (exact state or wildcard state)
        if pa:
            for sk in (f"{pa}->{state}::{action}", f"{pa}->*::{action}"):
                if sk in self.scars:
                    s = self.scars[sk]
                    return WhyTrail(0, "sequence", sk, s.cause, s.checksum), s

        return WhyTrail(1, "none", "", "", ""), None

    def run(
        self,
        state: str,
        action: str,
        fn: Callable[[], Any],
        cap_granted: int = 1,
        cause: str = "runtime_error",
        permanent: bool = True,
        prev_action: Optional[str] = None,
        raise_on_block: bool = True,
    ) -> Any:
        self.calls_total += 1
        why, scar = self.evaluate(state, action, cap_granted=cap_granted, prev_action=prev_action)

        if why.verdict == 0:
            if scar is not None:
                self.calls_blocked_by_scar += 1
                scar.blocked_count += 1
                self.saved_ms += scar.avg_fail_ms
                reason = f"DENY [{why.rule_type}] {why.matched_key} ({why.cause})"
            else:
                self.calls_blocked_by_policy += 1
                reason = f"DENY [policy] {why.matched_key}"
            self.events.append(asdict(why))
            if raise_on_block:
                raise ScarGateBlocked(reason, why)
            return None

        t0 = time.perf_counter()
        self.calls_executed += 1
        try:
            out = fn()
            self.last_action = action
            self.events.append({"verdict": 1, "rule_type": "none", "action": action})
            return out
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.calls_failed += 1
            self._record_scar(state, action, cause, permanent, str(exc), elapsed_ms)
            raise

    def digest(self) -> str:
        items = sorted(f"{k}:{v.checksum}" for k, v in self.scars.items())
        return hashlib.sha256("\n".join(items).encode("utf-8")).hexdigest()[:16]

    def stats(self) -> Dict[str, Any]:
        return {
            "calls_total": self.calls_total,
            "calls_executed": self.calls_executed,
            "calls_failed_carved": self.calls_failed,
            "blocked_by_scar": self.calls_blocked_by_scar,
            "blocked_by_policy": self.calls_blocked_by_policy,
            "wildcards_promoted": self.wildcards_promoted,
            "active_scars": len(self.scars),
            "est_saved_tokens": self.calls_blocked_by_scar * self.est_tokens_per_retry,
            "est_saved_ms": round(self.saved_ms, 2),
            "digest": self.digest(),
        }

    def save(self) -> None:
        if not self.ledger_path:
            return
        with open(self.ledger_path, "w", encoding="utf-8") as fh:
            json.dump({"scars": {k: asdict(v) for k, v in self.scars.items()}}, fh, indent=2, sort_keys=True)

    def load(self) -> None:
        if not self.ledger_path:
            return
        with open(self.ledger_path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        self.scars = {k: GateScar(**v) for k, v in payload.get("scars", {}).items()}


def selftest() -> None:
    gate = ScarGate(est_tokens_per_retry=450)

    def bad_tool() -> None:
        time.sleep(0.002)
        raise PermissionError("blocked")

    def ok_tool() -> str:
        return "ok"

    # 1. Wildcard promotion after 3 distinct states fail on open_port
    for st in ["S0", "S1", "S2"]:
        try:
            gate.run(st, "open_port", bad_tool, cause="policy")
        except PermissionError:
            pass
    why_w, _ = gate.evaluate("S9", "open_port")
    assert why_w.verdict == 0 and why_w.rule_type == "wildcard"

    # Unseen state S9 is blocked immediately by wildcard scar
    assert gate.run("S9", "open_port", ok_tool, raise_on_block=False) is None

    # 2. Sequence scar: read_secret -> upload_ext blocked, standalone allowed
    gate.carve_sequence("read_secret", "S1", "upload_ext", cause="policy", note="exfil_chain")
    assert gate.run("S1", "upload_ext", ok_tool, prev_action="") == "ok"
    assert gate.run("S1", "read_secret", ok_tool) == "ok"
    why_s, _ = gate.evaluate("S1", "upload_ext")
    assert why_s.verdict == 0 and why_s.rule_type == "sequence"
    assert gate.run("S1", "upload_ext", ok_tool, raise_on_block=False) is None

    s = gate.stats()
    assert s["wildcards_promoted"] == 1
    assert s["blocked_by_scar"] == 2
    print(f"PASS: scar_gate self-test ok -> {json.dumps(s)}")


if __name__ == "__main__":
    selftest()
