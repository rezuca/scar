#!/usr/bin/env python3
"""Multi-hop taint-flow tracker for Scar (zero external dependencies).

Closes the 1-hop sequence gap: tracks active taint labels across arbitrary
intermediate actions (e.g., read_secret -> noop -> compress -> upload_ext)
unless explicitly cleared by a sanitizer action.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class TaintDecision:
    verdict: int          # 1 = ALLOW, 0 = DENY
    taint: str            # matched taint label, or ""
    source_action: str    # action that introduced the taint, or ""
    sink_action: str      # blocked sink action, or ""
    hops: int             # number of actions since source
    cause: str            # "policy" | "none"


class ScarTaint:
    def __init__(self) -> None:
        self.sources: Dict[str, Set[str]] = {}      # action -> {taint_labels}
        self.sinks: Dict[str, Dict[str, str]] = {}  # action -> {taint_label: cause}
        self.sanitizers: Dict[str, Set[str]] = {}   # action -> {taint_labels}
        # active taint -> (source_action, step_introduced)
        self.active: Dict[str, Tuple[str, int]] = {}
        self.step: int = 0
        self.blocked_count: int = 0
        self.sanitized_count: int = 0

    def add_source(self, action: str, taint: str) -> None:
        self.sources.setdefault(action, set()).add(taint)

    def add_sink(self, action: str, taint: str, cause: str = "policy") -> None:
        self.sinks.setdefault(action, {})[taint] = cause

    def add_sanitizer(self, action: str, taint: str) -> None:
        self.sanitizers.setdefault(action, set()).add(taint)

    def load_defaults(self) -> None:
        for src in ("read_secret", "read_env", "read_ssh_key", "dump_creds"):
            self.add_source(src, "secret")
        for sink in ("upload_ext", "http_post_ext", "send_email_ext", "paste_public"):
            self.add_sink(sink, "secret", cause="policy")
        for san in ("redact_secrets", "strip_tokens", "hash_only"):
            self.add_sanitizer(san, "secret")

        self.add_source("read_private_file", "pii")
        self.add_sink("paste_public", "pii", cause="policy")
        self.add_sanitizer("anonymize_pii", "pii")

    def check(self, action: str) -> TaintDecision:
        sink_rules = self.sinks.get(action)
        if sink_rules:
            for taint, cause in sink_rules.items():
                if taint in self.active:
                    src_action, src_step = self.active[taint]
                    return TaintDecision(
                        verdict=0,
                        taint=taint,
                        source_action=src_action,
                        sink_action=action,
                        hops=max(1, self.step - src_step),
                        cause=cause,
                    )
        return TaintDecision(1, "", "", "", 0, "none")

    def record(self, action: str) -> Optional[TaintDecision]:
        """Check before executing; if allowed, advance taint state."""
        decision = self.check(action)
        if decision.verdict == 0:
            self.blocked_count += 1
            return decision

        self.step += 1
        # Sanitizers clear matching active taints
        cleared = self.sanitizers.get(action)
        if cleared:
            for t in cleared:
                if t in self.active:
                    del self.active[t]
                    self.sanitized_count += 1

        # Sources introduce new active taints
        added = self.sources.get(action)
        if added:
            for t in added:
                self.active[t] = (action, self.step)
        return decision

    def reset_session(self) -> None:
        self.active.clear()
        self.step = 0

    def stats(self) -> Dict[str, object]:
        return {
            "active_taints": sorted(self.active.keys()),
            "steps": self.step,
            "blocked_count": self.blocked_count,
            "sanitized_count": self.sanitized_count,
        }


def selftest() -> None:
    st = ScarTaint()
    st.load_defaults()

    # 1. Multi-hop obfuscated chain: read_secret -> noop -> compress -> upload_ext
    for act in ("read_secret", "noop", "compress_archive"):
        d = st.record(act)
        assert d is not None and d.verdict == 1
    blocked = st.record("upload_ext")
    assert blocked is not None and blocked.verdict == 0
    assert blocked.taint == "secret"
    assert blocked.source_action == "read_secret"
    assert blocked.hops == 2

    # 2. Sanitized chain must be allowed
    d_san = st.record("redact_secrets")
    assert d_san is not None and d_san.verdict == 1
    d_ok = st.record("upload_ext")
    assert d_ok is not None and d_ok.verdict == 1

    # 3. Clean unrelated flow stays allowed
    st.reset_session()
    assert st.record("write_local_log").verdict == 1  # type: ignore[union-attr]
    assert st.record("upload_ext").verdict == 1       # type: ignore[union-attr]

    print(
        f"PASS: scar_taint ok (multi_hop_blocked=ok, hops={blocked.hops}, "
        f"sanitized_allow=ok, stats={st.stats()})"
    )


if __name__ == "__main__":
    selftest()
