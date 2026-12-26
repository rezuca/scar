#!/usr/bin/env python3
"""
Signed Scar Patch & Fleet Sync Protocol
Exports snapshot diffs into compact HMAC-SHA256 signed patch bundles,
verifies integrity, enforces monotonic safety (permanent scars cannot be
downgraded or dropped), fuses patches across minds, and supports rollback.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple


def fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


@dataclass(frozen=True)
class ScarEntry:
    state: str
    action: str
    cause: str
    permanent: bool
    note: str
    checksum: str

    @staticmethod
    def create(state: str, action: str, cause: str, permanent: bool, note: str) -> "ScarEntry":
        raw = f"{state}|{action}|{cause}|{int(permanent)}|{note}".encode("utf-8")
        return ScarEntry(
            state=state,
            action=action,
            cause=cause,
            permanent=permanent,
            note=note,
            checksum=f"{fnv1a_64(raw):016x}",
        )

    def verify_checksum(self) -> bool:
        raw = f"{self.state}|{self.action}|{self.cause}|{int(self.permanent)}|{self.note}".encode("utf-8")
        return hmac.compare_digest(self.checksum, f"{fnv1a_64(raw):016x}")

    @property
    def key(self) -> str:
        return f"{self.state}::{self.action}"


@dataclass(frozen=True)
class SignedPatch:
    source_mind: str
    base_snapshot: str
    target_snapshot: str
    created_at: float
    scars: List[Dict[str, object]]
    signature: str

    def canonical_bytes(self) -> bytes:
        body = {
            "source_mind": self.source_mind,
            "base_snapshot": self.base_snapshot,
            "target_snapshot": self.target_snapshot,
            "created_at": self.created_at,
            "scars": self.scars,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify_signature(self, shared_key: bytes) -> bool:
        expected = hmac.new(shared_key, self.canonical_bytes(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected)

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, indent=2)

    @staticmethod
    def from_json(payload: str) -> "SignedPatch":
        data = json.loads(payload)
        return SignedPatch(**data)


class FleetMindNode:
    def __init__(self, mind_id: str) -> None:
        self.mind_id = mind_id
        self.scars: Dict[str, ScarEntry] = {}
        self.snapshots: Dict[str, Dict[str, ScarEntry]] = {}

    def snapshot(self, tag: str) -> None:
        self.snapshots[tag] = dict(self.scars)

    def restore(self, tag: str) -> None:
        self.scars = dict(self.snapshots[tag])

    def carve(self, state: str, action: str, cause: str, permanent: bool = True, note: str = "") -> bool:
        entry = ScarEntry.create(state, action, cause, permanent, note)
        existing = self.scars.get(entry.key)
        # Monotonic rule: never downgrade a permanent scar
        if existing is not None and existing.permanent and not entry.permanent:
            return False
        self.scars[entry.key] = entry
        return True

    def export_patch(self, base_tag: str, target_tag: str, shared_key: bytes) -> SignedPatch:
        base = self.snapshots[base_tag]
        target = self.snapshots[target_tag]
        delta = [
            asdict(entry)
            for k, entry in sorted(target.items())
            if k not in base or (not base[k].permanent and entry.permanent)
        ]
        created_at = time.time()
        unsigned_body = json.dumps(
            {
                "source_mind": self.mind_id,
                "base_snapshot": base_tag,
                "target_snapshot": target_tag,
                "created_at": created_at,
                "scars": delta,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        sig = hmac.new(shared_key, unsigned_body, hashlib.sha256).hexdigest()
        return SignedPatch(
            source_mind=self.mind_id,
            base_snapshot=base_tag,
            target_snapshot=target_tag,
            created_at=created_at,
            scars=delta,
            signature=sig,
        )

    def apply_patch(
        self,
        patch: SignedPatch,
        shared_key: bytes,
        backup_tag: Optional[str] = "pre_patch",
    ) -> Tuple[int, int]:
        if not patch.verify_signature(shared_key):
            raise ValueError("Patch signature verification failed")

        # Validate every scar checksum before mutating state
        parsed: List[ScarEntry] = []
        for raw in patch.scars:
            entry = ScarEntry(**raw)  # type: ignore[arg-type]
            if not entry.verify_checksum():
                raise ValueError(f"Checksum mismatch for scar {entry.key}")
            parsed.append(entry)

        if backup_tag is not None:
            self.snapshot(backup_tag)

        applied = 0
        skipped_monotonic = 0
        for entry in parsed:
            existing = self.scars.get(entry.key)
            if existing is not None and existing.permanent and not entry.permanent:
                skipped_monotonic += 1
                continue
            if existing != entry:
                self.scars[entry.key] = entry
                applied += 1
        return applied, skipped_monotonic


def selftest() -> None:
    fleet_key = b"titanium-mneme-fleet-key-demo"

    node_a = FleetMindNode("mind-physics")
    node_a.snapshot("base")
    node_a.carve("S0", "move_n", "physics", permanent=True, note="wall_collision")
    node_a.carve("S3", "move_e", "physics", permanent=True, note="cliff_drop")
    node_a.snapshot("trained")

    node_b = FleetMindNode("mind-policy")
    node_b.snapshot("base")
    node_b.carve("S0", "open_port", "policy", permanent=True, note="unauthorized_network")
    node_b.carve("S0", "move_n", "physics", permanent=True, note="verified_wall")

    # Export signed patch from A -> B
    patch = node_a.export_patch("base", "trained", fleet_key)
    wire_json = patch.to_json()
    received = SignedPatch.from_json(wire_json)

    applied, skipped = node_b.apply_patch(received, fleet_key)
    assert "S3::move_e" in node_b.scars
    assert "S0::open_port" in node_b.scars
    assert "S0::move_n" in node_b.scars

    # Verify rollback works
    node_b.restore("pre_patch")
    assert "S3::move_e" not in node_b.scars

    # Verify tamper rejection
    tampered = SignedPatch(
        source_mind=received.source_mind,
        base_snapshot=received.base_snapshot,
        target_snapshot=received.target_snapshot,
        created_at=received.created_at,
        scars=received.scars + [asdict(ScarEntry.create("S9", "exec_cmd", "policy", True, "injected"))],
        signature=received.signature,
    )
    rejected = False
    try:
        node_b.apply_patch(tampered, fleet_key)
    except ValueError:
        rejected = True
    assert rejected, "Tampered patch was not rejected"

    print(
        f"PASS: scar_patch self-test ok "
        f"(patch_bytes={len(wire_json)}, applied={applied}, skipped={skipped}, tamper_rejected=True)"
    )


if __name__ == "__main__":
    selftest()
