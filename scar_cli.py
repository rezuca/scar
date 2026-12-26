#!/usr/bin/env python3
"""
scar_cli.py — Unified Termux/Linux CLI for Subtractive Intelligence.
Supports carving, gating, snapshots, diffs, rollback, and signed 2-node fleet sync.

Usage:
    python3 scar_cli.py --db node.json carve S0 move_n --cause physics --note wall
    python3 scar_cli.py --db node.json check S0 move_n
    python3 scar_cli.py --db node.json snap base
    python3 scar_cli.py --db node.json export base trained patch.json --key mysecret
    python3 scar_cli.py --db node_b.json apply patch.json --key mysecret
    python3 scar_cli.py --db node_b.json stats
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


def fnv1a_64(data: bytes) -> str:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def ti_policy_allows(cap_granted: int, scar_flag: int, estop_active: int) -> int:
    return (cap_granted & 1) & (1 - (scar_flag & 1)) & (1 - (estop_active & 1))


@dataclass
class ScarRecord:
    state: str
    action: str
    cause: str
    permanent: bool
    note: str
    checksum: str
    created_at: float

    @staticmethod
    def build(state: str, action: str, cause: str, permanent: bool, note: str) -> "ScarRecord":
        raw = f"{state}|{action}|{cause}|{int(permanent)}|{note}".encode("utf-8")
        return ScarRecord(
            state=state,
            action=action,
            cause=cause,
            permanent=permanent,
            note=note,
            checksum=fnv1a_64(raw),
            created_at=time.time(),
        )

    def verify(self) -> bool:
        raw = f"{self.state}|{self.action}|{self.cause}|{int(self.permanent)}|{self.note}".encode("utf-8")
        return hmac.compare_digest(self.checksum, fnv1a_64(raw))

    @property
    def key(self) -> str:
        return f"{self.state}::{self.action}"


class NodeDB:
    def __init__(self, path: str) -> None:
        self.path = path
        self.scars: Dict[str, ScarRecord] = {}
        self.snapshots: Dict[str, Dict[str, ScarRecord]] = {}
        if os.path.exists(path):
            self.load()

    def load(self) -> None:
        with open(self.path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self.scars = {k: ScarRecord(**v) for k, v in data.get("scars", {}).items()}
        self.snapshots = {
            tag: {k: ScarRecord(**v) for k, v in snap.items()}
            for tag, snap in data.get("snapshots", {}).items()
        }

    def save(self) -> None:
        payload = {
            "scars": {k: asdict(v) for k, v in self.scars.items()},
            "snapshots": {
                tag: {k: asdict(v) for k, v in snap.items()}
                for tag, snap in self.snapshots.items()
            },
        }
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)

    def carve(self, state: str, action: str, cause: str, permanent: bool, note: str) -> bool:
        rec = ScarRecord.build(state, action, cause, permanent, note)
        cur = self.scars.get(rec.key)
        if cur is not None and cur.permanent and not rec.permanent:
            return False
        self.scars[rec.key] = rec
        self.save()
        return True

    def digest(self) -> str:
        items = sorted(f"{k}:{v.checksum}" for k, v in self.scars.items())
        return hashlib.sha256("\n".join(items).encode("utf-8")).hexdigest()[:16]


def sign_patch(body: Dict[str, object], key: bytes) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Subtractive Intelligence CLI")
    parser.add_argument("--db", default="scar_node.json", help="Path to node JSON ledger")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_carve = sub.add_parser("carve", help="Carve a scar for (state, action)")
    p_carve.add_argument("state")
    p_carve.add_argument("action")
    p_carve.add_argument("--cause", default="policy")
    p_carve.add_argument("--note", default="")
    p_carve.add_argument("--transient", action="store_true")

    p_check = sub.add_parser("check", help="Evaluate ti_policy_allows for (state, action)")
    p_check.add_argument("state")
    p_check.add_argument("action")
    p_check.add_argument("--cap", type=int, default=1)
    p_check.add_argument("--estop", type=int, default=0)

    p_snap = sub.add_parser("snap", help="Save a named snapshot")
    p_snap.add_argument("tag")

    p_diff = sub.add_parser("diff", help="Diff two snapshots")
    p_diff.add_argument("tag_a")
    p_diff.add_argument("tag_b")

    p_rest = sub.add_parser("restore", help="Restore a named snapshot")
    p_rest.add_argument("tag")

    p_exp = sub.add_parser("export", help="Export HMAC-SHA256 signed patch between snapshots")
    p_exp.add_argument("base")
    p_exp.add_argument("target")
    p_exp.add_argument("out")
    p_exp.add_argument("--key", required=True)

    p_app = sub.add_parser("apply", help="Verify and monotonically fuse a signed patch")
    p_app.add_argument("patch")
    p_app.add_argument("--key", required=True)

    sub.add_parser("stats", help="Show node scar count and digest")

    args = parser.parse_args(argv)
    db = NodeDB(args.db)

    if args.cmd == "carve":
        ok = db.carve(args.state, args.action, args.cause, not args.transient, args.note)
        print(json.dumps({"ok": ok, "key": f"{args.state}::{args.action}", "digest": db.digest()}))
        return 0

    if args.cmd == "check":
        scar_flag = 1 if f"{args.state}::{args.action}" in db.scars else 0
        verdict = ti_policy_allows(args.cap, scar_flag, args.estop)
        print(json.dumps({"verdict": verdict, "allow": bool(verdict), "scar": bool(scar_flag)}))
        return 0 if verdict else 2

    if args.cmd == "snap":
        db.snapshots[args.tag] = dict(db.scars)
        db.save()
        print(json.dumps({"snapshot": args.tag, "scars": len(db.scars)}))
        return 0

    if args.cmd == "diff":
        a = set(db.snapshots[args.tag_a].keys())
        b = set(db.snapshots[args.tag_b].keys())
        print(json.dumps({"added": sorted(b - a), "removed": sorted(a - b)}))
        return 0

    if args.cmd == "restore":
        db.scars = dict(db.snapshots[args.tag])
        db.save()
        print(json.dumps({"restored": args.tag, "scars": len(db.scars), "digest": db.digest()}))
        return 0

    if args.cmd == "export":
        base = db.snapshots[args.base]
        target = db.snapshots[args.target]
        delta = [asdict(r) for k, r in sorted(target.items()) if k not in base]
        body = {
            "base": args.base,
            "target": args.target,
            "created_at": time.time(),
            "scars": delta,
        }
        sig = sign_patch(body, args.key.encode("utf-8"))
        patch = {**body, "signature": sig}
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(patch, fh, indent=2, sort_keys=True)
        print(json.dumps({"exported": args.out, "count": len(delta), "sig_prefix": sig[:12]}))
        return 0

    if args.cmd == "apply":
        with open(args.patch, "r", encoding="utf-8") as fh:
            patch = json.load(fh)
        sig = patch.pop("signature", "")
        expected = sign_patch(patch, args.key.encode("utf-8"))
        if not hmac.compare_digest(sig, expected):
            print("ERROR: signature verification failed", file=sys.stderr)
            return 1
        applied = 0
        for raw in patch.get("scars", []):
            rec = ScarRecord(**raw)
            if not rec.verify():
                print(f"ERROR: checksum mismatch for {rec.key}", file=sys.stderr)
                return 1
            cur = db.scars.get(rec.key)
            if cur is not None and cur.permanent and not rec.permanent:
                continue
            if cur != rec:
                db.scars[rec.key] = rec
                applied += 1
        db.save()
        print(json.dumps({"applied": applied, "total_scars": len(db.scars), "digest": db.digest()}))
        return 0

    if args.cmd == "stats":
        print(json.dumps({"db": args.db, "scars": len(db.scars), "snapshots": sorted(db.snapshots.keys()), "digest": db.digest()}))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
