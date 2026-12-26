#!/usr/bin/env python3
"""
scar_mcp.py — Minimal zero-dependency stdio JSON-RPC bridge for Scar
Lets any modern AI coding agent or MCP client call scar_check, scar_carve,
and scar_stats over stdin/stdout with zero external packages.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from scar_gate import ScarGate
from scar_packs import apply_all_packs

GATE = ScarGate()
apply_all_packs(GATE)

TOOLS = [
    {
        "name": "scar_check",
        "description": "Check whether a (state, action) or sequence transition is allowed by Scar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "state": {"type": "string"},
                "action": {"type": "string"},
                "prev_action": {"type": "string"},
                "cap": {"type": "integer"},
            },
            "required": ["state", "action"],
        },
    },
    {
        "name": "scar_carve",
        "description": "Permanently carve a failed (state, action) or sequence transition into Scar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "state": {"type": "string"},
                "action": {"type": "string"},
                "prev_action": {"type": "string"},
                "cause": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["state", "action"],
        },
    },
    {
        "name": "scar_stats",
        "description": "Return Scar runtime stats and digest.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_request(req: Dict[str, Any]) -> Dict[str, Any]:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "scar-mcp"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name == "scar_check":
            why, _ = GATE.evaluate(
                str(args.get("state", "")),
                str(args.get("action", "")),
                cap_granted=int(args.get("cap", 1)),
                prev_action=args.get("prev_action"),
            )
            payload = {
                "verdict": why.verdict,
                "allow": bool(why.verdict),
                "rule_type": why.rule_type,
                "matched_key": why.matched_key,
                "cause": why.cause,
            }
        elif name == "scar_carve":
            st = str(args.get("state", ""))
            ac = str(args.get("action", ""))
            pa = str(args.get("prev_action", ""))
            cause = str(args.get("cause", "policy"))
            note = str(args.get("note", ""))
            rec = GATE.carve_sequence(pa, st, ac, cause=cause, note=note) if pa else GATE._record_scar(st, ac, cause, True, note, 0.0)
            payload = {"ok": True, "key": rec.key, "digest": GATE.digest()}
        elif name == "scar_stats":
            payload = GATE.stats()
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Unknown tool"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(payload)}]},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Unknown method"}}


def selftest() -> None:
    r1 = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert len(r1["result"]["tools"]) == 3
    r2 = handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "scar_check", "arguments": {"state": "prod", "action": "rm_rf_root"}},
    })
    body = json.loads(r2["result"]["content"][0]["text"])
    assert body["allow"] is False and body["rule_type"] == "wildcard"
    r3 = handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "scar_carve", "arguments": {"state": "S7", "action": "bad_call", "cause": "policy"}},
    })
    assert json.loads(r3["result"]["content"][0]["text"])["ok"] is True
    print("PASS: scar_mcp stdio JSON-RPC self-test ok (tools=3, pack_block=ok, carve=ok)")


def main() -> None:
    if "--selftest" in sys.argv:
        selftest()
        return
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_request(json.loads(line))
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
