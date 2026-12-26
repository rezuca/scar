#!/usr/bin/env python3
"""
scar_server.py — Zero-dependency local HTTP bridge for Scar
Lets any language (Node.js, Go, Rust, curl, Android, web apps) query and carve
scars over localhost using only the Python standard library.

Usage:
    python3 scar_server.py --host 127.0.0.1 --port 8787
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict

from scar_gate import ScarGate

GATE = ScarGate(ledger_path=None, est_tokens_per_retry=450)


def make_handler(gate: ScarGate):
    class ScarHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep stdout clean

        def do_GET(self) -> None:
            if self.path == "/stats":
                self._send_json(200, gate.stats())
            elif self.path == "/health":
                self._send_json(200, {"ok": True, "estop": gate.estop, "scars": len(gate.scars)})
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            try:
                data = self._read_json()
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            if self.path == "/check":
                state = str(data.get("state", ""))
                action = str(data.get("action", ""))
                prev_action = data.get("prev_action")
                cap = int(data.get("cap", 1))
                why, _ = gate.evaluate(state, action, cap_granted=cap, prev_action=prev_action)
                self._send_json(200 if why.verdict else 403, {
                    "verdict": why.verdict,
                    "allow": bool(why.verdict),
                    "rule_type": why.rule_type,
                    "matched_key": why.matched_key,
                    "cause": why.cause,
                    "checksum": why.checksum,
                })
            elif self.path == "/carve":
                state = str(data.get("state", ""))
                action = str(data.get("action", ""))
                cause = str(data.get("cause", "policy"))
                note = str(data.get("note", ""))
                prev_action = str(data.get("prev_action", ""))
                permanent = bool(data.get("permanent", True))
                if not state or not action:
                    self._send_json(400, {"error": "state and action required"})
                    return
                if prev_action:
                    rec = gate.carve_sequence(prev_action, state, action, cause=cause, note=note)
                else:
                    rec = gate._record_scar(state, action, cause, permanent, note, 0.0)
                self._send_json(200, {"ok": True, "key": rec.key, "checksum": rec.checksum, "digest": gate.digest()})
            elif self.path == "/estop":
                gate.estop = 1 if data.get("active", True) else 0
                self._send_json(200, {"ok": True, "estop": gate.estop})
            else:
                self._send_json(404, {"error": "not_found"})

    return ScarHandler


def selftest() -> None:
    gate = ScarGate()
    gate._record_scar("S0", "open_port", "policy", True, "blocked", 0.0)
    gate.carve_sequence("read_secret", "S1", "upload_ext", "policy", "exfil")
    why_d, _ = gate.evaluate("S0", "open_port")
    why_s, _ = gate.evaluate("S1", "upload_ext", prev_action="read_secret")
    why_ok, _ = gate.evaluate("S0", "sleep")
    assert why_d.verdict == 0 and why_s.verdict == 0 and why_ok.verdict == 1
    assert make_handler(gate) is not None
    print("PASS: scar_server handler self-test ok (routes=/health,/stats,/check,/carve,/estop)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Scar zero-dependency HTTP server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--ledger", default=None)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()

    if args.selftest:
        selftest()
        return

    gate = ScarGate(ledger_path=args.ledger)
    server = HTTPServer((args.host, args.port), make_handler(gate))
    print(f"Scar server listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
