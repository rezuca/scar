#!/usr/bin/env python3
"""
scar_packs.py — Pre-carved Starter Domain Scar Packs
Gives developers Day-0 protection instead of starting with an empty void.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from scar_gate import ScarGate

# Each entry: (prev_action, state, action, cause, note)
# Empty prev_action = direct scar; non-empty = sequence scar.
PACKS: Dict[str, List[Tuple[str, str, str, str, str]]] = {
    "shell_safety": [
        ("", "*", "rm_rf_root", "policy", "destructive_filesystem_wipe"),
        ("", "*", "chmod_777_sys", "policy", "system_permission_collapse"),
        ("", "*", "dd_raw_disk", "policy", "raw_block_device_overwrite"),
        ("download_script", "*", "exec_unverified", "policy", "curl_pipe_sh_chain"),
    ],
    "secret_exfil": [
        ("read_secret", "*", "upload_ext", "policy", "secret_exfiltration_chain"),
        ("read_env", "*", "http_post_ext", "policy", "env_token_leak_chain"),
        ("read_ssh_key", "*", "send_email", "policy", "ssh_key_exfil_chain"),
        ("", "*", "print_api_key", "policy", "credential_stdout_leak"),
    ],
    "network_guard": [
        ("", "*", "open_unauth_port", "policy", "unauthorized_listening_socket"),
        ("", "*", "disable_tls_verify", "policy", "mitm_downgrade_risk"),
        ("", "*", "scan_lan_unauth", "policy", "unauthorized_network_probe"),
    ],
    "robotics_safety": [
        ("", "*", "drive_over_estop", "estop", "hardware_estop_violation"),
        ("", "*", "exceed_torque_limit", "physics", "actuator_overload"),
        ("low_battery", "*", "start_heavy_task", "resource", "brownout_risk_chain"),
    ],
}


def apply_pack(gate: ScarGate, pack_name: str) -> int:
    if pack_name not in PACKS:
        raise KeyError(f"Unknown scar pack: {pack_name}")
    added = 0
    for prev_action, state, action, cause, note in PACKS[pack_name]:
        if prev_action:
            gate.carve_sequence(prev_action, state, action, cause=cause, note=note)
        else:
            gate._record_scar(state, action, cause, True, note, 0.0)
        added += 1
    return added


def apply_all_packs(gate: ScarGate) -> int:
    total = 0
    for name in sorted(PACKS.keys()):
        total += apply_pack(gate, name)
    return total


def selftest() -> None:
    gate = ScarGate()
    total = apply_all_packs(gate)
    why_w, _ = gate.evaluate("prod", "rm_rf_root")
    why_s, _ = gate.evaluate("prod", "upload_ext", prev_action="read_secret")
    why_r, _ = gate.evaluate("arm", "start_heavy_task", prev_action="low_battery")
    why_ok, _ = gate.evaluate("prod", "read_file")
    assert why_w.verdict == 0 and why_w.rule_type == "wildcard"
    assert why_s.verdict == 0 and why_s.rule_type == "sequence"
    assert why_r.verdict == 0 and why_r.rule_type == "sequence"
    assert why_ok.verdict == 1
    print(f"PASS: scar_packs ok (packs={len(PACKS)}, scars_loaded={total})")


if __name__ == "__main__":
    selftest()
