#!/usr/bin/env python3
"""
scar_native.py — Python ctypes bridge to compiled libscar.so
Gives Kerykon, Zeux, or any Python agent direct access to Scar's C11 engine
and DB-free atomic .bin / WAL persistence.

Build libscar.so first:
    make shared
"""

from __future__ import annotations

import ctypes
import os
from typing import Optional

CAUSE_NONE = 0
CAUSE_PHYSICS = 1
CAUSE_RESOURCE = 2
CAUSE_POLICY = 3
CAUSE_ESTOP = 4


class ScarNative:
    def __init__(self, lib_path: Optional[str] = None) -> None:
        if lib_path is None:
            base = os.path.dirname(os.path.abspath(__file__))
            import sys
            if sys.platform == "win32":
                candidates = ("libscar.dll", "scar.dll", "libscar.so")
            elif sys.platform == "darwin":
                candidates = ("libscar.dylib", "libscar.so")
            else:
                candidates = ("libscar.so", "libscar.dylib", "libscar.dll")
            lib_path = next(
                (os.path.join(base, name) for name in candidates if os.path.exists(os.path.join(base, name))),
                os.path.join(base, candidates[0]),
            )
        self.lib = ctypes.CDLL(lib_path)

        self.lib.mneme_scar_reset.argtypes = []
        self.lib.mneme_scar_reset.restype = None

        self.lib.mneme_scar_carve.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_char_p
        ]
        self.lib.mneme_scar_carve.restype = ctypes.c_int

        self.lib.mneme_scar_carve_seq.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_char_p
        ]
        self.lib.mneme_scar_carve_seq.restype = ctypes.c_int

        self.lib.mneme_scar_check.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self.lib.mneme_scar_check.restype = ctypes.c_int

        self.lib.mneme_scar_check_seq.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        self.lib.mneme_scar_check_seq.restype = ctypes.c_int

        self.lib.mneme_scar_total_count.argtypes = []
        self.lib.mneme_scar_total_count.restype = ctypes.c_int

        self.lib.scar_file_save.argtypes = [ctypes.c_char_p]
        self.lib.scar_file_save.restype = ctypes.c_int

        self.lib.scar_file_load.argtypes = [ctypes.c_char_p]
        self.lib.scar_file_load.restype = ctypes.c_int

    def reset(self) -> None:
        self.lib.mneme_scar_reset()

    def carve(self, state: str, action: str, cause: int = CAUSE_POLICY, permanent: bool = True, note: str = "") -> int:
        return int(self.lib.mneme_scar_carve(
            state.encode(), action.encode(), cause, 1 if permanent else 0, note.encode()
        ))

    def carve_seq(self, prev_action: str, state: str, action: str, cause: int = CAUSE_POLICY, permanent: bool = True, note: str = "") -> int:
        return int(self.lib.mneme_scar_carve_seq(
            prev_action.encode(), state.encode(), action.encode(), cause, 1 if permanent else 0, note.encode()
        ))

    def is_blocked(self, state: str, action: str) -> bool:
        return self.lib.mneme_scar_check(state.encode(), action.encode()) == 1

    def is_blocked_seq(self, prev_action: str, state: str, action: str) -> bool:
        return self.lib.mneme_scar_check_seq(prev_action.encode(), state.encode(), action.encode()) == 1

    def count(self) -> int:
        return int(self.lib.mneme_scar_total_count())

    def save_bin(self, path: str) -> int:
        return int(self.lib.scar_file_save(path.encode()))

    def load_bin(self, path: str) -> int:
        return int(self.lib.scar_file_load(path.encode()))


def selftest() -> None:
    import tempfile
    tmp_bin = os.path.join(tempfile.gettempdir(), "scar_native_test.bin")
    if os.path.exists(tmp_bin):
        os.remove(tmp_bin)
    scar = ScarNative()
    scar.reset()
    scar.carve("S0", "move_n", CAUSE_PHYSICS, True, "wall")
    scar.carve_seq("read_secret", "S1", "upload_ext", CAUSE_POLICY, True, "exfil")
    assert scar.is_blocked("S0", "move_n")
    assert scar.is_blocked_seq("read_secret", "S1", "upload_ext")
    assert not scar.is_blocked("S1", "upload_ext")
    assert scar.save_bin(tmp_bin) == 0
    scar.reset()
    assert scar.count() == 0
    loaded = scar.load_bin(tmp_bin)
    assert loaded == 2 and scar.is_blocked("S0", "move_n")
    os.remove(tmp_bin)
    print(f"PASS: scar_native ctypes bridge ok (loaded={loaded})")


if __name__ == "__main__":
    selftest()
