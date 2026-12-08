"""Benign synthetic binary blob with embedded indicator strings for the ``strings`` plugin tests."""

from __future__ import annotations

import base64
import random

MARKER_URL = "http://adapttest.invalid/a.exe"
B64_TEXT = "This is an ADAPT test marker sentence pointing at http://adapttest.invalid/b.txt for the decoder."

ASCII_STRINGS = [
    MARKER_URL,
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ADAPTTest/1.0",
    "C:\\build\\ADAPTTest\\Release\\adapttest_payload.pdb",
    "ops@adapttest.invalid",
    "Global\\ADAPTTest_Mutex_7f3a",
    "User=%s Host=%s Id=%08X",
    "cmd.exe /c whoami /all > %TEMP%\\adapttest_out.txt",
    base64.b64encode(B64_TEXT.encode()).decode(),
    "GetProcAddress",
    "LoadLibraryA",
    "VirtualAllocEx",
    "This program cannot be run in DOS mode.",
    "AAAAAAAAAAAAAAAA",
    "xxxxxxxxxxxxxxx",
]
WIDE_STRINGS = [
    "%APPDATA%\\ADAPTTest\\updater.exe",
    "\\\\.\\pipe\\adapttest_pipe_42",
]


def build_blob(seed: int = 581) -> bytes:
    """Pseudo-random filler (no long printable runs) with the strings above embedded."""
    rnd = random.Random(seed)

    def filler(n: int) -> bytes:
        # bytes >= 0x80 never form strings, so they cannot merge with the embedded strings
        return bytes(rnd.randrange(0x80, 0x100) for _ in range(n))

    out = bytearray(b"\x00\x01\x02\x03ADAPTBLOB\x00" + filler(64))
    for s in ASCII_STRINGS:
        out += b"\x00" + s.encode("ascii") + b"\x00" + filler(rnd.randrange(16, 64))
    for s in WIDE_STRINGS:
        out += b"\x00\x00" + s.encode("utf-16-le") + b"\x00\x00" + filler(rnd.randrange(16, 64))
    return bytes(out)
