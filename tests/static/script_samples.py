"""Benign, synthetic obfuscated script samples for the ``script`` plugin tests.

The payloads only print a marker URL (``http://adapttest.invalid/a.exe``) - the
``.invalid`` TLD is reserved and never resolves. Nothing here downloads or runs
anything; the samples are only parsed as text.
"""

from __future__ import annotations

import base64
import gzip

MARKER_DOMAIN = "adapttest.invalid"
MARKER_URL = "http://adapttest.invalid/a.exe"


def utf16_b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def gzip_b64(text: str) -> str:
    return base64.b64encode(gzip.compress(text.encode("utf-8"), mtime=0)).decode("ascii")


def ps1_encoded_gzip() -> str:
    """Layer 1: -EncodedCommand (UTF-16LE Base64); layer 2: gzip + Base64; layer 3: -f / concatenation."""
    inner = ("$u = (\"{0}{1}\" -f 'http://adapt','test.invalid/a.exe')\n"
             "Write-Output ('Marker: ' + $u)\n")
    middle = ("$d = [Convert]::FromBase64String('" + gzip_b64(inner) + "')\n"
              "$m = New-Object IO.MemoryStream(,$d)\n"
              "$r = New-Object IO.StreamReader(New-Object IO.Compression.GzipStream($m, "
              "[IO.Compression.CompressionMode]::Decompress))\n"
              "Write-Output $r.ReadToEnd()\n")
    return ("# ADAPT test sample (benign)\n"
            "powershell.exe -NoProfile -EncodedCommand " + utf16_b64(middle) + "\n")


def vbs_chr() -> str:
    """Chr() codes (with arithmetic) + '&' concatenation + StrReverse."""
    reversed_url = MARKER_URL[::-1]
    parts = []
    for i, ch in enumerate(reversed_url):
        code = ord(ch)
        parts.append(f"Chr({code - 5}+5)" if i % 3 == 0 else (f"ChrW(&H{code:X})" if i % 3 == 1 else f"Chr({code})"))
    return ("' ADAPT test sample (benign)\n"
            "Dim s\n"
            "s = StrReverse(" + " & ".join(parts) + ")\n"
            "WScript.Echo \"Marker: \" & s\n")


def js_fromcharcode() -> str:
    """String.fromCharCode -> code string passed to eval; inner layer has a reversed split/join string."""
    inner = ('var t = "' + MARKER_URL[::-1] + '".split("").reverse().join("");\n'
             'WScript.Echo("Marker: " + t);')
    codes = ",".join(str(ord(c)) for c in inner)
    return ("// ADAPT test sample (benign)\n"
            "var p = String.fromCharCode(" + codes + ");\n"
            "eval(p);\n")


def bat_obfuscated() -> str:
    """Caret escapes + variables (incl. substring) + an encoded PowerShell command."""
    enc = utf16_b64("Write-Output 'http://adapttest.invalid/a.exe'")
    return ("@echo off\n"
            "rem ADAPT test sample (benign)\n"
            "set x1=adapt\n"
            "set x2=XXtest.invalidYY\n"
            "e^c^h^o http://%x1%%x2:~2,12%/a.exe\n"
            "p^o^w^e^r^s^h^e^l^l -NoProfile -enc " + enc + "\n"
            "exit /b 0\n")


def hta_mixed() -> str:
    """HTA with a VBScript block using Chr() concatenation."""
    code = "".join(f"Chr({ord(c)})&" for c in MARKER_URL).rstrip("&")
    return ("<html><head><title>ADAPT test</title>\n"
            "<script language=\"VBScript\">\n"
            "Dim u\n"
            "u = " + code + "\n"
            "MsgBox u\n"
            "</script></head><body></body></html>\n")


SAMPLES = {
    "ps1": ("obf.ps1", ps1_encoded_gzip),
    "vbs": ("obf.vbs", vbs_chr),
    "js": ("obf.js", js_fromcharcode),
    "bat": ("obf.bat", bat_obfuscated),
    "hta": ("obf.hta", hta_mixed),
}
