"""Decoding of PowerShell ``-EncodedCommand`` arguments and ``FromBase64String('...')`` literals.

Pure functions, no plugin (modules starting with ``_`` are skipped by plugin discovery).

* ``-EncodedCommand`` is recognised in every abbreviation PowerShell accepts
  (``-e``, ``-ec``, ``-en``, ``-enc``, ``-enco`` ... ``-encodedcommand``), with a ``-``, ``/``
  or Unicode dash prefix, in any case, with the value optionally quoted or separated by ``:``.
  ``-EncodedArguments`` (``-encodeda...``) is *not* treated as a command.
* cmd ``^`` escapes and PowerShell back-tick escapes are removed before matching.
* Decoded text is searched again (nested layers) up to ``max_depth``.
* ``FromBase64String`` payloads may be text (UTF-16LE / UTF-8), gzip / raw-deflate compressed
  text, or binary (returned as a short preview string).
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass

MAX_INPUT_CHARS = 4 * 1024 * 1024
MAX_DECODED_CHARS = 200_000
_MAX_INFLATE = 4 * 1024 * 1024

_DASHES = "-/\u2013\u2014\u2015"
ENC_FLAG_WORD = "encodedcommand"

_POWERSHELL_RE = re.compile(r"(?:\bpowershell(?:_ise)?|\bpwsh)(?:\.exe)?\b", re.IGNORECASE)

# Zero-width (look-ahead) match so that candidates may overlap: in "-NoProfile /enc <b64>" the
# text "/enc" is itself a valid Base64 value of "-NoProfile" and must not hide the real flag.
_FLAG_RE = re.compile(
    r"(?:^|(?<=[\s\"'(\[{;,|&]))"
    r"(?=(?P<flag>[" + _DASHES + r"](?P<name>[A-Za-z]{1,14}))"
    r"(?:\s*:\s*|\s+)"
    r"(?P<q>[\"']?)(?P<b64>[A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=]))")

_FROMB64_RE = re.compile(
    r"FromBase64String\s*\(\s*(?P<q>['\"])(?P<b64>[A-Za-z0-9+/=\s]{8,}?)(?P=q)\s*\)",
    re.IGNORECASE)


@dataclass
class DecodedLayer:
    fragment: str        # matched source text, e.g. "-enc SQBFAFgA..." or "FromBase64String('...')"
    method: str          # encodedcommand | frombase64string (+gzip / +deflate)
    decoded: str         # decoded text (or a preview of binary content)
    depth: int = 1
    binary: bool = False


def is_enc_flag(name: str) -> bool:
    """True for every accepted abbreviation of ``-EncodedCommand``."""
    n = (name or "").lower()
    return n in ("e", "ec") or (len(n) >= 2 and ENC_FLAG_WORD.startswith(n))


def looks_like_powershell(text: str) -> bool:
    return bool(text) and bool(_POWERSHELL_RE.search(text))


def b64_decode(value: str) -> bytes | None:
    s = re.sub(r"\s+", "", value or "").rstrip("=")
    if len(s) < 4:
        return None
    if len(s) % 4 == 1:
        s = s[:-1]
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    ok = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return ok / len(text)


def _as_text(data: bytes, prefer_utf16: bool) -> str | None:
    if not data:
        return None
    zeros = data[1::2].count(0) / max(1, len(data) // 2) if len(data) >= 2 else 0.0
    if zeros >= 0.4:
        encodings = ["utf-16-le", "utf-8"]          # ASCII-heavy UTF-16LE (high bytes are zero)
    elif prefer_utf16 and len(data) >= 2:
        encodings = ["utf-8", "utf-16-le"]          # non-Latin UTF-16LE fails the UTF-8 printable test
    else:
        encodings = ["utf-8"]
    for enc in encodings:
        raw = data
        if enc == "utf-16-le" and len(raw) % 2:
            raw = raw[:-1]
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        text = text.lstrip("\ufeff").rstrip("\x00")
        if text.strip() and _printable_ratio(text) >= 0.9:
            return text
    return None


def _inflate(data: bytes) -> tuple[bytes, str] | None:
    """gzip / zlib / raw deflate (PowerShell DeflateStream) -> (bytes, method suffix)."""
    attempts = []
    if data[:2] == b"\x1f\x8b":
        attempts.append((16 + zlib.MAX_WBITS, "+gzip"))
    elif data[:1] == b"\x78":
        attempts.append((zlib.MAX_WBITS, "+zlib"))
    attempts.append((-zlib.MAX_WBITS, "+deflate"))
    for wbits, suffix in attempts:
        try:
            out = zlib.decompressobj(wbits).decompress(data, _MAX_INFLATE)
        except zlib.error:
            continue
        if out:
            return out, suffix
    return None


def binary_preview(data: bytes) -> str:
    kind = "PE executable" if data[:2] == b"MZ" else "binary data"
    return f"<{kind}, {len(data)} bytes, starts with {data[:16].hex()}>"


def decode_bytes(data: bytes, prefer_utf16: bool = False) -> tuple[str, bool, str]:
    """Decoded payload -> ``(text_or_preview, is_binary, method_suffix)``."""
    text = _as_text(data, prefer_utf16)
    if text is not None:
        return text[:MAX_DECODED_CHARS], False, ""
    inflated = _inflate(data)
    if inflated:
        inner, suffix = inflated
        text = _as_text(inner, False)
        if text is not None:
            return text[:MAX_DECODED_CHARS], False, suffix
    return binary_preview(data), True, ""


def _variants(text: str) -> list[str]:
    out = [text]
    if "^" in text:
        out.append(text.replace("^", ""))          # cmd escape characters
    if "`" in text:
        out.append(text.replace("`", ""))          # PowerShell escape characters
    return out


def find_encoded(text: str, powershell_context: bool = False, max_depth: int = 3, max_layers: int = 50,
                 seen: set | None = None, _depth: int = 1) -> list[DecodedLayer]:
    """All decodable layers in ``text`` (depth-first, nested layers follow their parent).

    ``seen`` (shared between calls) prevents decoding the same blob twice.
    ``-EncodedCommand`` is only honoured when the text mentions powershell/pwsh or when
    ``powershell_context`` is set (e.g. the text *is* a PowerShell command / script).
    """
    out: list[DecodedLayer] = []
    if not text or _depth > max_depth or max_layers <= 0:
        return out
    if seen is None:
        seen = set()
    text = text[:MAX_INPUT_CHARS]
    for variant in _variants(text):
        ps = powershell_context or looks_like_powershell(variant)
        candidates: list[tuple[int, str, str, str]] = []   # (position, method, fragment, b64)
        if ps:
            for m in _FLAG_RE.finditer(variant):
                if is_enc_flag(m.group("name")):
                    candidates.append((m.start(), "encodedcommand", f"{m.group('flag')} {m.group('b64')}",
                                       m.group("b64")))
        for m in _FROMB64_RE.finditer(variant):
            candidates.append((m.start(), "frombase64string", m.group(0), m.group("b64")))
        candidates.sort(key=lambda c: c[0])
        for _pos, method, fragment, b64 in candidates:
            if len(out) >= max_layers:
                return out
            key = re.sub(r"\s+", "", b64).rstrip("=")
            if key in seen:
                continue
            seen.add(key)
            data = b64_decode(b64)
            if not data:
                continue
            decoded, binary, suffix = decode_bytes(data, prefer_utf16=(method == "encodedcommand"))
            if method == "encodedcommand" and binary:
                continue  # an encoded command is always text - not a real -EncodedCommand value
            out.append(DecodedLayer(fragment=fragment, method=method + suffix, decoded=decoded, depth=_depth,
                                    binary=binary))
            if not binary:
                nested = find_encoded(decoded, True, max_depth, max_layers - len(out), seen, _depth + 1)
                out.extend(nested)
    return out[:max_layers]
