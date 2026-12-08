"""Helpers shared by the built-in static analysis plugins.

Modules whose name starts with ``_`` are skipped by plugin discovery, so this
file is never loaded as a plugin.
"""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING, Any, Iterable, Optional
from urllib.parse import urlsplit

from adapt.core import iocs as _iocs
from adapt.core.utils import shannon_entropy

if TYPE_CHECKING:  # pragma: no cover
    from adapt.core.context import AnalysisContext

PE_CATEGORIES = ("pe_exe", "pe_dll", "pe_driver")

#: ``extract_iocs`` key -> report IOC type
IOC_TYPES = {
    "url": "url",
    "domain": "domain",
    "ip": "ip",
    "email": "email",
    "registry": "registry_key",
    "user_agent": "user_agent",
    "pdb": "pdb_path",
    "crypto_wallet": "crypto_wallet",
}

#: special-use / alternative-root TLDs that the core TLD list leaves out. They
#: are accepted for URL hosts only (``http://host.invalid/...``), never for
#: bare domain candidates, to keep false positives low.
URL_EXTRA_TLDS = frozenset({"invalid", "test", "example", "local", "lan", "internal", "intranet", "corp",
                            "home", "i2p", "bit", "onion"})

_URL_RE = re.compile(r"""\b(?:https?|ftps?|wss?)://[^\s"'<>\x00-\x1f\\^`{|}]{2,2048}""", re.IGNORECASE)
_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}([a-z]{2,24})$")
_TRAILING = ".,;:!?)]}'\"`>"
# reg.exe switches ("/v Name") or PowerShell parameters ("-Name x") that the greedy core
# registry regex keeps at the end of a key
_REG_TAIL_RE = re.compile(r"\s+(?:/[A-Za-z]{1,2}|-[A-Za-z]{2,})(?:\s.*)?$")

#: folders where droppers typically write payloads
_DROP_DIR_RE = re.compile(
    r"(?:%(?:temp|tmp|appdata|localappdata|programdata|public|userprofile|allusersprofile)%"
    r"|\$env:(?:temp|tmp|appdata|localappdata|programdata|public|userprofile)"
    r"|\\appdata\\|\\temp\\|\\tmp\\|\\programdata\\|\\users\\public\\|\\start menu\\programs\\startup)",
    re.IGNORECASE)
_EXEC_EXT_RE = re.compile(
    r"\.(?:exe|dll|scr|sys|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|jar|msi|cpl|ocx|com|pif|py|pyw)$",
    re.IGNORECASE)
#: ``$env:TEMP\x.exe`` style paths (PowerShell) are not covered by the core path regex
_PS_ENV_PATH_RE = re.compile(
    r"\$env:(?:temp|tmp|appdata|localappdata|programdata|public|userprofile)\\[^\s\"'<>|*?;)(]{1,200}",
    re.IGNORECASE)
#: domain-shaped token (same shape as the core extractor) plus an optional ``=`` right after it
_DOMAIN_KEY_RE = re.compile(
    r"(?<![\w.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,10}[A-Za-z]{2,24})(?![\w-])(=?)")

#: default IOC confidence per type for raw static strings
STRING_CONFIDENCE = {
    "url": "medium", "domain": "low", "ip": "low", "email": "low", "registry_key": "low",
    "user_agent": "medium", "pdb_path": "medium", "crypto_wallet": "medium", "file_path": "low",
}
#: confidence for indicators recovered from decoded / de-obfuscated content
DECODED_CONFIDENCE = {
    "url": "medium", "domain": "medium", "ip": "medium", "email": "low", "registry_key": "low",
    "user_agent": "medium", "pdb_path": "medium", "crypto_wallet": "medium", "file_path": "low",
}


# --------------------------------------------------------------------------
# IOC helpers
# --------------------------------------------------------------------------


def _strip_trailing(value: str) -> str:
    while value and value[-1] in _TRAILING:
        value = value[:-1]
    return value


def _dedupe(values: Iterable[str], limit: int = 500) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        key = value.lower()
        if not value or key in seen:
            continue
        seen.add(key)
        out.append(value)
        if len(out) >= limit:
            break
    return out


def relaxed_urls(text: str, limit: int = 200) -> list[tuple[str, str]]:
    """URLs whose host uses a special-use TLD (``.invalid``, ``.test`` ...).

    The core extractor ignores TLDs outside its whitelist; a URL with an
    explicit scheme is a strong enough signal to accept these hosts.
    Returns ``[(url, hostname)]``.
    """
    out: list[tuple[str, str]] = []
    if not text or "://" not in text:
        return out
    for m in _URL_RE.finditer(text):
        url = _strip_trailing(m.group(0))
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        hm = _HOST_RE.match(host)
        if not hm or hm.group(1) not in URL_EXTRA_TLDS:
            continue
        out.append((url, host))
        if len(out) >= limit:
            break
    return out


def key_like_domains(text: str, domains: Iterable[str]) -> set[str]:
    """Domains whose *every* occurrence in ``text`` is an INI/env style key or a property
    assignment (``SIGN.MEDIA=%X``, ``config.app=1``) - not network indicators."""
    wanted = {d.lower() for d in domains if d}
    if not text or not wanted or "=" not in text:
        return set()
    state: dict[str, bool] = {}
    for m in _DOMAIN_KEY_RE.finditer(text):
        dom = m.group(1).lower()
        if dom in wanted and state.get(dom, True):
            state[dom] = bool(m.group(2))
    return {d for d, keyish in state.items() if keyish}


def clean_registry_key(key: str) -> str:
    key = _REG_TAIL_RE.sub("", key.strip())
    return _strip_trailing(key.rstrip())


def looks_like_dropped_path(path: str) -> bool:
    """True for paths in temp/appdata/programdata style folders with an executable extension."""
    path = (path or "").strip().strip("\"'")
    return bool(path) and bool(_DROP_DIR_RE.search(path)) and bool(_EXEC_EXT_RE.search(path))


def extract_all(text: str, *, include_private_ips: bool = False, limit: int = 500,
                relaxed: bool = True) -> dict[str, list[str]]:
    """``adapt.core.iocs.extract_iocs`` plus special-use-TLD URLs, PowerShell
    ``$env:`` paths and cleaned registry keys."""
    found = _iocs.extract_iocs(text, include_private_ips=include_private_ips, limit=limit)
    if not text:
        return found
    if relaxed:
        for url, host in relaxed_urls(text, limit):
            if url not in found["url"]:
                found["url"].append(url)
            if host not in found["domain"]:
                found["domain"].append(host)
    if found.get("domain"):
        url_hosts = set()
        for url in found.get("url") or []:
            try:
                url_hosts.add((urlsplit(url).hostname or "").lower())
            except ValueError:
                continue
        drop = key_like_domains(text, [d for d in found["domain"] if d.lower() not in url_hosts])
        if drop:
            found["domain"] = [d for d in found["domain"] if d.lower() not in drop]
    if "$env:" in text or "$ENV:" in text or "$Env:" in text:
        for m in _PS_ENV_PATH_RE.finditer(text):
            value = _strip_trailing(m.group(0))
            if value not in found["path"]:
                found["path"].append(value)
    found["registry"] = _dedupe((clean_registry_key(r) for r in found.get("registry", [])), limit)
    found["registry"] = [r for r in found["registry"] if r.count("\\") >= 1]
    return found


def add_iocs(ctx: "AnalysisContext", found: dict[str, list[str]], source: str, *, context: str = "",
             confidences: Optional[dict[str, str]] = None, paths: str = "dropped",
             max_per_type: int = 200) -> dict[str, list[str]]:
    """Add the indicators in ``found`` (``extract_iocs`` layout) to the report.

    ``paths``: ``"dropped"`` only adds ``file_path`` IOCs for dropped-file like
    paths, ``"all"`` adds every path, ``"none"`` skips paths.
    Returns ``{ioc_type: [values added]}``.
    """
    confidences = confidences or STRING_CONFIDENCE
    report = ctx.report
    wl = ctx.whitelist
    added: dict[str, list[str]] = {}
    url_hosts = set()
    for url in found.get("url", []) or []:
        try:
            url_hosts.add((urlsplit(url).hostname or "").lower())
        except ValueError:
            continue

    def _add(ioc_type: str, value: str, whitelisted: bool, confidence: str) -> None:
        if report.add_ioc(ioc_type, value, source, context=context, confidence=confidence,
                          whitelisted=whitelisted) is not None:
            added.setdefault(ioc_type, []).append(value)

    for key, ioc_type in IOC_TYPES.items():
        for value in (found.get(key) or [])[:max_per_type]:
            value = (value or "").strip()
            if not value:
                continue
            whitelisted = False
            try:
                if ioc_type == "domain":
                    whitelisted = wl.domain(value)
                elif ioc_type == "ip":
                    whitelisted = wl.ip(value)
                elif ioc_type == "url":
                    whitelisted = wl.url(value)
                elif ioc_type == "email" and "@" in value:
                    whitelisted = wl.domain(value.rsplit("@", 1)[1])
            except Exception:  # pragma: no cover - defensive
                whitelisted = False
            confidence = confidences.get(ioc_type, "low")
            if ioc_type == "domain" and value.lower() in url_hosts and confidence == "low":
                confidence = "medium"
            _add(ioc_type, value, whitelisted, confidence)
    if paths != "none":
        for value in (found.get("path") or [])[:max_per_type]:
            if paths == "all" or looks_like_dropped_path(value):
                _add("file_path", value, False, confidences.get("file_path", "low"))
    return added


# --------------------------------------------------------------------------
# formatting helpers
# --------------------------------------------------------------------------


def printable_or_hex(data: bytes, limit: int = 64) -> str:
    """Matched data as text when it is printable (ASCII or UTF-16LE), else spaced hex."""
    if not data:
        return ""
    chunk = data[:limit]
    suffix = "..." if len(data) > limit else ""
    if all(32 <= b < 127 or b in (9, 10, 13) for b in chunk):
        return chunk.decode("ascii") + suffix
    if len(chunk) >= 4 and len(chunk) % 2 == 0 and all(b == 0 for b in chunk[1::2]) and \
            all(32 <= b < 127 or b in (9, 10, 13) for b in chunk[0::2]):
        return chunk.decode("utf-16le") + suffix
    return " ".join(f"{b:02X}" for b in chunk) + suffix


def hex_spaced(data: bytes, limit: int = 32) -> str:
    return " ".join(f"{b:02X}" for b in data[:limit])


def entropy(data: bytes) -> float:
    return round(shannon_entropy(data), 4) if data else 0.0


def cap_list(values: list, limit: int) -> list:
    return values[:limit] if limit and len(values) > limit else values


def as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def as_bool(value: Any, default: bool = False) -> bool:
    """Tolerant bool conversion for option values (``"false"``/``"0"``/``"no"`` -> False)."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y"):
        return True
    if text in ("0", "false", "no", "off", "n", ""):
        return False
    return default


def as_list(value: Any) -> list[str]:
    """Option value -> list of strings (accepts a list or a comma/semicolon separated string)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in re.split(r"[,;]", str(value)) if part.strip()]


# --------------------------------------------------------------------------
# lightweight PE layout parsing (no pefile) - used by fileinfo
# --------------------------------------------------------------------------


def parse_pe_layout(head: bytes) -> Optional[dict[str, Any]]:
    """Section raw ranges, header size and certificate table location from the PE headers."""
    try:
        if len(head) < 0x40 or head[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if e_lfanew + 0x18 > len(head) or head[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        nsec = struct.unpack_from("<H", head, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", head, e_lfanew + 0x14)[0]
        opt = e_lfanew + 0x18
        magic = struct.unpack_from("<H", head, opt)[0]
        is64 = magic == 0x20B
        file_alignment = struct.unpack_from("<I", head, opt + 0x24)[0]
        size_of_headers = struct.unpack_from("<I", head, opt + 0x3C)[0]
        dd = opt + (0x70 if is64 else 0x60)
        num_dirs = struct.unpack_from("<I", head, dd - 4)[0]
        cert_offset = cert_size = 0
        if num_dirs > 4 and dd + 5 * 8 <= len(head):
            cert_offset, cert_size = struct.unpack_from("<II", head, dd + 4 * 8)
        sections = []
        sec_table = opt + opt_size
        for i in range(min(nsec, 96)):
            off = sec_table + i * 40
            if off + 40 > len(head):
                break
            raw_size, raw_ptr = struct.unpack_from("<II", head, off + 16)
            sections.append((raw_ptr, raw_size))
        return {"sections": sections, "size_of_headers": size_of_headers, "file_alignment": file_alignment,
                "cert_offset": cert_offset, "cert_size": cert_size, "is64": is64}
    except struct.error:
        return None


def pe_overlay_regions(sections: list[tuple[int, int]], size_of_headers: int, cert_offset: int,
                       cert_size: int, file_size: int, file_alignment: int = 0x200) -> dict[str, Any]:
    """Compute the overlay (data after the last section) excluding the Authenticode blob.

    Returns ``{"offset", "size", "regions": [(start, end)], "signature_excluded", "after_signature"}``.
    """
    end = 0
    for raw_ptr, raw_size in sections:
        if not raw_size:
            continue
        ptr = raw_ptr
        if file_alignment and file_alignment >= 0x200:
            ptr = (raw_ptr // 0x200) * 0x200  # loader rounds the pointer down
        end = max(end, ptr + raw_size)
    if end == 0:
        end = size_of_headers
    start = min(end, file_size)
    regions: list[tuple[int, int]] = []
    signature_excluded = False
    after_signature = 0
    cert_ok = cert_size > 0 and cert_offset >= start and cert_offset < file_size
    if cert_ok:
        signature_excluded = True
        if cert_offset > start:
            regions.append((start, cert_offset))
        cert_end = cert_offset + cert_size
        if cert_end < file_size:
            after_signature = file_size - cert_end
            regions.append((cert_end, file_size))
    elif file_size > start:
        regions.append((start, file_size))
    offset = regions[0][0] if regions else 0
    size = sum(e - s for s, e in regions)
    return {"offset": offset, "size": size, "regions": regions, "signature_excluded": signature_excluded,
            "after_signature": after_signature}


def read_regions(path: str, regions: list[tuple[int, int]], limit: int = 16 * 1024 * 1024) -> bytes:
    """Read (up to ``limit`` bytes of) the given file regions."""
    out = bytearray()
    try:
        with open(path, "rb") as fh:
            for start, end in regions:
                if len(out) >= limit:
                    break
                fh.seek(start)
                out += fh.read(min(end - start, limit - len(out)))
    except OSError:
        return b""
    return bytes(out)
