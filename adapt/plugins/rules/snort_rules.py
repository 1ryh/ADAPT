"""Snort rule generator (``snort_rules``) - Snort 2.9 and Snort 3 syntax.

Builds network rules from the observed (non-noise, non-whitelisted, preferably attributed)
traffic in ``ctx.report.network`` - or, when no traffic was observed at all (static-only
analysis), from medium/high-confidence network IOCs (``ioc_fallback`` option):

``dns``
    DNS query for a domain (UDP 53, standard query, label-encoded name
    ``|07|example|03|com|00|``).
``http_host``
    HTTP ``Host`` header.
``http_uri``
    distinctive request path (generic paths such as ``/`` or ``/favicon.ico`` are skipped)
    together with the method (when unique) and the ``Host`` header.
``http_user_agent``
    non-generic ``User-Agent`` header (browser / library / Windows component agents skipped).
``tls_sni``
    TLS client hello carrying the server name.  Observed JA3 hashes are only listed in a
    comment line: Snort has no native JA3 support (use Suricata ``ja3.hash`` or Zeek).
``ip``
    connection attempts to public, non-whitelisted IPs (``rules.snort.include_ip_rules``).
``payload``
    distinctive printable string of a non-HTTP/TLS payload (``Connection.payload_preview``).

``rules.snort.version`` selects ``2`` (Snort 2.9: content modifiers as separate options,
``http_header`` / ``http_uri`` content modifiers, ``metadata:service``), ``3`` (Snort 3:
sticky buffers such as ``http_uri;`` / ``http_header:field host;``, comma separated content
modifiers, ``service:`` option) or ``both``.  ``GeneratedRule.rule_type`` is ``snort2`` /
``snort3``; the rules of a sample go to ``<sample>_snort2.rules`` and ``<sample>_snort3.rules``.

``GeneratedRule.name`` is ``<kind>:<indicator>`` and the SID is deterministic:
``rules.snort.sid_base + crc32(name) % 899999`` (linear probing on collisions inside one
generation; :meth:`SnortRuleGenerator.render_file` also renumbers colliding SIDs of different
rules in combined multi-sample files).  Every rule must pass the built-in syntax checker
(:func:`check_rule`); when a Snort binary (``tools.snort`` / PATH / ``C:\\Snort\\bin``) and a
configuration are available, the rules are additionally tested with ``snort -T``.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import tempfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlsplit

from adapt.core.models import GeneratedRule
from adapt.core.plugin import PluginOption, RuleGenerator
from adapt.core.utils import is_ip, run_command

from adapt.plugins.rules import _common as C

#: rule kinds in output / SID assignment order (``rule_kinds`` option)
KINDS = ("dns", "http_host", "http_uri", "http_user_agent", "tls_sni", "ip", "payload")
#: SIDs are ``sid_base + crc32("<kind>:<indicator>") % SID_SPAN``
SID_SPAN = 899999
DEFAULT_CLASSTYPE = "trojan-activity"
VERSION_LABELS = {2: "2.9", 3: "3"}
# priority option per verdict (0: keep the classtype's priority)
_VERDICT_PRIORITY = {"malicious": 0, "suspicious": 2, "unknown": 3, "clean": 4, "benign": 4}

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MSG_BAD_RE = re.compile(r"[^A-Za-z0-9 ._:/@=?&%+~#,-]")
_CLASSTYPE_RE = re.compile(r"^[a-z0-9_-]+$")
_REFERENCE_RE = re.compile(r"^[A-Za-z0-9._~:/?#@!&*+=%-]{3,200}$")
_JA3_RE = re.compile(r"^[0-9a-f]{32}$")
_URI_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{3,40}$")
_SID_RE = re.compile(r"(?<![A-Za-z0-9_])sid\s*:\s*(\d+)\s*;")

#: printable characters that are nevertheless written as ``|HH|`` inside content strings
_HEX_CHARS = frozenset(b'";\\|:')

#: conservative subset of the default ``HTTP_PORTS`` variable of Snort 2.9 / Snort 3
_STANDARD_HTTP_PORTS = frozenset({
    80, 81, 311, 591, 593, 901, 1220, 1414, 2301, 2381, 2809, 3128, 3702, 5250, 7001, 7777, 7779, 8000,
    8008, 8028, 8080, 8088, 8090, 8118, 8123, 8180, 8181, 8243, 8280, 8800, 8888, 8899, 9000, 9080, 9090,
    9091, 9443, 9999, 11371,
})

#: (protocol, port) of infrastructure traffic never used for IP / payload rules
_IGNORED_CONN_PORTS = frozenset({
    ("udp", 53), ("tcp", 53), ("tcp", 853), ("udp", 123), ("udp", 137), ("udp", 138), ("udp", 5353),
    ("udp", 1900), ("udp", 67), ("udp", 68), ("udp", 5355), ("udp", 3702),
})

#: user agents of browsers, scripting libraries and Windows components (too generic for rules)
_GENERIC_UA_RE = re.compile(
    r"(?i)^(?:mozilla/|opera/|curl/|libcurl|wget/|python-requests/|python-urllib/|python/|aiohttp/|"
    r"go-http-client/|java/|okhttp/|dalvik/|apache-httpclient/|axios/|node-fetch/|undici|"
    r"microsoft-cryptoapi/|microsoft bits/|microsoft-delivery-optimization/|microsoft-webdav|"
    r"microsoft ncsi|microsoft-windows|microsoft office|microsoft-symbol-server/|windows-update-agent|"
    r"windowspowershell/|powershell/|winhttp|wininet|ms-webservices|msdw|msie|cortana|wsdapi|upnp|"
    r"dmhttp|ocsp|nsis_inetc|bits/)")

#: request paths too generic to identify a sample
_GENERIC_PATHS = frozenset({
    "/", "/index.html", "/index.htm", "/index.php", "/index.asp", "/index.aspx", "/default.aspx",
    "/default.asp", "/default.htm", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
    "/wpad.dat", "/ncsi.txt", "/connecttest.txt", "/redirect", "/generate_204", "/gen_204", "/success.txt",
    "/canonical.html", "/hotspot-detect.html", "/library/test/success.html", "/api", "/login",
})

#: application protocols whose payloads are covered by other kinds (or are generic)
_SKIP_PAYLOAD_PROTOCOLS = frozenset({
    "http", "https", "http2", "tls", "ssl", "dns", "mdns", "llmnr", "quic", "smb", "smb2", "netbios",
    "ntp", "ldap", "kerberos", "rdp", "ssh", "smtp", "imap", "pop3", "ftp", "dhcp", "ssdp", "snmp",
})
_PROTOCOL_PREFIXES = (
    b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"TRACE ",
    b"PROPFIND ", b"HTTP/", b"PRI * HTTP/2", b"SSH-", b"EHLO", b"HELO", b"MAIL FROM", b"RCPT TO",
    b"STARTTLS", b"USER ", b"PASS ", b"AUTH ", b"220 ", b"220-", b"* OK", b"+OK", b"RTSP/", b"SIP/2.0",
    b"NOTIFY ", b"M-SEARCH ",
)

#: Snort binaries looked for when ``tools.snort`` is not configured and snort is not on PATH
_SNORT_CANDIDATES = (r"C:\Snort\bin\snort.exe", r"C:\Program Files\Snort\bin\snort.exe")


# --------------------------------------------------------------------------
# building blocks (module level so they can be unit tested)
# --------------------------------------------------------------------------


def parse_versions(value: Any) -> tuple[int, ...]:
    """``rules.snort.version`` -> ``(2,)``, ``(3,)`` or ``(2, 3)`` (``both`` / unknown values)."""
    text = str(value if value is not None else "both").strip().lower().replace(" ", "")
    if text.startswith("snort"):
        text = text[5:].lstrip("_-")
    if text in ("", "both", "all", "2,3", "3,2", "2+3", "2|3", "2and3"):
        return (2, 3)
    if text.startswith("3"):
        return (3,)
    if text.startswith("2"):
        return (2,)
    return (2, 3)


def snort_content(value: Any) -> str:
    """Body of a Snort ``content:"..."`` string: printable ASCII verbatim, everything else -
    plus ``" ; \\ | :`` - as ``|HH HH|`` hex blocks."""
    data = value.encode("utf-8") if isinstance(value, str) else bytes(value or b"")
    out: list[str] = []
    hex_block: list[str] = []
    for byte in data:
        if 0x20 <= byte < 0x7F and byte not in _HEX_CHARS:
            if hex_block:
                out.append("|" + " ".join(hex_block) + "|")
                hex_block = []
            out.append(chr(byte))
        else:
            hex_block.append(f"{byte:02X}")
    if hex_block:
        out.append("|" + " ".join(hex_block) + "|")
    return "".join(out)


def _ascii_domain(domain: str) -> str:
    name = str(domain or "").strip().rstrip(".").lower()
    if not name.isascii():
        name = name.encode("idna").decode("ascii")
    return name


def encode_dns_labels(domain: str) -> str:
    """DNS wire format of ``domain`` as Snort content: ``|07|example|03|com|00|``."""
    labels = _ascii_domain(domain).split(".")
    if not labels or any(not label or len(label) > 63 for label in labels):
        raise ValueError(f"invalid domain name {domain!r}")
    parts = []
    for label in labels:
        parts.append(f"|{len(label):02X}|")
        parts.append(snort_content(label))
    parts.append("|00|")
    return "".join(parts)


def sni_content(server_name: str) -> str:
    """Bytes preceding and forming the host name in a TLS SNI extension:
    name type ``00``, 2-byte length, name (``|00 00 11|adapttest.invalid``)."""
    name = _ascii_domain(server_name)
    size = len(name.encode("ascii"))
    if not 0 < size <= 255:
        raise ValueError(f"invalid server name {server_name!r}")
    return f"|00 {size >> 8:02X} {size & 0xFF:02X}|" + snort_content(name)


def sid_for(name: str, base: int, used: Optional[dict[int, str]] = None) -> int:
    """Deterministic SID of rule ``name`` (``<kind>:<indicator>``); probes linearly past SIDs
    already taken by other names in ``used`` (which is updated)."""
    start = zlib.crc32(name.encode("utf-8")) % SID_SPAN
    for step in range(SID_SPAN):
        sid = base + (start + step) % SID_SPAN
        if used is None:
            return sid
        owner = used.get(sid)
        if owner is None or owner == name:
            used[sid] = name
            return sid
    raise ValueError("SID range exhausted")


def rule_msg(stem: str, kind: str, indicator: str, max_length: int = 120) -> str:
    """``ADAPT <stem> <kind> <indicator>`` restricted to characters that are safe in ``msg``."""
    text = _MSG_BAD_RE.sub("_", f"ADAPT {stem} {kind} {indicator}")
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_length:
        text = text[:max_length - 3].rstrip() + "..."
    return text


def printable_payload(data: bytes, min_length: int = 8, max_length: int = 64) -> Optional[tuple[int, bytes]]:
    """``(offset, bytes)`` of the longest distinctive printable run of ``data`` (at least
    ``min_length`` characters with 4+ letters and 4+ distinct characters), capped at ``max_length``."""
    best: Optional[tuple[int, bytes]] = None
    for match in re.finditer(rb"[\x20-\x7e]{%d,}" % max(1, min_length), data):
        run = match.group(0)
        start = match.start() + (len(run) - len(run.lstrip(b" ")))
        run = run.strip(b" ")
        if len(run) < min_length:
            continue
        letters = sum(1 for b in run if 65 <= b <= 90 or 97 <= b <= 122)
        if letters < 4 or len(set(run)) < 4:
            continue
        if best is None or len(run) > len(best[1]):
            best = (start, run)
    if best is None:
        return None
    return best[0], best[1][:max_length].rstrip(b" ")


def port_expr(ports: Iterable[Any], default: str = "any", limit: int = 8) -> str:
    """Snort port expression for the observed ports (single port, ``[a,b]`` list or ``default``)."""
    values: set[int] = set()
    for port in ports or ():
        try:
            number = int(port)
        except (TypeError, ValueError):
            continue
        if 0 < number <= 65535:
            values.add(number)
    if not values:
        return default
    if len(values) > limit:
        return "any"
    ordered = sorted(values)
    return str(ordered[0]) if len(ordered) == 1 else "[" + ",".join(map(str, ordered)) + "]"


def http_port_expr(ports: Iterable[Any]) -> str:
    """``$HTTP_PORTS`` when all observed ports are standard HTTP ports, else the explicit ports."""
    values = {p for p in (_int(x) for x in (ports or ())) if 0 < p <= 65535} or {80}
    if values <= _STANDARD_HTTP_PORTS:
        return "$HTTP_PORTS"
    return port_expr(values)


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _known_protocol(data: bytes) -> bool:
    """Payload starts like a well-known (non-sample-specific) protocol."""
    head = data[:16]
    upper = head.upper()
    if any(upper.startswith(prefix) for prefix in _PROTOCOL_PREFIXES):
        return True
    if len(head) >= 2 and head[0] in (0x14, 0x15, 0x16, 0x17) and head[1] == 0x03:  # TLS records
        return True
    return b"SMB" in head[:8]


# --------------------------------------------------------------------------
# built-in syntax checker
# --------------------------------------------------------------------------

_ACTIONS = {
    2: frozenset({"alert", "log", "pass", "activate", "dynamic", "drop", "reject", "sdrop"}),
    3: frozenset({"alert", "block", "drop", "log", "pass", "react", "reject", "rewrite"}),
}
_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "ip"})
_SERVICES3 = frozenset({
    "http", "http2", "http3", "ssl", "tls", "dns", "smtp", "ftp", "ftp-data", "ssh", "smb", "sip", "imap",
    "pop3", "telnet", "dcerpc", "netbios-ssn", "file", "modbus", "dnp3", "gtp", "sunrpc", "mms", "s7commplus",
    "iec104", "cip", "enip", "rdp", "mqtt", "quic",
})
_COMMON_OPTIONS = frozenset({
    "msg", "reference", "gid", "sid", "rev", "classtype", "priority", "metadata", "content", "pcre",
    "isdataat", "dsize", "byte_test", "byte_jump", "byte_extract", "byte_math", "base64_decode", "base64_data",
    "file_data", "pkt_data", "asn1", "cvs", "flow", "flowbits", "flags", "fragbits", "fragoffset", "ttl", "tos",
    "id", "ipopts", "ip_proto", "itype", "icode", "icmp_id", "icmp_seq", "seq", "ack", "window", "sameip",
    "stream_reassemble", "stream_size", "detection_filter", "tag", "replace", "rpc", "ssl_state",
    "ssl_version", "dce_iface", "dce_opnum", "dce_stub_data", "sip_method", "sip_stat_code", "sip_header",
    "sip_body", "gtp_type", "gtp_info", "gtp_version", "dnp3_func", "dnp3_obj", "dnp3_ind", "dnp3_data",
    "modbus_func", "modbus_unit", "modbus_data", "http_uri", "http_raw_uri", "http_header", "http_raw_header",
    "http_method", "http_cookie", "http_raw_cookie", "http_client_body", "http_stat_code", "http_stat_msg",
    "sd_pattern",
})
_OPTIONS = {
    2: _COMMON_OPTIONS | {
        "nocase", "rawbytes", "depth", "offset", "distance", "within", "fast_pattern", "uricontent", "urilen",
        "http_encode", "protected_content", "hash", "length", "ftpbounce", "logto", "session", "resp", "react",
        "activates", "activated_by", "count", "threshold", "appid",
    },
    3: _COMMON_OPTIONS | {
        "service", "rem", "regex", "bufferlen", "ber_data", "ber_skip", "md5", "sha256", "sha512", "so", "soid",
        "target", "js_data", "vba_data", "file_type", "file_meta", "raw_data", "http_raw_body", "http_version",
        "http_trailer", "http_raw_trailer", "http_true_ip", "http_param", "http_raw_request", "http_raw_status",
        "http_version_match", "http_num_headers", "http_num_trailers", "http_num_cookies", "http_header_test",
        "http_trailer_test", "http_max_header_line", "http_max_trailer_line", "s7commplus_func",
        "s7commplus_opcode", "s7commplus_content", "cip_attribute", "cip_class", "cip_conn_path_class",
        "cip_instance", "cip_req", "cip_rsp", "cip_service", "cip_status", "enip_command", "enip_req", "enip_rsp",
        "iec104_apci_type", "iec104_asdu_func", "mms_func", "mms_data", "appids",
    },
}
#: Snort 2.9 content modifiers (separate options that apply to the preceding content)
_V2_MODIFIERS = frozenset({
    "nocase", "rawbytes", "depth", "offset", "distance", "within", "fast_pattern", "http_client_body",
    "http_cookie", "http_raw_cookie", "http_header", "http_raw_header", "http_method", "http_uri",
    "http_raw_uri", "http_stat_code", "http_stat_msg",
})
_V2_NO_FAST_PATTERN = frozenset({"http_cookie", "http_raw_uri", "http_raw_header", "http_raw_cookie",
                                 "http_method", "http_stat_code", "http_stat_msg"})
#: Snort 2.9 style modifiers that Snort 3 only accepts inside ``content:"...",<modifier>``
_V3_INLINE_ONLY = frozenset({"nocase", "rawbytes", "depth", "offset", "distance", "within", "fast_pattern"})
#: Snort 3 sticky buffers (must be followed by a payload option)
_V3_STICKY = frozenset({
    "http_uri", "http_raw_uri", "http_header", "http_raw_header", "http_method", "http_cookie",
    "http_raw_cookie", "http_client_body", "http_raw_body", "http_stat_code", "http_stat_msg", "http_version",
    "http_trailer", "http_raw_trailer", "http_true_ip", "http_param", "http_raw_request", "http_raw_status",
    "pkt_data", "raw_data", "file_data", "js_data", "vba_data", "base64_data", "dce_stub_data", "sip_header",
    "sip_body",
})
_V3_PAYLOAD = frozenset({"content", "pcre", "regex", "bufferlen", "isdataat", "byte_test", "byte_jump",
                         "byte_extract", "byte_math", "base64_decode", "ber_data", "ber_skip", "sd_pattern",
                         "md5", "sha256", "sha512", "asn1"})
_V3_URI_PARTS = frozenset({"scheme", "host", "port", "path", "query", "fragment", "request", "with_header",
                           "with_body", "with_trailer"})
_FLOW_VALUES = frozenset({"to_client", "to_server", "from_client", "from_server", "established",
                          "not_established", "stateless", "no_stream", "only_stream", "no_frag", "only_frag"})
_SSL_STATES = frozenset({"client_hello", "server_hello", "client_keyx", "server_keyx", "unknown"})
_CONTENT_ESCAPABLE = frozenset(';"\\|:')

_HEADER_RE = re.compile(
    r"^(?P<action>[^\s(]+)\s+(?P<proto>[^\s(]+)\s+(?P<src>[^\s(]+)\s+(?P<sport>[^\s(]+)\s+(?P<dir>[^\s(]+)"
    r"\s+(?P<dst>[^\s(]+)\s+(?P<dport>[^\s(]+)\s*\((?P<body>.*)\)$", re.S)
_SHORT_HEADER_RE = re.compile(r"^(?P<action>[^\s(]+)\s+(?P<proto>[^\s(]+)\s*\((?P<body>.*)\)$", re.S)
_OPTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]*$")
_VAR_RE = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")
_QUOTED_RE = re.compile(r'^"(?:[^"\\]|\\.)*"$', re.S)
_FLAGS_RE = re.compile(r"^[!*+]?[FSRPAUCE012]+(?:,[FSRPAUCE12]+)?$")
_V3_CONTENT_MOD_RE = re.compile(
    r"^(?:fast_pattern|nocase|(?:depth|offset|distance|within|fast_pattern_offset|fast_pattern_length)"
    r"\s+-?[A-Za-z0-9_]+)$")
_NUMBER_OR_VAR_RE = re.compile(r"^(?:-?\d+|[A-Za-z_][A-Za-z0-9_]*)$")
_METADATA_ENTRY_RE = re.compile(r'^[A-Za-z0-9_.-]+(?:\s+[^,;"]+)?$')
_SERVICE_LIST_RE = re.compile(r"^[a-z0-9_-]+(?:\s*,\s*[a-z0-9_-]+)*$")
_REFERENCE_OPT_RE = re.compile(r'^[A-Za-z0-9_-]+\s*,\s*[^\s";]+$')
_BYTE_TEST_OP_RE = re.compile(r"^!?(?:<=|>=|<|>|=|&|\^)$")
_DSIZE_RE = re.compile(r"^(?:<=|>=|<|>|!|=)?\s*\d+(?:\s*<=?>\s*\d+)?$")
_ISDATAAT_RE = re.compile(r"^!?\s*\d+(?:\s*,\s*(?:relative|rawbytes))*$")


def _split_list(text: str) -> list[str]:
    """Split a Snort address / port list body on commas outside nested brackets."""
    parts, depth, current = [], 0, []
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    parts.append("".join(current).strip())
    return parts


def _valid_address(token: str) -> bool:
    text = token[1:] if token.startswith("!") else token
    if text.startswith("[") and text.endswith("]"):
        parts = _split_list(text[1:-1])
        return bool(parts) and all(part and _valid_address(part) for part in parts)
    if text == "any" or _VAR_RE.match(text):
        return True
    address, _sep, prefix = text.partition("/")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if prefix:
        return prefix.isdigit() and int(prefix) <= (32 if ip.version == 4 else 128)
    return True


def _valid_port(token: str) -> bool:
    text = token[1:] if token.startswith("!") else token
    if text.startswith("[") and text.endswith("]"):
        parts = _split_list(text[1:-1])
        return bool(parts) and all(part and _valid_port(part) for part in parts)
    if text == "any" or _VAR_RE.match(text):
        return True
    match = re.fullmatch(r"(\d{0,5}):(\d{0,5})", text)
    if match:
        low, high = match.groups()
        if not low and not high:
            return False
        if (low and int(low) > 65535) or (high and int(high) > 65535):
            return False
        return not (low and high and int(low) > int(high))
    return text.isdigit() and int(text) <= 65535


def split_options(body: str) -> tuple[list[str], list[str]]:
    """Split the option part of a rule on ``;`` outside quoted strings -> ``(options, errors)``."""
    options: list[str] = []
    errors: list[str] = []
    current: list[str] = []
    in_quote = False
    i = 0
    while i < len(body):
        ch = body[i]
        if in_quote:
            if ch == "\\" and i + 1 < len(body):
                current.append(body[i:i + 2])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            current.append(ch)
        elif ch == '"':
            in_quote = True
            current.append(ch)
        elif ch == ";":
            options.append("".join(current))
            current = []
        else:
            if ch in "()":
                errors.append(f"unbalanced parentheses (unquoted '{ch}' in the options)")
            current.append(ch)
        i += 1
    if in_quote:
        errors.append("unbalanced quotes")
    rest = "".join(current).strip()
    if rest and not in_quote:
        errors.append(f"option '{rest[:40]}' is not terminated with ';'")
    return options, errors


def _split_quoted(value: str) -> tuple[Optional[str], str, list[str]]:
    """``(inner, rest, errors)`` of a value that starts with an optionally negated quoted string."""
    text = value.strip()
    if text.startswith("!"):
        text = text[1:].lstrip()
    if not text.startswith('"'):
        return None, value, ["value must be a quoted string"]
    i = 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == '"':
            return text[1:i], text[i + 1:], []
        i += 1
    return None, "", ["unterminated quoted string"]


def _content_string_errors(inner: str) -> list[str]:
    """Errors of the body of a ``content`` string (hex blocks, escapes, raw special characters)."""
    if inner == "":
        return ["empty content string"]
    errors: list[str] = []
    in_hex = False
    digits = 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_hex:
            if ch == "|":
                if digits == 0 or digits % 2:
                    errors.append("invalid hex block in content (odd number of / no hex digits)")
                in_hex, digits = False, 0
            elif ch in "0123456789abcdefABCDEF":
                digits += 1
            elif ch != " ":
                errors.append(f"invalid character {ch!r} in a content hex block")
                return errors
            i += 1
            continue
        if ch == "|":
            in_hex = True
        elif ch == "\\":
            nxt = inner[i + 1:i + 2]
            if not nxt or nxt not in _CONTENT_ESCAPABLE:
                errors.append(f"invalid escape '\\{nxt}' in content")
            i += 2
            continue
        elif ch == ";":
            errors.append("unescaped ';' in content")
        elif ch == '"':
            errors.append("unescaped '\"' in content")
        elif not 0x20 <= ord(ch) < 0x7F:
            errors.append("non-printable character in content (use |HH| hex)")
        i += 1
    if in_hex:
        errors.append("unterminated '|' hex block in content")
    return errors


def _check_header(match: re.Match, version: int) -> list[str]:
    errors = []
    proto = match["proto"].lower()
    allowed = _PROTOCOLS | _SERVICES3 if version == 3 else _PROTOCOLS
    if proto not in allowed:
        errors.append(f"invalid protocol '{match['proto']}' for Snort {VERSION_LABELS[version]}")
    if match["dir"] not in ("->", "<>"):
        errors.append(f"invalid direction '{match['dir']}' (expected -> or <>)")
    for key in ("src", "dst"):
        if not _valid_address(match[key]):
            errors.append(f"invalid {key} address '{match[key]}'")
    for key in ("sport", "dport"):
        if not _valid_port(match[key]):
            errors.append(f"invalid {key[0]}rc port '{match[key]}'" if key == "sport"
                          else f"invalid dst port '{match[key]}'")
    return errors


def _check_value(name: str, value: str, version: int) -> list[str]:  # noqa: C901 - flat option table
    """Errors of single-option values (content and modifiers are handled by the caller)."""
    errors: list[str] = []
    if name == "msg":
        if not _QUOTED_RE.match(value):
            errors.append("msg must be a quoted string")
        elif re.search(r'(?<!\\);', value[1:-1]):
            errors.append("unescaped ';' in msg")
    elif name in ("sid", "rev", "gid", "priority"):
        if not value.isdigit() or int(value) <= 0:
            errors.append(f"{name} must be a positive integer")
    elif name == "classtype":
        if not _CLASSTYPE_RE.match(value):
            errors.append(f"invalid classtype '{value}'")
    elif name == "reference":
        if not _REFERENCE_OPT_RE.match(value):
            errors.append(f"invalid reference '{value[:40]}'")
    elif name == "metadata":
        entries = [e.strip() for e in value.split(",")]
        if not value or any(not _METADATA_ENTRY_RE.match(e) for e in entries):
            errors.append("invalid metadata (expected 'key value, key value')")
        elif version == 3 and any(e.split()[0].lower() == "service" for e in entries):
            errors.append("Snort 3 uses the service option instead of metadata:service")
    elif name == "service":
        if not _SERVICE_LIST_RE.match(value):
            errors.append(f"invalid service list '{value}'")
    elif name == "flow":
        parts = [p.strip().lower() for p in value.split(",")]
        if not value or any(p not in _FLOW_VALUES for p in parts):
            errors.append(f"invalid flow '{value}'")
        elif {"to_server", "to_client"} <= set(parts) or {"from_server", "from_client"} <= set(parts):
            errors.append(f"contradicting flow directions '{value}'")
    elif name == "ssl_state":
        parts = [p.strip().lower().lstrip("!") for p in re.split(r"[,|]", value)]
        if not value or any(p not in _SSL_STATES for p in parts):
            errors.append(f"invalid ssl_state '{value}'")
    elif name == "flags":
        if not _FLAGS_RE.match(value.replace(" ", "")):
            errors.append(f"invalid flags '{value}'")
    elif name == "byte_test":
        parts = [p.strip() for p in value.split(",")]
        if len(parts) < 4 or not all(parts[:4]) or not _BYTE_TEST_OP_RE.match(parts[1]):
            errors.append(f"invalid byte_test '{value}'")
    elif name == "dsize":
        if not _DSIZE_RE.match(value):
            errors.append(f"invalid dsize '{value}'")
    elif name == "isdataat":
        if not _ISDATAAT_RE.match(value):
            errors.append(f"invalid isdataat '{value}'")
    elif name in ("pcre", "uricontent", "protected_content"):
        quoted, _rest, errs = _split_quoted(value)
        if quoted is None:
            errors.extend(f"{name}: {e}" for e in errs)
    return errors


def _rule_errors(line: str, version: Any = 3) -> list[str]:  # noqa: C901 - one pass over all options
    text = (line or "").strip()
    version = 3 if str(version).strip().lower().lstrip("snort").startswith("3") else 2
    label = VERSION_LABELS[version]
    if not text:
        return ["empty rule"]
    if "\n" in text or "\r" in text:
        return ["a rule must be written on one line"]
    match = _HEADER_RE.match(text)
    errors: list[str] = []
    if match:
        if match["action"].lower() not in _ACTIONS[version]:
            errors.append(f"invalid action '{match['action']}' for Snort {label}")
        errors.extend(_check_header(match, version))
    else:
        short = _SHORT_HEADER_RE.match(text)
        if not short:
            return ["malformed rule header or unbalanced parentheses "
                    "(expected 'action proto src sport -> dst dport (options)')"]
        if version == 2 or short["proto"].lower() not in _SERVICES3:
            return [f"malformed rule header for Snort {label} (expected 'action proto src sport -> dst dport')"]
        if short["action"].lower() not in _ACTIONS[version]:
            errors.append(f"invalid action '{short['action']}' for Snort {label}")
        match = short

    options, split_errors = split_options(match["body"])
    errors.extend(split_errors)
    if split_errors:
        return errors
    counts: Counter = Counter()
    have_content = False
    content_mods: set[str] = set()
    pending_sticky = ""
    fast_patterns = 0

    def close_content() -> None:
        if version == 2 and "fast_pattern" in content_mods and content_mods & _V2_NO_FAST_PATTERN:
            errors.append("fast_pattern cannot be used with " + ", ".join(sorted(content_mods & _V2_NO_FAST_PATTERN)))

    for raw in options:
        option = raw.strip()
        if not option:
            errors.append("empty option (';;')")
            continue
        name, has_value, value = option.partition(":")
        name, value = name.strip().lower(), value.strip()
        if not _OPTION_NAME_RE.match(name):
            errors.append(f"invalid option name '{name[:30]}'")
            continue
        if version == 2 and name == "service":
            errors.append("the service option is Snort 3 syntax (Snort 2.9 uses metadata:service)")
            continue
        if version == 3 and name in _V3_INLINE_ONLY:
            errors.append(f"Snort 3 content modifiers belong inside the content option "
                          f"(content:\"...\",{name}) - '{name};' is Snort 2.9 syntax")
            continue
        if name not in _OPTIONS[version]:
            errors.append(f"unknown Snort {label} rule option '{name}'")
            continue
        counts[name] += 1

        if name == "content":
            close_content()
            content_mods = set()
            inner, rest, errs = _split_quoted(value)
            if inner is None:
                errors.extend(f"content: {e}" for e in errs)
                continue
            errors.extend(_content_string_errors(inner))
            rest = rest.strip()
            if version == 2:
                if rest:
                    errors.append("Snort 2.9 content modifiers must be separate options (content:\"...\"; nocase;)")
            elif rest:
                if not rest.startswith(","):
                    errors.append(f"unexpected text after the content string: '{rest[:30]}'")
                else:
                    for modifier in (m.strip() for m in rest[1:].split(",")):
                        if not _V3_CONTENT_MOD_RE.match(modifier):
                            errors.append(f"invalid Snort 3 content modifier '{modifier[:30]}'")
                        elif modifier == "fast_pattern":
                            fast_patterns += 1
                        elif modifier.startswith("depth ") and modifier.split()[1].isdigit() \
                                and int(modifier.split()[1]) < 1:
                            errors.append("content depth must be at least 1")
            have_content = True
            pending_sticky = ""
            continue

        if version == 2 and name in _V2_MODIFIERS:
            if not have_content:
                errors.append(f"'{name}' needs a preceding content option")
                continue
            content_mods.add(name)
            if name.startswith("http_") or name in ("nocase", "rawbytes"):
                if has_value:
                    errors.append(f"Snort 2.9 '{name}' takes no value"
                                  + (" (header field selection is Snort 3 syntax)" if name == "http_header" else ""))
            elif name in ("depth", "offset", "distance", "within"):
                if not _NUMBER_OR_VAR_RE.match(value):
                    errors.append(f"{name} needs a number")
                elif name == "depth" and value.lstrip("-").isdigit() and int(value) < 1:
                    errors.append("depth must be at least 1")
            elif name == "fast_pattern":
                fast_patterns += 1
                if has_value and not re.fullmatch(r"only|\d+\s*,\s*\d+", value):
                    errors.append(f"invalid fast_pattern value '{value}'")
            continue

        if version == 3 and name in _V3_STICKY:
            if pending_sticky:
                errors.append(f"sticky buffer '{pending_sticky}' is not followed by a content/pcre option")
            pending_sticky = name
            if has_value and value:
                parts = [p.strip() for p in value.split(",")]
                if name == "http_header":
                    bad = [p for p in parts if not (re.fullmatch(r"field\s+[A-Za-z0-9_-]+", p)
                                                    or p in ("request", "with_body", "with_trailer"))]
                elif name in ("http_uri", "http_raw_uri"):
                    bad = [p for p in parts if p not in _V3_URI_PARTS]
                elif name == "http_param":
                    bad = [] if _QUOTED_RE.match(parts[0]) else parts[:1]
                else:
                    bad = [p for p in parts if not re.fullmatch(r"[A-Za-z0-9_ -]+", p)]
                if bad:
                    errors.append(f"invalid {name} parameter '{bad[0][:30]}'")
            elif name == "http_param":
                errors.append("http_param needs a parameter name")
            continue

        if version == 3 and name in _V3_PAYLOAD:
            pending_sticky = ""
        errors.extend(_check_value(name, value, version))

    close_content()
    if pending_sticky:
        errors.append(f"sticky buffer '{pending_sticky}' is not followed by a content/pcre option")
    for required in ("msg", "sid", "rev"):
        if counts[required] == 0:
            errors.append(f"missing required option '{required}'")
    for single in ("msg", "sid", "rev", "gid", "classtype", "priority", "flow", "service"):
        if counts[single] > 1:
            errors.append(f"option '{single}' used more than once")
    if fast_patterns > 1:
        errors.append("fast_pattern used more than once")
    return errors


def check_rule(line: str, version: Any = 3) -> tuple[bool, str]:
    """Built-in syntax check of one rule line (Snort ``2``/``2.9`` or ``3``) -> ``(ok, message)``."""
    errors = _rule_errors(line, version)
    if errors:
        return False, "; ".join(dict.fromkeys(errors))
    return True, "ok"


def check_rules_text(text: str, version: Any = 3) -> list[str]:
    """Check every rule line of a ``.rules`` file (blank and ``#`` lines are skipped);
    returns ``["line N: error", ...]`` including duplicate SIDs (empty list = all good)."""
    problems: list[str] = []
    sids: dict[int, int] = {}
    for number, raw in enumerate(str(text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        ok, message = check_rule(line, version)
        if not ok:
            problems.append(f"line {number}: {message}")
        found = _SID_RE.search(line)
        if found:
            sid = int(found.group(1))
            gid = re.search(r"(?<![A-Za-z0-9_])gid\s*:\s*(\d+)\s*;", line)
            key = sid if gid is None or gid.group(1) == "1" else -int(gid.group(1)) * 10**10 - sid
            if key in sids:
                problems.append(f"line {number}: duplicate sid {sid} (first used on line {sids[key]})")
            else:
                sids[key] = number
    return problems


def rule_line(content: str) -> str:
    """The rule line of a ``GeneratedRule.content`` (comment lines skipped)."""
    lines = [ln.strip() for ln in str(content or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    return lines[-1] if lines else ""


# --------------------------------------------------------------------------
# generator
# --------------------------------------------------------------------------


@dataclass
class _Cfg:
    versions: tuple[int, ...]
    sid_base: int
    classtype: str
    include_ip: bool
    prefer: bool
    kinds: set[str]
    max_per_kind: int
    include_payload: bool
    payload_min: int
    payload_max: int
    ioc_fallback: bool
    snort_test: bool
    snort_config: str
    sha256: str
    stem: str
    date: str
    reference: str
    markers: list[str] = field(default_factory=list)
    noise: frozenset = field(default_factory=frozenset)
    priority: int = 0


@dataclass
class Indicator:
    """One network indicator; ``GeneratedRule.name`` is ``<kind>:<value>``."""

    kind: str
    value: str
    sources: list[str] = field(default_factory=list)
    ports: set[int] = field(default_factory=set)
    protocols: set[str] = field(default_factory=set)
    host: str = ""                    # http_uri: Host header qualifier
    path: str = ""                    # http_uri: URI content
    methods: set[str] = field(default_factory=set)
    ja3: list[str] = field(default_factory=list)
    content: bytes = b""              # payload bytes
    offset: int = 0                   # payload offset

    @property
    def name(self) -> str:
        return f"{self.kind}:{self.value}"


@dataclass
class _Spec:
    proto: str
    dst: str
    dport: str
    body: list[str]
    service: str = ""
    display: str = ""
    comments: list[str] = field(default_factory=list)


class _Collector:
    def __init__(self, cfg: _Cfg):
        self.cfg = cfg
        self.items: dict[str, dict[str, Indicator]] = {kind: {} for kind in KINDS}

    def add(self, kind: str, value: str, source: str) -> Optional[Indicator]:
        if kind not in self.cfg.kinds or not value:
            return None
        bucket = self.items[kind]
        indicator = bucket.get(value)
        if indicator is None:
            if len(bucket) >= self.cfg.max_per_kind:
                return None
            indicator = bucket[value] = Indicator(kind, value)
        if source and source not in indicator.sources:
            indicator.sources.append(source)
        return indicator

    def ordered(self) -> list[Indicator]:
        return [ind for kind in KINDS for ind in sorted(self.items[kind].values(), key=lambda i: i.value)]


class SnortRuleGenerator(RuleGenerator):
    name = "snort_rules"
    title = "Snort rules"
    description = ("Snort 2.9 / Snort 3 rules for DNS queries, HTTP hosts, URIs and user agents, TLS SNI, "
                   "contacted IPs and distinctive payloads, with deterministic SIDs and a built-in syntax check.")
    rule_type = "snort"
    produces = ["snort2", "snort3"]
    file_extension = ".rules"
    order = 30
    version = "1.0"
    options = [
        PluginOption("prefer_attributed", "bool", True, "Prefer attributed observations",
                     "Use only traffic attributed to (or linked with) the sample's process tree when there is any."),
        PluginOption("rule_kinds", "list", list(KINDS), "Rule kinds",
                     "Rule kinds to generate: " + ", ".join(KINDS) + "."),
        PluginOption("max_rules_per_kind", "int", 25, "Maximum rules per kind", minimum=1, maximum=500),
        PluginOption("include_payload_rules", "bool", True, "Payload rules",
                     "Content rules from distinctive printable strings of non-HTTP/TLS payload previews."),
        PluginOption("payload_min_length", "int", 8, "Minimum payload string length",
                     "Minimum length of the printable payload string used in payload rules.", minimum=4,
                     maximum=64),
        PluginOption("ioc_fallback", "bool", True, "Use network IOCs without traffic",
                     "Use domain / URL / user agent / IP IOCs (medium or high confidence) when no network "
                     "traffic was observed (e.g. static-only analysis)."),
        PluginOption("snort_test", "bool", True, "Validate with snort -T",
                     "Test the rules with 'snort -T' when a Snort binary (tools.snort, PATH or C:\\Snort\\bin) and "
                     "a configuration are available."),
        PluginOption("snort_config", "path", "", "Snort configuration",
                     "snort.lua (Snort 3) or snort.conf (Snort 2.9) used by 'snort -T'; default: the "
                     "configuration next to the Snort binary."),
        PluginOption("priority_by_verdict", "bool", True, "Priority by verdict",
                     "Malicious samples keep the classtype's priority; rules of suspicious / unknown / clean "
                     "samples get priority 2 / 3 / 4."),
    ]

    # ------------------------------------------------------------------ API
    def generate(self, ctx) -> list[GeneratedRule]:
        cfg = self._config(ctx)
        collector = _Collector(cfg)
        observed = self._collect_traffic(ctx, cfg, collector)
        if not observed and cfg.ioc_fallback:
            self._collect_iocs(ctx, cfg, collector)
        used: dict[int, str] = {}
        rules: list[GeneratedRule] = []
        for indicator in collector.ordered():
            if ctx.cancelled:
                break
            sid = sid_for(indicator.name, cfg.sid_base, used)
            for version in cfg.versions:
                try:
                    rule = self._make_rule(ctx, cfg, indicator, version, sid)
                except Exception as exc:  # one odd indicator must not break the others
                    self.log.debug("rule for %s failed", indicator.name, exc_info=True)
                    C.warn(ctx, self, f"Snort {VERSION_LABELS[version]} {indicator.kind} rule for "
                                      f"{indicator.value!r} failed: {exc}")
                    continue
                if rule is not None:
                    rules.append(rule)
        if rules and cfg.snort_test and not ctx.cancelled:
            try:
                self._snort_test(ctx, cfg, rules)
            except Exception as exc:  # pragma: no cover - external tool
                self.log.debug("snort -T failed", exc_info=True)
                C.warn(ctx, self, f"snort -T could not be run: {exc}")
        return rules

    def output_files(self, rules: list[GeneratedRule]) -> dict[str, list[GeneratedRule]]:
        out: dict[str, list[GeneratedRule]] = {}
        for rule_type in ("snort2", "snort3"):
            subset = [r for r in rules if r.rule_type == rule_type]
            if subset:
                out[f"_{rule_type}.rules"] = subset
        other = [r for r in rules if r.rule_type not in ("snort2", "snort3")]
        if other:
            out[self.file_extension] = other
        return out

    def render_file(self, rules: list[GeneratedRule], header: str = "") -> str:
        """One rule per line (JA3 comments above their rule); SIDs that collide between different
        rules (combined multi-sample files) are moved to the next free SID."""
        used: dict[int, str] = {}
        seen: set[tuple[str, str]] = set()
        body: list[str] = []
        for rule in rules:
            key = (rule.rule_type, rule.name)
            content = str(rule.content or "").strip()
            if key in seen or not content:
                continue
            seen.add(key)
            lines = []
            for line in content.splitlines():
                found = None if line.lstrip().startswith("#") else _SID_RE.search(line)
                if found:
                    sid = int(found.group(1))
                    if used.get(sid, rule.name) != rule.name:
                        while used.get(sid, rule.name) != rule.name:
                            sid += 1
                        line = line[:found.start(1)] + str(sid) + line[found.end(1):]
                    used[sid] = rule.name
                lines.append(line)
            body.append("\n".join(lines))
        parts = [header.rstrip()] if header and header.strip() else []
        if body:
            parts.append("\n".join(body))
        return "\n\n".join(parts) + "\n"

    # -------------------------------------------------------------- config
    def _config(self, ctx) -> _Cfg:
        report = ctx.report
        classtype = str(C.setting(ctx, "snort.classtype") or "").strip().lower()
        reference = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", str(C.setting(ctx, "reference") or "").strip())
        kinds = {k.strip().lower() for k in C.as_list(self.opt("rule_kinds", list(KINDS)))} & set(KINDS)
        payload_min = C.opt_int(self, "payload_min_length", 8, 4, 64)
        return _Cfg(
            versions=parse_versions(C.setting(ctx, "snort.version")),
            sid_base=C.as_int(C.setting(ctx, "snort.sid_base"), 1000000, 1, 4_000_000_000),
            classtype=classtype if _CLASSTYPE_RE.match(classtype) else DEFAULT_CLASSTYPE,
            include_ip=C.as_bool(C.setting(ctx, "snort.include_ip_rules"), True),
            prefer=C.opt_bool(self, "prefer_attributed", True),
            kinds=kinds or set(KINDS),
            max_per_kind=C.opt_int(self, "max_rules_per_kind", 25, 1, 500),
            include_payload=C.opt_bool(self, "include_payload_rules", True),
            payload_min=payload_min,
            payload_max=max(64, payload_min),
            ioc_fallback=C.opt_bool(self, "ioc_fallback", True),
            snort_test=C.opt_bool(self, "snort_test", True),
            snort_config=str(self.opt("snort_config", "") or "").strip().strip('"'),
            sha256=C.sample_sha256(report),
            stem=C.rule_stem(report, 40),
            date=C.today().strftime("%Y_%m_%d"),
            reference=reference if _REFERENCE_RE.match(reference) else "",
            markers=C.private_markers(ctx),
            noise=C.noise_hosts(report),
            priority=_VERDICT_PRIORITY.get(C.verdict_info(report)[0], 3) if C.opt_bool(
                self, "priority_by_verdict", True) else 0,
        )

    # ------------------------------------------------------------- helpers
    def _acceptable(self, ctx, cfg: _Cfg, text: str) -> bool:
        """Text may be embedded in a rule (no analysis paths, user/host names, whitelisted hosts)."""
        if not text or _CONTROL_RE.search(text):
            return False
        if C.mentions_analysis_path(ctx, text) or C.contains_private(text, cfg.markers):
            return False
        if C.mentions_host(text, cfg.noise, parents=False):  # hosts seen only in background traffic
            return False
        return not C.mentions_whitelisted_host(ctx, text)

    def _add_domain(self, ctx, cfg: _Cfg, col: _Collector, value: Any, source: str, strict: bool = False) -> str:
        domain = C.usable_domain(ctx, value, strict)
        if domain and self._acceptable(ctx, cfg, domain):
            col.add("dns", domain, source)
            return domain
        return ""

    def _add_ip(self, ctx, cfg: _Cfg, col: _Collector, value: Any, proto: str, port: int, source: str) -> None:
        if not cfg.include_ip:
            return
        ip = C.usable_ip(ctx, value)
        if not ip:
            return
        indicator = col.add("ip", ip, source)
        if indicator is not None:
            indicator.protocols.add(proto if proto in ("tcp", "udp") else "tcp")
            if port:
                indicator.ports.add(port)

    def _uri_content(self, ctx, cfg: _Cfg, raw: Any) -> str:
        """Distinctive, normalised request path (``/gate.php``; ``/?key=`` for generic paths)."""
        text = str(raw or "").strip()
        if not text:
            return ""
        if "://" in text:
            try:
                parts = urlsplit(text)
            except ValueError:
                return ""
            path, query = parts.path, parts.query
        else:
            path, _sep, query = text.partition("?")
            path = path.split("#", 1)[0]
        path = unquote(path or "")
        if path and not path.startswith("/"):
            path = "/" + path
        if not path or path.lower() in _GENERIC_PATHS or len(path) < 4:
            key = query.split("&", 1)[0].split("=", 1)[0] if query else ""
            if not path or not _URI_KEY_RE.match(key):
                return ""
            path = f"{path}?{key}="
        if any(not 0x20 < ord(ch) < 0x7F for ch in path):
            return ""
        path = path[:80]
        return path if self._acceptable(ctx, cfg, path) else ""

    def _user_agent(self, ctx, cfg: _Cfg, value: Any) -> str:
        ua = str(value or "").strip()
        if not 6 <= len(ua) <= 256 or any(not 0x20 <= ord(ch) < 0x7F for ch in ua):
            return ""
        if _GENERIC_UA_RE.match(ua) or C.is_common_string(ua):
            return ""
        return ua if self._acceptable(ctx, cfg, ua) else ""

    @staticmethod
    def _header_value(headers: Any, name: str) -> str:
        if isinstance(headers, dict):
            for key, value in headers.items():
                if str(key).strip().lower() == name:
                    return str(value or "")
        return ""

    # ------------------------------------------------------------ collection
    def _collect_traffic(self, ctx, cfg: _Cfg, col: _Collector) -> bool:
        """Indicators of the observed traffic; returns whether any non-noise traffic was seen."""
        net = ctx.report.network
        observed = any(not C.is_noise(item) for item in list(net.dns) + list(net.http) + list(net.tls)
                       + list(net.connections))
        view = C.network_view(ctx, cfg.prefer)
        for record in view["dns"]:
            self._add_domain(ctx, cfg, col, record.query, "network.dns")
        for request in view["http"]:
            self._add_http(ctx, cfg, col, request)
        for session in view["tls"]:
            port = _int(session.dst_port) or 443
            self._add_sni(ctx, cfg, col, session.sni, port, session.ja3, "network.tls")
            if session.dst_ip:
                self._add_ip(ctx, cfg, col, session.dst_ip, "tcp", port, "network.tls")
        for conn in view["connections"]:
            proto = str(conn.protocol or "").lower()
            port = _int(conn.dst_port)
            if conn.domain:
                self._add_domain(ctx, cfg, col, conn.domain, "network.connections")
            if (proto, port) in _IGNORED_CONN_PORTS:
                continue
            self._add_ip(ctx, cfg, col, conn.dst_ip, proto, port, "network.connections")
            if cfg.include_payload:
                self._add_payload(ctx, cfg, col, conn, proto, port)
        return observed

    def _add_http(self, ctx, cfg: _Cfg, col: _Collector, request: Any) -> None:
        source = "network.http"
        host = C.normalize_domain(request.host) or C.url_host(request.url)
        host = C.usable_host(ctx, host) if host else ""
        if host and not self._acceptable(ctx, cfg, host):
            return
        url_port = 0
        try:
            if request.url and "://" in request.url:
                url_port = urlsplit(request.url).port or 0
        except ValueError:
            url_port = 0
        port = _int(request.dst_port) or url_port or 80
        method = str(request.method or "").strip().upper()
        if host:
            if C.valid_domain(host):
                self._add_domain(ctx, cfg, col, host, source)
            indicator = col.add("http_host", host, source)
            if indicator is not None:
                indicator.ports.add(port)
        path = self._uri_content(ctx, cfg, request.uri or request.url)
        if path:
            indicator = col.add("http_uri", f"{host}{path}", source)
            if indicator is not None:
                indicator.host, indicator.path = host, path
                indicator.ports.add(port)
                if re.fullmatch(r"[A-Z]{3,10}", method):
                    indicator.methods.add(method)
        ua = self._user_agent(ctx, cfg, request.user_agent or self._header_value(request.headers, "user-agent"))
        if ua:
            indicator = col.add("http_user_agent", ua, source)
            if indicator is not None:
                indicator.ports.add(port)
        dst_ip = request.dst_ip or (host if is_ip(host) else "")
        if dst_ip:
            self._add_ip(ctx, cfg, col, dst_ip, "tcp", port, source)

    def _add_sni(self, ctx, cfg: _Cfg, col: _Collector, sni: Any, port: int, ja3: Any, source: str) -> None:
        domain = self._add_domain(ctx, cfg, col, sni, source) if sni else ""
        if not domain:
            return
        indicator = col.add("tls_sni", domain, source)
        if indicator is None:
            return
        indicator.ports.add(port or 443)
        ja3 = str(ja3 or "").strip().lower()
        if _JA3_RE.match(ja3) and ja3 not in indicator.ja3:
            indicator.ja3.append(ja3)

    def _add_payload(self, ctx, cfg: _Cfg, col: _Collector, conn: Any, proto: str, port: int) -> None:
        preview = re.sub(r"[^0-9a-fA-F]", "", str(conn.payload_preview or ""))
        app = str(conn.app_protocol or "").strip().lower()
        if not preview or app in _SKIP_PAYLOAD_PROTOCOLS or proto not in ("tcp", "udp") or not port:
            return
        try:
            data = bytes.fromhex(preview[:len(preview) - len(preview) % 2])
        except ValueError:
            return
        if len(data) < cfg.payload_min or _known_protocol(data):
            return
        found = printable_payload(data, cfg.payload_min, cfg.payload_max)
        if found is None:
            return
        offset, chunk = found
        text = chunk.decode("ascii")
        if C.is_common_string(text) or not self._acceptable(ctx, cfg, text):
            return
        indicator = col.add("payload", f"{proto}/{port}/{text}", "network.connections")
        if indicator is not None:
            indicator.content, indicator.offset = chunk, offset
            indicator.protocols.add(proto)
            indicator.ports.add(port)

    def _collect_iocs(self, ctx, cfg: _Cfg, col: _Collector) -> None:
        """Static fallback: medium/high-confidence network IOCs (no traffic observed)."""
        report = ctx.report
        for ioc in C.ioc_list(report, "domain", "medium"):
            self._add_domain(ctx, cfg, col, ioc.value, "ioc:domain", strict=True)
        for ioc in C.ioc_list(report, "url", "medium"):
            url = str(ioc.value or "").strip()
            if not C.usable_url(ctx, url):
                continue
            try:
                parts = urlsplit(url if "://" in url else "http://" + url)
                port = parts.port or 0
            except ValueError:
                continue
            scheme = (parts.scheme or "http").lower()
            host = C.usable_host(ctx, parts.hostname or "", strict=True)
            if not host or not self._acceptable(ctx, cfg, host):
                continue
            if C.valid_domain(host):
                self._add_domain(ctx, cfg, col, host, "ioc:url", strict=True)
            if scheme == "http":
                indicator = col.add("http_host", host, "ioc:url")
                if indicator is not None:
                    indicator.ports.add(port or 80)
                path = self._uri_content(ctx, cfg, url)
                if path:
                    indicator = col.add("http_uri", f"{host}{path}", "ioc:url")
                    if indicator is not None:
                        indicator.host, indicator.path = host, path
                        indicator.ports.add(port or 80)
            elif scheme == "https" and C.valid_domain(host):
                self._add_sni(ctx, cfg, col, host, port or 443, "", "ioc:url")
            if is_ip(host):
                self._add_ip(ctx, cfg, col, host, "tcp", port, "ioc:url")
        for ioc in C.ioc_list(report, "user_agent", "medium"):
            ua = self._user_agent(ctx, cfg, ioc.value)
            if ua:
                col.add("http_user_agent", ua, "ioc:user_agent")
        for ioc in C.ioc_list(report, "ip", "medium"):
            self._add_ip(ctx, cfg, col, ioc.value, "tcp", 0, "ioc:ip")

    # ------------------------------------------------------------- builders
    def _build_dns(self, cfg: _Cfg, ind: Indicator, version: int) -> _Spec:
        content = encode_dns_labels(ind.value)
        body = ["flow:to_server", "byte_test:1,!&,0xF8,2"]
        if version == 2:
            body += [f'content:"{content}"', "nocase", "fast_pattern"]
        else:
            body += [f'content:"{content}",fast_pattern,nocase']
        return _Spec("udp", "any", "53", body, "dns", ind.value)

    @staticmethod
    def _host_options(host: str, version: int, fast_pattern: bool, ports: Iterable[Any] = ()) -> list[str]:
        if version == 2:
            # "Host: name\r\n" - without the CRLF anchor when a non-default port may follow the name
            port_set = {_int(p) for p in ports} - {0}
            end = "|0D 0A|" if port_set <= {80} else ""
            opts = [f'content:"Host|3A 20|{snort_content(host)}{end}"', "http_header", "nocase"]
            return opts + (["fast_pattern"] if fast_pattern else [])
        return ["http_header:field host", f'content:"{snort_content(host)}",depth {len(host.encode())},nocase']

    def _build_http_host(self, cfg: _Cfg, ind: Indicator, version: int) -> _Spec:
        body = ["flow:established,to_server"] + self._host_options(ind.value, version, True, ind.ports)
        return _Spec("tcp", "$EXTERNAL_NET", http_port_expr(ind.ports), body, "http", ind.value)

    def _build_http_uri(self, cfg: _Cfg, ind: Indicator, version: int) -> _Spec:
        method = next(iter(ind.methods)) if len(ind.methods) == 1 else ""
        path = snort_content(ind.path)
        body = ["flow:established,to_server"]
        if version == 2:
            if method:
                body += [f'content:"{method}"', "http_method"]
            body += [f'content:"{path}"', "http_uri", "nocase", "fast_pattern"]
        else:
            if method:
                body += ["http_method", f'content:"{method}"']
            body += ["http_uri", f'content:"{path}",fast_pattern,nocase']
        if ind.host:
            body += self._host_options(ind.host, version, False, ind.ports)
        display = f"{method} {ind.value}".strip()
        return _Spec("tcp", "$EXTERNAL_NET", http_port_expr(ind.ports), body, "http", display)

    def _build_http_user_agent(self, cfg: _Cfg, ind: Indicator, version: int) -> _Spec:
        ua = snort_content(ind.value)
        body = ["flow:established,to_server"]
        if version == 2:
            body += [f'content:"User-Agent|3A 20|{ua}|0D 0A|"', "http_header", "fast_pattern"]
        else:
            body += ["http_header:field user-agent", f'content:"{ua}",depth {len(ind.value.encode())}']
        return _Spec("tcp", "$EXTERNAL_NET", http_port_expr(ind.ports), body, "http", ind.value)

    def _build_tls_sni(self, cfg: _Cfg, ind: Indicator, version: int) -> _Spec:
        content = sni_content(ind.value)
        body = ["flow:established,to_server", "ssl_state:client_hello"]
        if version == 2:
            body += [f'content:"{content}"', "nocase", "fast_pattern"]
        else:
            body += [f'content:"{content}",fast_pattern,nocase']
        comments = []
        if ind.ja3:
            comments.append(f"# JA3 {', '.join(ind.ja3[:5])} observed with SNI {ind.value} - JA3 is not supported "
                            "natively by Snort (use Suricata ja3.hash or Zeek ja3)")
        return _Spec("tcp", "$EXTERNAL_NET", port_expr(ind.ports, "443"), body, "ssl", ind.value, comments)

    def _build_ip(self, cfg: _Cfg, ind: Indicator, version: int) -> _Spec:
        proto = "tcp" if "tcp" in ind.protocols or not ind.protocols else "udp"
        dst = f"[{ind.value}]" if ":" in ind.value else ind.value
        body = ["flags:S,CE"] if proto == "tcp" else []
        return _Spec(proto, dst, "any", body, "", ind.value)

    def _build_payload(self, cfg: _Cfg, ind: Indicator, version: int) -> Optional[_Spec]:
        if not ind.content:
            return None
        proto = "udp" if ind.protocols == {"udp"} else "tcp"
        port = port_expr(ind.ports)
        content = snort_content(ind.content)
        size = len(ind.content)
        body = ["flow:established,to_server"] if proto == "tcp" else []
        if version == 2:
            body.append(f'content:"{content}"')
            if ind.offset:
                body.append(f"offset:{ind.offset}")
            body += [f"depth:{size}", "fast_pattern"]
        else:
            modifiers = (f",offset {ind.offset}" if ind.offset else "") + f",depth {size},fast_pattern"
            body.append(f'content:"{content}"{modifiers}')
        text = ind.content.decode("ascii", "replace")
        display = f"{proto}/{port} {text[:40]}"
        return _Spec(proto, "$EXTERNAL_NET", port, body, "", display)

    def _tail(self, cfg: _Cfg, version: int, service: str, sid: int) -> list[str]:
        tail = [f"reference:url,{cfg.reference}"] if cfg.reference else []
        tail.append(f"classtype:{cfg.classtype}")
        if cfg.priority:
            tail.append(f"priority:{cfg.priority}")
        meta = [f"service {service}"] if version == 2 and service else []
        if cfg.sha256:
            meta.append(f"adapt_sha256 {cfg.sha256}")
        meta.append(f"created_at {cfg.date}")
        tail.append("metadata:" + ", ".join(meta))
        if version == 3 and service:
            tail.append(f"service:{service}")
        return tail + [f"sid:{sid}", "rev:1"]

    def _make_rule(self, ctx, cfg: _Cfg, ind: Indicator, version: int, sid: int) -> Optional[GeneratedRule]:
        spec = getattr(self, f"_build_{ind.kind}")(cfg, ind, version)
        if spec is None:
            return None
        msg = rule_msg(cfg.stem, ind.kind, spec.display or ind.value)
        options = [f'msg:"{msg}"'] + spec.body + self._tail(cfg, version, spec.service, sid)
        line = f"alert {spec.proto} $HOME_NET any -> {spec.dst} {spec.dport} ({'; '.join(options)};)"
        label = VERSION_LABELS[version]
        ok, message = check_rule(line, version)
        if not ok:
            C.warn(ctx, self, f"dropped Snort {label} {ind.kind} rule for {ind.value!r}: {message}")
            return None
        extra: dict[str, Any] = {"sid": sid, "kind": ind.kind, "indicator": ind.value, "version": version,
                                 "sha256": cfg.sha256, "classtype": cfg.classtype}
        if cfg.priority:
            extra["priority"] = cfg.priority
        if ind.ja3:
            extra["ja3"] = list(ind.ja3)
        return GeneratedRule(
            rule_type=f"snort{version}",
            name=ind.name,
            content="\n".join(spec.comments + [line]),
            description=msg,
            based_on=list(ind.sources),
            validated=True,
            validation_message=f"built-in Snort {label} syntax check passed",
            extra=extra,
        )

    # ------------------------------------------------------------ snort -T
    def _snort_binary(self, ctx) -> str:
        candidates: list[str] = []
        try:
            found = ctx.tools.find("snort")
        except Exception:  # pragma: no cover - defensive
            found = None
        if found:
            candidates.append(str(found))
        candidates.extend(_SNORT_CANDIDATES)
        for candidate in candidates:
            try:
                if Path(candidate).is_file():
                    return candidate
            except OSError:  # pragma: no cover
                continue
        return ""

    @staticmethod
    def _snort_major(binary: str) -> int:
        result = run_command([binary, "-V"], timeout=30)
        text = f"{result.stdout}\n{result.stderr}"
        if "snort++" in text.lower():
            return 3
        found = re.search(r"Version\s+(\d+)\.", text)
        return int(found.group(1)) if found else 0

    @staticmethod
    def _snort_conf(binary: str, major: int, configured: str) -> str:
        if configured:
            return configured if Path(configured).is_file() else ""
        base = Path(binary).resolve().parent.parent
        names = (("etc/snort/snort.lua", "etc/snort.lua") if major == 3 else ("etc/snort.conf", "etc/snort/snort.conf"))
        for name in names:
            candidate = base / name
            if candidate.is_file():
                return str(candidate)
        return ""

    def _snort_test(self, ctx, cfg: _Cfg, rules: list[GeneratedRule]) -> None:
        """Optional ``snort -T`` run (Snort binary + configuration required)."""
        binary = self._snort_binary(ctx)
        if not binary:
            self.log.debug("snort -T skipped: no Snort binary found")
            return
        major = self._snort_major(binary)
        if major not in cfg.versions:
            self.log.debug("snort -T skipped: %s is Snort %s, no rules generated for it", binary, major or "?")
            return
        conf = self._snort_conf(binary, major, cfg.snort_config)
        if not conf:
            if cfg.snort_config:
                C.warn(ctx, self, f"snort -T skipped: configuration {cfg.snort_config} not found")
            else:
                self.log.info("snort -T skipped: no Snort configuration found (option snort_config)")
            return
        subset = [r for r in rules if r.rule_type == f"snort{major}"]
        tmp = Path(tempfile.mkdtemp(prefix="adapt_rules_snort_"))
        try:
            rules_file = tmp / "adapt_test.rules"
            rules_file.write_text("\n".join(rule_line(r.content) for r in subset) + "\n", encoding="utf-8")
            if major == 3:
                args = [binary, "-c", conf, "-R", str(rules_file), "-T", "-q"]
            else:
                wrapper = tmp / "adapt_test.conf"
                wrapper.write_text(f"include {conf}\ninclude {rules_file}\n", encoding="utf-8")
                args = [binary, "-c", str(wrapper), "-T", "-q"]
            result = run_command(args, timeout=180, cwd=str(Path(conf).parent))
            output = f"{result.stdout}\n{result.stderr}"
            pattern = re.compile(re.escape(rules_file.name) + r"\s*[(:]\s*(\d+)")
            rejected: dict[int, str] = {}
            for line in output.splitlines():
                found = pattern.search(line)
                if found:
                    rejected.setdefault(int(found.group(1)), line.strip()[:300])
            for number, message in rejected.items():
                if 1 <= number <= len(subset):
                    subset[number - 1].validated = False
                    subset[number - 1].validation_message = f"snort -T (Snort {major}) rejected the rule: {message}"
            if result.ok and not rejected:
                for rule in subset:
                    rule.validation_message += f"; snort -T (Snort {major}) passed"
            elif not rejected:
                first = next((ln.strip() for ln in output.splitlines() if "error" in ln.lower()), output.strip()[:200])
                C.warn(ctx, self, f"snort -T (Snort {major}) failed without naming a rule: {first[:300]}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
