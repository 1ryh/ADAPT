"""Pure parsing helpers of the ``network`` dynamic monitor.

* robust pcap / pcapng readers (a truncated last record is tolerated and flagged)
* link / IP / transport decoding with dpkt (Ethernet, NULL/LOOP, raw IP, Linux SLL)
* per-flow statistics with a light TCP reassembly of the first kilobytes
* DNS (own parser - dpkt rejects unknown RR types such as HTTPS/SVCB), HTTP
  requests + response status, TLS ClientHello/ServerHello (SNI, JA3, JA3S) and
  the leaf certificate subject/issuer of TLS <= 1.2 handshakes
* attribution helpers (flow <-> psutil socket records, DNS consumers, noise)

Nothing in this module depends on the ADAPT analysis context, which keeps it
unit-testable with synthetic captures.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Optional
from urllib.parse import urlsplit

try:  # dpkt is required for decoding; keep the import soft so the plugin can report it
    import dpkt  # type: ignore

    _ETH = dpkt.ethernet.Ethernet
    _IP4 = dpkt.ip.IP
    _IP6 = dpkt.ip6.IP6
    _TCP = dpkt.tcp.TCP
    _UDP = dpkt.udp.UDP
    _LOOP = dpkt.loopback.Loopback
    DPKT_AVAILABLE = True
except Exception:  # pragma: no cover - environment without dpkt
    dpkt = None  # type: ignore
    _ETH = _IP4 = _IP6 = _TCP = _UDP = _LOOP = None  # type: ignore
    DPKT_AVAILABLE = False

# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------

PROTO_ICMP, PROTO_IGMP, PROTO_TCP, PROTO_UDP, PROTO_ICMP6 = 1, 2, 6, 17, 58
PROTO_NAMES = {PROTO_TCP: "tcp", PROTO_UDP: "udp", PROTO_ICMP: "icmp", PROTO_ICMP6: "icmp", PROTO_IGMP: "igmp"}

TH_FIN, TH_SYN, TH_RST, TH_PUSH, TH_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

PREVIEW_BYTES = 64            # Connection.payload_preview (hex of the first client payload bytes)
BODY_PREVIEW = 256            # HttpRequest.body_preview characters
MAX_HTTP_PER_FLOW = 32
MAX_HEADERS = 50
MAX_HEADER_VALUE = 1024
MAX_DNS_RECORDS = 10000
MAX_RECORD = 64 * 1024 * 1024  # sanity cap for a single pcap record / pcapng block

STREAM_CAP_DEFAULT = 4096     # bytes buffered per direction until the protocol is known
STREAM_CAP_SMALL = 256        # unknown protocols / memory budget exceeded
STREAM_CAPS = {               # (client->server, server->client) once the protocol is known
    "http": (16384, 16384),
    "tls": (8192, 16384),
    "dns": (4096, 4096),
}
STREAM_BUDGET = 64 * 1024 * 1024

DNS_PORTS = {53, 5353, 5355}
DNS_NOISE_PORTS = {5353: "mdns", 5355: "llmnr"}
NOISE_UDP_PORTS = {
    5355: "llmnr", 5353: "mdns", 137: "nbns", 138: "netbios-dgm", 1900: "ssdp",
    67: "dhcp", 68: "dhcp", 546: "dhcpv6", 547: "dhcpv6", 3702: "ws-discovery",
}
ICMP6_NOISE_TYPES = {130, 131, 132, 133, 134, 135, 136, 137, 143}

PORT_APPS = {
    ("tcp", 80): "http", ("tcp", 8080): "http", ("tcp", 8000): "http", ("tcp", 3128): "http",
    ("tcp", 443): "tls", ("tcp", 8443): "tls", ("tcp", 853): "tls", ("tcp", 993): "tls",
    ("tcp", 995): "tls", ("tcp", 465): "smtp", ("tcp", 25): "smtp", ("tcp", 587): "smtp",
    ("tcp", 445): "smb", ("tcp", 139): "smb", ("tcp", 21): "ftp", ("tcp", 22): "ssh",
    ("tcp", 23): "telnet", ("tcp", 6667): "irc", ("tcp", 6697): "irc", ("tcp", 3389): "rdp",
    ("tcp", 53): "dns", ("tcp", 110): "pop3", ("tcp", 143): "imap", ("tcp", 135): "msrpc",
    ("tcp", 5985): "http", ("tcp", 5986): "tls",
    ("udp", 53): "dns", ("udp", 5353): "mdns", ("udp", 5355): "llmnr", ("udp", 137): "nbns",
    ("udp", 138): "netbios-dgm", ("udp", 1900): "ssdp", ("udp", 67): "dhcp", ("udp", 68): "dhcp",
    ("udp", 546): "dhcpv6", ("udp", 547): "dhcpv6", ("udp", 123): "ntp", ("udp", 443): "quic",
    ("udp", 3702): "ws-discovery", ("udp", 69): "tftp", ("udp", 161): "snmp", ("udp", 500): "ike",
}
# ports that identify the server side of a flow when no SYN was seen
SERVICE_PORTS = {p for (_proto, p) in PORT_APPS} | {8888, 9001, 9050, 4444, 1433, 3306, 5432, 6379}

HTTP_METHODS = (
    b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"TRACE ",
    b"PROPFIND ", b"PROPPATCH ", b"MKCOL ", b"COPY ", b"MOVE ", b"LOCK ", b"UNLOCK ", b"SEARCH ",
    b"REPORT ", b"BITS_POST ",
)
_REQ_RE = re.compile(rb"([A-Z][A-Z0-9_-]{1,15}) (\S{1,8192}) HTTP/(\d)\.(\d)\r?\n")
_RESP_RE = re.compile(rb"HTTP/(\d)\.(\d) (\d{3})(?:[ \t]([^\r\n]*))?\r?\n")
_IRC_RE = re.compile(rb"(NICK|USER|PASS|JOIN|PRIVMSG|CAP LS)\b")
_SMTP_RE = re.compile(rb"(EHLO|HELO) ", re.IGNORECASE)

GREASE = frozenset(((x << 8) | x) for x in range(0x0A, 0x100, 0x10))
TLS_VERSIONS = {0x0200: "SSL 2.0", 0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS", 46: "RRSIG",
             47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 99: "SPF", 252: "AXFR", 255: "ANY",
             257: "CAA"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
              6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE"}

OID_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O",
             "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.9": "street", "2.5.4.17": "postalCode",
             "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC"}

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


class CaptureFormatError(Exception):
    """The file is neither pcap nor pcapng."""


def _md5(text: str) -> str:
    try:
        return hashlib.md5(text.encode("utf-8"), usedforsecurity=False).hexdigest()
    except TypeError:  # pragma: no cover - very old Python
        return hashlib.md5(text.encode("utf-8")).hexdigest()


def norm_ip(value: Any) -> str:
    """Normalise an IP string (strip IPv6 scope ids, unwrap IPv4-mapped IPv6)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "%" in text:
        text = text.split("%", 1)[0]
    if text.lower().startswith("::ffff:") and "." in text:
        text = text[7:]
    return text


def ip_family(value: str) -> int:
    return 6 if ":" in (value or "") else 4


def tls_version_name(version: int) -> str:
    if not version:
        return ""
    if version in TLS_VERSIONS:
        return TLS_VERSIONS[version]
    if (version >> 8) == 0x7F:
        return "TLS 1.3 (draft)"
    return f"0x{version:04x}"


# --------------------------------------------------------------------------
# capture file readers
# --------------------------------------------------------------------------


def iter_capture(path: str, stats: Optional[dict] = None) -> Iterator[tuple[float, int, bytes, int]]:
    """Yield ``(epoch, linktype, frame, orig_len)`` for every record of a pcap/pcapng file.

    A truncated last record (capture killed while writing) ends the iteration
    gracefully and sets ``stats["truncated"] = True``.
    """
    stats = stats if stats is not None else {}
    stats.setdefault("truncated", False)
    with open(path, "rb") as fh:
        head = fh.read(4)
        if len(head) < 4:
            stats["format"] = "empty"
            if head:
                stats["truncated"] = True
            return
        if head in PCAP_MAGICS:
            stats["format"] = "pcap"
            yield from _iter_pcap(fh, head, stats)
        elif head == PCAPNG_SHB:
            stats["format"] = "pcapng"
            yield from _iter_pcapng(fh, head, stats)
        else:
            raise CaptureFormatError(f"unknown capture file format (magic {head.hex()})")


def _iter_pcap(fh, magic: bytes, stats: dict) -> Iterator[tuple[float, int, bytes, int]]:
    endian, scale = PCAP_MAGICS[magic]
    rest = fh.read(20)
    if len(rest) < 20:
        stats["truncated"] = True
        return
    _vmaj, _vmin, _zone, _sigfigs, _snaplen, network = struct.unpack(endian + "HHiIII", rest)
    linktype = network & 0xFFFF
    stats["linktypes"] = [linktype]
    record = struct.Struct(endian + "IIII")
    read = fh.read
    while True:
        hdr = read(16)
        if not hdr:
            return
        if len(hdr) < 16:
            stats["truncated"] = True
            return
        sec, frac, incl, orig = record.unpack(hdr)
        if incl > MAX_RECORD:
            stats["truncated"] = True
            stats["corrupt"] = True
            return
        data = read(incl)
        if len(data) < incl:
            stats["truncated"] = True
            return
        yield sec + frac * scale, linktype, data, orig


def _pcapng_options(buf: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
    pos = 0
    while pos + 4 <= len(buf):
        code, length = struct.unpack(endian + "HH", buf[pos:pos + 4])
        if code == 0:
            return
        value = buf[pos + 4:pos + 4 + length]
        yield code, value
        pos += 4 + ((length + 3) & ~3)


def _iter_pcapng(fh, first4: bytes, stats: dict) -> Iterator[tuple[float, int, bytes, int]]:
    endian = "<"
    interfaces: list[tuple[int, float, float]] = []   # (linktype, ts unit, ts offset)
    linktypes = stats.setdefault("linktypes", [])
    pending = first4
    last_ts = 0.0
    while True:
        if pending:
            head = pending + fh.read(8 - len(pending))
            pending = b""
        else:
            head = fh.read(8)
        if not head:
            return
        if len(head) < 8:
            stats["truncated"] = True
            return
        if head[:4] == PCAPNG_SHB:
            bom = fh.read(4)
            if len(bom) < 4:
                stats["truncated"] = True
                return
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                stats["corrupt"] = True
                return
            blen = struct.unpack(endian + "I", head[4:8])[0]
            if blen < 28 or blen > MAX_RECORD:
                stats["corrupt"] = True
                return
            body = fh.read(blen - 12)
            if len(body) < blen - 12:
                stats["truncated"] = True
                return
            interfaces = []
            continue
        btype, blen = struct.unpack(endian + "II", head)
        if blen < 12 or blen > MAX_RECORD:
            stats["corrupt"] = True
            return
        body = fh.read(blen - 8)
        if len(body) < blen - 8:
            stats["truncated"] = True
            return
        body = body[:-4]
        if btype == 1:  # interface description block
            if len(body) < 8:
                continue
            linktype, _reserved, _snaplen = struct.unpack(endian + "HHI", body[:8])
            unit, offset = 1e-6, 0.0
            for code, value in _pcapng_options(body[8:], endian):
                if code == 9 and value:          # if_tsresol
                    res = value[0]
                    unit = 2.0 ** -(res & 0x7F) if res & 0x80 else 10.0 ** -res
                elif code == 14 and len(value) >= 8:  # if_tsoffset (seconds)
                    offset = float(struct.unpack(endian + "q", value[:8])[0])
            interfaces.append((linktype, unit, offset))
            if linktype not in linktypes:
                linktypes.append(linktype)
        elif btype == 6:  # enhanced packet block
            if len(body) < 20:
                continue
            if_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
            if if_id >= len(interfaces):
                continue
            linktype, unit, offset = interfaces[if_id]
            last_ts = ((ts_hi << 32) | ts_lo) * unit + offset
            yield last_ts, linktype, body[20:20 + cap_len], orig_len
        elif btype == 3:  # simple packet block (no timestamp)
            if not interfaces or len(body) < 4:
                continue
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            yield last_ts, interfaces[0][0], body[4:4 + orig_len], orig_len
        elif btype == 2:  # obsolete packet block
            if len(body) < 20:
                continue
            if_id, _drops, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "HHIIII", body[:20])
            if if_id >= len(interfaces):
                continue
            linktype, unit, offset = interfaces[if_id]
            last_ts = ((ts_hi << 32) | ts_lo) * unit + offset
            yield last_ts, linktype, body[20:20 + cap_len], orig_len
        # name resolution / statistics / custom blocks are ignored


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------


def _dns_label(raw: bytes) -> str:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("ascii", "backslashreplace")


def _dns_name(buf: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    end_off: Optional[int] = None
    jumps = 0
    size = len(buf)
    while True:
        if off >= size:
            raise ValueError("dns name out of bounds")
        length = buf[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:
            if off + 1 >= size:
                raise ValueError("dns pointer out of bounds")
            ptr = ((length & 0x3F) << 8) | buf[off + 1]
            if end_off is None:
                end_off = off + 2
            jumps += 1
            if jumps > 64 or ptr >= size:
                raise ValueError("dns compression loop")
            off = ptr
            continue
        if length & 0xC0:
            raise ValueError("unsupported dns label type")
        off += 1
        if off + length > size:
            raise ValueError("dns label out of bounds")
        labels.append(_dns_label(buf[off:off + length]))
        off += length
        if len(labels) > 127:
            raise ValueError("dns name too long")
    return ".".join(labels), (end_off if end_off is not None else off)


def _dns_rdata(buf: bytes, rtype: int, off: int, rdlen: int) -> str:
    rdata = buf[off:off + rdlen]
    if rtype == 1 and rdlen == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and rdlen == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12, 39):           # NS, CNAME, PTR, DNAME
        return _dns_name(buf, off)[0]
    if rtype == 15 and rdlen >= 3:        # MX
        return _dns_name(buf, off + 2)[0]
    if rtype == 33 and rdlen >= 7:        # SRV
        port = struct.unpack(">H", rdata[4:6])[0]
        return f"{_dns_name(buf, off + 6)[0]}:{port}"
    if rtype in (16, 99):                 # TXT / SPF
        parts, pos = [], 0
        while pos < len(rdata):
            n = rdata[pos]
            parts.append(rdata[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
            pos += 1 + n
        return " ".join(parts)[:255]
    return ""


def parse_dns_message(buf: bytes) -> Optional[dict]:
    """Parse a DNS message; returns None when the header/question section is invalid."""
    if len(buf) < 12:
        return None
    try:
        txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", buf[:12])
        if qdcount > 32 or ancount > 1024:
            return None
        off = 12
        questions: list[tuple[str, int]] = []
        for _ in range(qdcount):
            name, off = _dns_name(buf, off)
            if off + 4 > len(buf):
                return None
            qtype, _qclass = struct.unpack(">HH", buf[off:off + 4])
            off += 4
            questions.append((name, qtype))
    except (ValueError, struct.error, IndexError):
        return None
    answers: list[tuple[str, int, int, str]] = []
    for _ in range(ancount):
        try:
            name, off = _dns_name(buf, off)
            if off + 10 > len(buf):
                break
            rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
            off += 10
            if off + rdlen > len(buf):
                break
            value = _dns_rdata(buf, rtype, off, rdlen)
            off += rdlen
            answers.append((name, rtype, ttl, value))
        except (ValueError, struct.error, IndexError, OSError):
            break
    return {
        "id": txid,
        "qr": flags >> 15,
        "opcode": (flags >> 11) & 0xF,
        "tc": (flags >> 9) & 1,
        "rcode": flags & 0xF,
        "questions": questions,
        "answers": answers,
    }


def dns_type_name(qtype: int) -> str:
    return DNS_TYPES.get(qtype, f"TYPE{qtype}")


def dns_rcode_name(rcode: int) -> str:
    return DNS_RCODES.get(rcode, f"RCODE{rcode}")


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


def _split_headers(buf: bytes, start: int) -> tuple[list[tuple[str, str]], int]:
    """Parse header lines starting at ``start``; returns (headers, offset after blank line or -1)."""
    # no header lines at all ("HTTP/1.1 100 Continue\r\n\r\n"): the blank line starts right here
    if buf.startswith(b"\r\n", start):
        return [], start + 2
    if buf.startswith(b"\n", start):
        return [], start + 1
    end = buf.find(b"\r\n\r\n", start)
    sep = 4
    alt = buf.find(b"\n\n", start)
    if alt != -1 and (end == -1 or alt < end):
        end, sep = alt, 2
    block = buf[start:end] if end != -1 else buf[start:]
    headers: list[tuple[str, str]] = []
    for line in block.split(b"\n"):
        line = line.rstrip(b"\r")
        if not line:
            continue
        if line[:1] in (b" ", b"\t") and headers:  # obsolete line folding
            name, value = headers[-1]
            headers[-1] = (name, (value + " " + line.strip().decode("latin-1"))[:MAX_HEADER_VALUE])
            continue
        name, colon, value = line.partition(b":")
        if not colon or not name.strip():
            continue
        if len(headers) < MAX_HEADERS:
            headers.append((name.strip().decode("latin-1"), value.strip().decode("latin-1")[:MAX_HEADER_VALUE]))
    return headers, (end + sep if end != -1 else -1)


def _header(headers: list[tuple[str, str]], name: str) -> str:
    low = name.lower()
    for key, value in headers:
        if key.lower() == low:
            return value
    return ""


def _content_length(headers: list[tuple[str, str]]) -> Optional[int]:
    value = _header(headers, "Content-Length")
    if not value:
        return None
    try:
        num = int(value.split(",")[0].strip())
    except ValueError:
        return None
    return num if num >= 0 else None


def _skip_chunked(buf: bytes, pos: int) -> Optional[int]:
    """Return the offset after a chunked body starting at ``pos`` (None if incomplete)."""
    for _ in range(100000):
        eol = buf.find(b"\r\n", pos)
        if eol == -1:
            return None
        try:
            size = int(buf[pos:eol].split(b";", 1)[0].strip() or b"0", 16)
        except ValueError:
            return None
        pos = eol + 2
        if size == 0:
            while True:  # trailers until an empty line
                eol = buf.find(b"\r\n", pos)
                if eol == -1:
                    return None
                if eol == pos:
                    return eol + 2
                pos = eol + 2
        pos += size + 2
        if pos > len(buf):
            return None
    return None


def _printable(data: bytes, limit: int) -> str:
    text = data[: limit * 2].decode("utf-8", "replace")
    out = "".join(ch if (ch.isprintable() or ch in "\r\n\t") else "." for ch in text)
    return out[:limit]


def parse_http_requests(buf: bytes, max_requests: int = MAX_HTTP_PER_FLOW) -> list[dict]:
    """Parse consecutive HTTP/1.x requests from a reassembled client stream."""
    out: list[dict] = []
    pos = 0
    size = len(buf)
    while pos < size and len(out) < max_requests:
        while buf[pos:pos + 2] == b"\r\n":
            pos += 2
        m = _REQ_RE.match(buf, pos)
        if not m:
            break
        headers, end = _split_headers(buf, m.end())
        req = {
            "offset": pos,
            "method": m.group(1).decode("ascii", "replace"),
            "target": m.group(2).decode("latin-1"),
            "version": f"{m.group(3).decode()}.{m.group(4).decode()}",
            "headers": headers,
            "body_preview": "",
            "complete": end != -1,
        }
        out.append(req)
        if end == -1:
            break
        length = _content_length(headers)
        chunked = "chunked" in _header(headers, "Transfer-Encoding").lower()
        if chunked:
            req["body_preview"] = _printable(buf[end:end + BODY_PREVIEW * 2], BODY_PREVIEW)
            nxt = _skip_chunked(buf, end)
            if nxt is None:
                break
            pos = nxt
            continue
        if length:
            req["body_preview"] = _printable(buf[end:end + min(length, BODY_PREVIEW * 2)], BODY_PREVIEW)
        pos = end + (length or 0)
    return out


def parse_http_responses(buf: bytes, request_methods: Optional[list[str]] = None,
                         max_responses: int = MAX_HTTP_PER_FLOW) -> list[dict]:
    """Parse consecutive HTTP/1.x responses (status + content type) from a server stream."""
    out: list[dict] = []
    methods = list(request_methods or [])
    pos = 0
    final_index = 0
    size = len(buf)
    while pos < size and len(out) < max_responses:
        while buf[pos:pos + 2] == b"\r\n":
            pos += 2
        m = _RESP_RE.match(buf, pos)
        if not m:
            break
        status = int(m.group(3))
        headers, end = _split_headers(buf, m.end())
        resp = {"status": status, "content_type": _header(headers, "Content-Type"), "headers": headers,
                "interim": 100 <= status < 200}
        out.append(resp)
        if end == -1:
            break
        if resp["interim"]:
            pos = end
            continue
        method = methods[final_index] if final_index < len(methods) else ""
        final_index += 1
        if method == "HEAD" or status in (204, 304):
            pos = end
            continue
        length = _content_length(headers)
        if "chunked" in _header(headers, "Transfer-Encoding").lower():
            nxt = _skip_chunked(buf, end)
            if nxt is None:
                break
            pos = nxt
            continue
        if length is None:
            break  # body runs until the connection closes
        pos = end + length
    return out


def build_http_url(method: str, target: str, host_header: str, dst_ip: str, dst_port: int) -> tuple[str, str, str]:
    """Return ``(host, uri, url)`` for a request (host without port)."""
    if target.lower().startswith(("http://", "https://")):
        try:
            parts = urlsplit(target)
            host = parts.hostname or host_header or dst_ip
            uri = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            return host, uri, target
        except ValueError:
            pass
    if method == "CONNECT":
        authority = target
        host = authority.rsplit(":", 1)[0].strip("[]") if ":" in authority else authority
        return host, authority, f"https://{authority}" if authority.endswith(":443") else f"http://{authority}"
    raw_host = host_header.strip() or (f"[{dst_ip}]" if ":" in dst_ip else dst_ip)
    if raw_host.startswith("["):
        host = raw_host[1:raw_host.find("]")] if "]" in raw_host else raw_host.strip("[]")
        has_port = "]:" in raw_host
    else:
        host, _sep, port_part = raw_host.partition(":")
        has_port = bool(port_part)
    host_part = raw_host
    if not has_port and dst_port and dst_port != 80:
        host_part = f"{raw_host}:{dst_port}"
    if target == "*":
        uri = "*"
        url = f"http://{host_part}/"
    else:
        uri = target if target.startswith("/") else "/" + target
        url = f"http://{host_part}{uri}"
    return host.lower(), uri, url


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------


def _u16(buf: bytes, off: int) -> int:
    if off + 2 > len(buf):
        raise ValueError("short buffer")
    return (buf[off] << 8) | buf[off + 1]


def _u24(buf: bytes, off: int) -> int:
    if off + 3 > len(buf):
        raise ValueError("short buffer")
    return (buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2]


def looks_like_tls(data: bytes) -> bool:
    return len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04


def tls_handshake_bytes(stream: bytes, limit: int = 65536) -> bytes:
    """Concatenate the payloads of the leading TLS handshake records of a stream."""
    out = bytearray()
    pos = 0
    size = len(stream)
    while pos + 5 <= size and len(out) < limit:
        ctype, major = stream[pos], stream[pos + 1]
        rlen = (stream[pos + 3] << 8) | stream[pos + 4]
        if major != 3 or rlen > 18432 or ctype != 22:
            break
        out += stream[pos + 5:pos + 5 + rlen]
        pos += 5 + rlen
    return bytes(out)


def iter_handshake_messages(hs: bytes) -> Iterator[tuple[int, bytes, bool]]:
    pos = 0
    while pos + 4 <= len(hs):
        mtype = hs[pos]
        mlen = _u24(hs, pos + 1)
        body = hs[pos + 4:pos + 4 + mlen]
        complete = len(body) == mlen
        yield mtype, body, complete
        if not complete:
            return
        pos += 4 + mlen


def ja3_string(version: int, ciphers: Iterable[int], extensions: Iterable[int], groups: Iterable[int],
               point_formats: Iterable[int]) -> str:
    def join(values: Iterable[int], strip_grease: bool = True) -> str:
        return "-".join(str(v) for v in values if not (strip_grease and v in GREASE))

    return f"{version},{join(ciphers)},{join(extensions)},{join(groups)},{join(point_formats, False)}"


def parse_client_hello(body: bytes) -> Optional[dict]:
    """Parse a ClientHello handshake body (without the 4-byte handshake header)."""
    try:
        version = _u16(body, 0)
        pos = 34
        pos += 1 + body[pos]                      # session id
        cs_len = _u16(body, pos)
        pos += 2
        if pos + cs_len > len(body):
            raise ValueError("cipher suites truncated")
        ciphers = [_u16(body, pos + i) for i in range(0, cs_len - (cs_len % 2), 2)]
        pos += cs_len
        pos += 1 + body[pos]                      # compression methods
    except (ValueError, IndexError):
        return None
    info: dict[str, Any] = {"version": version, "ciphers": ciphers, "extensions": [], "groups": [],
                            "point_formats": [], "sni": "", "supported_versions": [], "alpn": [],
                            "complete_extensions": True}
    try:
        if pos + 2 <= len(body):
            ext_total = _u16(body, pos)
            pos += 2
            end = pos + ext_total
            if end > len(body):
                info["complete_extensions"] = False
                end = len(body)
            while pos + 4 <= end:
                etype = _u16(body, pos)
                elen = _u16(body, pos + 2)
                edata = body[pos + 4:pos + 4 + elen]
                pos += 4 + elen
                info["extensions"].append(etype)
                if etype == 0:
                    info["sni"] = _parse_sni(edata)
                elif etype == 10 and len(edata) >= 2:
                    n = _u16(edata, 0)
                    info["groups"] = [_u16(edata, 2 + i) for i in range(0, min(n, len(edata) - 2) - 1, 2)]
                elif etype == 11 and edata:
                    info["point_formats"] = list(edata[1:1 + edata[0]])
                elif etype == 43 and edata:
                    n = edata[0]
                    info["supported_versions"] = [_u16(edata, 1 + i) for i in range(0, min(n, len(edata) - 1) - 1, 2)]
                elif etype == 16 and len(edata) >= 2:
                    alpn, p = [], 2
                    while p < len(edata):
                        n = edata[p]
                        alpn.append(edata[p + 1:p + 1 + n].decode("ascii", "replace"))
                        p += 1 + n
                    info["alpn"] = alpn
    except (ValueError, IndexError):
        info["complete_extensions"] = False
    info["ja3_string"] = ja3_string(version, ciphers, info["extensions"], info["groups"], info["point_formats"])
    info["ja3"] = _md5(info["ja3_string"])
    return info


def _parse_sni(edata: bytes) -> str:
    try:
        total = _u16(edata, 0)
        pos, end = 2, min(len(edata), 2 + total)
        while pos + 3 <= end:
            ntype = edata[pos]
            nlen = _u16(edata, pos + 1)
            name = edata[pos + 3:pos + 3 + nlen]
            if ntype == 0:
                return name.decode("ascii", "replace").rstrip(".").lower()
            pos += 3 + nlen
    except (ValueError, IndexError):
        pass
    return ""


def parse_server_hello(body: bytes) -> Optional[dict]:
    try:
        version = _u16(body, 0)
        pos = 34
        pos += 1 + body[pos]
        cipher = _u16(body, pos)
        pos += 3                                   # cipher + compression method
    except (ValueError, IndexError):
        return None
    exts: list[int] = []
    selected = 0
    try:
        if pos + 2 <= len(body):
            ext_total = _u16(body, pos)
            pos += 2
            end = min(len(body), pos + ext_total)
            while pos + 4 <= end:
                etype = _u16(body, pos)
                elen = _u16(body, pos + 2)
                edata = body[pos + 4:pos + 4 + elen]
                pos += 4 + elen
                exts.append(etype)
                if etype == 43 and len(edata) >= 2:
                    selected = _u16(edata, 0)
    except (ValueError, IndexError):
        pass
    ja3s_string = f"{version},{cipher},{'-'.join(str(e) for e in exts)}"
    return {"version": version, "cipher": cipher, "extensions": exts, "selected_version": selected,
            "ja3s_string": ja3s_string, "ja3s": _md5(ja3s_string)}


def _der_read(buf: bytes, pos: int) -> tuple[int, int, int]:
    if pos + 2 > len(buf):
        raise ValueError("der truncated")
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise ValueError("der length")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(buf):
        raise ValueError("der content truncated")
    return tag, pos, end


def _oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _der_name(der: bytes, start: int, end: int) -> str:
    parts: list[str] = []
    pos = start
    while pos < end:
        _tag, set_start, set_end = _der_read(der, pos)
        pos = set_end
        p = set_start
        while p < set_end:
            _t, atv_start, atv_end = _der_read(der, p)
            p = atv_end
            _t, oid_start, oid_end = _der_read(der, atv_start)
            vtag, val_start, val_end = _der_read(der, oid_end)
            raw = der[val_start:val_end]
            value = raw.decode("utf-16-be", "replace") if vtag == 0x1E else raw.decode("utf-8", "replace")
            oid = _oid(der[oid_start:oid_end])
            parts.append(f"{OID_NAMES.get(oid, oid)}={value}")
    return ", ".join(parts)


def parse_x509_names(der: bytes) -> tuple[str, str]:
    """Return ``(subject, issuer)`` of a DER certificate ("" on failure)."""
    try:
        _t, cert_start, _cert_end = _der_read(der, 0)
        _t, tbs_start, _tbs_end = _der_read(der, cert_start)
        pos = tbs_start
        tag, _s, end = _der_read(der, pos)
        if tag == 0xA0:                       # explicit version
            pos = end
            tag, _s, end = _der_read(der, pos)
        pos = end                             # serial number
        _t, _s, end = _der_read(der, pos)     # signature algorithm
        pos = end
        _t, i_start, i_end = _der_read(der, pos)
        issuer = _der_name(der, i_start, i_end)
        pos = i_end
        _t, _s, end = _der_read(der, pos)     # validity
        pos = end
        _t, s_start, s_end = _der_read(der, pos)
        subject = _der_name(der, s_start, s_end)
        return subject, issuer
    except (ValueError, IndexError):
        return "", ""


def parse_tls_client_stream(stream: bytes) -> Optional[dict]:
    hs = tls_handshake_bytes(stream, limit=32768)
    try:
        for mtype, body, complete in iter_handshake_messages(hs):
            if mtype == 1:
                info = parse_client_hello(body)
                if info is not None:
                    info["complete"] = complete and info.get("complete_extensions", True)
                return info
            return None
    except ValueError:
        return None
    return None


def parse_tls_server_stream(stream: bytes) -> dict:
    result: dict[str, Any] = {}
    hs = tls_handshake_bytes(stream, limit=65536)
    try:
        for mtype, body, complete in iter_handshake_messages(hs):
            if mtype == 2 and "ja3s" not in result:
                info = parse_server_hello(body)
                if info:
                    result.update(info)
            elif mtype == 11 and "cert_subject" not in result:
                try:
                    first_len = _u24(body, 3)
                    der = body[6:6 + first_len]
                    if len(der) == first_len:
                        subject, issuer = parse_x509_names(der)
                        result["cert_subject"], result["cert_issuer"] = subject, issuer
                except ValueError:
                    pass
            elif mtype == 14:
                break
            if not complete:
                break
    except ValueError:
        pass
    return result


# --------------------------------------------------------------------------
# flows
# --------------------------------------------------------------------------


class _Stream:
    """Light one-direction TCP reassembly of the first ``cap`` bytes."""

    __slots__ = ("base", "data", "pending", "cap", "done", "marks")

    def __init__(self, cap: int):
        self.base: Optional[int] = None
        self.data = bytearray()
        self.pending: dict[int, bytes] = {}
        self.cap = cap
        self.done = cap <= 0
        self.marks: list[tuple[int, float]] = []   # (offset, timestamp) of the first segments

    def set_isn(self, seq: int) -> None:
        if self.base is None:
            self.base = (seq + 1) & 0xFFFFFFFF

    def set_cap(self, cap: int) -> None:
        self.cap = max(cap, len(self.data))
        if len(self.data) >= self.cap:
            self.done = True
            self.pending.clear()
        else:
            self.done = False

    def add(self, seq: int, payload: bytes, ts: float) -> int:
        if self.done or not payload:
            return 0
        if self.base is None:
            self.base = seq
        off = (seq - self.base) & 0xFFFFFFFF
        if off >= 0x80000000:                      # data before the stream base
            before = 0x100000000 - off
            if before >= len(payload):
                return 0
            payload = payload[before:]
            off = 0
        have = len(self.data)
        if off > have:
            if off < self.cap and len(self.pending) < 128 and off not in self.pending:
                self.pending[off] = bytes(payload)
            return 0
        if off < have:
            payload = payload[have - off:]
            if not payload:
                return 0
        start = have
        self.data += payload[: self.cap - have]
        if len(self.marks) < 64:
            self.marks.append((start, ts))
        while self.pending and len(self.data) < self.cap:
            have = len(self.data)
            ready = [o for o in self.pending if o <= have]
            if not ready:
                break
            for o in sorted(ready):
                seg = self.pending.pop(o)
                have = len(self.data)
                if o + len(seg) > have:
                    if len(self.marks) < 64:
                        self.marks.append((have, ts))
                    self.data += seg[have - o: have - o + (self.cap - have)]
        if len(self.data) >= self.cap:
            self.done = True
            self.pending.clear()
        return len(self.data) - start

    def ts_at(self, offset: int, default: float) -> float:
        best = default
        for off, ts in self.marks:
            if off <= offset:
                best = ts
            else:
                break
        return best


class Flow:
    """Bidirectional flow (TCP connection, UDP conversation, ICMP/IGMP exchange)."""

    __slots__ = (
        "key", "proto", "family", "client_ip", "client_port", "server_ip", "server_port",
        "first_ts", "last_ts", "packets", "packets_out", "packets_in", "bytes_out", "bytes_in",
        "syn", "synack", "fin", "rst", "rst_from_server", "c2s", "s2c", "first_out_payload",
        "first_in_payload", "first_payload_ts", "app", "icmp_types", "pid", "process", "attribution",
        "record", "extra",
    )

    def __init__(self, key: tuple, proto: int, family: int, client: tuple[str, int], server: tuple[str, int],
                 ts: float):
        self.key = key
        self.proto = proto
        self.family = family
        self.client_ip, self.client_port = client
        self.server_ip, self.server_port = server
        self.first_ts = self.last_ts = ts
        self.packets = self.packets_out = self.packets_in = 0
        self.bytes_out = self.bytes_in = 0
        self.syn = self.synack = self.fin = self.rst = self.rst_from_server = False
        self.c2s: Optional[_Stream] = None
        self.s2c: Optional[_Stream] = None
        self.first_out_payload = b""
        self.first_in_payload = b""
        self.first_payload_ts = 0.0
        self.app = ""
        self.icmp_types: set[int] = set()
        self.pid = 0
        self.process = ""
        self.attribution = ""          # how the pid was found (psutil-exact, psutil-port, ...)
        self.record: Any = None        # matched ConnRecord
        self.extra: dict[str, Any] = {}

    @property
    def protocol(self) -> str:
        return PROTO_NAMES.get(self.proto, f"ip{self.proto}")

    @property
    def state(self) -> str:
        if self.proto != PROTO_TCP:
            return ""
        if self.syn and not self.synack:
            return "rejected" if self.rst_from_server else "attempt"
        if self.rst:
            return "reset"
        if self.fin:
            return "closed"
        if self.synack or (self.packets_in and self.packets_out):
            return "established"
        return "partial"

    def client_stream(self) -> bytes:
        if self.c2s is not None:
            return bytes(self.c2s.data)
        return self.first_out_payload

    def server_stream(self) -> bytes:
        if self.s2c is not None:
            return bytes(self.s2c.data)
        return self.first_in_payload

    def preview_hex(self, size: int = PREVIEW_BYTES) -> str:
        data = self.client_stream()
        return data[:size].hex() if data else ""

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol, "src_ip": self.client_ip, "src_port": self.client_port,
            "dst_ip": self.server_ip, "dst_port": self.server_port, "app_protocol": self.app,
            "state": self.state, "packets": self.packets, "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in, "first_ts": self.first_ts, "last_ts": self.last_ts,
            "pid": self.pid, "process": self.process,
        }


def _service_score(proto_name: str, port: int) -> int:
    if (proto_name, port) in PORT_APPS or port in SERVICE_PORTS:
        return 2
    if 0 < port < 1024:
        return 1
    return 0


def _detect_client_app(payload: bytes, proto_name: str, server_port: int) -> str:
    if proto_name == "tcp":
        if payload.startswith(HTTP_METHODS):
            return "http"
        if looks_like_tls(payload) or (len(payload) >= 3 and payload[0] in (0x14, 0x15, 0x17) and payload[1] == 0x03):
            return "tls"
        if len(payload) >= 8 and payload[4:8] in (b"\xffSMB", b"\xfeSMB", b"\xfdSMB"):
            return "smb"
        if payload.startswith(b"SSH-"):
            return "ssh"
        if server_port == 53:
            return "dns"
        if server_port in (21, 2121) and re.match(rb"(USER|PASS|AUTH|FEAT|SYST) ", payload):
            return "ftp"
        if _SMTP_RE.match(payload):
            return "smtp"
        if _IRC_RE.match(payload):
            return "irc"
        if payload[:2] == b"\x03\x00" and server_port == 3389:
            return "rdp"
    elif proto_name == "udp":
        if server_port == 443 and payload and payload[0] & 0x80:
            return "quic"
    return PORT_APPS.get((proto_name, server_port), "")


def _detect_server_app(payload: bytes, proto_name: str, server_port: int) -> str:
    if proto_name != "tcp":
        return ""
    if payload.startswith(b"HTTP/1."):
        return "http"
    if looks_like_tls(payload):
        return "tls"
    if payload.startswith(b"SSH-"):
        return "ssh"
    if payload.startswith(b"220"):
        if server_port in (21, 2121):
            return "ftp"
        return "smtp"
    if payload.startswith(b"+OK"):
        return "pop3"
    if payload.startswith(b"* OK"):
        return "imap"
    if payload.startswith(b":") and b" NOTICE " in payload[:200]:
        return "irc"
    return ""


# --------------------------------------------------------------------------
# observations
# --------------------------------------------------------------------------


@dataclass
class DnsObs:
    query: str
    qtype: str
    ts: float
    client_ip: str = ""
    client_port: int = 0
    server_ip: str = ""
    server_port: int = 0
    protocol: str = "udp"
    txid: int = 0
    answers: list[str] = field(default_factory=list)
    answer_ips: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    rcode: str = ""
    responded: bool = False
    noise_reason: str = ""
    flow_key: Optional[tuple] = None
    pid: int = 0
    process: str = ""
    attribution: str = ""


@dataclass
class HttpObs:
    method: str
    host: str
    uri: str
    url: str
    ts: float
    version: str = "1.1"
    user_agent: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_preview: str = ""
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 80
    response_status: int = 0
    response_content_type: str = ""
    flow_key: Optional[tuple] = None


@dataclass
class TlsObs:
    sni: str
    ts: float
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 443
    tls_version: str = ""
    client_version: int = 0
    ja3: str = ""
    ja3_string: str = ""
    ja3s: str = ""
    ja3s_string: str = ""
    alpn: list[str] = field(default_factory=list)
    cert_subject: str = ""
    cert_issuer: str = ""
    flow_key: Optional[tuple] = None


@dataclass
class ParseResult:
    flows: list[Flow] = field(default_factory=list)
    dns: list[DnsObs] = field(default_factory=list)
    http: list[HttpObs] = field(default_factory=list)
    tls: list[TlsObs] = field(default_factory=list)
    #: ip -> [(timestamp, queried name)] from DNS answers (in and before the window)
    resolutions: dict[str, list[tuple[float, str]]] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def flow_by_key(self) -> dict[tuple, Flow]:
        return {f.key: f for f in self.flows}

    def domain_for(self, ip: str, ts: float = 0.0) -> str:
        """Name whose DNS answer contained ``ip`` (latest resolution before ``ts`` preferred)."""
        events = self.resolutions.get(ip)
        if not events:
            return ""
        if not ts:
            return events[-1][1]
        before = [e for e in events if e[0] <= ts + 1.0]
        return (before[-1] if before else events[0])[1]


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


class CaptureParser:
    """Turns captured frames into flows and application-layer observations.

    ``in_window(ts)`` filters packets (out-of-window packets are ignored except
    that DNS answers still feed the ip->domain map); ``max_packets`` caps the
    number of in-window packets processed.
    """

    def __init__(self, in_window: Optional[Callable[[float], bool]] = None, max_packets: int = 200000,
                 max_flows: int = 20000, dedupe: bool = False,
                 cancelled: Optional[Callable[[], bool]] = None):
        if not DPKT_AVAILABLE:
            raise RuntimeError("dpkt is not available")
        self.in_window = in_window
        self.max_packets = max(1, int(max_packets or 1))
        self.max_flows = max(1, int(max_flows or 1))
        self.dedupe = dedupe
        self.cancelled = cancelled
        self.flows: dict[tuple, Flow] = {}
        self.result = ParseResult()
        self.stats = self.result.stats
        self.stats.update({
            "packets": 0, "packets_in_window": 0, "out_of_window": 0, "decoded": 0, "undecodable": 0,
            "non_ip": 0, "fragments": 0, "other_protocols": 0, "duplicates": 0, "flows_dropped": 0,
            "capped": False, "truncated": False, "first_ts": 0.0, "last_ts": 0.0,
        })
        self._dns_index: dict[tuple, DnsObs] = {}
        self._buffered = 0
        self._low_memory = False
        self._recent: dict[bytes, float] = {}

    # ------------------------------------------------------------ input
    def parse_file(self, path: str) -> ParseResult:
        reader_stats: dict[str, Any] = {}
        try:
            for i, (ts, linktype, frame, orig_len) in enumerate(iter_capture(path, reader_stats)):
                if i % 2000 == 0 and self.cancelled and self.cancelled():
                    self.result.errors.append("parsing cancelled")
                    break
                if not self.feed(ts, linktype, frame, orig_len):
                    break
        except CaptureFormatError as exc:
            self.result.errors.append(str(exc))
        except OSError as exc:
            self.result.errors.append(f"cannot read capture: {exc}")
        self.stats["truncated"] = bool(reader_stats.get("truncated"))
        if reader_stats.get("corrupt"):
            self.stats["corrupt"] = True
        self.stats["format"] = reader_stats.get("format", "")
        self.stats["linktypes"] = list(reader_stats.get("linktypes", []))
        return self.finish()

    def feed(self, ts: float, linktype: int, frame: bytes, orig_len: int = 0) -> bool:
        """Process one frame; returns False once the packet cap has been reached."""
        st = self.stats
        st["packets"] += 1
        if self.dedupe and self._is_duplicate(ts, frame):
            st["duplicates"] += 1
            return True
        in_win = self.in_window is None or self.in_window(ts)
        if in_win:
            if st["packets_in_window"] >= self.max_packets:
                st["capped"] = True
                return False
            st["packets_in_window"] += 1
            if not st["first_ts"] or ts < st["first_ts"]:
                st["first_ts"] = ts
            if ts > st["last_ts"]:
                st["last_ts"] = ts
        else:
            st["out_of_window"] += 1
            if st["out_of_window"] > self.max_packets * 2:
                return True
        decoded = self._decode(linktype, frame, orig_len)
        if decoded is None:
            return True
        family, proto, src, dst, sport, dport, flags, seq, payload, ip_len, icmp_type = decoded
        if not in_win:
            if proto == PROTO_UDP and sport in DNS_PORTS and payload:
                self._dns_payload(payload, ts, src, sport, dst, dport, "udp", None, record=False)
            return True
        st["decoded"] += 1
        flow = self._flow_for(ts, family, proto, src, dst, sport, dport, flags, icmp_type)
        if flow is not None:
            self._update_flow(flow, ts, src, sport, flags, seq, payload, ip_len, icmp_type)
        if proto == PROTO_UDP and payload and (sport in DNS_PORTS or dport in DNS_PORTS):
            self._dns_payload(payload, ts, src, sport, dst, dport, "udp", flow.key if flow else None, record=True)
        return True

    def _is_duplicate(self, ts: float, frame: bytes) -> bool:
        digest = hashlib.blake2b(frame, digest_size=16).digest()
        seen = self._recent.get(digest)
        self._recent[digest] = ts
        if len(self._recent) > 4096:
            cutoff = ts - 0.05
            self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}
        return seen is not None and abs(ts - seen) <= 0.01

    # ------------------------------------------------------------ decoding
    def _link_payload(self, linktype: int, frame: bytes):
        if linktype == 1:
            return _ETH(frame).data
        if linktype in (0, 108):
            return self._null_payload(frame)
        if linktype in (101, 12, 14, 228, 229):
            return self._raw_ip(frame)
        if linktype == 113 and len(frame) >= 16:
            return self._by_ethertype(struct.unpack(">H", frame[14:16])[0], frame[16:])
        if linktype == 276 and len(frame) >= 20:
            return self._by_ethertype(struct.unpack(">H", frame[0:2])[0], frame[20:])
        return None

    @classmethod
    def _null_payload(cls, frame: bytes):
        """DLT_NULL / DLT_LOOP: a 4-byte address family (host byte order for NULL,
        network order for LOOP) followed by the IP packet.  Npcap's loopback
        adapter uses the Windows value AF_INET6 = 23, which dpkt's Loopback
        decoder does not know, so the family is mapped here."""
        if len(frame) < 5:
            return None
        fam = struct.unpack("<I", frame[:4])[0]
        if fam >= 256:
            fam = struct.unpack(">I", frame[:4])[0]
        body = frame[4:]
        if fam == 2:
            return _IP4(body)
        if fam in (10, 23, 24, 28, 30):   # AF_INET6 on Linux, Windows, BSDs, macOS
            return _IP6(body)
        return cls._raw_ip(body)

    @staticmethod
    def _raw_ip(buf: bytes):
        if not buf:
            return None
        version = buf[0] >> 4
        if version == 4:
            return _IP4(buf)
        if version == 6:
            return _IP6(buf)
        return None

    def _by_ethertype(self, ethertype: int, buf: bytes):
        if ethertype == 0x0800:
            return _IP4(buf)
        if ethertype == 0x86DD:
            return _IP6(buf)
        return None

    def _decode(self, linktype: int, frame: bytes, orig_len: int):
        st = self.stats
        try:
            ipobj = self._link_payload(linktype, frame)
        except Exception:  # dpkt raises a variety of errors on malformed frames
            st["undecodable"] += 1
            return None
        try:
            if isinstance(ipobj, _IP4):
                family = 4
                frag_field = getattr(ipobj, "_flags_offset", None)
                if frag_field is None:          # older dpkt releases
                    frag_field = ipobj.off
                if frag_field & 0x1FFF:          # non-first fragment
                    st["fragments"] += 1
                    return None
                if frag_field & 0x2000:
                    st["fragments"] += 1        # first fragment: transport header still usable
                src = socket.inet_ntoa(ipobj.src)
                dst = socket.inet_ntoa(ipobj.dst)
                proto = ipobj.p
                ip_len = ipobj.len or orig_len or len(frame)
            elif isinstance(ipobj, _IP6):
                family = 6
                frag = getattr(ipobj, "extension_hdrs", {}).get(44)
                if frag is not None:
                    st["fragments"] += 1
                    if getattr(frag, "frag_off", 0):
                        return None
                src = socket.inet_ntop(socket.AF_INET6, ipobj.src)
                dst = socket.inet_ntop(socket.AF_INET6, ipobj.dst)
                proto = getattr(ipobj, "p", ipobj.nxt)
                ip_len = (40 + ipobj.plen) if ipobj.plen else (orig_len or len(frame))
            else:
                st["non_ip"] += 1
                return None
            l4 = ipobj.data
            sport = dport = flags = seq = icmp_type = 0
            payload = b""
            if proto == PROTO_TCP:
                if isinstance(l4, _TCP):
                    sport, dport, flags, seq = l4.sport, l4.dport, l4.flags, l4.seq
                    payload = bytes(l4.data)
                elif isinstance(l4, (bytes, bytearray)) and len(l4) >= 14:
                    sport, dport, seq = struct.unpack(">HHI", l4[:8])
                    flags = l4[13]
                    hl = (l4[12] >> 4) * 4
                    payload = bytes(l4[hl:]) if hl >= 20 else b""
                else:
                    st["undecodable"] += 1
                    return None
            elif proto == PROTO_UDP:
                if isinstance(l4, _UDP):
                    sport, dport = l4.sport, l4.dport
                    payload = bytes(l4.data)
                    if 8 <= l4.ulen and l4.ulen - 8 < len(payload):
                        payload = payload[: l4.ulen - 8]
                elif isinstance(l4, (bytes, bytearray)) and len(l4) >= 8:
                    sport, dport, ulen = struct.unpack(">HHH", l4[:6])
                    payload = bytes(l4[8:ulen]) if ulen >= 8 else bytes(l4[8:])
                else:
                    st["undecodable"] += 1
                    return None
            elif proto in (PROTO_ICMP, PROTO_ICMP6):
                raw = bytes(l4) if not isinstance(l4, (bytes, bytearray)) else l4
                icmp_type = raw[0] if raw else 0
            elif proto == PROTO_IGMP:
                pass
            else:
                st["other_protocols"] += 1
                return None
            return family, proto, src, dst, sport, dport, flags, seq, payload, ip_len, icmp_type
        except Exception:
            st["undecodable"] += 1
            return None

    # ------------------------------------------------------------ flows
    def _flow_for(self, ts: float, family: int, proto: int, src: str, dst: str, sport: int, dport: int,
                  flags: int, icmp_type: int) -> Optional[Flow]:
        if (src, sport) <= (dst, dport):
            key = (proto, src, sport, dst, dport)
        else:
            key = (proto, dst, dport, src, sport)
        flow = self.flows.get(key)
        if flow is not None:
            return flow
        if len(self.flows) >= self.max_flows:
            self.stats["flows_dropped"] += 1
            return None
        proto_name = PROTO_NAMES.get(proto, "")
        client_is_src = True
        if proto == PROTO_TCP and flags & TH_SYN:
            client_is_src = not (flags & TH_ACK)
        elif proto in (PROTO_ICMP, PROTO_ICMP6):
            client_is_src = icmp_type not in (0, 129)          # echo replies come from the server
        else:
            s_score, d_score = _service_score(proto_name, sport), _service_score(proto_name, dport)
            if s_score > d_score:
                client_is_src = False
        if client_is_src:
            flow = Flow(key, proto, family, (src, sport), (dst, dport), ts)
        else:
            flow = Flow(key, proto, family, (dst, dport), (src, sport), ts)
        self.flows[key] = flow
        return flow

    def _stream_caps(self, app: str) -> tuple[int, int]:
        if self._low_memory:
            return STREAM_CAP_SMALL, STREAM_CAP_SMALL
        return STREAM_CAPS.get(app, (STREAM_CAP_SMALL, 0))

    def _update_flow(self, flow: Flow, ts: float, src: str, sport: int, flags: int, seq: int, payload: bytes,
                     ip_len: int, icmp_type: int) -> None:
        outbound = src == flow.client_ip and (sport == flow.client_port or flow.proto not in (PROTO_TCP, PROTO_UDP))
        if flow.client_ip == flow.server_ip and flow.proto in (PROTO_TCP, PROTO_UDP):
            outbound = sport == flow.client_port
        flow.packets += 1
        if ts < flow.first_ts:
            flow.first_ts = ts
        if ts > flow.last_ts:
            flow.last_ts = ts
        if outbound:
            flow.packets_out += 1
            flow.bytes_out += ip_len
        else:
            flow.packets_in += 1
            flow.bytes_in += ip_len
        if flow.proto in (PROTO_ICMP, PROTO_ICMP6):
            if len(flow.icmp_types) < 16:
                flow.icmp_types.add(icmp_type)
            return
        if flow.proto == PROTO_TCP:
            if flags & TH_SYN:
                if flags & TH_ACK:
                    flow.synack = True
                    if flow.s2c is None:
                        flow.s2c = _Stream(STREAM_CAP_DEFAULT if not self._low_memory else STREAM_CAP_SMALL)
                    flow.s2c.set_isn(seq)
                else:
                    flow.syn = True
                    if flow.c2s is None:
                        flow.c2s = _Stream(STREAM_CAP_DEFAULT if not self._low_memory else STREAM_CAP_SMALL)
                    flow.c2s.set_isn(seq)
            if flags & TH_FIN:
                flow.fin = True
            if flags & TH_RST:
                flow.rst = True
                if not outbound and not flow.synack:
                    flow.rst_from_server = True
            if not payload:
                return
            data_seq = (seq + 1) & 0xFFFFFFFF if flags & TH_SYN else seq
            first = (outbound and not flow.first_out_payload) or (not outbound and not flow.first_in_payload)
            if outbound:
                if not flow.first_out_payload:
                    flow.first_out_payload = payload[:PREVIEW_BYTES * 2]
                if flow.c2s is None:
                    flow.c2s = _Stream(STREAM_CAP_DEFAULT if not self._low_memory else STREAM_CAP_SMALL)
                stream = flow.c2s
            else:
                if not flow.first_in_payload:
                    flow.first_in_payload = payload[:PREVIEW_BYTES * 2]
                if flow.s2c is None:
                    flow.s2c = _Stream(STREAM_CAP_DEFAULT if not self._low_memory else STREAM_CAP_SMALL)
                stream = flow.s2c
            if not flow.first_payload_ts:
                flow.first_payload_ts = ts
            added = stream.add(data_seq, payload, ts)
            self._buffered += added
            if first and not flow.app:
                self._set_app(flow, payload, outbound)
            if self._buffered > STREAM_BUDGET and not self._low_memory:
                self._low_memory = True
                self.stats["stream_budget_exceeded"] = True
            if self._low_memory and len(stream.data) >= STREAM_CAP_SMALL and flow.app not in ("http", "tls", "dns"):
                stream.done = True
            return
        # UDP
        if payload:
            if outbound and not flow.first_out_payload:
                flow.first_out_payload = payload[:PREVIEW_BYTES * 2]
                if not flow.app:
                    flow.app = _detect_client_app(payload, "udp", flow.server_port) or "unknown"
            elif not outbound and not flow.first_in_payload:
                flow.first_in_payload = payload[:PREVIEW_BYTES * 2]
            if not flow.first_payload_ts:
                flow.first_payload_ts = ts

    def _set_app(self, flow: Flow, payload: bytes, outbound: bool) -> None:
        if outbound:
            app = _detect_client_app(payload, "tcp", flow.server_port)
        else:
            app = _detect_server_app(payload, "tcp", flow.server_port)
            if not app:
                return  # wait for the client's first payload
        flow.app = app or "unknown"
        c_cap, s_cap = self._stream_caps(flow.app)
        if flow.c2s is not None:
            flow.c2s.set_cap(max(c_cap, STREAM_CAP_SMALL))
        if flow.s2c is not None:
            flow.s2c.set_cap(s_cap)
        if flow.app in STREAM_CAPS and not self._low_memory:
            # streams created later must use the protocol caps as well
            if flow.c2s is None:
                flow.c2s = _Stream(c_cap)
            if flow.s2c is None:
                flow.s2c = _Stream(s_cap)

    # ------------------------------------------------------------ DNS
    def _dns_payload(self, payload: bytes, ts: float, src: str, sport: int, dst: str, dport: int, proto: str,
                     flow_key: Optional[tuple], record: bool) -> None:
        msg = parse_dns_message(payload)
        if msg is None or msg["opcode"] != 0 or not msg["questions"]:
            if record and msg is None:
                self.stats["dns_errors"] = self.stats.get("dns_errors", 0) + 1
            return
        is_response = bool(msg["qr"])
        if is_response:
            client_ip, client_port, server_ip, server_port = dst, dport, src, sport
        else:
            client_ip, client_port, server_ip, server_port = src, sport, dst, dport
        qname, qtype_num = msg["questions"][0]
        qname_norm = qname.rstrip(".").lower()
        if is_response:
            for _name, rtype, _ttl, value in msg["answers"]:
                if rtype in (1, 28) and value:
                    events = self.result.resolutions.setdefault(value, [])
                    if len(events) < 64 and (not events or events[-1][1] != qname_norm):
                        events.append((ts, qname_norm))
        if not record:
            return
        noise = DNS_NOISE_PORTS.get(server_port) or DNS_NOISE_PORTS.get(client_port) or ""
        index_key = (client_ip, client_port, server_ip if not noise else "*", msg["id"], qname_norm, qtype_num)
        obs = self._dns_index.get(index_key)
        if obs is None:
            if len(self.result.dns) >= MAX_DNS_RECORDS:
                self.stats["dns_capped"] = True
                return
            obs = DnsObs(query=qname_norm, qtype=dns_type_name(qtype_num), ts=ts, client_ip=client_ip,
                         client_port=client_port, server_ip=server_ip, server_port=server_port, protocol=proto,
                         txid=msg["id"], noise_reason=noise, flow_key=flow_key)
            self._dns_index[index_key] = obs
            self.result.dns.append(obs)
        if is_response:
            obs.responded = True
            obs.rcode = dns_rcode_name(msg["rcode"])
            for _name, rtype, _ttl, value in msg["answers"]:
                if not value:
                    continue
                if value not in obs.answers and len(obs.answers) < 64:
                    obs.answers.append(value)
                if rtype in (1, 28) and value not in obs.answer_ips:
                    obs.answer_ips.append(value)
                elif rtype == 5:
                    cname = value.rstrip(".").lower()
                    if cname not in obs.cnames:
                        obs.cnames.append(cname)

    def _tcp_dns(self, flow: Flow) -> None:
        for data, outbound in ((flow.client_stream(), True), (flow.server_stream(), False)):
            pos = 0
            while pos + 2 <= len(data):
                length = struct.unpack(">H", data[pos:pos + 2])[0]
                msg = data[pos + 2:pos + 2 + length]
                if len(msg) < length or length < 12:
                    break
                ts = (flow.c2s if outbound else flow.s2c).ts_at(pos, flow.first_ts) if (
                    flow.c2s if outbound else flow.s2c) is not None else flow.first_ts
                if outbound:
                    self._dns_payload(msg, ts, flow.client_ip, flow.client_port, flow.server_ip,
                                      flow.server_port, "tcp", flow.key, record=True)
                else:
                    self._dns_payload(msg, ts, flow.server_ip, flow.server_port, flow.client_ip,
                                      flow.client_port, "tcp", flow.key, record=True)
                pos += 2 + length

    # ------------------------------------------------------------ finish
    def _http(self, flow: Flow) -> None:
        client = flow.client_stream()
        requests = parse_http_requests(client)
        if not requests:
            return
        if flow.app in ("", "unknown"):
            flow.app = "http"
        responses = [r for r in parse_http_responses(flow.server_stream(), [r["method"] for r in requests])
                     if not r["interim"]]
        for i, req in enumerate(requests):
            headers = req["headers"]
            host, uri, url = build_http_url(req["method"], req["target"], _header(headers, "Host"),
                                            flow.server_ip, flow.server_port)
            resp = responses[i] if i < len(responses) else None
            hdict: dict[str, str] = {}
            for name, value in headers:
                hdict[name] = f"{hdict[name]}, {value}" if name in hdict else value
            ts = flow.c2s.ts_at(req["offset"], flow.first_payload_ts or flow.first_ts) if flow.c2s else flow.first_ts
            self.result.http.append(HttpObs(
                method=req["method"], host=host, uri=uri, url=url, ts=ts, version=req["version"],
                user_agent=_header(headers, "User-Agent"), headers=hdict, body_preview=req["body_preview"],
                src_ip=flow.client_ip, src_port=flow.client_port, dst_ip=flow.server_ip,
                dst_port=flow.server_port, response_status=resp["status"] if resp else 0,
                response_content_type=resp["content_type"] if resp else "", flow_key=flow.key,
            ))

    def _tls(self, flow: Flow) -> None:
        client = flow.client_stream()
        hello = parse_tls_client_stream(client)
        if not hello:
            return
        if flow.app in ("", "unknown"):
            flow.app = "tls"
        server = parse_tls_server_stream(flow.server_stream())
        version = server.get("selected_version") or server.get("version") or 0
        if not version:
            offered = [v for v in hello.get("supported_versions", []) if v not in GREASE]
            version = max(offered) if offered else hello.get("version", 0)
        flow.extra["sni"] = hello.get("sni", "")
        self.result.tls.append(TlsObs(
            sni=hello.get("sni", ""), ts=flow.first_payload_ts or flow.first_ts, src_ip=flow.client_ip,
            src_port=flow.client_port, dst_ip=flow.server_ip, dst_port=flow.server_port,
            tls_version=tls_version_name(version), client_version=hello.get("version", 0),
            ja3=hello.get("ja3", ""), ja3_string=hello.get("ja3_string", ""), ja3s=server.get("ja3s", ""),
            ja3s_string=server.get("ja3s_string", ""), alpn=list(hello.get("alpn", [])),
            cert_subject=server.get("cert_subject", ""), cert_issuer=server.get("cert_issuer", ""),
            flow_key=flow.key,
        ))

    def finish(self) -> ParseResult:
        flows = sorted(self.flows.values(), key=lambda f: f.first_ts)
        for flow in flows:
            try:
                if flow.proto == PROTO_TCP:
                    client = flow.client_stream()
                    if client.startswith(HTTP_METHODS):
                        self._http(flow)
                    elif looks_like_tls(client):
                        self._tls(flow)
                    if 53 in (flow.server_port, flow.client_port):
                        self._tcp_dns(flow)
                    if not flow.app:
                        flow.app = PORT_APPS.get(("tcp", flow.server_port), "unknown" if client else "")
                elif flow.proto == PROTO_UDP and not flow.app:
                    flow.app = PORT_APPS.get(("udp", flow.server_port), "unknown" if flow.first_out_payload else "")
                elif flow.proto in (PROTO_ICMP, PROTO_ICMP6) and not flow.app:
                    flow.app = "icmp"
            except Exception as exc:  # one broken flow must not break the parse
                self.result.errors.append(f"flow {flow.key}: {exc}")
        self.result.flows = flows
        self.result.dns.sort(key=lambda d: d.ts)
        self.result.http.sort(key=lambda h: h.ts)
        self.result.tls.sort(key=lambda t: t.ts)
        for events in self.result.resolutions.values():
            events.sort()
        self.stats["flows"] = len(flows)
        self.stats["dns"] = len(self.result.dns)
        self.stats["http"] = len(self.result.http)
        self.stats["tls"] = len(self.result.tls)
        return self.result


def parse_capture(path: str, in_window: Optional[Callable[[float], bool]] = None, max_packets: int = 200000,
                  max_flows: int = 20000, dedupe: bool = False,
                  cancelled: Optional[Callable[[], bool]] = None) -> ParseResult:
    """Convenience wrapper: parse one pcap/pcapng file."""
    return CaptureParser(in_window=in_window, max_packets=max_packets, max_flows=max_flows, dedupe=dedupe,
                         cancelled=cancelled).parse_file(path)


# --------------------------------------------------------------------------
# attribution / noise helpers
# --------------------------------------------------------------------------


@dataclass
class ConnRecord:
    """One socket observed by the psutil poller."""

    pid: int
    process: str
    proto: str                  # tcp | udp
    family: int                 # 4 | 6
    lip: str
    lport: int
    rip: str = ""
    rport: int = 0
    status: str = ""
    first_seen: float = 0.0
    last_seen: float = 0.0
    baseline: bool = False      # already present in the first poll (before the sample ran)
    statuses: list[str] = field(default_factory=list)
    matched: bool = False       # joined to at least one pcap flow

    @property
    def laddr(self) -> str:
        return _fmt_addr(self.lip, self.lport)

    @property
    def raddr(self) -> str:
        return _fmt_addr(self.rip, self.rport) if self.rip else ""


def _fmt_addr(ip: str, port: int) -> str:
    if not ip:
        return ""
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


_WILDCARDS = {"", "0.0.0.0", "::"}


class Attributor:
    """Join flows to psutil socket records (protocol + local port [+ remote endpoint])."""

    def __init__(self, records: Iterable[ConnRecord], local_ips: Iterable[str] = (), slack: float = 2.0):
        self.slack = slack
        self.local_ips = {norm_ip(ip) for ip in local_ips if ip}
        self.index: dict[tuple[str, int], list[ConnRecord]] = {}
        for rec in records:
            if rec.pid <= 0 or not rec.lport:
                continue
            self.index.setdefault((rec.proto, rec.lport), []).append(rec)

    def _sides(self, flow: Flow) -> list[tuple[str, int, str, int, str]]:
        client = (flow.client_ip, flow.client_port, flow.server_ip, flow.server_port, "client")
        server = (flow.server_ip, flow.server_port, flow.client_ip, flow.client_port, "server")
        sides = []
        if flow.client_ip in self.local_ips:
            sides.append(client)
        if flow.server_ip in self.local_ips:
            sides.append(server)
        return sides or [client, server]

    def match(self, flow: Flow) -> Optional[ConnRecord]:
        proto = flow.protocol
        if proto not in ("tcp", "udp"):
            return None
        best: Optional[ConnRecord] = None
        best_score = -1e9
        for lip, lport, rip, rport, role in self._sides(flow):
            for rec in self.index.get((proto, lport), ()):
                score = 0.0
                if rec.rip:
                    if rec.rip != rip or rec.rport != rport:
                        continue
                    score += 4
                else:
                    if proto == "tcp" and role == "client":
                        continue                   # a listening socket cannot be the client side
                    score += 1
                if rec.lip not in _WILDCARDS and rec.lip != lip:
                    score -= 2
                lo, hi = rec.first_seen - self.slack, rec.last_seen + self.slack
                if lo <= flow.last_ts and flow.first_ts <= hi:
                    score += 2
                else:
                    gap = min(abs(flow.first_ts - hi), abs(lo - flow.last_ts))
                    if gap > 30:
                        continue
                    score -= gap / 30.0
                if score > best_score:
                    best, best_score = rec, score
        return best

    def by_local_port(self, proto: str, lport: int) -> list[ConnRecord]:
        return list(self.index.get((proto, lport), ()))


def is_multicast_or_broadcast(ip: str, broadcasts: Iterable[str] = ()) -> bool:
    if not ip:
        return False
    if ip == "255.255.255.255" or ip in broadcasts:
        return True
    try:
        return ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def flow_noise_reason(flow: Flow, broadcasts: Iterable[str] = ()) -> str:
    """Return why a flow is background noise ("" if it is not)."""
    if flow.proto == PROTO_IGMP:
        return "igmp"
    if flow.proto == PROTO_ICMP6 and flow.icmp_types and flow.icmp_types <= ICMP6_NOISE_TYPES:
        return "icmpv6-nd"
    if is_multicast_or_broadcast(flow.server_ip, broadcasts):
        return "multicast/broadcast"
    if flow.proto == PROTO_UDP:
        for port in (flow.server_port, flow.client_port):
            if port in NOISE_UDP_PORTS:
                return NOISE_UDP_PORTS[port]
    return ""


class ConsumerIndex:
    """Index of attributed flows / HTTP hosts / TLS SNIs used to find DNS consumers.

    A process "consumed" a DNS answer when one of its flows went to an answer IP
    after the query, or when its HTTP Host / TLS SNI equals the queried name or
    one of its CNAMEs. ``flow_pids`` maps flow keys to ``(pid, process)``; by
    default the pid stored on the flow is used.
    """

    def __init__(self, flows: Iterable[Flow], http: Iterable[HttpObs] = (), tls: Iterable[TlsObs] = (),
                 flow_pids: Optional[dict[tuple, tuple[int, str]]] = None):
        self.by_ip: dict[str, list[tuple[float, int, str]]] = {}
        self.by_host: dict[str, list[tuple[float, int, str]]] = {}
        owners: dict[tuple, tuple[int, str]] = {}
        for flow in flows:
            pid, proc = flow_pids.get(flow.key, (0, "")) if flow_pids is not None else (0, "")
            if not pid:
                pid, proc = flow.pid, flow.process
            if not pid:
                continue
            owners[flow.key] = (pid, proc)
            self.by_ip.setdefault(flow.server_ip, []).append((flow.first_ts, pid, proc))
        for obs in list(http) + list(tls):
            host = (getattr(obs, "host", "") or getattr(obs, "sni", "") or "").lower().rstrip(".")
            owner = owners.get(obs.flow_key) if obs.flow_key is not None else None
            if host and owner:
                self.by_host.setdefault(host, []).append((obs.ts, owner[0], owner[1]))

    def consumers(self, dns: DnsObs, slack: float = 1.0) -> list[tuple[int, str, str]]:
        """Processes that used the answer of ``dns``: ``[(pid, process, how)]`` (earliest first)."""
        found: list[tuple[float, int, str, str]] = []
        for ip in dns.answer_ips:
            for ts, pid, proc in self.by_ip.get(ip, ()):
                if ts >= dns.ts - slack:
                    found.append((ts, pid, proc, "ip"))
        for name in {dns.query} | set(dns.cnames):
            for ts, pid, proc in self.by_host.get(name, ()):
                if ts >= dns.ts - slack:
                    found.append((ts, pid, proc, "host"))
        found.sort(key=lambda item: item[0])
        out: list[tuple[int, str, str]] = []
        seen: set[int] = set()
        for _ts, pid, proc, how in found:
            if pid not in seen:
                seen.add(pid)
                out.append((pid, proc, how))
        return out


def dns_consumers(dns: DnsObs, flows: Iterable[Flow], http: Iterable[HttpObs], tls: Iterable[TlsObs],
                  flow_pids: Optional[dict[tuple, tuple[int, str]]] = None,
                  slack: float = 1.0) -> list[tuple[int, str, str]]:
    """Processes that used a DNS answer: ``[(pid, process, how)]`` (see :class:`ConsumerIndex`)."""
    return ConsumerIndex(flows, http, tls, flow_pids).consumers(dns, slack)
