"""Shared fixtures for the ``network`` area tests.

* synthetic packets (dpkt) and hand-written pcap / pcapng files in
  ``%TEMP%\\adapt_network_*`` folders
* DNS / HTTP / TLS (ClientHello, ServerHello, Certificate) message builders
* fakes for the whitelist, process tracker, capture back-end and socket poller
* an :class:`AnalysisContext` factory using an in-memory configuration
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import socket
import struct
import sys
import tempfile
from pathlib import Path
from typing import Iterable, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for _p in (str(ROOT), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dpkt  # noqa: E402

from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import AnalysisReport, ProcessInfo, Sample  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import domain_matches  # noqa: E402

logging.getLogger("adapt").setLevel(logging.CRITICAL)

TEMP_PREFIX = "adapt_network_"

# documentation / test address ranges only
CLIENT = "192.168.56.10"
DNS_SERVER = "192.168.56.1"
WEB = "203.0.113.10"
TLS_SERVER = "198.51.100.20"
OTHER = "192.0.2.99"
CLIENT6 = "2001:db8::100"
SERVER6 = "2001:db8::10"
DOMAIN = "www.adapttest-network.example"
CNAME = "edge.adapttest-network.example"
TLS_DOMAIN = "tls.adapttest-network.example"
USER_AGENT = "ADAPTTest_network-agent/1.0"
T0 = 1_750_000_000.0          # synthetic capture start (epoch seconds)

TH_FIN, TH_SYN, TH_RST, TH_PUSH, TH_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

# --------------------------------------------------------------------------
# temporary folders
# --------------------------------------------------------------------------


def make_tmp(tag: str = "test") -> Path:
    return Path(tempfile.mkdtemp(prefix=f"{TEMP_PREFIX}{tag}_"))


def remove_tmp(path) -> None:
    p = Path(path)
    if p.name.startswith(TEMP_PREFIX):
        shutil.rmtree(p, ignore_errors=True)


# --------------------------------------------------------------------------
# packets
# --------------------------------------------------------------------------


def udp(sport: int, dport: int, payload: bytes = b"") -> dpkt.udp.UDP:
    seg = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    seg.ulen = 8 + len(payload)       # dpkt does not compute ulen itself
    return seg


def tcp(sport: int, dport: int, seq: int = 0, ack: int = 0, flags: int = TH_ACK, payload: bytes = b"") -> dpkt.tcp.TCP:
    return dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq & 0xFFFFFFFF, ack=ack & 0xFFFFFFFF, flags=flags,
                        win=65535, data=payload)


def ip_packet(src: str, dst: str, l4, proto: Optional[int] = None):
    if proto is None:
        if isinstance(l4, dpkt.tcp.TCP):
            proto = 6
        elif isinstance(l4, dpkt.udp.UDP):
            proto = 17
        elif isinstance(l4, dpkt.igmp.IGMP):
            proto = 2
        else:
            proto = 1
    if ":" in src:
        pkt = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src), dst=socket.inet_pton(socket.AF_INET6, dst),
                           nxt=proto, hlim=64, data=l4)
        pkt.plen = len(bytes(l4))     # not computed by dpkt either
        return pkt
    return dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, ttl=64, data=l4)


def udp_packet(src: str, sport: int, dst: str, dport: int, payload: bytes = b""):
    return ip_packet(src, dst, udp(sport, dport, payload))


def igmp_packet(src: str, group: str):
    return ip_packet(src, group, dpkt.igmp.IGMP(type=0x16, group=socket.inet_aton(group)), proto=2)


ETH_SRC = b"\x02\x00\x5e\x00\x00\x01"
ETH_DST = b"\x02\x00\x5e\x00\x00\x02"


def frame(pkt, linktype: int = 1) -> bytes:
    """Wrap an IP packet into a link-layer frame of ``linktype``."""
    raw = bytes(pkt)
    v6 = (raw[0] >> 4) == 6
    ethertype = 0x86DD if v6 else 0x0800
    if linktype == 1:            # Ethernet
        return ETH_DST + ETH_SRC + struct.pack(">H", ethertype) + raw
    if linktype == 0:            # DLT_NULL (host byte order; Windows AF_INET6 = 23)
        return struct.pack("<I", 23 if v6 else 2) + raw
    if linktype == 108:          # DLT_LOOP (network byte order; BSD AF_INET6 = 24)
        return struct.pack(">I", 24 if v6 else 2) + raw
    if linktype in (101, 12, 14, 228, 229):   # raw IP
        return raw
    if linktype == 113:          # Linux cooked capture v1
        return struct.pack(">HHH8sH", 0, 1, 6, ETH_SRC + b"\0\0", ethertype) + raw
    if linktype == 276:          # Linux cooked capture v2
        return struct.pack(">HHIHBB8s", ethertype, 0, 1, 1, 0, 6, ETH_SRC + b"\0\0") + raw
    raise ValueError(f"unsupported test linktype {linktype}")


class TcpConv:
    """Packets of one TCP connection; every packet advances the clock by ``step``."""

    def __init__(self, client: str, cport: int, server: str, sport: int, t0: float,
                 isn_c: int = 1000, isn_s: int = 900000, step: float = 0.01):
        self.client, self.cport, self.server, self.sport = client, cport, server, sport
        self.t = t0
        self.step = step
        self.seq_c = isn_c
        self.seq_s = isn_s
        self.packets: list[tuple[float, object]] = []

    def emit(self, from_client: bool, flags: int, payload: bytes = b""):
        if from_client:
            pkt = ip_packet(self.client, self.server, tcp(self.cport, self.sport, self.seq_c, self.seq_s, flags, payload))
        else:
            pkt = ip_packet(self.server, self.client, tcp(self.sport, self.cport, self.seq_s, self.seq_c, flags, payload))
        self.packets.append((self.t, pkt))
        self.t += self.step
        return pkt

    def handshake(self) -> "TcpConv":
        self.emit(True, TH_SYN)
        self.seq_c += 1
        self.emit(False, TH_SYN | TH_ACK)
        self.seq_s += 1
        self.emit(True, TH_ACK)
        return self

    def send(self, data: bytes, from_client: bool = True, segments: int = 1) -> "TcpConv":
        size = max(1, -(-len(data) // max(1, segments)))
        for i in range(0, len(data), size):
            chunk = data[i:i + size]
            self.emit(from_client, TH_PUSH | TH_ACK, chunk)
            if from_client:
                self.seq_c += len(chunk)
            else:
                self.seq_s += len(chunk)
        return self

    def close(self) -> "TcpConv":
        self.emit(True, TH_FIN | TH_ACK)
        self.seq_c += 1
        self.emit(False, TH_FIN | TH_ACK)
        self.seq_s += 1
        self.emit(True, TH_ACK)
        return self


# --------------------------------------------------------------------------
# capture files
# --------------------------------------------------------------------------


def _frame_of(item, linktype: int) -> bytes:
    return bytes(item) if isinstance(item, (bytes, bytearray)) else frame(item, linktype)


def write_pcap(path, packets: Iterable[tuple[float, object]], linktype: int = 1, nano: bool = False,
               big_endian: bool = False, truncate_last: int = 0, snaplen: int = 262144) -> str:
    """Write a classic pcap file (own writer, independent of the parser under test).

    ``packets`` holds ``(epoch, ip packet or ready frame bytes)``; ``truncate_last``
    cuts that many bytes off the end of the file (capture killed while writing).
    """
    e = ">" if big_endian else "<"
    scale = 1_000_000_000 if nano else 1_000_000
    out = bytearray(struct.pack(e + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
    for ts, item in packets:
        data = _frame_of(item, linktype)
        sec = int(ts)
        frac = int(round((ts - sec) * scale))
        if frac >= scale:
            sec, frac = sec + 1, frac - scale
        out += struct.pack(e + "IIII", sec, frac, len(data), len(data)) + data
    if truncate_last:
        del out[-truncate_last:]
    Path(path).write_bytes(bytes(out))
    return str(path)


def _pcapng_block(btype: int, body: bytes) -> bytes:
    body = body + b"\0" * ((-len(body)) % 4)
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path, packets: Iterable[tuple[float, object]], linktype: int = 1, tsresol: int = 6) -> str:
    """Write a minimal little-endian pcapng file (SHB, one IDB, EPBs)."""
    out = bytearray(_pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
    opts = b""
    if tsresol != 6:
        opts += struct.pack("<HH", 9, 1) + bytes([tsresol]) + b"\0\0\0"
    opts += struct.pack("<HH", 0, 0)
    out += _pcapng_block(1, struct.pack("<HHI", linktype, 0, 262144) + opts)
    for ts, item in packets:
        data = _frame_of(item, linktype)
        units = int(round(ts * (10 ** tsresol)))
        out += _pcapng_block(6, struct.pack("<IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(data), len(data)) + data)
    Path(path).write_bytes(bytes(out))
    return str(path)


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------


def dns_query(name: str, qtype: int = dpkt.dns.DNS_A, txid: int = 0x1234) -> bytes:
    q = dpkt.dns.DNS.Q(name=name, type=qtype, cls=dpkt.dns.DNS_IN)
    return bytes(dpkt.dns.DNS(id=txid, op=dpkt.dns.DNS_RD, qd=[q], an=[], ns=[], ar=[]))


def dns_response(name: str, answers: Iterable[tuple[str, int, str]] = (), qtype: int = dpkt.dns.DNS_A,
                 txid: int = 0x1234, rcode: int = 0) -> bytes:
    """``answers`` = ``[(rr name, rr type, value)]`` with A / AAAA / CNAME values."""
    rrs = []
    for rrname, rtype, value in answers:
        rr = dpkt.dns.DNS.RR(name=rrname, type=rtype, cls=dpkt.dns.DNS_IN, ttl=300)
        if rtype == dpkt.dns.DNS_A:
            rr.ip = socket.inet_aton(value)
        elif rtype == dpkt.dns.DNS_AAAA:
            rr.ip6 = socket.inet_pton(socket.AF_INET6, value)
        elif rtype == dpkt.dns.DNS_CNAME:
            rr.cname = value
        else:
            raise ValueError(f"unsupported test RR type {rtype}")
        rrs.append(rr)
    q = dpkt.dns.DNS.Q(name=name, type=qtype, cls=dpkt.dns.DNS_IN)
    # op is the whole flags word: set it first, then the QR bit / rcode
    msg = dpkt.dns.DNS(id=txid, op=dpkt.dns.DNS_RD | dpkt.dns.DNS_RA, qd=[q], an=rrs, ns=[], ar=[])
    msg.qr = dpkt.dns.DNS_R
    msg.rcode = rcode
    return bytes(msg)


def dns_exchange(t: float, client: str = CLIENT, cport: int = 53001, server: str = DNS_SERVER,
                 name: str = DOMAIN, answers=((DOMAIN, dpkt.dns.DNS_CNAME, CNAME), (CNAME, dpkt.dns.DNS_A, WEB)),
                 qtype: int = dpkt.dns.DNS_A, txid: int = 0x1234, rcode: int = 0, port: int = 53) -> list:
    """Query + response packets (response 20 ms after the query)."""
    return [
        (t, udp_packet(client, cport, server, port, dns_query(name, qtype, txid))),
        (t + 0.02, udp_packet(server, port, client, cport, dns_response(name, answers, qtype, txid, rcode))),
    ]


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


def http_get(host: str = DOMAIN, uri: str = "/ADAPTTest_network/index.html", user_agent: str = USER_AGENT,
             extra: str = "") -> bytes:
    return (f"GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n{extra}"
            f"Connection: keep-alive\r\n\r\n").encode()


def http_post(host: str = DOMAIN, uri: str = "/ADAPTTest_network/upload", body: bytes = b"id=ADAPTTest_network&x=1",
              user_agent: str = USER_AGENT) -> bytes:
    return (f"POST {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body


def http_response(status: int = 200, reason: str = "OK", body: bytes = b"<html>ADAPTTest_network</html>",
                  content_type: str = "text/html; charset=utf-8") -> bytes:
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\n"
            f"Server: ADAPTTest_network\r\n\r\n").encode() + body


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------

GREASE_VALUES = {0x0A0A + 0x1010 * i for i in range(16)}     # RFC 8701
DEFAULT_CIPHERS = (0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0x009C)
DEFAULT_GROUPS = (0x2A2A, 29, 23, 24)
#: JA3 of the default ClientHello, written out by hand
EXPECTED_JA3_STRING = "771,4865-4866-4867-49195-49199-156,0-23-65281-10-11-35-16-13-43-51,29-23-24,0"


def _b16(v: int) -> bytes:
    return struct.pack(">H", v)


def _b24(v: int) -> bytes:
    return struct.pack(">I", v)[1:]


def tls_ext(etype: int, data: bytes = b"") -> bytes:
    return _b16(etype) + _b16(len(data)) + data


def client_hello_message(sni: Optional[str] = TLS_DOMAIN, ciphers=DEFAULT_CIPHERS, groups=DEFAULT_GROUPS,
                         point_formats=(0,), alpn=("h2", "http/1.1"), tls13: bool = True,
                         legacy_version: int = 0x0303) -> tuple[bytes, list[int]]:
    """ClientHello handshake message (with 4-byte header) and the extension types in order."""
    exts: list[bytes] = []
    types: list[int] = []

    def add(etype: int, data: bytes = b"") -> None:
        exts.append(tls_ext(etype, data))
        types.append(etype)

    add(0x1A1A)                                                   # GREASE
    if sni is not None:
        name = sni.encode()
        entry = b"\x00" + _b16(len(name)) + name
        add(0, _b16(len(entry)) + entry)                          # server_name
    add(23)                                                       # extended_master_secret
    add(65281, b"\x00")                                           # renegotiation_info
    glist = b"".join(_b16(g) for g in groups)
    add(10, _b16(len(glist)) + glist)                             # supported_groups
    add(11, bytes([len(point_formats)]) + bytes(point_formats))   # ec_point_formats
    add(35)                                                       # session_ticket
    if alpn:
        protos = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
        add(16, _b16(len(protos)) + protos)                       # ALPN
    sigs = b"".join(_b16(s) for s in (0x0403, 0x0804, 0x0401))
    add(13, _b16(len(sigs)) + sigs)                               # signature_algorithms
    if tls13:
        versions = b"".join(_b16(v) for v in (0x3A3A, 0x0304, 0x0303))
        add(43, bytes([len(versions)]) + versions)                # supported_versions
        share = _b16(29) + _b16(32) + b"\x11" * 32
        add(51, _b16(len(share)) + share)                         # key_share
    add(0x4A4A, b"\x00")                                          # GREASE
    blob = b"".join(exts)
    clist = b"".join(_b16(c) for c in ciphers)
    body = (_b16(legacy_version) + b"\x22" * 32 + b"\x20" + b"\x33" * 32 + _b16(len(clist)) + clist
            + b"\x01\x00" + _b16(len(blob)) + blob)
    return b"\x01" + _b24(len(body)) + body, types


def server_hello_message(cipher: int = 0x1301, version: int = 0x0303, tls13: bool = True) -> tuple[bytes, list[int]]:
    exts: list[bytes] = []
    types: list[int] = []
    if tls13:
        exts += [tls_ext(43, _b16(0x0304)), tls_ext(51, _b16(29) + _b16(32) + b"\x44" * 32)]
        types += [43, 51]
    else:
        exts += [tls_ext(65281, b"\x00"), tls_ext(11, b"\x01\x00")]
        types += [65281, 11]
    blob = b"".join(exts)
    body = _b16(version) + b"\x55" * 32 + b"\x20" + b"\x66" * 32 + _b16(cipher) + b"\x00" + _b16(len(blob)) + blob
    return b"\x02" + _b24(len(body)) + body, types


def certificate_message(*ders: bytes) -> bytes:
    certs = b"".join(_b24(len(d)) + d for d in ders)
    body = _b24(len(certs)) + certs
    return b"\x0b" + _b24(len(body)) + body


SERVER_HELLO_DONE = b"\x0e\x00\x00\x00"


def tls_record(data: bytes, content_type: int = 0x16, version: int = 0x0303) -> bytes:
    return bytes([content_type]) + _b16(version) + _b16(len(data)) + data


def expected_ja3(version: int, ciphers, ext_types, groups, point_formats) -> tuple[str, str]:
    """JA3 computed independently of the parser (GREASE removed except from point formats)."""
    def join(values) -> str:
        return "-".join(str(v) for v in values if v not in GREASE_VALUES)

    text = f"{version},{join(ciphers)},{join(ext_types)},{join(groups)},{'-'.join(str(p) for p in point_formats)}"
    return text, hashlib.md5(text.encode()).hexdigest()


def expected_ja3s(version: int, cipher: int, ext_types) -> tuple[str, str]:
    text = f"{version},{cipher},{'-'.join(str(e) for e in ext_types)}"
    return text, hashlib.md5(text.encode()).hexdigest()


# minimal DER encoder for a synthetic certificate --------------------------


def der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = b"\x81" + bytes([n])
    else:
        length = b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + length + content


def der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out += bytes(reversed(chunk))
    return der(0x06, bytes(out))


def der_name(*pairs: tuple[str, str]) -> bytes:
    return der(0x30, b"".join(der(0x31, der(0x30, der_oid(oid) + der(0x0C, value.encode()))) for oid, value in pairs))


def make_certificate(subject_cn: str = DOMAIN, subject_o: str = "ADAPTTest_network",
                     issuer_cn: str = "ADAPTTest_network CA") -> bytes:
    alg = der(0x30, der_oid("1.2.840.113549.1.1.11") + b"\x05\x00")
    tbs = der(0x30, der(0xA0, der(0x02, b"\x02")) + der(0x02, b"\x01\x23") + alg
              + der_name(("2.5.4.3", issuer_cn))
              + der(0x30, der(0x17, b"250101000000Z") + der(0x17, b"350101000000Z"))
              + der_name(("2.5.4.3", subject_cn), ("2.5.4.10", subject_o))
              + der(0x30, der(0x30, der_oid("1.2.840.10045.2.1") + der_oid("1.2.840.10045.3.1.7"))
                    + der(0x03, b"\x00\x04" + b"\x01" * 64)))
    return der(0x30, tbs + alg + der(0x03, b"\x00" + b"\x02" * 64))


# --------------------------------------------------------------------------
# synthetic scenario used by several tests
# --------------------------------------------------------------------------


def scenario_packets(t0: float = T0) -> list:
    """DNS (CNAME + A), HTTP GET + response, TLS 1.3 handshake, all from CLIENT."""
    packets = dns_exchange(t0 + 1.0)
    web = TcpConv(CLIENT, 50001, WEB, 80, t0 + 1.1).handshake()
    web.send(http_get(), segments=2).send(http_response(), from_client=False).close()
    packets += web.packets
    hello, _types = client_hello_message(TLS_DOMAIN)
    shello, _stypes = server_hello_message()
    tls = TcpConv(CLIENT, 50002, TLS_SERVER, 443, t0 + 1.5).handshake()
    tls.send(tls_record(hello, version=0x0301)).send(tls_record(shello), from_client=False)
    tls.send(tls_record(b"\x00" * 40, content_type=0x17), from_client=False).close()
    packets += tls.packets
    packets.sort(key=lambda item: item[0])
    return packets


# --------------------------------------------------------------------------
# fakes
# --------------------------------------------------------------------------


class FakeWhitelist:
    """Minimal stand-in for adapt.core.whitelist.Whitelist."""

    def __init__(self, domains=(), ips=(), urls=(), processes=()):
        self.domains = list(domains)
        self.ips = set(ips)
        self.urls = list(urls)
        self.processes = {p.lower() for p in processes}

    def domain(self, value: str) -> bool:
        return bool(value) and domain_matches(value, self.domains)

    def ip(self, value: str) -> bool:
        return value in self.ips

    def url(self, value: str) -> bool:
        return any(u.lower() in (value or "").lower() for u in self.urls)

    def process(self, value: str) -> bool:
        name = (value or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
        return bool(name) and name in self.processes

    def registry_noise(self, value: str) -> bool:
        return False

    def file_noise(self, value: str) -> bool:
        return False


class FakeTracker:
    """Process tracker stand-in: ``procs`` maps the sample tree's pids to image names."""

    def __init__(self, procs: dict[int, str]):
        self.procs = dict(procs)

    def is_tracked(self, pid: int) -> bool:
        return pid in self.procs

    def get(self, pid: int):
        name = self.procs.get(pid)
        return ProcessInfo(pid=pid, name=name, image=f"C:\\ADAPTTest_network\\{name}") if name else None

    def tree_pids(self) -> set[int]:
        return set(self.procs)


class FakeCapture:
    """Capture back-end stand-in pointing at a prepared pcap."""

    def __init__(self, pcap_path: str, name: str = "dumpcap", interface_label: str = "\\Device\\NPF_{TEST} (Test)"):
        self.pcap_path = str(pcap_path)
        self.name = name
        self.interface_label = interface_label
        self.selection_note = "test capture"
        self.errors: list[str] = []
        self.max_kb = 200000
        self.proc = None
        self.stopped = False
        self.killed = False

    def alive(self) -> bool:
        return not self.stopped

    def info(self) -> dict:
        return {"exe": "fake", "mode": "test", "pid": 0, "selection": self.selection_note}

    def stop(self, flush_wait: float = 0.0) -> None:
        self.stopped = True

    def kill_now(self) -> None:
        self.killed = True


class FakePoller:
    """Socket poller stand-in returning fixed records."""

    def __init__(self, records):
        self.records = list(records)
        self.errors: list[str] = []
        self.polls = 0
        self.stopped = False

    def snapshot(self):
        return list(self.records)

    def info(self) -> dict:
        return {"interval": 0.25, "polls": self.polls, "records": len(self.records), "dropped": 0}

    def poll_once(self, baseline: bool = False) -> int:
        self.polls += 1
        return len(self.records)

    def stop(self) -> None:
        self.stopped = True


# --------------------------------------------------------------------------
# context / monitor factories
# --------------------------------------------------------------------------


def make_config(tmp) -> Config:
    """Bundled defaults only (the user configuration is never read nor written)."""
    return Config(user_file=Path(tmp) / "adapt_network_no_user_config.yaml")


def make_ctx(tmp, *, tracker=None, whitelist=None, launch: Optional[float] = None, end: Optional[float] = None,
             is_admin: bool = False, timeout: int = 20, config: Optional[Config] = None) -> AnalysisContext:
    cfg = config or make_config(tmp)
    sample = Sample(path=str(Path(tmp) / "ADAPTTest_network.ps1"), name="ADAPTTest_network.ps1")
    ctx = AnalysisContext(report=AnalysisReport(sample=sample), config=cfg, options=AnalysisOptions(timeout=timeout),
                          output_dir=Path(tmp) / "out", environment=EnvironmentInfo(is_admin=is_admin),
                          tools=ToolLocator(cfg))
    ctx.shared["_whitelist"] = whitelist if whitelist is not None else FakeWhitelist()
    ctx.tracker = tracker
    if launch is not None:
        ctx.execution.monitor_start = launch - 1.0
        ctx.execution.launch_time = launch
        ctx.execution.monitor_end = end if end is not None else launch + 60.0
    return ctx


def make_monitor(config: Config, **options):
    """NetworkMonitor with in-memory option overrides."""
    from adapt.plugins.dynamic.network_monitor import NetworkMonitor

    mon = NetworkMonitor(config)
    if options:
        base_opt = mon.opt

        def opt(key, default=None, _overrides=options):
            return _overrides[key] if key in _overrides else base_opt(key, default)

        mon.opt = opt
    return mon


def capture_processes() -> list[tuple[int, str]]:
    """dumpcap / tshark processes started by this test process (children only)."""
    try:
        import psutil
    except ImportError:
        return []
    out = []
    try:
        for child in psutil.Process(os.getpid()).children(recursive=True):
            try:
                name = child.name().lower()
            except Exception:
                continue
            if name in ("dumpcap.exe", "tshark.exe", "dumpcap", "tshark"):
                out.append((child.pid, name))
    except Exception:
        pass
    return out
