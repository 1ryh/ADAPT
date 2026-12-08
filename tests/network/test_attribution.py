"""Process attribution and report publishing of the ``network`` monitor.

* :class:`Attributor` (flow -> psutil socket record join) and :class:`ConsumerIndex`
  (DNS answer -> consuming process) with synthetic flows / socket records
* ``NetworkMonitor.stop()`` / ``collect()`` on a synthetic pcap with a fake capture
  back-end, socket poller, process tracker and whitelist (no capture process,
  no network traffic)
* socket-polling-only and missing-capture paths, DNS client cache diff, caps
* a real ``start()`` / ``stop()`` / ``collect()`` cycle with ``backend=none``

Run: ``.\\.venv\\Scripts\\python.exe -m unittest tests.network.test_attribution``
"""

from __future__ import annotations

import json
import os
import socket
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

import dpkt  # noqa: E402

from _netfixtures import (  # noqa: E402
    CLIENT, CLIENT6, CNAME, DEFAULT_CIPHERS, DEFAULT_GROUPS, DNS_SERVER, DOMAIN, EXPECTED_JA3_STRING, OTHER,
    SERVER6, T0, TLS_DOMAIN, TLS_SERVER, USER_AGENT, WEB, FakeCapture, FakePoller, FakeTracker, FakeWhitelist,
    TcpConv, capture_processes, client_hello_message, dns_query, expected_ja3, expected_ja3s, http_get,
    http_response, make_config, make_ctx, make_monitor, make_tmp, remove_tmp, scenario_packets, tls_record,
    udp_packet, write_pcap,
)
from adapt.plugins.dynamic import _netcapture as netcap  # noqa: E402
from adapt.plugins.dynamic import _netparse as netparse  # noqa: E402
from adapt.plugins.dynamic.network_monitor import BACKENDS, NetworkMonitor  # noqa: E402

SAMPLE_PID = 4242
SAMPLE_NAME = "powershell.exe"
EDGE_PID = 777
DNS_PID = 900
BASELINE_PID = 1234
BASELINE_IP = "192.0.2.50"
EDGE_SNI = "edge-update.adapttest-network.example"
UPDATE_HOST = "updates.adapttest-network.example"
UPDATE_URL = f"http://{UPDATE_HOST}/ADAPTTest_network/update.bin"
INDEX_URL = f"http://{DOMAIN}/ADAPTTest_network/index.html"
MDNS_GROUP = "224.0.0.251"
MDNS_NAME = "adapttest-network-host.local"
PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1}
REQUIRED_KEYS = ("backend", "interface", "pcap", "packets", "flows", "errors", "psutil_connections", "dns_cache_new")
NO_FILE_WARNING = "network: no packet capture file was produced - socket polling/DNS cache only"
NONE_WARNING = ("network: packet capture disabled (backend=none) - connections from socket polling / "
                "DNS cache only")
_DEFAULT = object()


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def rec(pid: int, proto: str, lip: str, lport: int, rip: str = "", rport: int = 0, first: float = T0 + 1.0,
        last: float = T0 + 5.0, status: str = "ESTABLISHED", process: str = "p.exe",
        baseline: bool = False) -> netparse.ConnRecord:
    """Socket record as produced by the psutil poller."""
    return netparse.ConnRecord(pid=pid, process=process, proto=proto, family=6 if ":" in lip else 4, lip=lip,
                               lport=lport, rip=rip, rport=rport, status=status, first_seen=first, last_seen=last,
                               baseline=baseline, statuses=[status] if status else [])


def make_flow(proto: str, client: tuple, server: tuple, first: float = T0 + 2.0, last: float = T0 + 3.0,
              pid: int = 0, process: str = "") -> netparse.Flow:
    num = PROTO_NUM[proto]
    flow = netparse.Flow((num,) + tuple(client) + tuple(server), num, 6 if ":" in client[0] else 4,
                         tuple(client), tuple(server), first)
    flow.last_ts = last
    flow.pid, flow.process = pid, process
    return flow


def count_packets(packets, port: int) -> int:
    count = 0
    for _ts, pkt in packets:
        l4 = getattr(pkt, "data", None)
        if isinstance(l4, (dpkt.tcp.TCP, dpkt.udp.UDP)) and port in (l4.sport, l4.dport):
            count += 1
    return count


def scenario_extra_packets(t0: float = T0) -> tuple[list, int]:
    """Traffic next to :func:`scenario_packets`; returns ``(packets, out-of-window packet count)``.

    * sample: HTTP GET to a URL-whitelisted host (CLIENT:50060 -> OTHER:80)
    * msedge (whitelisted process): TLS ClientHello (CLIENT:50070 -> OTHER:443)
    * mDNS multicast query, traffic of ADAPT's own process (CLIENT:50080 -> OTHER:8081)
    * an HTTP request far outside the execution window (CLIENT:50090 -> WEB:80)
    """
    packets: list = []
    upd = TcpConv(CLIENT, 50060, OTHER, 80, t0 + 2.5).handshake()
    upd.send(http_get(host=UPDATE_HOST, uri="/ADAPTTest_network/update.bin")).send(http_response(), from_client=False)
    packets += upd.close().packets
    hello, _types = client_hello_message(EDGE_SNI)
    edge = TcpConv(CLIENT, 50070, OTHER, 443, t0 + 3.0).handshake()
    packets += edge.send(tls_record(hello, version=0x0301)).close().packets
    packets.append((t0 + 3.5, udp_packet(CLIENT, 5353, MDNS_GROUP, 5353, dns_query(MDNS_NAME, txid=0))))
    own = TcpConv(CLIENT, 50080, OTHER, 8081, t0 + 4.0).handshake()
    packets += own.send(b"ADAPTTest_network own traffic\r\n").close().packets
    late = TcpConv(CLIENT, 50090, WEB, 80, t0 + 100.0).handshake()
    late_packets = late.send(http_get(uri="/late")).close().packets
    return packets + late_packets, len(late_packets)


def scenario_records() -> list:
    return [
        # DNS client service (the resolver sends the query, not the sample)
        rec(DNS_PID, "udp", "0.0.0.0", 53001, first=T0 + 0.9, last=T0 + 1.2, status="", process="svchost.exe"),
        rec(SAMPLE_PID, "tcp", CLIENT, 50001, WEB, 80, first=T0 + 1.1, last=T0 + 1.3, process=SAMPLE_NAME),
        # no process name in the record: the tracker supplies it
        rec(SAMPLE_PID, "tcp", CLIENT, 50002, TLS_SERVER, 443, first=T0 + 1.5, last=T0 + 1.7, process=""),
        rec(SAMPLE_PID, "tcp", CLIENT, 50060, OTHER, 80, first=T0 + 2.5, last=T0 + 2.7, process=SAMPLE_NAME),
        rec(EDGE_PID, "tcp", CLIENT, 50070, OTHER, 443, first=T0 + 3.0, last=T0 + 3.2, process="msedge.exe"),
        rec(os.getpid(), "tcp", CLIENT, 50080, OTHER, 8081, first=T0 + 4.0, last=T0 + 4.2, process="python.exe"),
        # socket of the sample that never showed up in the capture
        rec(SAMPLE_PID, "tcp", CLIENT, 50099, OTHER, 8443, first=T0 + 5.0, last=T0 + 6.0, process=SAMPLE_NAME),
        rec(BASELINE_PID, "tcp", CLIENT, 49000, BASELINE_IP, 443, first=T0 - 30.0, last=T0 + 9.0,
            process="OneDrive.exe", baseline=True),
        rec(SAMPLE_PID, "tcp", "0.0.0.0", 8080, first=T0 + 2.0, last=T0 + 8.0, status="LISTEN", process=SAMPLE_NAME),
    ]


def scenario_whitelist() -> FakeWhitelist:
    return FakeWhitelist(domains=[EDGE_SNI], ips=[DNS_SERVER], urls=[UPDATE_HOST + "/"], processes=["msedge.exe"])


def run_scenario(tmp, *, tracker=_DEFAULT, whitelist=None, with_pcap: bool = True, records=None, **options):
    """stop() + collect() with a fake capture (prepared pcap) and a fake socket poller."""
    if tracker is _DEFAULT:
        tracker = FakeTracker({SAMPLE_PID: SAMPLE_NAME})
    ctx = make_ctx(tmp, tracker=tracker, whitelist=whitelist if whitelist is not None else scenario_whitelist(),
                   launch=T0, end=T0 + 10.0)
    pcap = str(ctx.artifact_path("network", "capture.pcap"))
    packets: list = []
    late = 0
    if with_pcap:
        extra, late = scenario_extra_packets(T0)
        packets = sorted(scenario_packets(T0) + extra, key=lambda item: item[0])
        write_pcap(pcap, packets)
    mon = make_monitor(ctx.config, dns_cache=False, **options)
    capture = FakeCapture(pcap)
    poller = FakePoller(records if records is not None else scenario_records())
    mon._started = True
    mon._capture, mon._backend, mon._interface = capture, capture.name, capture.interface_label
    mon._poller = poller
    mon.stop(ctx)
    mon.collect(ctx)
    return SimpleNamespace(ctx=ctx, report=ctx.report, data=ctx.report.dynamic["network"], mon=mon,
                           packets=packets, late=late, pcap=pcap, capture=capture, poller=poller)


def cache_json(*items) -> str:
    """``Get-DnsClientCache | ConvertTo-Json`` style output for ``(entry, type, data, ttl)`` tuples."""
    return json.dumps([{"Entry": entry, "Name": entry, "Type": rtype, "Status": 0, "Section": 1,
                        "TimeToLive": ttl, "Data": data} for entry, rtype, data, ttl in items])


# --------------------------------------------------------------------------
# Attributor
# --------------------------------------------------------------------------


class AttributorTests(unittest.TestCase):

    def test_exact_remote_match_wins(self):
        other = rec(100, "tcp", CLIENT, 50001, OTHER, 80)
        exact = rec(200, "tcp", CLIENT, 50001, WEB, 80)
        flow = make_flow("tcp", (CLIENT, 50001), (WEB, 80))
        self.assertIs(netparse.Attributor([other, exact], {CLIENT}).match(flow), exact)
        # a record with a different remote end never matches
        self.assertIsNone(netparse.Attributor([other], {CLIENT}).match(flow))

    def test_udp_port_only_record(self):
        svc = rec(DNS_PID, "udp", "0.0.0.0", 53001, first=T0 + 0.9, last=T0 + 1.2, status="", process="svchost.exe")
        flow = make_flow("udp", (CLIENT, 53001), (DNS_SERVER, 53), first=T0 + 1.0, last=T0 + 1.02)
        self.assertIs(netparse.Attributor([svc], {CLIENT}).match(flow), svc)
        # local addresses unknown: both ends of the flow are tried
        self.assertIs(netparse.Attributor([svc]).match(flow), svc)

    def test_listening_socket(self):
        listen = rec(SAMPLE_PID, "tcp", "0.0.0.0", 8080, status="LISTEN")
        outbound = make_flow("tcp", (CLIENT, 8080), (OTHER, 443))
        inbound = make_flow("tcp", (OTHER, 61000), (CLIENT, 8080))
        attributor = netparse.Attributor([listen], {CLIENT})
        self.assertIsNone(attributor.match(outbound))          # a listener is never the client end
        self.assertIs(attributor.match(inbound), listen)
        accepted = rec(SAMPLE_PID + 1, "tcp", CLIENT, 8080, OTHER, 61000)
        self.assertIs(netparse.Attributor([listen, accepted], {CLIENT}).match(inbound), accepted)

    def test_time_proximity(self):
        flow = make_flow("tcp", (CLIENT, 50001), (WEB, 80), first=T0 + 2.0, last=T0 + 3.0)
        far = rec(100, "tcp", CLIENT, 50001, WEB, 80, first=T0 + 100.0, last=T0 + 101.0)
        near = rec(300, "tcp", CLIENT, 50001, WEB, 80, first=T0 + 15.0, last=T0 + 16.0)
        during = rec(400, "tcp", CLIENT, 50001, WEB, 80, first=T0 + 1.5, last=T0 + 2.5)
        self.assertIsNone(netparse.Attributor([far], {CLIENT}).match(flow))           # > 30 s away
        self.assertIs(netparse.Attributor([far, near], {CLIENT}).match(flow), near)   # 10 s gap: usable
        self.assertIs(netparse.Attributor([near, during], {CLIENT}).match(flow), during)

    def test_local_address_mismatch_penalised(self):
        wrong = rec(100, "udp", "10.9.9.9", 53001, status="")
        right = rec(200, "udp", CLIENT, 53001, status="")
        flow = make_flow("udp", (CLIENT, 53001), (DNS_SERVER, 53))
        self.assertIs(netparse.Attributor([wrong, right], {CLIENT}).match(flow), right)

    def test_loopback_flow_prefers_client_end(self):
        cli = rec(700, "tcp", "127.0.0.1", 50500, "127.0.0.1", 8000, process="client.exe")
        srv = rec(800, "tcp", "127.0.0.1", 8000, "127.0.0.1", 50500, process="server.exe")
        flow = make_flow("tcp", ("127.0.0.1", 50500), ("127.0.0.1", 8000))
        self.assertIs(netparse.Attributor([srv, cli], {"127.0.0.1"}).match(flow), cli)
        self.assertIs(netparse.Attributor([srv], {"127.0.0.1"}).match(flow), srv)

    def test_ipv6_flow(self):
        r6 = rec(SAMPLE_PID, "tcp", CLIENT6, 50010, SERVER6, 443)
        flow = make_flow("tcp", (CLIENT6, 50010), (SERVER6, 443))
        self.assertIs(netparse.Attributor([r6], {CLIENT6}).match(flow), r6)

    def test_ignored_flows_and_records(self):
        flow = make_flow("tcp", (CLIENT, 50001), (WEB, 80))
        ownerless = rec(0, "tcp", CLIENT, 50001, WEB, 80)       # TIME_WAIT style record
        portless = rec(100, "tcp", CLIENT, 0, WEB, 80)
        attributor = netparse.Attributor([ownerless, portless], {CLIENT})
        self.assertIsNone(attributor.match(flow))
        self.assertEqual(attributor.by_local_port("tcp", 50001), [])
        icmp = make_flow("icmp", (CLIENT, 0), (WEB, 0))
        self.assertIsNone(netparse.Attributor([rec(100, "udp", CLIENT, 1)], {CLIENT}).match(icmp))


# --------------------------------------------------------------------------
# DNS consumers
# --------------------------------------------------------------------------


class ConsumerIndexTests(unittest.TestCase):

    def setUp(self):
        self.dns = netparse.DnsObs(query=DOMAIN, qtype="A", ts=T0 + 5.0, answers=[CNAME, WEB], answer_ips=[WEB],
                                   cnames=[CNAME])
        self.early = make_flow("tcp", (CLIENT, 50003), (WEB, 80), first=T0 + 3.5, pid=5555, process="early.exe")
        self.anon = make_flow("tcp", (CLIENT, 50004), (WEB, 80), first=T0 + 5.1)
        self.web = make_flow("tcp", (CLIENT, 50001), (WEB, 80), first=T0 + 5.2, pid=SAMPLE_PID, process=SAMPLE_NAME)
        self.cname = make_flow("tcp", (CLIENT, 50005), (OTHER, 80), first=T0 + 5.4, pid=6000, process="curl.exe")
        self.tls = make_flow("tcp", (CLIENT, 50006), (TLS_SERVER, 443), first=T0 + 5.6, pid=7000, process="tls.exe")
        self.again = make_flow("tcp", (CLIENT, 50007), (WEB, 80), first=T0 + 5.8, pid=SAMPLE_PID,
                               process=SAMPLE_NAME)
        self.flows = [self.early, self.anon, self.web, self.cname, self.tls, self.again]
        self.http = [netparse.HttpObs(method="GET", host=CNAME, uri="/", url=f"http://{CNAME}/", ts=T0 + 5.45,
                                      flow_key=self.cname.key)]
        self.tls_obs = [netparse.TlsObs(sni=DOMAIN.upper() + ".", ts=T0 + 5.65, flow_key=self.tls.key)]

    def test_consumers_in_time_order(self):
        got = netparse.ConsumerIndex(self.flows, self.http, self.tls_obs).consumers(self.dns)
        # early flow (before the query) ignored, flow without pid ignored, pid listed once
        self.assertEqual(got, [(SAMPLE_PID, SAMPLE_NAME, "ip"), (6000, "curl.exe", "host"), (7000, "tls.exe", "host")])

    def test_slack_widens_window(self):
        got = netparse.ConsumerIndex(self.flows, self.http, self.tls_obs).consumers(self.dns, slack=2.0)
        self.assertEqual(got[0], (5555, "early.exe", "ip"))
        self.assertEqual(len(got), 4)

    def test_hosts_need_an_owned_flow(self):
        http = [netparse.HttpObs(method="GET", host=DOMAIN, uri="/", url=f"http://{DOMAIN}/", ts=T0 + 5.15,
                                 flow_key=self.anon.key)]
        self.assertEqual(netparse.ConsumerIndex([self.anon], http).consumers(self.dns), [])

    def test_flow_pid_override(self):
        pids = {self.anon.key: (9999, "override.exe")}
        got = netparse.ConsumerIndex([self.anon], flow_pids=pids).consumers(self.dns)
        self.assertEqual(got, [(9999, "override.exe", "ip")])
        self.assertEqual(netparse.dns_consumers(self.dns, [self.anon], [], [], flow_pids=pids), got)

    def test_unrelated_answer(self):
        dns = netparse.DnsObs(query="other.adapttest-network.example", qtype="A", ts=T0 + 5.0,
                              answer_ips=["192.0.2.200"])
        self.assertEqual(netparse.ConsumerIndex(self.flows, self.http, self.tls_obs).consumers(dns), [])


# --------------------------------------------------------------------------
# collect() on the synthetic scenario
# --------------------------------------------------------------------------


class MonitorCollectTests(unittest.TestCase):
    """Fake capture + poller: attribution, noise / whitelist flags, report publishing."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = make_tmp("attr")
        try:
            cls.sc = run_scenario(cls.tmp)
        except Exception:
            remove_tmp(cls.tmp)
            raise

    @classmethod
    def tearDownClass(cls):
        remove_tmp(cls.tmp)

    def conn(self, proto: str, ip: str, port: int):
        hits = [c for c in self.sc.report.network.connections if (c.protocol, c.dst_ip, c.dst_port) == (proto, ip, port)]
        self.assertEqual(len(hits), 1, f"{proto} {ip}:{port} -> {hits}")
        return hits[0]

    def test_report_fields_and_artifact(self):
        rep, data = self.sc.report, self.sc.data
        self.assertEqual(rep.network.capture_backend, "dumpcap")
        self.assertEqual(rep.network.pcap_path, self.sc.pcap)
        arts = [a for a in rep.artifacts if a.kind == "pcap"]
        self.assertEqual(len(arts), 1)
        self.assertEqual(os.path.normcase(arts[0].path), os.path.normcase(self.sc.pcap))
        self.assertEqual(arts[0].size, os.path.getsize(self.sc.pcap))
        for key in REQUIRED_KEYS:
            self.assertIn(key, data)
        self.assertEqual(data["backend"], "dumpcap")
        self.assertEqual(data["interface"], self.sc.capture.interface_label)
        self.assertEqual(data["pcap"], self.sc.pcap)
        self.assertEqual(data["packets"], len(self.sc.packets))
        self.assertEqual(data["stats"]["out_of_window"], self.sc.late)
        self.assertEqual(data["stats"]["packets_in_window"], len(self.sc.packets) - self.sc.late)
        self.assertEqual(data["flows"], 7)
        self.assertEqual(data["errors"], [])
        self.assertEqual(data["dns_cache_new"], [])
        self.assertEqual(data["dns_cache"]["status"], "no initial snapshot")
        self.assertEqual(data["capture"]["backend"], "dumpcap")
        self.assertEqual(data["capture"]["attempts"], [])
        self.assertEqual(rep.iocs, [])
        self.assertTrue(self.sc.capture.stopped)
        self.assertTrue(self.sc.poller.stopped)
        self.assertFalse([w for w in rep.warnings if w.startswith("network")])
        json.dumps(rep.dynamic)

    def test_counters(self):
        self.assertEqual(self.sc.data["attribution"], {
            "flows_with_pid": 6, "flows_attributed": 3, "dns_attributed": 1, "dns_by_consumer": 1,
            "http_attributed": 2, "tls_attributed": 1, "psutil_only": 1})
        self.assertEqual(self.sc.data["published"], {
            "connections": 8, "connections_pcap": 7, "connections_psutil": 1, "connections_unpublished": 0,
            "dns": 2, "http": 2, "tls": 2, "dnscache": 0})

    def test_dns_attributed_to_consumer(self):
        dns = {(d.query, d.qtype): d for d in self.sc.report.network.dns}
        self.assertEqual(set(dns), {(DOMAIN, "A"), (MDNS_NAME, "A")})
        record = dns[(DOMAIN, "A")]
        # sent by the DNS client service (svchost, untracked); the sample used the answer
        self.assertTrue(record.attributed)
        self.assertEqual((record.pid, record.process), (SAMPLE_PID, SAMPLE_NAME))
        self.assertEqual((record.source, record.sources), ("pcap", ["pcap"]))
        self.assertIn(WEB, record.answers)
        self.assertTrue(any(a.rstrip(".").lower() == CNAME for a in record.answers))
        self.assertEqual(record.rcode, "NOERROR")
        self.assertFalse(record.noise)
        self.assertFalse(record.whitelisted)
        self.assertTrue(record.timestamp)
        mdns = dns[(MDNS_NAME, "A")]
        self.assertTrue(mdns.noise)
        self.assertFalse(mdns.attributed)
        self.assertEqual(mdns.pid, 0)

    def test_http_requests(self):
        http = self.sc.report.network.http
        by_url = {h.url: h for h in http}
        self.assertEqual(set(by_url), {INDEX_URL, UPDATE_URL})            # the late request is out of window
        self.assertEqual(http[0].url, INDEX_URL)                          # attributed first, in time order
        req = by_url[INDEX_URL]
        self.assertEqual((req.method, req.host, req.uri), ("GET", DOMAIN, "/ADAPTTest_network/index.html"))
        self.assertEqual(req.user_agent, USER_AGENT)
        self.assertEqual(req.headers.get("User-Agent"), USER_AGENT)
        self.assertEqual((req.dst_ip, req.dst_port, req.response_status), (WEB, 80, 200))
        self.assertTrue(req.response_content_type.startswith("text/html"))
        self.assertEqual((req.pid, req.process, req.source), (SAMPLE_PID, SAMPLE_NAME, "pcap"))
        self.assertTrue(req.attributed)
        self.assertFalse(req.whitelisted)
        self.assertFalse(req.noise)
        upd = by_url[UPDATE_URL]
        self.assertTrue(upd.attributed)
        self.assertTrue(upd.whitelisted)                                  # URL whitelist
        self.assertFalse([h for h in http if "/late" in h.url])

    def test_tls_sessions(self):
        tls = {t.sni: t for t in self.sc.report.network.tls}
        self.assertEqual(set(tls), {TLS_DOMAIN, EDGE_SNI})
        _hello, types = client_hello_message(TLS_DOMAIN)
        ja3_text, ja3_md5 = expected_ja3(0x0303, DEFAULT_CIPHERS, types, DEFAULT_GROUPS, (0,))
        self.assertEqual(ja3_text, EXPECTED_JA3_STRING)
        sess = tls[TLS_DOMAIN]
        self.assertEqual((sess.ja3_string, sess.ja3), (ja3_text, ja3_md5))
        self.assertEqual(sess.ja3s, expected_ja3s(0x0303, 0x1301, [43, 51])[1])
        self.assertEqual(sess.tls_version, "TLS 1.3")
        self.assertEqual((sess.dst_ip, sess.dst_port), (TLS_SERVER, 443))
        self.assertEqual((sess.pid, sess.process), (SAMPLE_PID, SAMPLE_NAME))   # name from the tracker
        self.assertTrue(sess.attributed)
        self.assertFalse(sess.noise)
        edge = tls[EDGE_SNI]
        self.assertEqual((edge.pid, edge.process), (EDGE_PID, "msedge.exe"))
        self.assertFalse(edge.attributed)
        self.assertTrue(edge.noise)                                       # whitelisted process
        self.assertTrue(edge.whitelisted)                                 # whitelisted domain

    def test_sample_connections(self):
        web = self.conn("tcp", WEB, 80)
        self.assertEqual((web.domain, web.app_protocol), (DOMAIN, "http"))
        self.assertEqual((web.pid, web.process, web.source), (SAMPLE_PID, SAMPLE_NAME, "pcap"))
        self.assertEqual((web.src_ip, web.src_port), (CLIENT, 50001))
        self.assertTrue(web.attributed)
        self.assertFalse(web.noise)
        self.assertFalse(web.whitelisted)
        self.assertTrue(web.payload_preview.startswith(b"GET ".hex()))
        self.assertEqual(web.packets, count_packets(self.sc.packets, 50001))
        self.assertEqual(web.state, "closed")
        self.assertGreater(web.bytes_out, 0)
        self.assertGreater(web.bytes_in, 0)
        self.assertTrue(web.first_seen and web.last_seen)
        tls = self.conn("tcp", TLS_SERVER, 443)
        self.assertEqual((tls.domain, tls.app_protocol, tls.pid), (TLS_DOMAIN, "tls", SAMPLE_PID))
        self.assertTrue(tls.attributed)
        upd = self.conn("tcp", OTHER, 80)
        self.assertEqual((upd.domain, upd.app_protocol), (UPDATE_HOST, "http"))   # domain from the Host header
        self.assertTrue(upd.attributed)
        sock = self.conn("tcp", OTHER, 8443)
        self.assertEqual((sock.source, sock.app_protocol, sock.pid, sock.packets), ("psutil", "tls", SAMPLE_PID, 0))
        self.assertEqual(sock.state, "ESTABLISHED")
        self.assertTrue(sock.attributed)
        # the sample's connections are published first
        self.assertTrue(all(c.attributed for c in self.sc.report.network.connections[:4]))

    def test_other_connections(self):
        dns = self.conn("udp", DNS_SERVER, 53)
        self.assertEqual((dns.pid, dns.process, dns.app_protocol), (DNS_PID, "svchost.exe", "dns"))
        self.assertFalse(dns.attributed)
        self.assertTrue(dns.whitelisted)                                  # IP whitelist
        self.assertFalse(dns.noise)
        edge = self.conn("tcp", OTHER, 443)
        self.assertEqual((edge.pid, edge.domain), (EDGE_PID, EDGE_SNI))
        self.assertTrue(edge.noise)
        self.assertTrue(edge.whitelisted)
        self.assertFalse(edge.attributed)
        mdns = self.conn("udp", MDNS_GROUP, 5353)
        self.assertTrue(mdns.noise)
        self.assertEqual(mdns.pid, 0)
        own = self.conn("tcp", OTHER, 8081)
        self.assertEqual(own.pid, os.getpid())
        self.assertTrue(own.noise)                                        # ADAPT's own traffic
        conns = self.sc.report.network.connections
        self.assertEqual(len(conns), 8)
        self.assertFalse([c for c in conns if c.dst_ip == BASELINE_IP])  # untracked baseline socket
        self.assertFalse([c for c in conns if 8080 in (c.dst_port, c.src_port)])   # listening socket
        self.assertFalse([c for c in conns if c.src_port == 50090])      # outside the window

    def test_socket_log(self):
        log = self.sc.data["psutil_connections"]
        self.assertEqual(len(log), 9)
        by_addr = {(e["pid"], e["laddr"]): e for e in log}
        web = by_addr[(SAMPLE_PID, f"{CLIENT}:50001")]
        self.assertEqual(web["raddr"], f"{WEB}:80")
        self.assertTrue(web["matched"])
        self.assertTrue(web["attributed"])
        self.assertFalse(by_addr[(SAMPLE_PID, f"{CLIENT}:50099")]["matched"])
        base = by_addr[(BASELINE_PID, f"{CLIENT}:49000")]
        self.assertTrue(base["baseline"])
        self.assertFalse(base["attributed"])
        self.assertFalse(base["matched"])
        listen = by_addr[(SAMPLE_PID, "0.0.0.0:8080")]
        self.assertEqual((listen["status"], listen["raddr"]), ("LISTEN", ""))
        self.assertTrue(all(e["attributed"] for e in log[:5]))          # sample sockets first ...
        self.assertEqual(log[-1]["pid"], BASELINE_PID)                   # ... baseline sockets last
        json.dumps(log)


# --------------------------------------------------------------------------
# degraded / alternative paths
# --------------------------------------------------------------------------


class MonitorFallbackTests(unittest.TestCase):

    def setUp(self):
        self.tmp = make_tmp("attrfb")
        self.addCleanup(remove_tmp, self.tmp)

    def test_without_tracker(self):
        sc = run_scenario(self.tmp, tracker=None)
        net = sc.report.network
        self.assertFalse([x for x in list(net.dns) + list(net.http) + list(net.tls) + list(net.connections)
                          if x.attributed])
        self.assertEqual(sc.data["errors"], [])
        self.assertEqual(sc.data["attribution"]["flows_with_pid"], 6)
        self.assertEqual(sc.data["attribution"]["flows_attributed"], 0)
        web = [c for c in net.connections if c.dst_ip == WEB]
        self.assertEqual([c.pid for c in web], [SAMPLE_PID])
        record = [d for d in net.dns if d.query == DOMAIN][0]
        self.assertEqual(record.pid, SAMPLE_PID)                          # first consumer of the answer

    def test_missing_capture_file(self):
        sc = run_scenario(self.tmp, with_pcap=False)
        rep, data = sc.report, sc.data
        self.assertEqual(data["pcap"], "")
        self.assertEqual(rep.network.pcap_path, "")
        self.assertFalse([a for a in rep.artifacts if a.kind == "pcap"])
        self.assertIn(NO_FILE_WARNING, rep.warnings)
        self.assertIn("dumpcap produced no capture file", data["errors"])
        self.assertEqual(data["capture"]["backend"], "dumpcap")
        self.assertEqual((rep.network.dns, rep.network.http, rep.network.tls), ([], [], []))
        conns = rep.network.connections
        self.assertEqual({c.source for c in conns}, {"psutil"})
        self.assertEqual({(c.dst_ip, c.dst_port) for c in conns},
                         {(WEB, 80), (TLS_SERVER, 443), (OTHER, 80), (OTHER, 8443), (OTHER, 443), (OTHER, 8081)})
        self.assertEqual(data["published"]["connections_psutil"], 6)
        self.assertEqual(data["published"]["connections_pcap"], 0)
        self.assertEqual(data["attribution"]["psutil_only"], 6)
        json.dumps(rep.dynamic)

    def test_backend_none_socket_records_only(self):
        ctx = make_ctx(self.tmp, tracker=FakeTracker({SAMPLE_PID: SAMPLE_NAME}), whitelist=scenario_whitelist(),
                       launch=T0, end=T0 + 10.0)
        records = scenario_records() + [
            rec(SAMPLE_PID, "tcp", CLIENT, 50111, OTHER, 9999, first=T0 + 50.0, last=T0 + 51.0),   # after the run
            rec(555, "tcp", "127.0.0.1", 50200, "127.0.0.1", 9000, process="svc.exe"),          # untracked loopback
            rec(SAMPLE_PID, "tcp", "127.0.0.1", 50201, "127.0.0.1", 9001, process=SAMPLE_NAME),
            rec(SAMPLE_PID, "udp", CLIENT, 50300, OTHER, 9002, status="", process=SAMPLE_NAME),   # connected UDP
        ]
        mon = make_monitor(ctx.config, dns_cache=False)
        mon._started = True
        mon._poller = FakePoller(records)
        mon.stop(ctx)
        mon.collect(ctx)
        rep, data = ctx.report, ctx.report.dynamic["network"]
        self.assertEqual((data["backend"], data["pcap"], data["packets"], data["flows"]), ("none", "", 0, 0))
        self.assertEqual(rep.network.capture_backend, "none")
        self.assertNotIn("capture", data)
        self.assertFalse(rep.artifacts)
        self.assertEqual(data["errors"], [])
        conns = {(c.protocol, c.dst_ip, c.dst_port): c for c in rep.network.connections}
        self.assertEqual(set(conns), {("tcp", WEB, 80), ("tcp", TLS_SERVER, 443), ("tcp", OTHER, 80),
                                      ("tcp", OTHER, 8443), ("tcp", OTHER, 443), ("tcp", OTHER, 8081),
                                      ("tcp", "127.0.0.1", 9001), ("udp", OTHER, 9002)})
        self.assertEqual({c.source for c in conns.values()}, {"psutil"})
        web = conns[("tcp", WEB, 80)]
        self.assertEqual((web.app_protocol, web.domain, web.pid, web.state), ("http", "", SAMPLE_PID, "ESTABLISHED"))
        self.assertTrue(web.attributed)
        self.assertTrue(web.first_seen)
        self.assertEqual(conns[("tcp", TLS_SERVER, 443)].process, SAMPLE_NAME)   # tracker fallback
        self.assertTrue(conns[("tcp", OTHER, 443)].noise)
        self.assertTrue(conns[("tcp", OTHER, 8081)].noise)
        self.assertTrue(conns[("tcp", "127.0.0.1", 9001)].attributed)
        self.assertEqual(data["published"]["connections_pcap"], 0)
        self.assertEqual(data["published"]["connections_psutil"], 8)

    def test_dns_cache_diff(self):
        ctx = make_ctx(self.tmp, whitelist=FakeWhitelist(domains=["adapttest-wl.example"]), launch=T0, end=T0 + 10)
        mon = make_monitor(ctx.config)
        mon._dns_before = netcap.DnsCacheSnapshot(
            entries=netcap.parse_dns_cache_json(cache_json(("old.adapttest-network.example", 1, "203.0.113.5", 300))),
            method="Get-DnsClientCache", taken_at=T0)
        mon._dns_after = netcap.DnsCacheSnapshot(entries=netcap.parse_dns_cache_json(cache_json(
            ("old.adapttest-network.example", 1, "203.0.113.5", 290),        # same entry, TTL counting down
            ("cache.adapttest-network.example", 1, "203.0.113.77", 300),
            ("cache.adapttest-network.example", 1, "203.0.113.78", 300),
            ("cache.adapttest-network.example", 28, "2001:db8::77", 300),
            ("telemetry.adapttest-wl.example", 1, "203.0.113.90", 300),
        )), method="Get-DnsClientCache", taken_at=T0 + 10)
        mon.collect(ctx)
        data = ctx.report.dynamic["network"]
        self.assertEqual(len(data["dns_cache_new"]), 4)
        info = data["dns_cache"]
        self.assertEqual((info["method"], info["before_entries"], info["after_entries"], info["new"], info["status"]),
                         ("Get-DnsClientCache", 1, 5, 4, "ok"))
        dns = {(d.query, d.qtype): d for d in ctx.report.network.dns}
        self.assertEqual(set(dns), {("cache.adapttest-network.example", "A"),
                                    ("cache.adapttest-network.example", "AAAA"),
                                    ("telemetry.adapttest-wl.example", "A")})
        cached = dns[("cache.adapttest-network.example", "A")]
        self.assertEqual(cached.answers, ["203.0.113.77", "203.0.113.78"])
        self.assertEqual((cached.source, cached.attributed, cached.pid, cached.rcode), ("dnscache", False, 0, "NOERROR"))
        self.assertFalse(cached.whitelisted)
        self.assertEqual(dns[("cache.adapttest-network.example", "AAAA")].answers, ["2001:db8::77"])
        self.assertTrue(dns[("telemetry.adapttest-wl.example", "A")].whitelisted)
        self.assertEqual(data["published"]["dnscache"], 3)
        json.dumps(data)

    def test_capture_died_and_size_limit(self):
        ctx = make_ctx(self.tmp, launch=T0, end=T0 + 10.0)
        pcap = write_pcap(ctx.artifact_path("network", "capture.pcap"), scenario_packets(T0))
        mon = make_monitor(ctx.config, dns_cache=False)
        cap = FakeCapture(pcap)
        mon._started = True
        mon._capture, mon._backend, mon._interface = cap, cap.name, cap.interface_label
        mon.tick(ctx, 1.0)
        self.assertFalse(mon._capture_died)
        cap.stopped = True                                   # the capture process exited on its own ...
        cap.max_kb = 0                                       # ... because the pcap size limit was reached
        cap.errors.append("ADAPTTest_network simulated stderr line")
        mon.tick(ctx, 2.0)
        self.assertTrue(mon._capture_died)
        mon.stop(ctx)
        mon.collect(ctx)
        data = ctx.report.dynamic["network"]
        self.assertTrue([e for e in data["errors"] if "capture ended during the run" in e and "max_pcap_mb" in e],
                        data["errors"])
        self.assertIn("dumpcap: ADAPTTest_network simulated stderr line", data["errors"])
        self.assertIn("network: pcap size limit (max_pcap_mb) reached - capture incomplete", ctx.report.warnings)
        self.assertEqual(data["pcap"], pcap)                 # what was captured is still parsed
        self.assertEqual(data["flows"], 3)
        self.assertEqual(len(ctx.report.network.http), 1)

    def test_collect_without_start(self):
        ctx = make_ctx(self.tmp)                             # no execution window either
        mon = make_monitor(ctx.config)
        mon.stop(ctx)                                        # not started: no-op
        mon.collect(ctx)
        data = ctx.report.dynamic["network"]
        for key in REQUIRED_KEYS:
            self.assertIn(key, data)
        self.assertEqual(data["backend"], "none")
        self.assertEqual(data["dns_cache"]["status"], "not available")
        self.assertEqual(ctx.report.network.capture_backend, "none")
        self.assertEqual(data["errors"], [])
        json.dumps(data)

    def test_start_never_raises(self):
        ctx = make_ctx(self.tmp, launch=time.time())
        mon = make_monitor(ctx.config)

        def boom(_ctx):
            raise RuntimeError("ADAPTTest_network simulated failure")

        mon._start = boom
        mon.start(ctx)                                       # must not raise
        mon.stop(ctx)
        mon.collect(ctx)
        self.assertIn("start failed: ADAPTTest_network simulated failure", ctx.report.dynamic["network"]["errors"])

    def test_socket_log_and_connection_caps(self):
        ctx = make_ctx(self.tmp, tracker=FakeTracker({SAMPLE_PID: SAMPLE_NAME}), launch=T0, end=T0 + 10.0)
        records = [rec(9000 + i, "tcp", CLIENT, 51000 + i, OTHER, 443, first=T0 + 1 + i * 0.01, process="other.exe")
                   for i in range(12)]
        records += [rec(SAMPLE_PID, "tcp", CLIENT, 52000 + i, OTHER, 443, first=T0 + 5 + i * 0.01,
                        process=SAMPLE_NAME) for i in range(3)]
        mon = make_monitor(ctx.config, dns_cache=False, max_connections_log=10, max_flows=10)
        mon._poller = FakePoller(records)
        mon.collect(ctx)
        data = ctx.report.dynamic["network"]
        log = data["psutil_connections"]
        self.assertEqual(len(log), 10)
        self.assertEqual([e["pid"] for e in log[:3]], [SAMPLE_PID] * 3)    # sample sockets kept first
        self.assertEqual(data["published"]["connections"], 10)
        self.assertEqual(data["published"]["connections_unpublished"], 5)
        sample = [c for c in ctx.report.network.connections if c.pid == SAMPLE_PID]
        self.assertEqual(len(sample), 1)                                     # merged per destination + pid
        self.assertTrue(sample[0].attributed)


# --------------------------------------------------------------------------
# real start() / stop() / collect() without packet capture
# --------------------------------------------------------------------------


class MonitorLifecycleTests(unittest.TestCase):

    def setUp(self):
        self.tmp = make_tmp("life")
        self.addCleanup(remove_tmp, self.tmp)

    def assert_no_capture_left(self):
        self.assertEqual(netcap.active_captures(), [])
        self.assertEqual(capture_processes(), [])

    def test_backend_none_real_socket_polling(self):
        me = os.getpid()
        ctx = make_ctx(self.tmp, tracker=FakeTracker({me: "python.exe"}), launch=time.time())
        mon = make_monitor(ctx.config, backend="none", dns_cache=False, poll_interval=0.05)
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client = accepted = None
        try:
            mon.start(ctx)
            self.assertIsNotNone(mon._poller)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            accepted, _addr = server.accept()
            cport = client.getsockname()[1]

            def seen() -> bool:
                recs = mon._poller.snapshot()
                return (any(r.pid == me and r.lport == cport and r.rport == port for r in recs)
                        and any(r.pid == me and r.lport == port and r.status == "LISTEN" for r in recs))

            deadline = time.time() + 10
            while time.time() < deadline and not seen():
                time.sleep(0.05)
            mon.before_terminate(ctx)
        finally:
            for sock in (client, accepted, server):
                if sock is not None:
                    sock.close()
            ctx.execution.monitor_end = time.time()
            mon.stop(ctx)
        mon.stop(ctx)                                        # second stop is a no-op
        mon.collect(ctx)
        rep, data = ctx.report, ctx.report.dynamic["network"]
        self.assertIn(NONE_WARNING, rep.warnings)
        self.assertEqual((data["backend"], data["pcap"]), ("none", ""))
        self.assertEqual(rep.network.capture_backend, "none")
        self.assertFalse([a for a in rep.artifacts if a.kind == "pcap"])
        self.assertEqual(data["dns_cache"]["status"], "disabled")
        self.assertGreaterEqual(data["poller"]["polls"], 2)
        self.assertEqual(data["errors"], [])
        conns = [c for c in rep.network.connections if c.dst_ip == "127.0.0.1" and c.dst_port == port]
        self.assertEqual(len(conns), 1, rep.network.connections)
        self.assertEqual((conns[0].pid, conns[0].src_port, conns[0].source), (me, cport, "psutil"))
        self.assertTrue(conns[0].attributed)
        self.assertTrue(conns[0].noise)                       # ADAPT's own process
        listen = [e for e in data["psutil_connections"] if e["pid"] == me and e["status"] == "LISTEN"
                  and e["laddr"] == f"127.0.0.1:{port}"]
        self.assertEqual(len(listen), 1)
        json.dumps(rep.dynamic)
        self.assert_no_capture_left()

    def test_backend_none_from_config_with_dns_cache(self):
        cfg = make_config(self.tmp)
        cfg.set("plugins.network.backend", "none")           # in memory only (never saved)
        ctx = make_ctx(self.tmp, config=cfg, launch=time.time())
        mon = NetworkMonitor(cfg)
        self.assertEqual(mon.opt("backend"), "none")
        mon.start(ctx)
        ctx.execution.monitor_end = time.time()
        mon.stop(ctx)
        mon.collect(ctx)
        data = ctx.report.dynamic["network"]
        self.assertEqual(data["backend"], "none")
        info = data["dns_cache"]
        self.assertTrue(info["status"])
        self.assertIn(info["method"], ("", "Get-DnsClientCache", "ipconfig"))
        self.assertIsInstance(info["error"], str)
        json.dumps(data)
        self.assert_no_capture_left()


# --------------------------------------------------------------------------
# plugin metadata
# --------------------------------------------------------------------------


class PluginMetadataTests(unittest.TestCase):

    def setUp(self):
        self.tmp = make_tmp("meta")
        self.addCleanup(remove_tmp, self.tmp)

    def test_declared_options(self):
        mon = NetworkMonitor(make_config(self.tmp))
        self.assertEqual((mon.name, mon.order, mon.category), ("network", 20, "dynamic"))
        defaults = {o.key: o.default for o in mon.options}
        expected = {"backend": "auto", "interface": "auto", "capture_filter": "", "max_pcap_mb": 200, "snaplen": 0,
                    "max_packets": 200000, "poll_interval": 0.25, "max_connections_log": 2000}
        for key, value in expected.items():
            self.assertEqual(defaults.get(key), value, key)
        self.assertIn(mon.opt("backend"), BACKENDS)
        self.assertEqual(mon.check_available(None), (True, ""))
        json.dumps(mon.describe(), default=str)

    def test_discovered_by_plugin_manager(self):
        from adapt.core.registry import PluginManager

        pm = PluginManager(make_config(self.tmp))
        pm.discover()
        self.assertIn("network", pm.records)
        self.assertIs(pm.records["network"].cls, NetworkMonitor)
        self.assertFalse([e for e in pm.load_errors if "network_monitor" in e.get("source", "")
                          or "_net" in e.get("source", "")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
