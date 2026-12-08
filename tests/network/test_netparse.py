"""Unit tests of ``adapt.plugins.dynamic._netparse`` with synthetic captures.

All capture files are written by the fixtures' own pcap/pcapng writer into
``%TEMP%\\adapt_network_parse_*`` folders that are removed after every test.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import dpkt  # noqa: E402

from _netfixtures import (  # noqa: E402
    CLIENT, CLIENT6, CNAME, DEFAULT_CIPHERS, DEFAULT_GROUPS, DNS_SERVER, DOMAIN, EXPECTED_JA3_STRING,
    SERVER6, SERVER_HELLO_DONE, T0, TH_ACK, TH_RST, TH_SYN, TLS_DOMAIN, TLS_SERVER, USER_AGENT, WEB,
    TcpConv, certificate_message, client_hello_message, dns_exchange, dns_query, dns_response,
    expected_ja3, expected_ja3s, frame, http_get, http_post, http_response, igmp_packet, ip_packet,
    make_certificate, make_tmp, remove_tmp, scenario_packets, server_hello_message, tls_record, udp_packet,
    write_pcap, write_pcapng,
)
from adapt.plugins.dynamic import _netparse as netparse  # noqa: E402

GET_URI = "/ADAPTTest_network/index.html"
GET_URL = f"http://{DOMAIN}{GET_URI}"


def find_flow(result, server_ip=None, server_port=None, proto=None):
    for flow in result.flows:
        if server_ip is not None and flow.server_ip != server_ip:
            continue
        if server_port is not None and flow.server_port != server_port:
            continue
        if proto is not None and flow.protocol != proto:
            continue
        return flow
    return None


class ParserTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = make_tmp("parse")

    def tearDown(self):
        remove_tmp(self.tmp)

    def pcap(self, name, packets, **kwargs):
        return write_pcap(self.tmp / name, packets, **kwargs)

    def parse(self, name, packets, parse_kwargs=None, **write_kwargs):
        return netparse.parse_capture(self.pcap(name, packets, **write_kwargs), **(parse_kwargs or {}))


class DnsTests(ParserTestCase):
    def test_query_and_response(self):
        result = self.parse("dns.pcap", dns_exchange(T0 + 1.0))
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.dns), 1)
        d = result.dns[0]
        self.assertEqual(d.query, DOMAIN)
        self.assertEqual(d.qtype, "A")
        self.assertEqual(d.rcode, "NOERROR")
        self.assertTrue(d.responded)
        self.assertEqual(d.answer_ips, [WEB])
        self.assertEqual(d.cnames, [CNAME])
        self.assertIn(CNAME, d.answers)
        self.assertIn(WEB, d.answers)
        self.assertEqual((d.client_ip, d.client_port, d.server_ip, d.server_port), (CLIENT, 53001, DNS_SERVER, 53))
        self.assertEqual(d.protocol, "udp")
        self.assertEqual(d.txid, 0x1234)
        self.assertEqual(d.noise_reason, "")
        self.assertAlmostEqual(d.ts, T0 + 1.0, places=4)
        # the queried name (not the CNAME target) is mapped to the answer address
        self.assertEqual(result.domain_for(WEB), DOMAIN)
        self.assertEqual(result.domain_for(WEB, T0 + 5), DOMAIN)
        self.assertEqual(result.domain_for("192.0.2.250"), "")
        self.assertEqual(len(result.flows), 1)
        flow = result.flows[0]
        self.assertEqual(flow.protocol, "udp")
        self.assertEqual((flow.client_ip, flow.client_port, flow.server_ip, flow.server_port),
                         (CLIENT, 53001, DNS_SERVER, 53))
        self.assertEqual(flow.app, "dns")
        self.assertEqual(flow.packets, 2)
        self.assertEqual((flow.packets_out, flow.packets_in), (1, 1))
        self.assertEqual(d.flow_key, flow.key)
        st = result.stats
        self.assertEqual(st["packets"], 2)
        self.assertEqual(st["format"], "pcap")
        self.assertEqual(st["linktypes"], [1])
        self.assertFalse(st["truncated"])
        self.assertEqual((st["dns"], st["flows"]), (1, 1))

    def test_nxdomain_aaaa(self):
        name = "missing.adapttest-network.example"
        result = self.parse("nx.pcap", dns_exchange(T0 + 1.0, name=name, answers=(), qtype=dpkt.dns.DNS_AAAA, rcode=3))
        self.assertEqual(len(result.dns), 1)
        d = result.dns[0]
        self.assertEqual((d.query, d.qtype, d.rcode, d.responded), (name, "AAAA", "NXDOMAIN", True))
        self.assertEqual(d.answer_ips, [])

    def test_unanswered_query(self):
        packets = dns_exchange(T0 + 1.0)[:1]
        result = self.parse("q.pcap", packets)
        self.assertEqual(len(result.dns), 1)
        self.assertFalse(result.dns[0].responded)
        self.assertEqual(result.dns[0].rcode, "")

    def test_dns_over_tcp(self):
        query = dns_query(DOMAIN, txid=0x4321)
        response = dns_response(DOMAIN, ((DOMAIN, dpkt.dns.DNS_A, WEB),), txid=0x4321)
        conv = TcpConv(CLIENT, 50400, DNS_SERVER, 53, T0 + 1.0).handshake()
        conv.send(struct.pack(">H", len(query)) + query)
        conv.send(struct.pack(">H", len(response)) + response, from_client=False).close()
        result = self.parse("tcpdns.pcap", conv.packets)
        self.assertEqual(len(result.dns), 1)
        d = result.dns[0]
        self.assertEqual((d.query, d.protocol, d.responded, d.answer_ips), (DOMAIN, "tcp", True, [WEB]))
        self.assertEqual(find_flow(result, DNS_SERVER, 53, "tcp").app, "dns")
        self.assertEqual(result.domain_for(WEB), DOMAIN)

    def test_parse_dns_message_robustness(self):
        header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
        # compression pointer pointing at itself
        self.assertIsNone(netparse.parse_dns_message(header + b"\xc0\x0c\x00\x01\x00\x01"))
        self.assertIsNone(netparse.parse_dns_message(b"\x00" * 5))
        # unknown RR type (HTTPS = 65, rejected by dpkt) is tolerated
        qname = b"".join(bytes([len(p)]) + p.encode() for p in DOMAIN.split(".")) + b"\x00"
        msg = (struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + qname + struct.pack(">HH", 65, 1)
               + b"\xc0\x0c" + struct.pack(">HHIH", 65, 1, 300, 3) + b"\x00\x01\x00")
        parsed = netparse.parse_dns_message(msg)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["questions"], [(DOMAIN, 65)])
        self.assertEqual(parsed["answers"], [(DOMAIN, 65, 300, "")])
        self.assertEqual((parsed["qr"], parsed["rcode"]), (1, 0))
        self.assertEqual(netparse.dns_type_name(65), "HTTPS")
        self.assertEqual(netparse.dns_type_name(4242), "TYPE4242")
        self.assertEqual(netparse.dns_rcode_name(3), "NXDOMAIN")


class HttpTests(ParserTestCase):
    def test_get_split_segments_with_response(self):
        request = http_get()
        conv = TcpConv(CLIENT, 50001, WEB, 80, T0 + 1.0).handshake()
        conv.send(request, segments=2).send(http_response(), from_client=False).close()
        result = self.parse("http.pcap", conv.packets)
        self.assertEqual(len(result.http), 1)
        h = result.http[0]
        self.assertEqual((h.method, h.host, h.uri, h.url), ("GET", DOMAIN, GET_URI, GET_URL))
        self.assertEqual(h.user_agent, USER_AGENT)
        self.assertEqual(h.headers.get("Accept"), "*/*")
        self.assertEqual(h.headers.get("Host"), DOMAIN)
        self.assertEqual(h.version, "1.1")
        self.assertEqual(h.response_status, 200)
        self.assertEqual(h.response_content_type, "text/html; charset=utf-8")
        self.assertEqual((h.src_ip, h.src_port, h.dst_ip, h.dst_port), (CLIENT, 50001, WEB, 80))
        self.assertAlmostEqual(h.ts, T0 + 1.03, places=3)     # first data segment after the handshake
        flow = find_flow(result, WEB, 80)
        self.assertIsNotNone(flow)
        self.assertEqual(h.flow_key, flow.key)
        self.assertEqual(flow.app, "http")
        self.assertEqual(flow.state, "closed")
        self.assertEqual((flow.client_ip, flow.client_port), (CLIENT, 50001))
        self.assertEqual(flow.packets, len(conv.packets))
        self.assertGreater(flow.bytes_out, len(request))
        self.assertEqual(flow.preview_hex(), request[:64].hex())
        self.assertTrue(flow.preview_hex().startswith(b"GET ".hex()))
        json.dumps(flow.to_dict())

    def test_out_of_order_segments(self):
        request = http_get(extra="X-ADAPTTest: out-of-order\r\n")
        conv = TcpConv(CLIENT, 50003, WEB, 80, T0 + 1.0).handshake().send(request, segments=3)
        packets = list(conv.packets)
        (t3, p3), (t4, p4) = packets[3], packets[4]
        packets[3], packets[4] = (t3, p4), (t4, p3)          # second segment arrives first
        result = self.parse("ooo.pcap", packets)
        self.assertEqual(len(result.http), 1)
        h = result.http[0]
        self.assertEqual(h.url, GET_URL)
        self.assertEqual(h.headers.get("X-ADAPTTest"), "out-of-order")
        self.assertEqual(h.user_agent, USER_AGENT)
        self.assertEqual(find_flow(result, WEB, 80).state, "established")

    def test_keepalive_get_and_post(self):
        body = b"id=ADAPTTest_network&x=1"
        conv = TcpConv(CLIENT, 50004, WEB, 80, T0 + 1.0).handshake()
        conv.send(http_get()).send(http_response(), from_client=False)
        conv.send(http_post(body=body)).send(http_response(404, "Not Found", b"nope"), from_client=False).close()
        result = self.parse("keepalive.pcap", conv.packets)
        self.assertEqual([h.method for h in result.http], ["GET", "POST"])
        get, post = result.http
        self.assertEqual(get.response_status, 200)
        self.assertEqual(post.response_status, 404)
        self.assertEqual(post.body_preview, body.decode())
        self.assertEqual(post.uri, "/ADAPTTest_network/upload")
        self.assertEqual(post.headers.get("Content-Type"), "application/x-www-form-urlencoded")
        self.assertGreater(post.ts, get.ts)
        self.assertEqual(len(result.flows), 1)

    def test_non_default_port(self):
        conv = TcpConv(CLIENT, 50010, WEB, 8080, T0 + 1.0).handshake().send(http_get()).close()
        result = self.parse("8080.pcap", conv.packets)
        self.assertEqual(len(result.http), 1)
        h = result.http[0]
        self.assertEqual(h.url, f"http://{DOMAIN}:8080{GET_URI}")
        self.assertEqual((h.host, h.dst_port), (DOMAIN, 8080))
        self.assertEqual(find_flow(result, WEB, 8080).app, "http")

    def test_build_http_url(self):
        b = netparse.build_http_url
        self.assertEqual(b("GET", "/a", "example.test:8080", WEB, 8080),
                         ("example.test", "/a", "http://example.test:8080/a"))
        self.assertEqual(b("GET", "/a", "Example.TEST", WEB, 80), ("example.test", "/a", "http://Example.TEST/a"))
        self.assertEqual(b("GET", "http://proxy-target.example/x?y=1", "", WEB, 3128),
                         ("proxy-target.example", "/x?y=1", "http://proxy-target.example/x?y=1"))
        self.assertEqual(b("CONNECT", "tls.example:443", "tls.example:443", WEB, 3128),
                         ("tls.example", "tls.example:443", "https://tls.example:443"))
        self.assertEqual(b("GET", "/x", "", WEB, 80), (WEB, "/x", f"http://{WEB}/x"))
        self.assertEqual(b("GET", "/x", "", SERVER6, 80), (SERVER6, "/x", f"http://[{SERVER6}]/x"))
        self.assertEqual(b("GET", "x", "h.example", WEB, 81), ("h.example", "/x", "http://h.example:81/x"))

    def test_http_stream_helpers(self):
        chunked = (b"POST /a HTTP/1.1\r\nHost: x.example\r\nTransfer-Encoding: chunked\r\n\r\n"
                   b"5\r\nhello\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: x.example\r\n\r\n")
        reqs = netparse.parse_http_requests(chunked)
        self.assertEqual([(r["method"], r["target"]) for r in reqs], [("POST", "/a"), ("GET", "/b")])
        self.assertIn("hello", reqs[0]["body_preview"])
        responses = netparse.parse_http_responses(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", ["HEAD", "GET"])
        self.assertEqual([(r["status"], r["interim"]) for r in responses], [(100, True), (200, False), (404, False)])
        self.assertEqual(netparse.parse_http_requests(b"\x16\x03\x01garbage"), [])


class TlsTests(ParserTestCase):
    def tls_conv(self, hello, server_records, cport=50002, segments=1):
        conv = TcpConv(CLIENT, cport, TLS_SERVER, 443, T0 + 1.0).handshake()
        conv.send(tls_record(hello, version=0x0301), segments=segments)
        for record in server_records:
            conv.send(record, from_client=False)
        return conv.close()

    def test_client_hello_ja3_and_server_hello_ja3s(self):
        hello, types = client_hello_message(TLS_DOMAIN)
        shello, stypes = server_hello_message()
        conv = self.tls_conv(hello, [tls_record(shello), tls_record(b"\x00" * 40, content_type=0x17)], segments=3)
        result = self.parse("tls13.pcap", conv.packets)
        self.assertEqual(len(result.tls), 1)
        t = result.tls[0]
        want_str, want_md5 = expected_ja3(0x0303, DEFAULT_CIPHERS, types, DEFAULT_GROUPS, (0,))
        self.assertEqual(want_str, EXPECTED_JA3_STRING)
        self.assertEqual(want_md5, hashlib.md5(EXPECTED_JA3_STRING.encode()).hexdigest())
        self.assertEqual(t.ja3_string, want_str)
        self.assertEqual(t.ja3, want_md5)
        want_s, want_s_md5 = expected_ja3s(0x0303, 0x1301, stypes)
        self.assertEqual((t.ja3s_string, t.ja3s), (want_s, want_s_md5))
        self.assertEqual(t.ja3s_string, "771,4865,43-51")
        self.assertEqual(t.sni, TLS_DOMAIN)
        self.assertEqual(t.tls_version, "TLS 1.3")
        self.assertEqual(t.client_version, 0x0303)
        self.assertEqual(t.alpn, ["h2", "http/1.1"])
        self.assertEqual((t.src_ip, t.src_port, t.dst_ip, t.dst_port), (CLIENT, 50002, TLS_SERVER, 443))
        self.assertEqual(t.cert_subject, "")               # TLS 1.3 certificates are encrypted
        flow = find_flow(result, TLS_SERVER, 443)
        self.assertEqual(flow.app, "tls")
        self.assertEqual(flow.extra.get("sni"), TLS_DOMAIN)
        self.assertEqual(t.flow_key, flow.key)
        self.assertTrue(flow.preview_hex().startswith("160301"))

    def test_tls12_certificate(self):
        hello, types = client_hello_message(TLS_DOMAIN, tls13=False)
        shello, stypes = server_hello_message(cipher=0xC02F, tls13=False)
        server_flight = tls_record(shello + certificate_message(make_certificate()) + SERVER_HELLO_DONE)
        conv = self.tls_conv(hello, [server_flight], cport=50005)
        result = self.parse("tls12.pcap", conv.packets)
        self.assertEqual(len(result.tls), 1)
        t = result.tls[0]
        self.assertEqual(t.tls_version, "TLS 1.2")
        self.assertEqual(t.ja3s_string, "771,49199,65281-11")
        self.assertEqual(t.ja3s, expected_ja3s(0x0303, 0xC02F, stypes)[1])
        self.assertEqual(t.ja3_string, expected_ja3(0x0303, DEFAULT_CIPHERS, types, DEFAULT_GROUPS, (0,))[0])
        self.assertEqual(t.cert_subject, f"CN={DOMAIN}, O=ADAPTTest_network")
        self.assertEqual(t.cert_issuer, "CN=ADAPTTest_network CA")

    def test_client_hello_only_uses_offered_version(self):
        hello, _types = client_hello_message(TLS_DOMAIN)
        conv = TcpConv(CLIENT, 50006, TLS_SERVER, 443, T0 + 1.0).handshake().send(tls_record(hello))
        result = self.parse("hello_only.pcap", conv.packets)
        self.assertEqual(len(result.tls), 1)
        self.assertEqual(result.tls[0].tls_version, "TLS 1.3")    # highest non-GREASE supported_versions entry
        self.assertEqual(result.tls[0].ja3s, "")

    def test_parse_client_hello_direct(self):
        msg, types = client_hello_message("Direct.ADAPTTest-network.example.", ciphers=(0x1301, 0xC02C),
                                          groups=(29,), point_formats=(0, 1, 2), alpn=(), tls13=False)
        info = netparse.parse_client_hello(msg[4:])
        self.assertIsNotNone(info)
        self.assertEqual(info["sni"], "direct.adapttest-network.example")
        self.assertEqual(info["ciphers"], [0x1301, 0xC02C])
        self.assertEqual(info["extensions"], types)              # raw list keeps GREASE values
        self.assertEqual(info["groups"], [29])
        self.assertEqual(info["point_formats"], [0, 1, 2])
        self.assertEqual(info["supported_versions"], [])
        self.assertEqual(info["alpn"], [])
        want = expected_ja3(0x0303, (0x1301, 0xC02C), types, (29,), (0, 1, 2))
        self.assertEqual((info["ja3_string"], info["ja3"]), want)
        self.assertIsNone(netparse.parse_client_hello(b"\x03\x03" + b"\x00" * 10))
        self.assertEqual(netparse.ja3_string(771, [0x0A0A, 4865], [0x2A2A, 0, 10], [0xFAFA, 29], [0]),
                         "771,4865,0-10,29,0")
        self.assertEqual(netparse.tls_version_name(0x0304), "TLS 1.3")
        self.assertEqual(netparse.tls_version_name(0x7F1C), "TLS 1.3 (draft)")

    def test_x509_names(self):
        subject, issuer = netparse.parse_x509_names(make_certificate("leaf.adapttest-network.example", "Org"))
        self.assertEqual(subject, "CN=leaf.adapttest-network.example, O=Org")
        self.assertEqual(issuer, "CN=ADAPTTest_network CA")
        self.assertEqual(netparse.parse_x509_names(b"\x30\x05garbage"), ("", ""))


class CaptureFileTests(ParserTestCase):
    def test_ipv6_dns_and_http(self):
        dns6 = "2001:db8::53"
        packets = dns_exchange(T0 + 1.0, client=CLIENT6, cport=53100, server=dns6,
                               answers=((DOMAIN, dpkt.dns.DNS_AAAA, SERVER6),), qtype=dpkt.dns.DNS_AAAA)
        conv = TcpConv(CLIENT6, 50020, SERVER6, 80, T0 + 1.2).handshake()
        conv.send(http_get(host=f"[{SERVER6}]")).send(http_response(), from_client=False).close()
        result = self.parse("v6.pcap", packets + conv.packets)
        self.assertEqual(len(result.dns), 1)
        d = result.dns[0]
        self.assertEqual((d.qtype, d.answer_ips, d.client_ip, d.server_ip), ("AAAA", [SERVER6], CLIENT6, dns6))
        self.assertEqual(result.domain_for(SERVER6), DOMAIN)
        self.assertEqual(len(result.http), 1)
        h = result.http[0]
        self.assertEqual((h.host, h.url), (SERVER6, f"http://[{SERVER6}]{GET_URI}"))
        self.assertEqual((h.src_ip, h.dst_ip, h.response_status), (CLIENT6, SERVER6, 200))
        flow = find_flow(result, SERVER6, 80)
        self.assertEqual((flow.family, flow.protocol, flow.app, flow.state), (6, "tcp", "http", "closed"))
        self.assertEqual(find_flow(result, dns6, 53).family, 6)

    def test_truncated_last_record(self):
        packets = scenario_packets()
        last_len = len(frame(packets[-1][1]))
        for label, cut in (("data", 5), ("header", last_len + 8)):
            with self.subTest(cut=label):
                result = self.parse(f"trunc_{label}.pcap", packets, truncate_last=cut)
                self.assertTrue(result.stats["truncated"])
                self.assertEqual(result.stats["packets"], len(packets) - 1)
                self.assertEqual(result.errors, [])
                self.assertEqual(len(result.dns), 1)
                self.assertEqual(len(result.http), 1)
                self.assertEqual(len(result.tls), 1)
        path = write_pcapng(self.tmp / "trunc.pcapng", packets)
        Path(path).write_bytes(Path(path).read_bytes()[:-7])
        result = netparse.parse_capture(path)
        self.assertTrue(result.stats["truncated"])
        self.assertEqual(result.stats["packets"], len(packets) - 1)
        self.assertEqual(len(result.http), 1)

    def test_out_of_window_packets_ignored(self):
        early = dns_exchange(T0 - 100.0)                                       # before the run
        web = TcpConv(CLIENT, 50001, WEB, 80, T0 + 1.0).handshake().send(http_get()).close()
        hello, _ = client_hello_message(TLS_DOMAIN)
        late = TcpConv(CLIENT, 50002, TLS_SERVER, 443, T0 + 500.0).handshake().send(tls_record(hello)).close()
        packets = early + web.packets + late.packets
        result = self.parse("window.pcap", packets, parse_kwargs={"in_window": lambda ts: T0 <= ts <= T0 + 60})
        st = result.stats
        self.assertEqual(st["out_of_window"], len(early) + len(late.packets))
        self.assertEqual(st["packets_in_window"], len(web.packets))
        self.assertEqual(st["packets"], len(packets))
        self.assertEqual(result.dns, [])                  # not reported ...
        self.assertEqual(result.domain_for(WEB), DOMAIN)  # ... but still used for the ip -> domain map
        self.assertEqual(result.tls, [])
        self.assertEqual(len(result.flows), 1)
        self.assertEqual(result.flows[0].server_ip, WEB)
        self.assertEqual(len(result.http), 1)
        self.assertAlmostEqual(st["first_ts"], T0 + 1.0, places=4)

    def test_linktypes(self):
        v6 = udp_packet(CLIENT6, 50030, SERVER6, 9999, b"ADAPTTest_network")
        for linktype in (0, 108, 101, 12, 14, 113, 276):
            with self.subTest(linktype=linktype):
                packets = dns_exchange(T0 + 1.0) + [(T0 + 1.5, frame(v6, linktype))]
                packets = [(ts, item if isinstance(item, bytes) else frame(item, linktype)) for ts, item in packets]
                result = self.parse(f"lt{linktype}.pcap", packets, linktype=linktype)
                self.assertEqual(result.stats["linktypes"], [linktype])
                self.assertEqual(result.stats["undecodable"], 0)
                self.assertEqual(len(result.dns), 1)
                self.assertEqual(result.dns[0].answer_ips, [WEB])
                flow6 = find_flow(result, SERVER6, 9999)
                self.assertIsNotNone(flow6, "IPv6 packet not decoded")
                self.assertEqual((flow6.family, flow6.client_ip, flow6.app), (6, CLIENT6, "unknown"))
        # DLT_NULL written by a big-endian host
        parser = netparse.CaptureParser()
        raw = bytes(udp_packet(CLIENT, 50031, WEB, 9999, b"x"))
        self.assertTrue(parser.feed(T0, 0, struct.pack(">I", 2) + raw))
        parser.feed(T0, 0, b"\x02\x00")                   # too short: ignored
        res = parser.finish()
        self.assertEqual(len(res.flows), 1)
        self.assertEqual(res.flows[0].server_ip, WEB)

    def test_pcapng_and_timestamp_variants(self):
        packets = dns_exchange(T0 + 1.0)
        variants = {
            "pcapng_us": write_pcapng(self.tmp / "us.pcapng", packets),
            "pcapng_ns": write_pcapng(self.tmp / "ns.pcapng", packets, tsresol=9),
            "pcap_nano": self.pcap("nano.pcap", packets, nano=True),
            "pcap_be": self.pcap("be.pcap", packets, big_endian=True),
            "pcap_nano_be": self.pcap("nanobe.pcap", packets, nano=True, big_endian=True),
        }
        for label, path in variants.items():
            with self.subTest(variant=label):
                result = netparse.parse_capture(path)
                self.assertEqual(result.errors, [])
                self.assertEqual(result.stats["format"], "pcapng" if label.startswith("pcapng") else "pcap")
                self.assertEqual(result.stats["linktypes"], [1])
                self.assertEqual(len(result.dns), 1)
                self.assertTrue(result.dns[0].responded)
                self.assertAlmostEqual(result.dns[0].ts, T0 + 1.0, places=4)
                self.assertAlmostEqual(result.stats["last_ts"], T0 + 1.02, places=4)

    def test_garbage_empty_and_missing_files(self):
        garbage = self.tmp / "garbage.pcap"
        garbage.write_bytes(b"ADAPTTest_network - this is not a capture file")
        result = netparse.parse_capture(str(garbage))
        self.assertTrue(any("unknown capture file format" in e for e in result.errors), result.errors)
        self.assertEqual(result.flows, [])
        empty = self.tmp / "empty.pcap"
        empty.write_bytes(b"")
        result = netparse.parse_capture(str(empty))
        self.assertEqual(result.stats["format"], "empty")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.stats["packets"], 0)
        header_only = self.pcap("header_only.pcap", [])
        result = netparse.parse_capture(header_only)
        self.assertEqual((result.stats["format"], result.stats["packets"], result.stats["truncated"]),
                         ("pcap", 0, False))
        result = netparse.parse_capture(str(self.tmp / "ADAPTTest_network_missing.pcap"))
        self.assertTrue(any("cannot read capture" in e for e in result.errors), result.errors)

    def test_packet_and_flow_caps(self):
        packets = scenario_packets()
        result = self.parse("cap.pcap", packets, parse_kwargs={"max_packets": 5})
        self.assertTrue(result.stats["capped"])
        self.assertEqual(result.stats["packets_in_window"], 5)
        result = self.parse("flows.pcap", packets, parse_kwargs={"max_flows": 1})
        self.assertEqual(len(result.flows), 1)
        self.assertGreater(result.stats["flows_dropped"], 0)
        self.assertEqual(len(result.dns), 1)              # DNS is decoded even for untracked flows

    def test_duplicate_frames(self):
        data = frame(udp_packet(CLIENT, 50040, WEB, 9999, b"ADAPTTest_network"))
        parser = netparse.CaptureParser(dedupe=True)
        parser.feed(T0, 1, data)
        parser.feed(T0 + 0.001, 1, data)                  # pktmon logs a packet once per component
        parser.feed(T0 + 1.0, 1, data)                    # a real retransmission much later
        result = parser.finish()
        self.assertEqual(result.stats["duplicates"], 1)
        self.assertEqual(result.flows[0].packets, 2)
        plain = netparse.CaptureParser()
        plain.feed(T0, 1, data)
        plain.feed(T0 + 0.001, 1, data)
        self.assertEqual(plain.finish().flows[0].packets, 2)

    def test_ip_fragments(self):
        first = udp_packet(CLIENT, 50050, WEB, 9999, b"A" * 64)
        first._flags_offset = 0x2000                       # more fragments, offset 0
        second = ip_packet(CLIENT, WEB, b"B" * 32, proto=17)
        second._flags_offset = 0x0009                       # offset 72 bytes
        result = self.parse("frag.pcap", [(T0, first), (T0 + 0.001, second)])
        self.assertEqual(result.stats["fragments"], 2)
        self.assertEqual(len(result.flows), 1)
        self.assertEqual(result.flows[0].packets, 1)


class FlowTests(ParserTestCase):
    def test_tcp_states_and_roles(self):
        attempt = TcpConv(CLIENT, 50060, OTHER_IP, 4444, T0 + 1.0)
        attempt.emit(True, TH_SYN)
        rejected = TcpConv(CLIENT, 50061, OTHER_IP, 8443, T0 + 1.1)
        rejected.emit(True, TH_SYN)
        rejected.emit(False, TH_RST | TH_ACK)
        reset = TcpConv(CLIENT, 50062, OTHER_IP, 443, T0 + 1.2).handshake()
        reset.emit(True, TH_RST | TH_ACK)
        established = TcpConv(CLIENT, 50063, OTHER_IP, 22, T0 + 1.3).handshake().send(b"SSH-2.0-ADAPTTest_network\r\n")
        # capture started mid-connection: the first packet is the server's response
        partial = [(T0 + 1.4, ip_packet(WEB, CLIENT, _tcp(80, 50064, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")))]
        packets = attempt.packets + rejected.packets + reset.packets + established.packets + partial
        result = self.parse("states.pcap", packets)
        states = {f.server_port: f.state for f in result.flows}
        self.assertEqual(states, {4444: "attempt", 8443: "rejected", 443: "reset", 22: "established", 80: "partial"})
        ssh = find_flow(result, OTHER_IP, 22)
        self.assertEqual(ssh.app, "ssh")
        mid = find_flow(result, WEB, 80)
        self.assertEqual((mid.client_ip, mid.client_port, mid.packets_in, mid.packets_out), (CLIENT, 50064, 1, 0))
        self.assertEqual(mid.preview_hex(), "")           # no client payload seen

    def test_icmp_echo(self):
        req = ip_packet(CLIENT, WEB, dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ADAPTTest")))
        rep = ip_packet(WEB, CLIENT, dpkt.icmp.ICMP(type=0, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ADAPTTest")))
        result = self.parse("icmp.pcap", [(T0, req), (T0 + 0.01, rep)])
        self.assertEqual(len(result.flows), 1)
        flow = result.flows[0]
        self.assertEqual((flow.protocol, flow.app, flow.client_ip, flow.server_ip, flow.packets),
                         ("icmp", "icmp", CLIENT, WEB, 2))
        self.assertEqual(netparse.flow_noise_reason(flow), "")

    def test_noise_classification(self):
        bcast = "192.168.56.255"
        packets = [
            (T0 + 1.0, udp_packet(CLIENT, 5353, "224.0.0.251", 5353, dns_query("ADAPTTest-network.local"))),
            (T0 + 1.1, udp_packet(CLIENT, 50100, "224.0.0.252", 5355, dns_query("adapttest-llmnr"))),
            (T0 + 1.2, udp_packet(CLIENT, 137, bcast, 137, b"\x00" * 50)),
            (T0 + 1.3, udp_packet(CLIENT, 50200, "239.255.255.250", 1900, b"M-SEARCH * HTTP/1.1\r\n\r\n")),
            (T0 + 1.4, udp_packet("0.0.0.0", 68, "255.255.255.255", 67, b"\x01" * 240)),
            (T0 + 1.5, udp_packet(CLIENT, 50300, DNS_SERVER, 137, b"\x00" * 50)),
            (T0 + 1.6, igmp_packet(CLIENT, "224.0.0.22")),
        ] + dns_exchange(T0 + 2.0)
        result = self.parse("noise.pcap", packets)
        noise = {(f.server_ip, f.server_port): netparse.flow_noise_reason(f, {bcast}) for f in result.flows}
        self.assertEqual(noise[("224.0.0.251", 5353)], "multicast/broadcast")
        self.assertEqual(noise[("224.0.0.252", 5355)], "multicast/broadcast")
        self.assertEqual(noise[(bcast, 137)], "multicast/broadcast")
        self.assertEqual(noise[("239.255.255.250", 1900)], "multicast/broadcast")
        self.assertEqual(noise[("255.255.255.255", 67)], "multicast/broadcast")
        self.assertEqual(noise[(DNS_SERVER, 137)], "nbns")
        self.assertEqual(noise[("224.0.0.22", 0)], "igmp")
        self.assertEqual(noise[(DNS_SERVER, 53)], "")
        nbns = find_flow(result, bcast, 137)
        self.assertEqual(netparse.flow_noise_reason(nbns), "nbns")       # broadcast address unknown
        by_query = {d.query: d for d in result.dns}
        self.assertEqual(by_query["adapttest-network.local"].noise_reason, "mdns")
        self.assertEqual(by_query["adapttest-llmnr"].noise_reason, "llmnr")
        self.assertEqual(by_query[DOMAIN].noise_reason, "")
        self.assertTrue(netparse.is_multicast_or_broadcast("ff02::fb"))
        self.assertFalse(netparse.is_multicast_or_broadcast(WEB))
        self.assertEqual(netparse.norm_ip("::ffff:10.0.0.1"), "10.0.0.1")
        self.assertEqual(netparse.norm_ip("fe80::1%12"), "fe80::1")


OTHER_IP = "192.0.2.99"


def _tcp(sport, dport, payload=b"", flags=TH_ACK | 0x08):
    return dpkt.tcp.TCP(sport=sport, dport=dport, seq=5000, ack=7000, flags=flags, win=65535, data=payload)


if __name__ == "__main__":
    unittest.main()
