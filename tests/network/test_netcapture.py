"""Live helpers of the ``network`` monitor (``adapt/plugins/dynamic/_netcapture.py``).

* ``dumpcap -D`` parsing, :class:`CaptureInterface` classification and the
  automatic / explicit interface selection (synthetic adapters, no capture)
* dumpcap child-mode sync-pipe frames
* capture back-end command lines, launch / start-verification failures (no
  capture is started: a missing executable and an immediately exiting process)
* DNS client cache parsing (``Get-DnsClientCache`` JSON, ``ipconfig /displaydns``) and diff
* :class:`ConnectionPoller` with a fake ``psutil.net_connections`` and with
  real loopback sockets of this process

Run: ``.\\.venv\\Scripts\\python.exe -m unittest tests.network.test_netcapture``
"""

from __future__ import annotations

import json
import os
import socket
import sys
import time
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _netfixtures import capture_processes, make_tmp, remove_tmp  # noqa: E402
from adapt.plugins.dynamic import _netcapture as netcap  # noqa: E402
from adapt.plugins.dynamic._netcapture import (  # noqa: E402
    CaptureError, CaptureInterface, ConnectionPoller, DnsCacheSnapshot, DumpcapCapture, NicInfo, PktmonCapture,
    TsharkCapture, choose_interfaces, diff_dns_cache, parse_dns_cache_json, parse_interface_list,
    parse_ipconfig_displaydns, parse_sync_messages,
)

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None

GUID_WIFI = "{AAAAAAAA-1111-2222-3333-444444444444}"
GUID_LAC = "{BBBBBBBB-1111-2222-3333-444444444444}"
GUID_ETH = "{CCCCCCCC-1111-2222-3333-444444444444}"
GUID_WSL = "{DDDDDDDD-1111-2222-3333-444444444444}"
GUID_NONAME = "{EEEEEEEE-1111-2222-3333-444444444444}"
GUID_UNLISTED = "{99999999-8888-7777-6666-555555555555}"

DUMPCAP_D = "\r\n".join([
    "Capture interface list:",                       # not an interface line
    f"1. \\Device\\NPF_{GUID_WIFI} (Wi-Fi)",
    f"2. \\Device\\NPF_{GUID_LAC} (Local Area Connection* 10)",
    "3. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)",
    f"4. \\Device\\NPF_{GUID_ETH} (Ethernet)",
    "5. etwdump (Event Tracing for Windows (ETW) reader)",
    f"6. \\Device\\NPF_{GUID_WSL} (vEthernet (WSL))",
    f"7. \\Device\\NPF_{GUID_NONAME}",
    "",
])


def sample_interfaces() -> list[CaptureInterface]:
    return parse_interface_list(DUMPCAP_D)


def sample_nics() -> dict[str, NicInfo]:
    return {
        "Wi-Fi": NicInfo("Wi-Fi", ipv4=["192.168.56.10"], ipv6=["fe80::1"], up=True, traffic=10_000),
        "Ethernet": NicInfo("Ethernet", ipv4=["192.168.57.10"], ipv6=["2001:db8::100"], up=True, traffic=10_000_000),
        "Local Area Connection* 10": NicInfo("Local Area Connection* 10", ipv4=["169.254.10.10"], up=False),
        "vEthernet (WSL)": NicInfo("vEthernet (WSL)", ipv4=["172.20.0.1"], up=True, traffic=50_000_000),
        "Loopback Pseudo-Interface 1": NicInfo("Loopback Pseudo-Interface 1", ipv4=["127.0.0.1"], ipv6=["::1"],
                                               up=True),
    }


def names(ifaces) -> list[str]:
    return [i.friendly or i.device for i in ifaces]


def sync_frame(indicator: str, payload: bytes) -> bytes:
    return indicator.encode("ascii") + len(payload).to_bytes(3, "big") + payload


# --------------------------------------------------------------------------
# interfaces
# --------------------------------------------------------------------------


class InterfaceListTests(unittest.TestCase):

    def test_parse_dumpcap_list(self):
        ifaces = sample_interfaces()
        self.assertEqual([i.index for i in ifaces], [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(ifaces[0].device, f"\\Device\\NPF_{GUID_WIFI}")
        self.assertEqual(names(ifaces)[:6], ["Wi-Fi", "Local Area Connection* 10",
                                             "Adapter for loopback traffic capture", "Ethernet",
                                             "Event Tracing for Windows (ETW) reader", "vEthernet (WSL)"])
        self.assertEqual(ifaces[4].device, "etwdump")
        self.assertEqual(ifaces[6].friendly, "")
        self.assertEqual(parse_interface_list(""), [])
        self.assertEqual(parse_interface_list("dumpcap: There are no interfaces on which a capture can be done"), [])

    def test_interface_properties(self):
        wifi, lac, loop, eth, etw, wsl, noname = sample_interfaces()
        self.assertEqual(wifi.guid, GUID_WIFI)
        self.assertEqual(CaptureInterface(1, f"\\Device\\NPF_{GUID_ETH.lower()}").guid, GUID_ETH)
        self.assertEqual(loop.guid, "")
        self.assertEqual(wifi.label, f"\\Device\\NPF_{GUID_WIFI} (Wi-Fi)")
        self.assertEqual(noname.label, f"\\Device\\NPF_{GUID_NONAME}")
        self.assertTrue(loop.is_loopback)
        self.assertFalse(wifi.is_loopback)
        for iface in (lac, loop, wsl):
            self.assertTrue(iface.is_virtual, iface.label)
        for iface in (wifi, eth, noname):
            self.assertFalse(iface.is_virtual, iface.label)
        self.assertTrue(etw.is_non_network)
        self.assertFalse(wifi.is_non_network)
        self.assertTrue(CaptureInterface(9, "\\Device\\NPF_{X}", "Ethernet 2", psutil_name="Tailscale").is_virtual)

    def test_registry_names_readable(self):
        found = netcap._registry_connection_names()
        self.assertIsInstance(found, dict)
        for guid, name in found.items():
            self.assertRegex(guid, r"^\{[0-9A-F-]{36}\}$")
            self.assertIsInstance(name, str)


class ChooseInterfaceTests(unittest.TestCase):

    def choose(self, option="auto", route_ips=(), include_virtual=False, ifaces=None):
        ifaces = sample_interfaces() if ifaces is None else ifaces
        return choose_interfaces(option, ifaces, include_virtual=include_virtual, nics=sample_nics(),
                                 route_ips=list(route_ips))

    def test_default_route_beats_traffic(self):
        cands, note = self.choose(route_ips=["192.168.56.10"])
        self.assertEqual(names(cands), ["Wi-Fi", "Ethernet", f"\\Device\\NPF_{GUID_NONAME}"])
        self.assertEqual(note, "auto-selected Wi-Fi (default route via 192.168.56.10)")
        self.assertEqual(cands[0].psutil_name, "Wi-Fi")

    def test_most_active_adapter_without_route(self):
        cands, note = self.choose(route_ips=[])
        self.assertEqual(names(cands)[:2], ["Ethernet", "Wi-Fi"])
        self.assertEqual(note, "auto-selected Ethernet (most active adapter)")
        for skipped in ("Local Area Connection* 10", "Adapter for loopback traffic capture", "vEthernet (WSL)",
                        "Event Tracing for Windows (ETW) reader"):
            self.assertNotIn(skipped, names(cands))

    def test_ipv6_default_route(self):
        cands, note = self.choose(route_ips=["2001:db8::100"])
        self.assertEqual(cands[0].friendly, "Ethernet")
        self.assertEqual(note, "auto-selected Ethernet (default route via 2001:db8::100)")

    def test_virtual_adapter_with_default_route(self):
        cands, note = self.choose(route_ips=["172.20.0.1"])
        self.assertEqual(names(cands)[:3], ["vEthernet (WSL)", "Ethernet", "Wi-Fi"])
        self.assertEqual(note, "auto-selected vEthernet (WSL) (default route via 172.20.0.1)")

    def test_include_virtual(self):
        cands, note = self.choose(route_ips=[], include_virtual=True)
        self.assertEqual(names(cands), ["vEthernet (WSL)", "Ethernet", "Wi-Fi", "Local Area Connection* 10",
                                        f"\\Device\\NPF_{GUID_NONAME}", "Adapter for loopback traffic capture"])
        self.assertEqual(note, "auto-selected vEthernet (WSL) (most active adapter)")

    def test_explicit_interface(self):
        for option in ("Ethernet", "4", GUID_ETH.lower(), f"\\device\\npf_{GUID_ETH.lower()}",
                       f"\\Device\\NPF_{GUID_ETH} (Ethernet)", " ethernet "):
            cands, note = self.choose(option)
            self.assertEqual(names(cands), ["Ethernet"], option)
            self.assertEqual(note, f"configured interface '{option.strip()}'")
        cands, _note = self.choose("wi-fi")
        self.assertEqual(names(cands), ["Wi-Fi"])

    def test_unknown_interface_falls_back_to_auto(self):
        cands, note = self.choose("NoSuchAdapter", route_ips=["192.168.56.10"])
        self.assertEqual(cands[0].friendly, "Wi-Fi")
        self.assertEqual(note, "configured interface 'NoSuchAdapter' not found - automatic selection used; "
                               "auto-selected Wi-Fi (default route via 192.168.56.10)")

    def test_unlisted_device_or_guid(self):
        device = f"\\Device\\NPF_{GUID_UNLISTED}"
        cands, note = self.choose(device)
        self.assertEqual([(c.index, c.device) for c in cands], [(0, device)])
        self.assertEqual(note, f"configured interface '{device}' (not listed by -D)")
        cands, note = self.choose(GUID_UNLISTED.lower())
        self.assertEqual(cands[0].device, device)
        self.assertTrue(note.endswith("(not listed by -D)"))

    def test_everything_filtered(self):
        ifaces = sample_interfaces()
        subset = [ifaces[2], ifaces[1], ifaces[4]]   # loopback, Local Area Connection* 10, etwdump
        cands, note = self.choose(ifaces=subset)
        self.assertEqual(names(cands), ["Local Area Connection* 10"])
        self.assertEqual(note, "auto-selected Local Area Connection* 10 (most active adapter)")
        self.assertEqual(self.choose(ifaces=[]), ([], ""))
        self.assertEqual(self.choose(ifaces=[ifaces[4]]), ([], ""))


# --------------------------------------------------------------------------
# dumpcap sync pipe
# --------------------------------------------------------------------------


class SyncMessageTests(unittest.TestCase):

    def test_frames(self):
        data = (sync_frame("F", b"C:\\adapt_network_x\\capture.pcap\0") + sync_frame("P", b"12\0")
                + sync_frame("D", b"0\0"))
        self.assertEqual(parse_sync_messages(data), [("F", "C:\\adapt_network_x\\capture.pcap"), ("P", "12"),
                                                     ("D", "0")])

    def test_nested_error_frame(self):
        err = sync_frame("E", sync_frame("E", b"The capture session could not be initiated\0")
                         + sync_frame("E", b"Please check\r\n  the interface\0"))
        self.assertEqual(parse_sync_messages(err),
                         [("E", "The capture session could not be initiated - Please check the interface")])
        only_primary = sync_frame("E", sync_frame("E", b"Invalid capture filter\0") + sync_frame("E", b"\0"))
        self.assertEqual(parse_sync_messages(only_primary), [("E", "Invalid capture filter")])

    def test_not_sync_format(self):
        self.assertEqual(parse_sync_messages(b""), [])
        self.assertEqual(parse_sync_messages(b"dumpcap: There are no interfaces on which a capture can be done\r\n"),
                         [])
        self.assertEqual(parse_sync_messages(b"\x00\x01\x02\x03\x04"), [])

    def test_incomplete_frame_stops(self):
        data = sync_frame("F", b"capture.pcap\0") + b"P\x00\x00\x64" + b"12"
        self.assertEqual(parse_sync_messages(data), [("F", "capture.pcap")])


# --------------------------------------------------------------------------
# capture back-ends (no capture is started)
# --------------------------------------------------------------------------


class BackendArgsTests(unittest.TestCase):

    def setUp(self):
        self.tmp = make_tmp("capargs")
        self.out = str(self.tmp / "capture.pcap")
        self.iface = CaptureInterface(4, f"\\Device\\NPF_{GUID_ETH}", "Ethernet")

    def tearDown(self):
        remove_tmp(self.tmp)

    def test_dumpcap_args(self):
        cap = DumpcapCapture("C:\\Wireshark\\dumpcap.exe", self.out, interface=self.iface,
                             capture_filter=" not port 3389 ", snaplen=96, max_mb=200)
        self.assertEqual(cap.build_args("adaptX"), [
            "C:\\Wireshark\\dumpcap.exe", "-i", self.iface.device, "-P", "-q", "-w", self.out,
            "-a", "duration:3600", "-a", "filesize:200000", "-s", "96", "-f", "not port 3389", "-Z", "adaptX"])
        plain = DumpcapCapture("dumpcap", self.out, interface=self.iface, max_mb=0, duration=10)
        self.assertEqual(plain.build_args(), ["dumpcap", "-i", self.iface.device, "-P", "-q", "-w", self.out,
                                              "-a", "duration:60", "-a", "filesize:1000"])
        self.assertEqual(cap.interface_label, f"\\Device\\NPF_{GUID_ETH} (Ethernet)")
        self.assertEqual(cap.pcap_path, self.out)
        with self.assertRaises(CaptureError):
            DumpcapCapture("dumpcap", self.out).build_args()

    def test_tshark_args(self):
        cap = TsharkCapture("tshark", self.out, interface=self.iface, max_mb=50)
        self.assertEqual(cap.build_args(), ["tshark", "-i", self.iface.device, "-q", "-w", self.out, "-F", "pcap",
                                            "-a", "duration:3600", "-a", "filesize:50000"])
        with self.assertRaises(CaptureError):
            TsharkCapture("tshark", self.out).build_args()

    def test_pktmon_paths(self):
        cap = PktmonCapture("pktmon.exe", self.out, max_mb=10)
        self.assertEqual(cap.etl_path, str(self.tmp / "capture.etl"))
        self.assertEqual(cap.pcap_path, str(self.tmp / "capture.pcapng"))
        self.assertEqual(cap.interface_label, "all NICs (pktmon)")
        self.assertFalse(cap.alive())
        self.assertEqual(cap.info()["etl"], cap.etl_path)
        cap.stop()            # never started: no-op (pktmon is not run)
        cap.kill_now()
        self.assertNotIn(cap, netcap.active_captures())

    def test_info_is_json(self):
        cap = DumpcapCapture("dumpcap", self.out, interface=self.iface)
        json.dumps(cap.info())
        cap.stop()            # never started: no-op
        cap.kill_now()
        self.assertFalse(cap.alive())

    def test_verification_timeout_kills_process(self):
        # a process that neither exits nor creates the capture file is killed after the timeout
        cap = DumpcapCapture(sys.executable, self.out, interface=self.iface)
        cap.build_args = lambda child_id="": [sys.executable, "-c", "import time; time.sleep(60)",
                                              "ADAPTTest_network"]
        started = time.time()
        with self.assertRaises(CaptureError) as cm:
            cap.start(verify_timeout=1.5)
        self.assertIn("did not create the capture file", str(cm.exception))
        self.assertLess(time.time() - started, 20)
        self.assertFalse(cap.alive())
        self.assertNotIn(cap, netcap.active_captures())

    def test_missing_executable(self):
        missing = str(self.tmp / "ADAPTTest_network_missing" / "dumpcap.exe")
        cap = DumpcapCapture(missing, self.out, interface=self.iface)
        with self.assertRaises(CaptureError) as cm:
            cap.start(verify_timeout=2)
        self.assertIn("cannot launch dumpcap", str(cm.exception))
        self.assertIsNone(cap.proc)
        self.assertNotIn(cap, netcap.active_captures())
        tshark = TsharkCapture(missing.replace("dumpcap", "tshark"), self.out, interface=self.iface)
        with self.assertRaises(CaptureError) as cm:
            tshark.start(verify_timeout=2)
        self.assertIn("cannot launch tshark", str(cm.exception))
        self.assertNotIn(tshark, netcap.active_captures())

    def test_process_exiting_immediately_is_detected(self):
        # where.exe stands in for dumpcap: it rejects the "-i" option and exits at once
        # (not the Python interpreter: Windows reports NUL as a TTY, so "python -i" would wait)
        stand_in = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "where.exe")
        if not os.path.isfile(stand_in):
            self.skipTest("where.exe not found")
        cap = DumpcapCapture(stand_in, self.out, interface=self.iface)
        with self.assertRaises(CaptureError) as cm:
            cap.start(verify_timeout=20)
        self.assertIn("dumpcap exited immediately", str(cm.exception))
        self.assertNotIn("no error output", str(cm.exception))   # where.exe's stderr is reported
        self.assertIsNotNone(cap.exit_code)
        self.assertFalse(cap.alive())
        self.assertNotIn(cap, netcap.active_captures())
        self.assertFalse(os.path.exists(self.out + ".stderr"))
        self.assertEqual(capture_processes(), [])


# --------------------------------------------------------------------------
# DNS client cache
# --------------------------------------------------------------------------

DNS_CACHE_JSON = json.dumps([
    {"Entry": "www.adapttest-network.example", "Name": "www.adapttest-network.example", "Type": 5, "Status": 0,
     "Section": 1, "TimeToLive": 120, "Data": "edge.adapttest-network.example"},
    {"Entry": "WWW.ADAPTTEST-NETWORK.EXAMPLE.", "Name": "edge.adapttest-network.example", "Type": 1, "Status": 0,
     "Section": 1, "TimeToLive": 120, "Data": "203.0.113.10"},
    {"Entry": "nx.adapttest-network.example", "Name": "nx.adapttest-network.example", "Type": 1, "Status": 9003,
     "Section": 1, "TimeToLive": 30, "Data": ""},
    {"Entry": "odd.adapttest-network.example", "Name": "", "Type": 99, "Status": None, "Section": None,
     "TimeToLive": None, "Data": "x"},
    {"Entry": "", "Name": "", "Type": 1, "Data": "192.0.2.1"},
    "not-a-record",
])

IPCONFIG_TEXT = """
Windows IP Configuration

    www.adapttest-network.example
    ----------------------------------------
    Record Name . . . . . : www.adapttest-network.example
    Record Type . . . . . : 5
    Time To Live  . . . . : 120
    Data Length . . . . . : 8
    Section . . . . . . . : Answer
    CNAME Record  . . . . : edge.adapttest-network.example

    Record Name . . . . . : edge.adapttest-network.example
    Record Type . . . . . : 1
    Time To Live  . . . . : 120
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 203.0.113.10


    nx.adapttest-network.example
    ----------------------------------------
    Name does not exist.


    tls.adapttest-network.example
    ----------------------------------------
    Record Name . . . . . : tls.adapttest-network.example
    Record Type . . . . . : 28
    Time To Live  . . . . : 300
    Data Length . . . . . : 16
    Section . . . . . . . : Answer
    AAAA Record . . . . . : 2001:db8::10

"""


class DnsCacheTests(unittest.TestCase):

    def test_parse_get_dnsclientcache_json(self):
        entries = parse_dns_cache_json(DNS_CACHE_JSON)
        www = "www.adapttest-network.example"
        self.assertEqual(sorted(entries), sorted([
            (www, www, "CNAME", "edge.adapttest-network.example"),
            (www, "edge.adapttest-network.example", "A", "203.0.113.10"),
            ("nx.adapttest-network.example", "nx.adapttest-network.example", "A", ""),
            ("odd.adapttest-network.example", "odd.adapttest-network.example", "TYPE99", "x"),
        ]))
        cname = entries[(www, www, "CNAME", "edge.adapttest-network.example")]
        self.assertEqual(cname, {"entry": www, "name": www, "type": "CNAME", "data": "edge.adapttest-network.example",
                                 "ttl": 120, "status": 0, "rcode": "NOERROR", "section": 1})
        nx = entries[("nx.adapttest-network.example", "nx.adapttest-network.example", "A", "")]
        self.assertEqual((nx["status"], nx["rcode"]), (9003, "NXDOMAIN"))
        odd = entries[("odd.adapttest-network.example", "odd.adapttest-network.example", "TYPE99", "x")]
        self.assertEqual((odd["ttl"], odd["status"], odd["section"]), (0, 0, ""))

    def test_parse_json_shapes(self):
        single = parse_dns_cache_json(json.dumps({"Entry": "a.example", "Name": "a.example", "Type": 28,
                                                  "Data": "2001:db8::1", "TimeToLive": 5}))
        self.assertEqual(list(single), [("a.example", "a.example", "AAAA", "2001:db8::1")])
        self.assertEqual(parse_dns_cache_json(""), {})
        self.assertEqual(parse_dns_cache_json("[]"), {})
        self.assertEqual(parse_dns_cache_json("null"), {})
        with self.assertRaises(ValueError):
            parse_dns_cache_json("Get-DnsClientCache : Access is denied")

    def test_parse_ipconfig_displaydns(self):
        entries = parse_ipconfig_displaydns(IPCONFIG_TEXT)
        www = "www.adapttest-network.example"
        self.assertEqual(sorted(entries), sorted([
            (www, www, "CNAME", "edge.adapttest-network.example"),
            (www, "edge.adapttest-network.example", "A", "203.0.113.10"),
            ("tls.adapttest-network.example", "tls.adapttest-network.example", "AAAA", "2001:db8::10"),
        ]))
        aaaa = entries[("tls.adapttest-network.example", "tls.adapttest-network.example", "AAAA", "2001:db8::10")]
        self.assertEqual((aaaa["ttl"], aaaa["section"], aaaa["rcode"]), (300, "Answer", "NOERROR"))
        self.assertEqual(parse_ipconfig_displaydns(""), {})
        self.assertEqual(parse_ipconfig_displaydns("The requested operation requires elevation."), {})

    def test_diff(self):
        def entry(name, rtype, data, ttl):
            return (name, name, rtype, data), {"entry": name, "name": name, "type": rtype, "data": data, "ttl": ttl}

        k_count, e_count = entry("c.example", "A", "192.0.2.3", 100)
        k_ref, e_ref = entry("b.example", "A", "192.0.2.2", 50)
        k_gone, e_gone = entry("z.example", "A", "192.0.2.9", 50)
        before = DnsCacheSnapshot(entries={k_count: e_count, k_ref: e_ref, k_gone: e_gone}, taken_at=1000.0)
        _k, e_count_after = entry("c.example", "A", "192.0.2.3", 90)      # counted down: not new
        _k, e_ref_after = entry("b.example", "A", "192.0.2.2", 300)       # re-resolved
        k_new, e_new = entry("a.example", "AAAA", "2001:db8::1", 60)       # new
        after = DnsCacheSnapshot(entries={k_count: e_count_after, k_ref: e_ref_after, k_new: e_new}, taken_at=1010.0)
        diff = diff_dns_cache(before, after)
        self.assertEqual([(d["entry"], d["refreshed"]) for d in diff], [("a.example", False), ("b.example", True)])
        self.assertEqual(diff_dns_cache(DnsCacheSnapshot(), DnsCacheSnapshot()), [])

    def test_live_snapshot_never_raises(self):
        snap = netcap.dns_cache_snapshot(timeout=60)
        self.assertIsInstance(snap, DnsCacheSnapshot)
        self.assertGreater(snap.taken_at, 0)
        self.assertIn(snap.method, ("Get-DnsClientCache", "ipconfig", ""))
        for key, item in list(snap.entries.items())[:50]:
            self.assertEqual(len(key), 4)
            self.assertTrue({"entry", "name", "type", "data", "ttl", "status", "rcode", "section"} <= set(item))


# --------------------------------------------------------------------------
# socket poller / local addresses
# --------------------------------------------------------------------------

Addr = namedtuple("Addr", "ip port")
SConn = namedtuple("SConn", "fd family type laddr raddr status pid")


def sconn(proto: str, lip: str, lport: int, rip: str = "", rport: int = 0, status: str = "NONE", pid=None):
    family = socket.AF_INET6 if ":" in lip else socket.AF_INET
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    return SConn(-1, family, kind, Addr(lip, lport), Addr(rip, rport) if rip else (), status,
                 os.getpid() if pid is None else pid)


@unittest.skipIf(psutil is None, "psutil not installed")
class ConnectionPollerTests(unittest.TestCase):

    def test_records_with_fake_psutil(self):
        pid = os.getpid()
        first = [
            sconn("tcp", "0.0.0.0", 8080, status="LISTEN"),
            sconn("tcp", "192.168.56.10", 50000, "203.0.113.10", 80, status="SYN_SENT"),
            sconn("udp", "0.0.0.0", 5353),
            sconn("udp", "fe80::1%12", 546),
            sconn("tcp", "192.168.56.10", 50001, "203.0.113.10", 80, status="TIME_WAIT", pid=0),
        ]
        second = [
            sconn("tcp", "0.0.0.0", 8080, status="LISTEN"),
            sconn("tcp", "192.168.56.10", 50000, "203.0.113.10", 80, status="ESTABLISHED"),
            sconn("udp", "::ffff:192.168.56.10", 53001, "::ffff:192.168.56.1", 53),
        ]
        poller = ConnectionPoller(interval=0.25)
        with mock.patch.object(netcap.psutil, "net_connections", side_effect=[first, second]) as patched:
            self.assertEqual(poller.poll_once(baseline=True), 5)
            self.assertEqual(poller.poll_once(), 3)
        patched.assert_called_with(kind="inet")
        recs = {(r.proto, r.lip, r.lport, r.rip, r.rport): r for r in poller.snapshot()}
        self.assertEqual(len(recs), 5)                       # pid 0 (TIME_WAIT) skipped
        tcp = recs[("tcp", "192.168.56.10", 50000, "203.0.113.10", 80)]
        self.assertEqual((tcp.pid, tcp.status, tcp.statuses, tcp.baseline), (pid, "ESTABLISHED",
                                                                             ["SYN_SENT", "ESTABLISHED"], True))
        self.assertGreaterEqual(tcp.last_seen, tcp.first_seen)
        self.assertEqual(tcp.process, psutil.Process().name())
        listen = recs[("tcp", "0.0.0.0", 8080, "", 0)]
        self.assertEqual((listen.status, listen.statuses), ("LISTEN", ["LISTEN"]))
        mdns = recs[("udp", "0.0.0.0", 5353, "", 0)]
        self.assertEqual((mdns.status, mdns.statuses, mdns.family), ("", [], 4))
        v6 = recs[("udp", "fe80::1", 546, "", 0)]
        self.assertEqual(v6.family, 6)
        mapped = recs[("udp", "192.168.56.10", 53001, "192.168.56.1", 53)]
        self.assertFalse(mapped.baseline)
        self.assertEqual(poller.info()["polls"], 2)
        self.assertEqual(poller.info()["records"], 5)

    def test_record_cap_and_errors(self):
        poller = ConnectionPoller(interval=0.25, max_records=10)       # minimum is 100
        many = [sconn("udp", "192.168.56.10", 40000 + i) for i in range(150)]
        with mock.patch.object(netcap.psutil, "net_connections", return_value=many):
            poller.poll_once(baseline=True)
            poller.poll_once()
        self.assertEqual(len(poller.snapshot()), 100)
        self.assertEqual(poller.dropped, 100)
        with mock.patch.object(netcap.psutil, "net_connections", side_effect=RuntimeError("ADAPTTest_network")):
            for _ in range(8):
                self.assertEqual(poller.poll_once(), 0)
        self.assertEqual(len(poller.errors), 5)
        self.assertIn("net_connections failed: ADAPTTest_network", poller.errors[0])
        json.dumps(poller.info())

    def test_real_loopback_sockets(self):
        pid = os.getpid()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sockets = [srv]
        poller = ConnectionPoller(interval=0.05)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            cli = socket.create_connection(("127.0.0.1", port), timeout=5)
            sockets.append(cli)
            conn, _addr = srv.accept()
            sockets.append(conn)
            cport = cli.getsockname()[1]
            poller.start()                                     # synchronous baseline poll
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sockets.append(udp)
            udp.bind(("127.0.0.1", 0))
            uport = udp.getsockname()[1]
            cli.close()                                        # server side -> CLOSE_WAIT
            deadline = time.time() + 10
            while time.time() < deadline:
                recs = {(r.pid, r.proto, r.lip, r.lport, r.rip, r.rport): r for r in poller.snapshot()}
                server_conn = recs.get((pid, "tcp", "127.0.0.1", port, "127.0.0.1", cport))
                if (pid, "udp", "127.0.0.1", uport, "", 0) in recs and server_conn is not None \
                        and "CLOSE_WAIT" in server_conn.statuses:
                    break
                time.sleep(0.05)
        finally:
            poller.stop()
            for s in sockets:
                try:
                    s.close()
                except OSError:
                    pass
        self.assertFalse(poller._thread.is_alive())
        listener = recs[(pid, "tcp", "127.0.0.1", port, "", 0)]
        self.assertEqual((listener.status, listener.baseline), ("LISTEN", True))
        self.assertEqual(listener.process, psutil.Process().name())
        client = recs[(pid, "tcp", "127.0.0.1", cport, "127.0.0.1", port)]
        self.assertTrue(client.baseline)
        self.assertEqual(client.statuses[0], "ESTABLISHED")
        server_conn = recs[(pid, "tcp", "127.0.0.1", port, "127.0.0.1", cport)]
        self.assertEqual(server_conn.statuses[:2], ["ESTABLISHED", "CLOSE_WAIT"])
        udp_rec = recs[(pid, "udp", "127.0.0.1", uport, "", 0)]
        self.assertEqual((udp_rec.baseline, udp_rec.status, udp_rec.family), (False, "", 4))
        self.assertGreaterEqual(poller.polls, 2)
        self.assertGreater(poller.stopped_at, poller.started_at)

    def test_local_addresses(self):
        ips, broadcasts = netcap.local_addresses()
        self.assertIn("255.255.255.255", broadcasts)
        self.assertIn("127.0.0.1", ips)
        self.assertFalse([ip for ip in ips if "%" in ip])
        for ip in netcap.default_route_ips():
            self.assertNotIn(ip, ("0.0.0.0", "::"))
            socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)

    def test_nic_inventory(self):
        nics = netcap.nic_inventory()
        self.assertIsInstance(nics, dict)
        for name, nic in nics.items():
            self.assertEqual(nic.name, name)
            self.assertGreaterEqual(nic.traffic, 0)


if __name__ == "__main__":
    unittest.main()
