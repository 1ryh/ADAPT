"""Live packet capture with the installed dumpcap / tshark (skipped when unavailable).

Only UDP datagrams to TEST-NET-1 (192.0.2.1, discard port 9 - nothing answers)
are sent, and a capture filter restricts every capture to exactly these
datagrams, so no other traffic of the machine is recorded.  All capture
processes are stopped; the tests assert that none is left running.

* :class:`DumpcapCapture` / :class:`TsharkCapture` started on the automatically
  selected interface, stopped cleanly, pcap parsed
* ``NetworkMonitor`` start -> stop -> collect with the real capture and socket
  poller; a child Python process (the "sample") sends the datagrams

Run: ``.\\.venv\\Scripts\\python.exe -m unittest tests.network.test_live_capture``
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _netfixtures import (  # noqa: E402
    FakeTracker, capture_processes, make_config, make_ctx, make_monitor, make_tmp, remove_tmp,
)
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import CREATE_NO_WINDOW  # noqa: E402
from adapt.plugins.dynamic import _netcapture as netcap  # noqa: E402
from adapt.plugins.dynamic import _netparse as netparse  # noqa: E402

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None

PROBE_IP = "192.0.2.1"
PROBE_PORT = 9
PROBE_FILTER = f"udp and dst host {PROBE_IP} and dst port {PROBE_PORT}"
MARKER = b"ADAPTTest_network live probe"
# the "sample": sends <count> datagrams, then keeps its socket open for <linger> seconds
PROBE_CODE = (
    "import socket, sys, time\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
    "for i in range(int(sys.argv[1])):\n"
    "    try:\n"
    "        s.sendto(b'ADAPTTest_network live probe %d' % i, ('192.0.2.1', 9))\n"
    "    except OSError:\n"
    "        pass\n"
    "    time.sleep(0.15)\n"
    "time.sleep(float(sys.argv[2]))\n"
    "s.close()\n"
)


def send_probes(count: int = 5, gap: float = 0.1) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    try:
        for i in range(count):
            try:
                sock.sendto(MARKER + b" %d" % i, (PROBE_IP, PROBE_PORT))
                sent += 1
            except OSError:
                pass
            time.sleep(gap)
    finally:
        sock.close()
    return sent


def probe_flows(result) -> list:
    return [f for f in result.flows if f.server_ip == PROBE_IP and f.server_port == PROBE_PORT]


class _BackendLiveMixin:
    tool = ""
    backend_cls: type = netcap.CaptureBackend
    stop_methods: tuple = ()

    @classmethod
    def setUpClass(cls):
        cls.tmp = make_tmp(f"live_{cls.tool}")
        try:
            tools = ToolLocator(make_config(cls.tmp))
            cls.exe = tools.find(cls.tool)
            if not cls.exe:
                raise unittest.SkipTest(f"{cls.tool} not found")
            ifaces, error = netcap.list_capture_interfaces(tools.find("dumpcap") or cls.exe)
            if not ifaces:
                raise unittest.SkipTest(f"no capture interfaces ({error})")
            candidates, cls.note = netcap.choose_interfaces("auto", ifaces)
            if not candidates:
                raise unittest.SkipTest("no usable capture interface")
            cls.iface = candidates[0]
        except BaseException:
            remove_tmp(cls.tmp)
            raise

    @classmethod
    def tearDownClass(cls):
        remove_tmp(cls.tmp)

    def test_capture_probe_datagrams(self):
        pcap = str(self.tmp / f"ADAPTTest_network_{self.tool}.pcap")
        cap = self.backend_cls(self.exe, pcap, interface=self.iface, capture_filter=PROBE_FILTER, max_mb=5)
        try:
            try:
                cap.start()
            except netcap.CaptureError as exc:
                self.skipTest(f"{self.tool} cannot capture on {self.iface.label}: {exc}")
            self.assertTrue(cap.alive())
            self.assertIn(cap, netcap.active_captures())
            t0 = time.time()
            if not send_probes():
                self.skipTest("probe datagrams could not be sent (no route)")
            cap.stop()
            t1 = time.time()
        finally:
            cap.kill_now()
        self.assertFalse(cap.alive())
        self.assertNotIn(cap, netcap.active_captures())
        self.assertEqual(capture_processes(), [])
        self.assertIn(cap.stop_method, self.stop_methods, cap.info())
        self.assertTrue(os.path.isfile(pcap))
        result = netparse.parse_capture(pcap, in_window=lambda ts: t0 - 5 <= ts <= t1 + 5)
        flows = probe_flows(result)
        self.assertEqual(len(flows), 1, (cap.info(), result.stats, [f.to_dict() for f in result.flows[:5]]))
        self.assertEqual(flows[0].protocol, "udp")
        self.assertGreaterEqual(flows[0].packets, 1)
        self.assertTrue(flows[0].client_stream().startswith(MARKER))
        self.assertEqual([f for f in result.flows if f.server_ip != PROBE_IP], [])   # capture filter applied
        self.assertEqual(result.errors, [])


class DumpcapLiveTests(_BackendLiveMixin, unittest.TestCase):
    tool = "dumpcap"
    backend_cls = netcap.DumpcapCapture
    stop_methods = ("signal",)          # child mode: clean stop through the signal pipe


class TsharkLiveTests(_BackendLiveMixin, unittest.TestCase):
    tool = "tshark"
    backend_cls = netcap.TsharkCapture
    stop_methods = ("terminate", "kill")


class MonitorLiveTests(unittest.TestCase):

    def setUp(self):
        self.tmp = make_tmp("live_monitor")

    def tearDown(self):
        remove_tmp(self.tmp)

    def _track_tree(self, tracker: FakeTracker, pid: int) -> None:
        tracker.procs.setdefault(pid, "python.exe")
        if psutil is None:
            return
        try:
            for child in psutil.Process(pid).children(recursive=True):
                tracker.procs.setdefault(child.pid, "python.exe")
        except Exception:
            pass

    def test_monitor_with_real_capture(self):
        cfg = make_config(self.tmp)
        tools = ToolLocator(cfg)
        if not (tools.find("dumpcap") or tools.find("tshark")):
            self.skipTest("neither dumpcap nor tshark found")
        tracker = FakeTracker({})
        ctx = make_ctx(self.tmp, tracker=tracker, config=cfg)
        mon = make_monitor(cfg, capture_filter=PROBE_FILTER, dns_cache=False, poll_interval=0.1)
        ctx.execution.monitor_start = time.time()
        mon.start(ctx)
        proc = None
        try:
            if mon._backend not in ("dumpcap", "tshark"):
                self.skipTest(f"packet capture unavailable: {ctx.report.warnings}")
            # the real interpreter, not the venv redirector, so the socket owner is proc.pid
            exe = getattr(sys, "_base_executable", "") or sys.executable
            proc = subprocess.Popen([exe, "-c", PROBE_CODE, "6", "1.5"], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=CREATE_NO_WINDOW)
            ctx.execution.launch_time = time.time()
            deadline = time.time() + 30
            while proc.poll() is None and time.time() < deadline:
                self._track_tree(tracker, proc.pid)
                time.sleep(0.1)
            ctx.execution.monitor_end = time.time()
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(5)
            mon.stop(ctx)
        mon.collect(ctx)

        self.assertEqual(capture_processes(), [])
        self.assertEqual(netcap.active_captures(), [])
        data = ctx.report.dynamic["network"]
        self.assertEqual(data["errors"], [])
        self.assertEqual(ctx.report.network.capture_backend, mon._backend)
        pcaps = [a for a in ctx.report.artifacts if a.kind == "pcap"]
        self.assertEqual(len(pcaps), 1)
        self.assertTrue(os.path.isfile(pcaps[0].path))
        self.assertEqual(ctx.report.network.pcap_path, pcaps[0].path)
        self.assertGreaterEqual(data["packets"], 1)
        conns = [c for c in ctx.report.network.connections if c.dst_ip == PROBE_IP and c.dst_port == PROBE_PORT]
        self.assertEqual(len(conns), 1, [vars(c) for c in ctx.report.network.connections][:5])
        conn = conns[0]
        self.assertEqual(conn.protocol, "udp")
        self.assertIn("pcap", conn.sources)
        self.assertIn(conn.pid, tracker.procs, (conn.pid, tracker.procs, data.get("psutil_connections", [])[:5]))
        self.assertTrue(conn.attributed)
        self.assertFalse(conn.noise)
        self.assertTrue(bytes.fromhex(conn.payload_preview).startswith(MARKER))
        self.assertTrue(any(r.get("pid") == conn.pid for r in data["psutil_connections"]))


if __name__ == "__main__":
    unittest.main()
