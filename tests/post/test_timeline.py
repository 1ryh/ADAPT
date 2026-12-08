"""Tests for the timeline post-processor (ordering, mixed timestamp formats, noise, cap)."""

from __future__ import annotations

import datetime as dt
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _post_fixtures import cleanup, make_ctx, run_plugin  # noqa: E402

from adapt.core.models import (CommandEvent, Connection, DnsRecord, FileEvent, HttpRequest, ProcessInfo,  # noqa: E402
                               RegistryEvent, TlsSession, ts_to_iso)
from adapt.plugins.post._common import parse_ts  # noqa: E402
from adapt.plugins.post.timeline import Timeline  # noqa: E402

T0 = 1_780_000_000.0
KEYS = {"timestamp", "category", "action", "description", "pid", "process", "attributed"}


def iso(off: float) -> str:          # local time with UTC offset
    return ts_to_iso(T0 + off)


def utc_z(off: float) -> str:        # UTC with a Z suffix
    return dt.datetime.fromtimestamp(T0 + off, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def naive_local(off: float) -> str:  # naive local time, space separated
    return dt.datetime.fromtimestamp(T0 + off).strftime("%Y-%m-%d %H:%M:%S")


class TimelineTest(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        r = self.ctx.report
        r.processes += [
            ProcessInfo(pid=100, name="ADAPTTest_post.exe", in_tree=True, is_root=True, start_time=iso(0),
                        end_time=iso(50), exit_code=0),
            ProcessInfo(pid=200, ppid=100, name="cmd.exe", command_line="cmd.exe /c whoami", in_tree=True,
                        start_time=utc_z(5)),
            ProcessInfo(pid=900, name="svchost.exe", in_tree=False, start_time=iso(1)),
        ]
        r.commands += [
            CommandEvent(kind="process", command="cmd.exe /c whoami", pid=200, timestamp=utc_z(5)),
            CommandEvent(kind="powershell_decoded", command="-enc AAAA", decoded="Write-Output 'ADAPTTest_post'",
                         pid=200, timestamp=iso(6), tags=["encoded", "also:x"]),
            CommandEvent(kind="script_block", command="Get-Date", pid=900, timestamp=iso(7)),
        ]
        r.registry += [
            RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post", "v", "1", pid=100, attributed=True,
                          timestamp=naive_local(10)),
            RegistryEvent("value_set", r"HKLM\SYSTEM\bam\State", "x", noise=True, timestamp=iso(11)),
        ]
        r.files += [
            FileEvent("created", r"C:\Users\x\AppData\Roaming\ADAPTTest_post.exe", pid=100, attributed=True,
                      is_executable=True, timestamp=utc_z(3)),
            FileEvent("created", r"C:\ADAPTTest_post_untimed.txt", pid=100, attributed=True),
        ]
        net = r.network
        net.dns += [DnsRecord("adapttest-post.example.com", answers=["93.184.216.34"], pid=100, attributed=True,
                              timestamp=iso(20)),
                    DnsRecord("www.microsoft.com", whitelisted=True, timestamp=iso(21))]
        net.http.append(HttpRequest("get", "adapttest-post.example.com", "/ADAPTTest_post", pid=100, attributed=True,
                                    response_status=404, timestamp=iso(22)))
        net.tls.append(TlsSession(sni="adapttest-post.example.com", ja3="abc", pid=100, attributed=True,
                                  timestamp=iso(23)))
        net.connections.append(Connection("tcp", "93.184.216.34", 443, pid=100, attributed=True,
                                          first_seen=str(T0 + 24), domain="adapttest-post.example.com"))

    def tearDown(self):
        cleanup(self.ctx)

    def test_order_and_shape(self):
        run_plugin(Timeline, self.ctx)
        tl = self.ctx.report.timeline
        self.assertEqual([e["category"] for e in tl],
                         ["process", "file", "process", "command", "registry", "dns", "http", "tls", "network",
                          "process"])
        self.assertEqual([e["action"] for e in tl],
                         ["start", "created", "start", "powershell_decoded", "value_set", "query", "GET", "handshake",
                          "tcp_connect", "exit"])
        times = [parse_ts(e["timestamp"]) for e in tl]
        self.assertEqual(times, sorted(times))
        for e in tl:
            self.assertEqual(set(e), KEYS)
        self.assertEqual(tl[1]["timestamp"], iso(3), "UTC 'Z' timestamps are normalised to local ISO")
        self.assertEqual(tl[4]["timestamp"], iso(10), "naive local timestamps are accepted")
        self.assertIn("[executable]", tl[1]["description"])
        self.assertEqual(tl[3]["description"], "[encoded] Write-Output 'ADAPTTest_post'")
        self.assertEqual(tl[3]["process"], "cmd.exe", "process name resolved from the PID")
        self.assertIn("exit code 0", tl[-1]["description"])
        self.assertIn("-> 404", tl[6]["description"])
        self.assertTrue(all(e["attributed"] for e in tl))
        meta = self.ctx.report.meta["timeline"]
        self.assertEqual(meta, {"events": 10, "available": 10, "truncated": False, "untimed": 1,
                                "include_noise": False})

    def test_include_noise(self):
        run_plugin(Timeline, self.ctx, include_noise=True)
        tl = self.ctx.report.timeline
        self.assertEqual(len(tl), 14)
        pids = [e["pid"] for e in tl if e["category"] == "process"]
        self.assertIn(900, pids)
        outside = [e for e in tl if e["pid"] == 900]
        self.assertTrue(all(not e["attributed"] for e in outside))

    def test_cap(self):
        run_plugin(Timeline, self.ctx, include_noise=True, max_events=10)
        tl = self.ctx.report.timeline
        self.assertEqual(len(tl), 10)
        self.assertEqual(tl[0]["timestamp"], iso(0), "the earliest events are kept")
        self.assertTrue(self.ctx.report.meta["timeline"]["truncated"])
        self.assertTrue(any("timeline" in w for w in self.ctx.report.warnings))

    def test_empty_static_report(self):
        ctx = make_ctx()
        try:
            run_plugin(Timeline, ctx)
            self.assertEqual(ctx.report.timeline, [])
            self.assertEqual(ctx.report.meta["timeline"]["events"], 0)
        finally:
            cleanup(ctx)


if __name__ == "__main__":
    unittest.main()
