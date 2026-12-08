"""Tests for the correlate post-processor (tracker None = reprocess mode, and with a tracker)."""

from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _post_fixtures import FakeTracker, FakeWhitelist, cleanup, make_ctx, run_plugin  # noqa: E402

from adapt.core.models import (Connection, DnsRecord, FileEvent, HttpRequest, ProcessInfo, RegistryEvent,  # noqa: E402
                               TlsSession, ts_to_iso)
from adapt.plugins.post.correlate import Correlate  # noqa: E402

T0 = time.time() - 3600
STAGING = os.path.expandvars(r"%TEMP%\ADAPT_Staging")


def ts(offset: float) -> str:
    return ts_to_iso(T0 + offset)


def whitelist() -> FakeWhitelist:
    return FakeWhitelist(domains=["microsoft.com"], ips=["8.8.8.8"], processes=["svchost.exe"],
                         registry=[r"\bam\state", r"\microsoft\windows defender"], files=["\\prefetch\\"])


class CorrelateReprocessTest(unittest.TestCase):
    """report.json reprocessing: ctx.tracker is None, the tree comes from report.processes."""

    def setUp(self):
        self.ctx = make_ctx(whitelist=whitelist(), tracker=None)
        ctx, r = self.ctx, self.ctx.report
        ctx.sample.staged_path = os.path.join(STAGING, "ADAPTTest_post_run1", "ADAPTTest_post.exe")
        ctx.execution.root_pid = 100
        ctx.execution.monitor_start = T0 - 5
        ctx.execution.launch_time = T0
        ctx.execution.monitor_end = T0 + 60
        r.processes += [
            ProcessInfo(pid=100, name="ADAPTTest_post.exe", image=ctx.sample.staged_path, in_tree=True, is_root=True),
            ProcessInfo(pid=200, ppid=100, name="cmd.exe", image=r"C:\Windows\System32\cmd.exe", in_tree=True),
            ProcessInfo(pid=900, name="svchost.exe", image=r"C:\Windows\System32\svchost.exe", in_tree=False),
            ProcessInfo(pid=950, name="other.exe", image=r"C:\Tools\other.exe", in_tree=False),
        ]
        self.reg_own = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post", "v", "1", pid=100, timestamp=ts(1))
        self.reg_bam = RegistryEvent("value_set", r"HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
                                     "x", pid=900, timestamp=ts(2))
        self.reg_other = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_other", "v", pid=950,
                                       timestamp=ts(3))
        self.reg_defender = RegistryEvent("value_set", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
                                          r"C:\ADAPTTest_post", pid=200, timestamp=ts(4))
        self.reg_baseline = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_base", "v", pid=950,
                                          timestamp=ts(-30))
        self.reg_svchost = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_svc", "v", pid=900,
                                         timestamp=ts(5))
        self.reg_kept = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_kept", "v", pid=4242,
                                      timestamp=ts(6), attributed=True)
        r.registry += [self.reg_own, self.reg_bam, self.reg_other, self.reg_defender, self.reg_baseline,
                       self.reg_svchost, self.reg_kept]
        run_dir = os.path.dirname(ctx.sample.staged_path)
        self.f_drop = FileEvent("created", os.path.expandvars(r"%TEMP%\ADAPTTest_post_drop.txt"), pid=100,
                                timestamp=ts(7))
        self.f_output = FileEvent("created", str(ctx.output_dir / "report.json"), timestamp=ts(8))
        self.f_prefetch = FileEvent("created", r"C:\Windows\Prefetch\ADAPTTEST_POST.EXE-1234.pf", timestamp=ts(9))
        self.f_staged = FileEvent("created", ctx.sample.staged_path, timestamp=ts(-1))
        self.f_rundir_drop = FileEvent("created", os.path.join(run_dir, "ADAPTTest_post_payload.dll"), pid=100,
                                       timestamp=ts(10))
        self.f_other_run = FileEvent("created", os.path.join(STAGING, "ADAPTTest_post_run2", "x.exe"),
                                     timestamp=ts(11))
        r.files += [self.f_drop, self.f_output, self.f_prefetch, self.f_staged, self.f_rundir_drop, self.f_other_run]
        n = r.network
        self.dns_own = DnsRecord("adapttest-post.example.com", answers=["93.184.216.34"], pid=100, timestamp=ts(12))
        self.dns_ms = DnsRecord("www.microsoft.com", answers=["20.70.246.20"], pid=900, timestamp=ts(13))
        n.dns += [self.dns_own, self.dns_ms]
        self.c_nopid = Connection("tcp", "93.184.216.34", 443, first_seen=ts(14))
        self.c_other = Connection("tcp", "93.184.216.34", 80, pid=950, first_seen=ts(15))
        self.c_ms = Connection("tcp", "20.70.246.20", 443, first_seen=ts(16))
        self.c_dns = Connection("udp", "8.8.8.8", 53, first_seen=ts(17))
        self.c_base = Connection("tcp", "1.2.3.4", 80, first_seen=ts(-100))
        self.c_sni = Connection("tcp", "151.101.1.1", 443, first_seen=ts(18))
        n.connections += [self.c_nopid, self.c_other, self.c_ms, self.c_dns, self.c_base, self.c_sni]
        self.http = HttpRequest("GET", "adapttest-post.example.com", "/ADAPTTest_post", dst_ip="93.184.216.34",
                                timestamp=ts(19))
        n.http.append(self.http)
        self.tls = TlsSession(sni="cdn.adapttest.example.org", dst_ip="151.101.1.1", pid=100, timestamp=ts(20))
        n.tls.append(self.tls)
        run_plugin(Correlate, ctx)

    def tearDown(self):
        cleanup(self.ctx)

    def test_registry_flags(self):
        self.assertTrue(self.reg_own.attributed)
        self.assertFalse(self.reg_own.noise)
        self.assertTrue(self.reg_bam.noise)
        self.assertFalse(self.reg_other.attributed)
        self.assertFalse(self.reg_other.noise)
        self.assertTrue(self.reg_defender.attributed)
        self.assertFalse(self.reg_defender.noise, "attributed Defender exclusion must survive the noise filter")
        self.assertTrue(self.reg_baseline.noise, "activity before the launch is baseline noise")
        self.assertTrue(self.reg_svchost.noise, "events of whitelisted processes outside the tree are noise")
        self.assertTrue(self.reg_kept.attributed, "monitor-set attribution is never cleared")

    def test_file_flags(self):
        self.assertTrue(self.f_drop.attributed)
        self.assertFalse(self.f_drop.noise)
        self.assertTrue(self.f_output.noise, "ADAPT's own output is noise")
        self.assertTrue(self.f_prefetch.noise)
        self.assertTrue(self.f_staged.noise, "the staged sample copy is an ADAPT artefact")
        self.assertFalse(self.f_rundir_drop.noise, "files the sample dropped into its staging folder are kept")
        self.assertTrue(self.f_rundir_drop.attributed)
        self.assertTrue(self.f_other_run.noise, "other ADAPT staging folders are noise")

    def test_dns_linking_and_network_flags(self):
        self.assertTrue(self.dns_own.attributed)
        self.assertTrue(self.dns_ms.whitelisted)
        self.assertEqual(self.c_nopid.domain, "adapttest-post.example.com")
        self.assertTrue(self.c_nopid.attributed, "no-PID connection to an IP resolved by an attributed query")
        self.assertEqual(self.c_other.domain, "adapttest-post.example.com")
        self.assertFalse(self.c_other.attributed, "connection of an unrelated PID is not attributed")
        self.assertEqual(self.c_ms.domain, "www.microsoft.com")
        self.assertTrue(self.c_ms.whitelisted)
        self.assertFalse(self.c_ms.attributed)
        self.assertTrue(self.c_dns.whitelisted)
        self.assertTrue(self.c_base.noise)
        self.assertEqual(self.c_sni.domain, "cdn.adapttest.example.org", "TLS SNI links the domain")
        self.assertTrue(self.c_sni.attributed, "no-PID flow matching an attributed TLS session")
        self.assertTrue(self.http.attributed)
        self.assertTrue(self.tls.attributed)

    def test_process_flags(self):
        procs = {p.pid: p for p in self.ctx.report.processes}
        for pid in (100, 200):
            self.assertEqual((procs[pid].noise, procs[pid].whitelisted), (False, False), f"tree pid {pid}")
        self.assertEqual((procs[900].noise, procs[900].whitelisted), (True, True), "background svchost.exe")
        self.assertEqual((procs[950].noise, procs[950].whitelisted), (True, False), "unknown background process")

    def test_meta_counts(self):
        meta = self.ctx.report.meta["correlation"]
        self.assertFalse(meta["tracker_available"])
        self.assertEqual(meta["tree_pids"], [100, 200])
        self.assertEqual(meta["processes"]["whitelisted"], 1)
        self.assertEqual(meta["processes"]["noise"], 2)
        self.assertEqual((meta["processes"]["total"], meta["processes"]["attributed"]), (4, 2))
        self.assertIn("svchost.exe", meta["processes"]["whitelisted_names"])
        self.assertEqual(meta["registry"]["total"], 7)
        self.assertEqual(meta["registry"]["attributed"], 3)
        self.assertEqual(meta["registry"]["noise"], 3)
        self.assertEqual(meta["registry"]["whitelisted"], 1)
        self.assertEqual(meta["connections"]["total"], 6)
        self.assertEqual(meta["connections"]["attributed"], 2)
        self.assertEqual(meta["connections"]["whitelisted"], 2)
        self.assertEqual(meta["connections"]["noise"], 1)
        self.assertEqual(meta["dns"], {"total": 2, "attributed": 1, "noise": 0, "whitelisted": 1})
        for key in ("files", "http", "tls"):
            self.assertEqual(set(meta[key]), {"total", "attributed", "noise", "whitelisted"})


class CorrelateProcessTest(unittest.TestCase):
    def test_masquerading_tree_process_and_monitor_flags(self):
        ctx = make_ctx(whitelist=whitelist(), tracker=FakeTracker({100, 300}))
        try:
            r = ctx.report
            r.processes += [
                ProcessInfo(pid=100, name="ADAPTTest_post.exe", in_tree=True, is_root=True),
                ProcessInfo(pid=300, ppid=100, name="svchost.exe", image=r"C:\Users\Public\svchost.exe", in_tree=False),
                ProcessInfo(pid=400, ppid=100, name="ADAPTTest_post_child.exe", in_tree=True, noise=True),
                ProcessInfo(pid=960, name="ADAPTTest_post_agent.exe", in_tree=False, whitelisted=True),
            ]
            ev = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_agent", "v", pid=960)
            r.registry.append(ev)
            run_plugin(Correlate, ctx)
            procs = {p.pid: p for p in r.processes}
            self.assertTrue(procs[300].in_tree, "tracker tree wins")
            self.assertEqual((procs[300].noise, procs[300].whitelisted), (False, False),
                             "a tree process named like a whitelisted one is never whitelisted")
            self.assertTrue(procs[400].noise, "monitor-set flags are kept (flags are only added)")
            self.assertEqual((procs[960].noise, procs[960].whitelisted), (True, True))
            self.assertTrue(ev.noise, "events of a (monitor-)whitelisted background process are noise")
            meta = r.meta["correlation"]["processes"]
            self.assertEqual((meta["noise"], meta["whitelisted"], meta["attributed"]), (2, 1, 3))
            self.assertEqual(meta["whitelisted_names"], ["adapttest_post_agent.exe"])
        finally:
            cleanup(ctx)


class CorrelateTrackerTest(unittest.TestCase):
    def test_tracker_pids_and_static_only(self):
        ctx = make_ctx(whitelist=whitelist(), tracker=FakeTracker({300}))
        try:
            ctx.report.processes.append(ProcessInfo(pid=300, name="child.exe", in_tree=False))
            ev = RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_tracker", "v", pid=300)
            ctx.report.registry.append(ev)
            run_plugin(Correlate, ctx)
            self.assertTrue(ev.attributed)
            self.assertFalse(ev.noise, "no timing information -> no timing noise")
            self.assertTrue(ctx.report.processes[0].in_tree)
            self.assertTrue(ctx.report.meta["correlation"]["tracker_available"])
        finally:
            cleanup(ctx)

    def test_empty_static_report(self):
        ctx = make_ctx(whitelist=whitelist())
        try:
            run_plugin(Correlate, ctx)
            meta = ctx.report.meta["correlation"]
            self.assertEqual(meta["tree_pids"], [])
            self.assertEqual(meta["registry"]["total"], 0)
        finally:
            cleanup(ctx)


if __name__ == "__main__":
    unittest.main()
