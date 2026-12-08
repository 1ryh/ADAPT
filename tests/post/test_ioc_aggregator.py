"""Tests for the ioc_aggregator post-processor (IOC derivation, whitelist pass, per-type cap)."""

from __future__ import annotations

import hashlib
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _post_fixtures import FakeWhitelist, cleanup, make_ctx, run_plugin  # noqa: E402

from adapt.core.models import (CommandEvent, Connection, DnsRecord, FileEvent, HttpRequest, ProcessInfo,  # noqa: E402
                               RegistryEvent, TlsSession)
from adapt.core.utils import env_path, is_public_ip  # noqa: E402
from adapt.plugins.post._common import injected_pids  # noqa: E402
from adapt.plugins.post.ioc_aggregator import SOURCE, IocAggregator, clean_domain  # noqa: E402

MD5 = "0123456789abcdef0123456789abcdef"
SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA256 = "ab" * 32
DROP_SHA256 = "cd" * 32
DROP_MD5 = "ef" * 16
JA3 = "e7d705a3286e19ea42f587b344ee6865"
EMPTY = {kind: hashlib.new(kind, b"").hexdigest() for kind in ("md5", "sha1", "sha256", "sha512")}


def find(report, ioc_type, value):
    for ioc in report.iocs:
        if ioc.type == ioc_type and ioc.value.lower() == value.lower():
            return ioc
    return None


class AggregatorTest(unittest.TestCase):
    """Real whitelist from the default configuration (microsoft.com, 8.8.8.8 ...)."""

    def setUp(self):
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertFalse(is_public_ip("10.0.0.5"))
        self.ctx = make_ctx(md5=MD5, sha1=SHA1, sha256=SHA256)
        r = self.ctx.report
        r.processes.append(ProcessInfo(pid=100, name="ADAPTTest_post.exe", in_tree=True, is_root=True))
        r.add_ioc("domain", "www.microsoft.com", "static:strings")       # pre-existing, other source
        net = r.network
        net.dns += [
            DnsRecord("adapttest-post.example.com", answers=["93.184.216.34"], pid=100, process="ADAPTTest_post.exe",
                      attributed=True),
            DnsRecord("adapttest-unattr.example.net"),
            DnsRecord("adapttest-noise.example.org", noise=True),
            DnsRecord("login.live.com", whitelisted=True),
            DnsRecord("wpad.local", attributed=True),
        ]
        net.connections += [
            Connection("tcp", "93.184.216.34", 443, pid=100, attributed=True, domain="adapttest-post.example.com"),
            Connection("tcp", "10.0.0.5", 445, pid=100, attributed=True),
            Connection("udp", "8.8.8.8", 53, attributed=True),    # not pre-flagged: the whitelist pass catches it
        ]
        self.url = "http://adapttest-post.example.com/ADAPTTest_post/payload.bin"
        net.http += [
            HttpRequest("GET", "adapttest-post.example.com", "/ADAPTTest_post/payload.bin",
                        user_agent="ADAPTTest_post-UA/1.0", dst_ip="93.184.216.34", pid=100, attributed=True),
            HttpRequest("GET", "www.microsoft.com", "/ADAPTTest_post", dst_ip="10.0.0.9", attributed=True),
        ]
        net.tls.append(TlsSession(sni="cdn.adapttest.example.org", dst_ip="151.101.1.1", ja3=JA3, pid=100,
                                  attributed=True))
        self.drop_path = os.path.expandvars(r"%APPDATA%\ADAPTTest_post\drop.exe")
        r.files += [
            FileEvent("created", self.drop_path, pid=100, attributed=True, sha256=DROP_SHA256, md5=DROP_MD5),
            FileEvent("created", r"C:\Windows\Prefetch\ADAPTTEST_POST.EXE-1.pf", noise=True),
            FileEvent("created", os.path.expandvars(r"%TEMP%\ADAPTTest_post_foreign.txt"), pid=950),
            FileEvent("deleted", os.path.expandvars(r"%TEMP%\ADAPTTest_post_deleted.txt"), pid=100, attributed=True),
            FileEvent("renamed", os.path.expandvars(r"%TEMP%\ADAPTTest_post_a.tmp"),
                      new_path=os.path.expandvars(r"%TEMP%\ADAPTTest_post_b.ps1"), pid=100, attributed=True),
        ]
        self.run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        r.registry += [
            RegistryEvent("value_set", self.run_key, "ADAPTTest_post", r"C:\ADAPTTest_post.exe", pid=100,
                          attributed=True),
            RegistryEvent("key_created", r"HKCU\Software\ADAPTTest_post", pid=100, attributed=True),
            RegistryEvent("value_deleted", r"HKCU\Software\ADAPTTest_post_del", "x", pid=100, attributed=True),
            RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_noise", "x", noise=True),
        ]
        r.commands += [
            CommandEvent(kind="process", command="powershell -w hidden -enc VwByAGkAdABlAA==", pid=100,
                         tags=["encoded", "hidden_window"]),
            CommandEvent(kind="powershell_decoded", command="-enc VwByAGkAdABlAA==", decoded="Write-Output 'x'",
                         pid=100, tags=["encoded"]),
            CommandEvent(kind="process", command="notepad.exe", pid=100),
            CommandEvent(kind="process", command="whoami /all", pid=777, tags=["discovery"]),
        ]

    def tearDown(self):
        cleanup(self.ctx)

    def test_network_iocs(self):
        run_plugin(IocAggregator, self.ctx)
        r = self.ctx.report
        dom = find(r, "domain", "adapttest-post.example.com")
        self.assertIsNotNone(dom)
        self.assertEqual(dom.confidence, "high")
        self.assertIn(SOURCE, dom.sources)
        self.assertFalse(dom.whitelisted)
        self.assertEqual(find(r, "domain", "adapttest-unattr.example.net").confidence, "medium")
        for value in ("adapttest-noise.example.org", "login.live.com", "wpad.local"):
            self.assertIsNone(find(r, "domain", value), value)
        self.assertIsNotNone(find(r, "ip", "93.184.216.34"))
        self.assertIsNone(find(r, "ip", "10.0.0.5"), "private addresses are not IOCs")
        self.assertIsNone(find(r, "ip", "10.0.0.9"))
        self.assertTrue(find(r, "ip", "8.8.8.8").whitelisted)
        self.assertEqual(find(r, "url", self.url).confidence, "high")
        self.assertIsNotNone(find(r, "user_agent", "ADAPTTest_post-UA/1.0"))
        self.assertTrue(find(r, "url", "http://www.microsoft.com/ADAPTTest_post").whitelisted)
        self.assertTrue(find(r, "domain", "www.microsoft.com").whitelisted, "pre-existing IOC whitelisted too")
        self.assertIsNotNone(find(r, "domain", "cdn.adapttest.example.org"))
        self.assertIsNotNone(find(r, "ja3", JA3))

    def test_host_iocs(self):
        run_plugin(IocAggregator, self.ctx)
        r = self.ctx.report
        fp = find(r, "file_path", env_path(self.drop_path))
        self.assertIsNotNone(fp)
        self.assertTrue(fp.value.startswith("%"), fp.value)
        self.assertIn("user-agnostic", fp.context)
        self.assertIsNotNone(find(r, "file_path", env_path(os.path.expandvars(r"%TEMP%\ADAPTTest_post_b.ps1"))))
        values = [i.value for i in r.iocs if i.type == "file_path"]
        self.assertFalse(any("foreign" in v or "deleted" in v or "Prefetch" in v for v in values), values)
        sha = find(r, "sha256", DROP_SHA256)
        self.assertEqual(sha.context, env_path(self.drop_path))
        self.assertIsNotNone(find(r, "md5", DROP_MD5))
        self.assertIsNotNone(find(r, "registry_key", self.run_key + r"\ADAPTTest_post"))
        self.assertIsNotNone(find(r, "registry_key", r"HKCU\Software\ADAPTTest_post"))
        regs = [i.value for i in r.iocs if i.type == "registry_key"]
        self.assertEqual(len(regs), 2, regs)

    def test_command_and_sample_iocs(self):
        run_plugin(IocAggregator, self.ctx)
        r = self.ctx.report
        cmds = [i for i in r.iocs if i.type == "command"]
        self.assertEqual({c.value for c in cmds}, {"powershell -w hidden -enc VwByAGkAdABlAA==", "Write-Output 'x'"})
        for kind, value in (("md5", MD5), ("sha1", SHA1), ("sha256", SHA256)):
            ioc = find(r, kind, value)
            self.assertEqual(ioc.context, "sample")
            self.assertEqual(ioc.confidence, "high")
        meta = r.meta["ioc_aggregator"]
        self.assertEqual(set(meta), {"added", "total", "whitelisted", "trimmed", "by_type",
                                     "foreign_network_skipped", "dns_linked", "injected_pids"})
        self.assertEqual(meta["total"], len(r.iocs))
        self.assertGreaterEqual(meta["whitelisted"], 3)
        self.assertEqual(meta["trimmed"], {})
        self.assertEqual((meta["foreign_network_skipped"], meta["dns_linked"], meta["injected_pids"]), (0, 0, []))

    def test_unattributed_network_excluded(self):
        run_plugin(IocAggregator, self.ctx, include_unattributed_network=False)
        self.assertIsNone(find(self.ctx.report, "domain", "adapttest-unattr.example.net"))
        self.assertIsNotNone(find(self.ctx.report, "domain", "adapttest-post.example.com"))

    def test_network_of_other_processes_skipped(self):
        net = self.ctx.report.network
        net.connections += [
            Connection("tcp", "93.184.216.50", 443, pid=950, process="ADAPTTest_background.exe"),
            Connection("tcp", "93.184.216.51", 443),                                 # pcap only: no PID
        ]
        net.dns.append(DnsRecord("adapttest-background.example.net", pid=950))
        net.tls.append(TlsSession(sni="adapttest-background-tls.example.net", dst_ip="93.184.216.52", ja3="aa" * 16,
                                  pid=950))
        net.http.append(HttpRequest("GET", "adapttest-background-http.example.net", "/x", dst_ip="93.184.216.53",
                                    pid=950))
        run_plugin(IocAggregator, self.ctx)
        r = self.ctx.report
        for kind, value in (("ip", "93.184.216.50"), ("domain", "adapttest-background.example.net"),
                            ("domain", "adapttest-background-tls.example.net"), ("ja3", "aa" * 16),
                            ("domain", "adapttest-background-http.example.net"), ("ip", "93.184.216.53")):
            self.assertIsNone(find(r, kind, value), value)
        self.assertEqual(find(r, "ip", "93.184.216.51").confidence, "medium")
        self.assertEqual(find(r, "domain", "adapttest-unattr.example.net").confidence, "medium")
        self.assertEqual(r.meta["ioc_aggregator"]["foreign_network_skipped"], 4)

    def _dns_client_lookups(self):
        """Lookups of the DNS client service (svchost.exe, outside the tree): one for a host named by
        the sample, one answered with the address of a PID-less flow, one unrelated."""
        r = self.ctx.report
        r.add_ioc("url", "http://adapttest-static.example.net/ADAPTTest_post/cfg", "static:strings")
        r.network.connections.append(Connection("tcp", "93.184.216.81", 443))
        svc = {"pid": 2000, "process": "svchost.exe"}
        r.network.dns += [DnsRecord("adapttest-static.example.net", **svc),
                          DnsRecord("adapttest-cdn.example.net", answers=["93.184.216.81"], **svc),
                          DnsRecord("adapttest-steam.example.net", answers=["93.184.216.82"], **svc)]
        return r

    def test_dns_client_lookups_linked_to_the_sample(self):
        r = self._dns_client_lookups()
        run_plugin(IocAggregator, self.ctx)
        cdn = find(r, "domain", "adapttest-cdn.example.net")
        self.assertEqual(cdn.confidence, "medium")
        self.assertIn("via svchost.exe (PID 2000)", cdn.context)
        self.assertIn(SOURCE, find(r, "domain", "adapttest-static.example.net").sources)
        self.assertIsNone(find(r, "domain", "adapttest-steam.example.net"), "unrelated lookups are background")
        meta = r.meta["ioc_aggregator"]
        self.assertEqual((meta["dns_linked"], meta["foreign_network_skipped"]), (2, 1))

    def test_dns_client_lookups_need_unattributed_network(self):
        r = self._dns_client_lookups()
        run_plugin(IocAggregator, self.ctx, include_unattributed_network=False)
        self.assertIsNone(find(r, "domain", "adapttest-cdn.example.net"))
        self.assertEqual(r.meta["ioc_aggregator"]["dns_linked"], 0)

    def test_network_without_process_tree_is_kept(self):
        ctx = make_ctx()
        try:
            ctx.report.network.connections.append(Connection("tcp", "93.184.216.60", 443, pid=950))
            run_plugin(IocAggregator, ctx)
            self.assertEqual(find(ctx.report, "ip", "93.184.216.60").confidence, "medium")
        finally:
            cleanup(ctx)

    def test_injected_processes_count_as_related(self):
        r = self.ctx.report
        r.dynamic["api_trace"] = {"calls": [
            {"pid": 100, "api": "WriteProcessMemory", "args": {"target_pid": 2000, "remote": 1}, "ret": 1},
            {"pid": 100, "api": "CreateRemoteThread", "args": {"target_pid": 2000}, "ret": 1},
            {"pid": 100, "api": "OpenProcess", "args": {"target_pid": 3000}, "ret": 1},
        ]}
        explorer = "explorer.exe"
        r.network.connections += [Connection("tcp", "93.184.216.70", 443, pid=2000, process=explorer),
                                  Connection("tcp", "93.184.216.71", 443, pid=3000, process="ADAPTTest_other.exe")]
        drop = os.path.expandvars(r"%APPDATA%\ADAPTTest_post\injected.dat")
        r.files.append(FileEvent("created", drop, pid=2000, process=explorer))
        r.registry.append(RegistryEvent("value_set", r"HKCU\Software\ADAPTTest_post_injected", "v", "1", pid=2000,
                                        process=explorer))
        run_plugin(IocAggregator, self.ctx, include_unattributed_network=False)
        ip = find(r, "ip", "93.184.216.70")
        self.assertEqual(ip.confidence, "medium")
        self.assertIn("injected by the sample", ip.context)
        self.assertIsNone(find(r, "ip", "93.184.216.71"), "OpenProcess alone is no injection")
        self.assertIsNotNone(find(r, "file_path", env_path(drop)))
        self.assertIsNotNone(find(r, "registry_key", r"HKCU\Software\ADAPTTest_post_injected\v"))
        self.assertEqual(r.meta["ioc_aggregator"]["injected_pids"], [2000])

    def test_empty_file_hashes_are_never_iocs(self):
        r = self.ctx.report
        empty = os.path.expandvars(r"%TEMP%\ADAPTTest_post_empty.tmp")
        r.files.append(FileEvent("created", empty, pid=100, attributed=True, md5=EMPTY["md5"], sha1=EMPTY["sha1"],
                                 sha256=EMPTY["sha256"]))
        run_plugin(IocAggregator, self.ctx)
        self.assertIsNotNone(find(r, "file_path", env_path(empty)), "the path is still an IOC")
        for kind, value in EMPTY.items():
            self.assertIsNone(find(r, kind, value), kind)
            self.assertIsNone(r.add_ioc(kind, value.upper(), "static:x"), kind)
        self.assertIsNotNone(find(r, "sha256", DROP_SHA256))

    def test_frida_artefacts_are_file_noise(self):
        temp = os.path.expandvars(r"%TEMP%")
        r = self.ctx.report
        r.files += [FileEvent("created", temp + r"\gdbus-nonce-file-KG62Z3"),
                    FileEvent("created", temp + r"\frida-17.31.0-e5589cb36091e221\frida-helper-x86_64.exe"),
                    FileEvent("created", temp + r"\ADAPTTest_frida-notes.txt")]
        run_plugin(IocAggregator, self.ctx)
        self.assertTrue(find(r, "file_path", env_path(temp + r"\gdbus-nonce-file-KG62Z3")).whitelisted)
        self.assertTrue(find(r, "file_path", env_path(temp + r"\frida-17.31.0-e5589cb36091e221"
                                                             r"\frida-helper-x86_64.exe")).whitelisted)
        self.assertFalse(find(r, "file_path", env_path(temp + r"\ADAPTTest_frida-notes.txt")).whitelisted)


class InjectedPidsTest(unittest.TestCase):
    @staticmethod
    def _report(calls):
        return type("R", (), {"dynamic": {"api_trace": {"calls": calls}}})()

    def test_successful_remote_calls_of_the_tree(self):
        calls = [
            {"pid": 100, "api": "WriteProcessMemory", "args": {"target_pid": 2000, "remote": 1}, "ret": 1},
            {"pid": 100, "api": "ntqueueapcthread", "args": {"target_pid": "2004"}, "ret": 1},
            {"pid": 101, "api": "SetThreadContext", "args": {"target_pid": 2008, "remote": 1}, "ret": 1},
            {"pid": 100, "api": "WriteProcessMemory", "args": {"target_pid": 2012, "remote": 1}, "ret": 0},
            {"pid": 100, "api": "WriteProcessMemory", "args": {"target_pid": 100, "remote": 0}, "ret": 1},
            {"pid": 100, "api": "SetThreadContext", "args": {"target_pid": 2016, "remote": 0}, "ret": 1},
            {"pid": 100, "api": "CreateRemoteThread", "args": {"target_pid": 101}, "ret": 1},   # in the tree
            {"pid": 100, "api": "CreateRemoteThread", "args": {"target_pid": 4}, "ret": 1},     # System
            {"pid": 777, "api": "CreateRemoteThread", "args": {"target_pid": 2020}, "ret": 1},  # foreign caller
            {"pid": 100, "api": "OpenProcess", "args": {"target_pid": 2024}, "ret": 1},
            {"pid": 100, "api": "WriteProcessMemory", "args": {"target_pid": "n/a"}, "ret": 1},
            {"pid": 100, "api": "WriteProcessMemory", "args": "garbage", "ret": 1},
            "garbage",
        ]
        self.assertEqual(injected_pids(self._report(calls), {100, 101}), {2000, 2004, 2008})
        self.assertEqual(injected_pids(self._report(calls)), {2000, 2004, 2008, 2020, 101})  # tree unknown

    def test_missing_or_malformed_trace(self):
        for dynamic in ({}, {"api_trace": None}, {"api_trace": {"calls": None}}, {"api_trace": {"calls": "x"}}):
            self.assertEqual(injected_pids(type("R", (), {"dynamic": dynamic})(), {100}), set(), dynamic)


class WhitelistAndCapTest(unittest.TestCase):
    def test_file_and_registry_whitelist(self):
        wl = FakeWhitelist(domains=["example.com"], files=["\\prefetch\\"],
                           registry=["\\bam\\state", "\\currentversion\\run"])
        ctx = make_ctx(whitelist=wl)
        try:
            r = ctx.report
            r.add_ioc("file_path", r"C:\Windows\Prefetch\ADAPTTEST_POST.EXE-1.pf", "static:x")
            r.add_ioc("file_path", r"%TEMP%\ADAPTTest_post.txt", "static:x")
            r.add_ioc("registry_key", r"HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\x", "static:x")
            r.add_ioc("registry_key", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ADAPTTest_post",
                      "static:x")
            r.add_ioc("domain", "adapttest.example.com", "static:x")
            r.add_ioc("mutex", "ADAPTTest_post_mutex", "static:x")
            run_plugin(IocAggregator, ctx)
            self.assertTrue(find(r, "file_path", r"C:\Windows\Prefetch\ADAPTTEST_POST.EXE-1.pf").whitelisted)
            self.assertFalse(find(r, "file_path", r"%TEMP%\ADAPTTest_post.txt").whitelisted)
            self.assertTrue(find(r, "registry_key",
                                 r"HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\x").whitelisted)
            self.assertFalse(find(r, "registry_key",
                                  r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ADAPTTest_post").whitelisted,
                             "security relevant keys are never whitelisted as noise")
            self.assertTrue(find(r, "domain", "adapttest.example.com").whitelisted)
            self.assertFalse(find(r, "mutex", "ADAPTTest_post_mutex").whitelisted)
        finally:
            cleanup(ctx)

    def test_cap_per_type(self):
        ctx = make_ctx(whitelist=FakeWhitelist(domains=["whitelisted.example.com"]))
        try:
            r = ctx.report
            r.add_ioc("domain", "a.whitelisted.example.com", "static:x", confidence="high")
            r.add_ioc("domain", "adapttest-low.example.net", "static:x", confidence="low")
            for i in range(10):
                r.add_ioc("domain", f"adapttest{i}.example.net", "static:x", confidence="medium")
            r.network.dns += [DnsRecord(f"adapttest-new{i}.example.org", attributed=True) for i in range(5)]
            run_plugin(IocAggregator, ctx, max_per_type=10)
            domains = [i.value for i in r.iocs if i.type == "domain"]
            self.assertEqual(len(domains), 10)
            self.assertNotIn("a.whitelisted.example.com", domains, "whitelisted IOCs are dropped first")
            self.assertNotIn("adapttest-low.example.net", domains, "then low confidence ones")
            self.assertEqual(sum("new" in d for d in domains), 5, "attributed (high confidence) IOCs are kept")
            self.assertEqual(domains.count("adapttest0.example.net"), 1, "earlier medium IOCs kept before later ones")
            self.assertNotIn("adapttest9.example.net", domains)
            self.assertEqual(r.meta["ioc_aggregator"]["trimmed"], {"domain": 7})
        finally:
            cleanup(ctx)

    def test_empty_static_report(self):
        ctx = make_ctx()
        try:
            run_plugin(IocAggregator, ctx)
            self.assertEqual(ctx.report.iocs, [])
            self.assertEqual(ctx.report.meta["ioc_aggregator"]["total"], 0)
        finally:
            cleanup(ctx)

    def test_clean_domain(self):
        self.assertEqual(clean_domain("WWW.Example.COM."), "www.example.com")
        for bad in ("", "localhost", "1.2.3.4", "host.local", "1.0.0.127.in-addr.arpa", "bad_domain"):
            self.assertEqual(clean_domain(bad), "", bad)


if __name__ == "__main__":
    unittest.main()
