"""Tests for the shared rule helpers (adapt/plugins/rules/_common.py, _mitre.py), the boilerplate
string whitelist (adapt/resources/whitelists/common_strings.txt) and the registration of the
three rule generators.

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.rules.test_common -v
      .\\.venv\\Scripts\\python.exe tests\\run_all.py rules -v
"""

from __future__ import annotations

import gc
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.rules import _rules_fixtures as F  # noqa: E402
from adapt.core.models import (  # noqa: E402
    IOC, AnalysisReport, CommandEvent, Connection, DnsRecord, FileEvent, Finding, HttpRequest, ProcessInfo,
    RegistryEvent, Sample, TlsSession,
)
from adapt.core.plugin import CATEGORY_RULES, PluginOption, RuleGenerator  # noqa: E402
from adapt.core.registry import PluginManager  # noqa: E402
from adapt.plugins.rules import _common as C  # noqa: E402
from adapt.plugins.rules import _mitre as M  # noqa: E402
from adapt.plugins.rules import sigma_rules, snort_rules, yara_rules  # noqa: E402

GENERATORS = (
    (yara_rules, "YaraRuleGenerator", "yara_rules", "yara", ".yar", None),
    (sigma_rules, "SigmaRuleGenerator", "sigma_rules", "sigma", ".yml", None),
    (snort_rules, "SnortRuleGenerator", "snort_rules", "snort", ".rules", ["snort2", "snort3"]),
)


# ------------------------------------------------------------------ whitelist
class CommonStringsTests(unittest.TestCase):

    def test_whitelist_file(self):
        path = C.common_strings_path()
        self.assertTrue(path.as_posix().endswith("resources/whitelists/common_strings.txt"), path)
        self.assertTrue(path.is_file(), path)
        text = path.read_text(encoding="utf-8")
        entries = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertGreater(len(entries), 1000)
        self.assertTrue(any(ln.startswith("#") for ln in text.splitlines()), "the file documents its sections")
        loaded = C.common_strings()
        self.assertIsInstance(loaded, frozenset)
        self.assertGreater(len(loaded), 1000)
        self.assertTrue(all(e == e.lower() for e in loaded))
        self.assertTrue({e.lower() for e in entries} <= loaded)
        self.assertFalse([e for e in loaded if "adapttest" in e])        # never whitelists test indicators

    def test_boilerplate_is_common(self):
        for value in ("", "   ", "GetProcAddress", "getprocaddress", "This program cannot be run in DOS mode.",
                      "This program cannot be run in DOS mode", "kernel32.dll", "KERNEL32.DLL", "#Strings", "#GUID",
                      "LoadLibrary", "LoadLibraryW", "LoadLibraryEx", "CreateFile", "GetModuleHandle",
                      "api-ms-win-core-synch-l1-2-0.dll", ".?AVbad_alloc@std@@", "aaaaaaaa", "abababab",
                      "This program cannot be run in DOS mode.\r\r\n$",
                      # .NET compiler-generated names
                      "<>c__DisplayClassc", "<>c__DisplayClass1_0", "<Main>b__0", "<Name>k__BackingField", "<>c",
                      "<Module>", "<PrivateImplementationDetails>", "__StaticArrayInitTypeSize=16", "<>9__0_0",
                      "CS$<>8__locals1", "<>f__AnonymousType0`2", "<GetItems>d__3", "<>1__state",
                      "<PrivateImplementationDetails>{0F3B5A7E-1D2C-4B6A-9E8F-123456789ABC}"):
            with self.subTest(value=value):
                self.assertTrue(C.is_common_string(value))

    def test_distinctive_strings_are_not_common(self):
        for value in (F.MARKER_ASCII, F.MARKER_WIDE, F.MUTEX, F.USER_AGENT, F.URL, F.DOMAIN, F.PIPE, F.TASK,
                      "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", "URLDownloadToFileW",
                      "NtUnmapViewOfSection", "<ADAPTTest_marker>", "<ADAPTTest>x__ ADAPTTest"):
            with self.subTest(value=value):
                self.assertFalse(C.is_common_string(value))


# -------------------------------------------------------------------- helpers
class CommonHelperTests(F.RulesTestCase):

    def ctx_for(self, report=None, settings=None):
        report = report or F.build_pe_report(self.tmp)
        return F.make_context(report, F.make_config(self.tmp, settings), self.tmp)

    def _bare_report(self, text: str = "@echo off\r\nrem ADAPTTest inert batch file\r\n") -> AnalysisReport:
        """Batch sample (no hash) whose only known process is its interpreter - no attribution at all,
        as on a host without Sysmon / API trace."""
        path = self.tmp / "ADAPTTest_net_sample.bat"
        path.write_bytes(text.encode("ascii"))
        rep = AnalysisReport(sample=Sample(path=str(path), name=path.name, category="script_batch",
                                           extension=".bat"))
        rep.processes.append(ProcessInfo(pid=1000, name="cmd.exe", is_root=True,
                                         command_line=f'cmd.exe /c "{path}"'))
        return rep

    # ------------------------------------------------------------ settings
    def test_settings_and_parsers(self):
        ctx = self.ctx_for(settings={"rules.author": "ADAPTTest author", "rules.tlp": "  "})
        self.assertEqual(C.setting(ctx, "author"), "ADAPTTest author")
        self.assertEqual(C.setting(ctx, "tlp"), "TLP:CLEAR")                    # blank -> documented default
        self.assertEqual(C.setting(ctx, "adapttest.unknown_key", "fallback"), "fallback")
        self.assertEqual(C.DEFAULTS["snort.sid_base"], 1000000)
        self.assertEqual(C.DEFAULTS["yara.max_strings"], 25)
        for value, expected in (("yes", True), ("off", False), (1, True), (0, False), ("", False), (True, True)):
            self.assertIs(C.as_bool(value, not expected), expected, value)
        self.assertIs(C.as_bool("maybe", True), True)
        self.assertIs(C.as_bool(None, False), False)
        self.assertEqual(C.as_int("12.7", 0), 12)
        self.assertEqual(C.as_int("x", 5), 5)
        self.assertEqual(C.as_int(500, 0, 1, 100), 100)
        self.assertEqual(C.as_int(-5, 0, 1, 100), 1)
        self.assertEqual(C.as_float("nan", 0.5), 0.5)
        self.assertEqual(C.as_list("a, b;c\nd"), ["a", "b", "c", "d"])
        self.assertEqual(C.as_list(["a", " ", 3]), ["a", "3"])
        self.assertEqual(C.as_list(None), [])
        self.assertEqual(C.truncate_text("x" * 10, 5), "xx...")
        self.assertEqual(C.truncate_text("short", 10), "short")
        self.assertEqual(C.ceil_ratio(10, 0.5, 3), 5)
        self.assertEqual(C.ceil_ratio(4, 0.1, 3), 3)
        self.assertEqual(C.ceil_ratio(2, 0.1, 3), 2)
        self.assertEqual(C.ceil_ratio(0, 0.5, 3), 0)

    def test_warn_records_report_warning(self):
        ctx = self.ctx_for()
        gen = snort_rules.SnortRuleGenerator(ctx.config)
        C.warn(ctx, gen, "ADAPTTest warning")
        self.assertEqual(ctx.report.warnings, ["snort_rules: ADAPTTest warning"])

    # -------------------------------------------------------------- sample
    def test_sample_helpers(self):
        rep = F.build_pe_report(self.tmp)
        self.assertEqual(C.sample_sha256(rep), rep.sample.sha256)
        self.assertEqual(C.sha8(rep), rep.sample.sha256[:8])
        self.assertEqual(C.sample_stem(rep), "ADAPTTest_rules_sample")
        self.assertEqual(C.rule_stem(rep), "ADAPTTest_rules_sample")
        self.assertEqual(C.sample_extension(rep), ".exe")
        self.assertTrue(C.is_pe_sample(rep))
        self.assertFalse(C.is_script_sample(rep))
        self.assertEqual(C.verdict_info(rep), ("malicious", 85))
        self.assertEqual(C.sample_file(rep), Path(rep.sample.path))
        script = F.build_script_report(self.tmp)
        self.assertTrue(C.is_script_sample(script))
        self.assertFalse(C.is_pe_sample(script))
        self.assertEqual(C.verdict_info(script), ("suspicious", 55))
        # unknown hash: stable substitute, sample file not trusted after modification
        anon = AnalysisReport(sample=Sample(path=str(self.tmp / "missing.bin"), name="ADAPTTest odd name!.bin"))
        self.assertRegex(C.sha8(anon), r"^[0-9a-f]{8}$")
        self.assertEqual(C.sha8(anon), C.sha8(anon))
        self.assertEqual(C.sample_sha256(anon), "")
        self.assertRegex(C.rule_stem(anon), r"^[A-Za-z0-9_]+$")
        self.assertIsNone(C.sample_file(anon))
        Path(rep.sample.path).write_bytes(b"ADAPTTest modified sample")
        self.assertIsNone(C.sample_file(rep))
        self.assertTrue(C.is_sha256(rep.sample.sha256.upper()))
        self.assertFalse(C.is_sha256("xyz"))

    # ------------------------------------------------------------- network
    def test_domain_and_ip_helpers(self):
        ctx = self.ctx_for()
        self.assertEqual(C.url_host(F.URL), F.DOMAIN)
        self.assertEqual(C.url_host("adapttest.invalid/x"), F.DOMAIN)
        self.assertEqual(C.normalize_domain("WWW.AdaptTest.Invalid."), F.WWW_DOMAIN)
        self.assertEqual(C.normalize_domain("adapttest.invalid:8080"), F.DOMAIN)
        self.assertTrue(C.valid_domain(F.DOMAIN))
        self.assertFalse(C.valid_domain("config.dat", strict=True))
        self.assertFalse(C.valid_domain(F.PUBLIC_IP))
        self.assertFalse(C.valid_domain("no_dot"))
        for local in ("wpad.adapttest.invalid", "printer.local", "localhost", "host.corp", "adapttest"):
            self.assertTrue(C.is_local_domain(local), local)
        self.assertFalse(C.is_local_domain(F.DOMAIN))
        self.assertEqual(C.usable_domain(ctx, F.DOMAIN), F.DOMAIN)
        self.assertEqual(C.usable_domain(ctx, F.WHITELISTED_DOMAIN), "")
        self.assertEqual(C.usable_domain(ctx, "printer.local"), "")
        self.assertEqual(C.usable_ip(ctx, F.PUBLIC_IP), F.PUBLIC_IP)
        for ip in ("192.168.1.1", "127.0.0.1", "10.0.0.5", "203.0.113.7", "not an ip"):
            self.assertEqual(C.usable_ip(ctx, ip), "", ip)
        self.assertEqual(C.usable_host(ctx, F.PUBLIC_IP), F.PUBLIC_IP)
        self.assertTrue(C.usable_url(ctx, F.URL))
        self.assertFalse(C.usable_url(ctx, f"http://{F.WHITELISTED_DOMAIN}/x"))
        self.assertTrue(C.mentions_whitelisted_host(ctx, f"GET http://{F.WHITELISTED_DOMAIN}/pkiops/x.crl"))
        self.assertFalse(C.mentions_whitelisted_host(ctx, F.URL))

    def test_noise_hosts(self):
        rep = F.build_pe_report(self.tmp)
        noisy = C.noise_hosts(rep)
        for host in (F.NOISE_DOMAIN, F.NOISE_IP, F.WHITELISTED_DOMAIN, F.FLAGGED_WHITELISTED_DOMAIN, "23.1.2.3"):
            self.assertIn(host, noisy)
        for host in (F.DOMAIN, F.WWW_DOMAIN, F.PUBLIC_IP):     # also seen in attributed traffic
            self.assertNotIn(host, noisy)
        self.assertEqual(C.noise_hosts(AnalysisReport(sample=Sample(path="", name="x"))), frozenset())

    def test_mentions_host(self):
        hosts = frozenset({F.NOISE_DOMAIN, F.NOISE_IP})
        self.assertTrue(C.mentions_host("http://adaptnoise.invalid/never", hosts))
        self.assertTrue(C.mentions_host("x.adaptnoise.invalid", hosts))
        self.assertFalse(C.mentions_host("x.adaptnoise.invalid", hosts, parents=False))
        self.assertTrue(C.mentions_host("connect 93.184.216.99:443", hosts))
        self.assertFalse(C.mentions_host("193.184.216.990", hosts))
        self.assertFalse(C.mentions_host(F.URL, hosts))
        self.assertFalse(C.mentions_host("no dots here", hosts))
        self.assertFalse(C.mentions_host(F.URL, set()))

    def test_prefer_attributed(self):
        attributed = DnsRecord(query=F.DOMAIN, attributed=True)
        plain = DnsRecord(query=F.WWW_DOMAIN)
        noise = DnsRecord(query=F.NOISE_DOMAIN, noise=True, attributed=True)
        listed = DnsRecord(query=F.WHITELISTED_DOMAIN, whitelisted=True)
        self.assertEqual(C.prefer_attributed([attributed, plain, noise, listed]), [attributed])
        self.assertEqual(C.prefer_attributed([attributed, plain, noise, listed], prefer=False), [attributed, plain])
        self.assertEqual(C.prefer_attributed([plain, noise]), [plain])            # nothing attributed
        self.assertEqual(C.prefer_attributed([]), [])
        self.assertTrue(C.is_noise(noise) and C.is_noise(listed))
        self.assertFalse(C.is_noise(plain))

    def test_prefer_attributed_without_attribution(self):
        rep = self._bare_report("@echo off\r\n"
                                "echo 1 > \"%TEMP%\\ADAPTTest_net_config.dat\"\r\n"
                                "reg add HKCU\\Software\\ADAPTTestNet /v Campaign /d 1 /f\r\n")
        rep.dynamic["api_trace"] = {"calls": [{"api": "WriteProcessMemory", "pid": 1000, "ret": 1,
                                                "args": {"target_pid": 4242}}]}
        ctx = self.ctx_for(rep)
        names = C.event_mention_tokens
        mentioned = FileEvent(action="created", path=r"C:\Users\x\AppData\Local\Temp\ADAPTTest_net_config.dat")
        background = FileEvent(action="modified", path=r"C:\Users\x\.adapttool\state\journal.db")
        foreign = FileEvent(action="created", path=mentioned.path, pid=3000)
        injected = FileEvent(action="created", path=r"C:\ProgramData\adaptinj\blob.bin", pid=4242)
        events = [mentioned, background, foreign, injected]
        self.assertEqual(C.prefer_attributed(events, ctx=ctx, names=names), [mentioned, injected])
        self.assertEqual(C.prefer_attributed(events, ctx=ctx), [mentioned, background, injected])
        self.assertEqual(C.prefer_attributed(events), events)                     # no context: no PID filter
        self.assertEqual(C.prefer_attributed(events, prefer=False, ctx=ctx, names=names), events)
        self.assertEqual(C.prefer_attributed([background], ctx=ctx, names=names), [background])  # none named
        own = FileEvent(action="created", path=r"C:\Users\x\AppData\Roaming\other.bin", pid=1000, attributed=True)
        self.assertEqual(C.prefer_attributed(events + [own], ctx=ctx, names=names), [own])
        reg_named = RegistryEvent(action="value_set", key=r"HKCU\Software\ADAPTTestNet", value_name="Campaign",
                                  data="1")
        reg_background = RegistryEvent(action="value_set",
                                       key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
                                       value_name="MRUListEx", data="x")
        self.assertEqual(C.prefer_attributed([reg_background, reg_named], ctx=ctx, names=names), [reg_named])
        self.assertEqual(C.prefer_attributed([reg_background], ctx=ctx, names=names), [reg_background])

    def test_mention_tokens(self):
        self.assertEqual(C.file_mention_tokens(r"C:\Users\x\AppData\Roaming\EvilCorp\1234.tmp"),
                         ["1234.tmp", "evilcorp"])
        self.assertEqual(C.file_mention_tokens(r"C:\Users\x\AppData\Local\Temp\x.js"), [])   # short / generic
        self.assertEqual(C.file_mention_tokens('"C:\\ProgramData\\ADAPTTest\\cfg.dat"'), ["cfg.dat", "adapttest"])
        self.assertEqual(C.file_mention_tokens(""), [])
        self.assertEqual(C.registry_mention_tokens(F.RUN_KEY, F.RUN_VALUE), [F.RUN_VALUE.lower()])
        self.assertEqual(C.registry_mention_tokens(F.RUN_KEY, "(Default)"), [])
        self.assertEqual(C.registry_mention_tokens(r"HKCU\Software\Classes\1234", "5678"), [])
        self.assertEqual(C.registry_mention_tokens("HKCU\\Software\\ADAPTTestNet\\", ""), ["adapttestnet"])
        renamed = FileEvent(action="renamed", path=r"C:\Users\x\Downloads\invoice.pdf",
                            new_path=r"C:\Users\x\Downloads\invoice.pdf.adaptlocked")
        self.assertEqual(C.event_mention_tokens(renamed), ["invoice.pdf", "invoice.pdf.adaptlocked"])
        reg = RegistryEvent(action="value_set", key=F.CONFIG_KEY, value_name="Enabled", data="1")
        self.assertEqual(C.event_mention_tokens(reg), ["enabled"])

    def test_mentioned_by_sample(self):
        rep = F.build_pe_report(self.tmp)
        rep.static.clear()
        rep.iocs.clear()
        ctx = self.ctx_for(rep)
        self.assertTrue(C.mentioned_by_sample(ctx, [F.MARKER_WIDE]))               # UTF-16LE in the sample file
        self.assertTrue(C.mentioned_by_sample(ctx, ["adapttest-nothing-here", F.MARKER_ASCII.upper()]))
        self.assertTrue(C.mentioned_by_sample(ctx, [F.TASK]))                      # schtasks command line (tree)
        self.assertTrue(C.mentioned_by_sample(ctx, [F.MEMORY_STRING]))             # process memory strings
        self.assertFalse(C.mentioned_by_sample(ctx, ["adaptnoisescript"]))         # script block of another process
        self.assertFalse(C.mentioned_by_sample(ctx, [F.ABSENT_STRING]))
        self.assertFalse(C.mentioned_by_sample(ctx, []))
        self.assertFalse(C.mentioned_by_sample(ctx, ["", None]))

    def test_mention_corpus_cache(self):
        rep = self._bare_report("echo ADAPTTestCacheOne\r\n")
        ctx = self.ctx_for(rep)
        self.assertTrue(C.mentioned_by_sample(ctx, ["adapttestcacheone"]))
        slot = C._CORPUS_SLOT
        self.assertIs(slot[0](), rep)
        self.assertFalse(C.mentioned_by_sample(ctx, ["adapttestcachetwo"]))
        self.assertIs(C._CORPUS_SLOT, slot)                                        # reused, not recomputed
        rep.commands.append(CommandEvent(kind="process", command="cmd /c echo ADAPTTestCacheTwo", pid=1000))
        self.assertTrue(C.mentioned_by_sample(ctx, ["adapttestcachetwo"]))          # more data: recomputed
        self.assertIsNot(C._CORPUS_SLOT, slot)
        del ctx, rep, slot
        gc.collect()
        self.assertEqual(C._CORPUS_SLOT, ())                                       # freed with its report

    def test_network_view_drops_foreign_traffic(self):
        rep = self._bare_report()
        net = rep.network
        foreign_conn = Connection(protocol="tcp", dst_ip="93.184.216.50", dst_port=443, pid=3000)
        foreign_http = HttpRequest(method="GET", host="adaptforeign.invalid", uri="/x",
                                   url="http://adaptforeign.invalid/x", dst_ip="93.184.216.50", dst_port=80, pid=3000)
        foreign_tls = TlsSession(sni="adaptforeign.invalid", dst_ip="93.184.216.50", dst_port=443, pid=3000)
        conn = Connection(protocol="tcp", dst_ip=F.PUBLIC_IP, dst_port=80)                  # PID-less flows
        http = HttpRequest(method="GET", host=F.DOMAIN, uri=F.URI, url=F.URL, dst_ip=F.PUBLIC_IP, dst_port=80)
        dns_linked = DnsRecord(query=F.DOMAIN, answers=[F.PUBLIC_IP], pid=2000, process="svchost.exe")
        dns_other = DnsRecord(query="adaptunrelated.invalid", answers=["93.184.216.77"], pid=2000,
                              process="svchost.exe")
        net.connections += [foreign_conn, conn]
        net.http += [foreign_http, http]
        net.tls.append(foreign_tls)
        net.dns += [dns_linked, dns_other]
        ctx = self.ctx_for(rep)
        view = C.network_view(ctx)
        self.assertEqual(view["connections"], [conn])
        self.assertEqual(view["http"], [http])
        self.assertEqual(view["tls"], [])
        self.assertEqual(view["dns"], [dns_linked])                    # DNS client lookup tied to the PID-less flows
        everything = C.network_view(ctx, prefer=False)
        self.assertEqual(everything["connections"], [foreign_conn, conn])
        self.assertEqual(everything["http"], [foreign_http, http])
        self.assertEqual(everything["tls"], [foreign_tls])
        self.assertEqual(everything["dns"], [dns_linked, dns_other])
        # once the sample has traffic of its own, only flows sharing its hosts / IPs are kept
        own_tls = TlsSession(sni=F.DOMAIN, dst_ip=F.PUBLIC_IP, dst_port=443, pid=1000, attributed=True)
        stray = Connection(protocol="tcp", dst_ip="93.184.216.60", dst_port=8080)
        net.tls.append(own_tls)
        net.connections.append(stray)
        view = C.network_view(ctx)
        self.assertEqual(view["tls"], [own_tls])
        self.assertEqual(view["connections"], [conn])
        self.assertEqual(view["dns"], [dns_linked])

    def test_network_view_dns_of_other_processes_needs_a_link(self):
        rep = self._bare_report()
        rep.iocs.append(IOC(type="url", value=F.URL, sources=["static:script"], confidence="high"))
        svc = DnsRecord(query=F.DOMAIN, answers=[F.PUBLIC_IP], pid=2000, process="svchost.exe")
        rep.network.dns.append(svc)
        ctx = self.ctx_for(rep)
        self.assertEqual(C.network_view(ctx)["dns"], [svc])              # names a host found in the sample
        rep.iocs.clear()
        self.assertEqual(C.network_view(ctx)["dns"], [])                 # another process's lookup, unlinked
        loose = DnsRecord(query="adaptloose.invalid", answers=["93.184.216.78"])
        rep.network.dns.append(loose)
        self.assertEqual(C.network_view(ctx)["dns"], [loose])            # PID-less lookups remain the fallback
        rep.processes.clear()                                            # tree unknown: nothing is foreign
        self.assertEqual(C.network_view(ctx)["dns"], [svc, loose])

    def test_ioc_helpers(self):
        rep = F.build_pe_report(self.tmp)
        domains = [i.value for i in C.ioc_list(rep, "domain")]
        self.assertEqual(sorted(domains), [F.DOMAIN, F.WWW_DOMAIN])               # whitelisted IOCs dropped
        self.assertEqual([i.value for i in C.ioc_list(rep, "ip", "high")], [])     # medium confidence only
        self.assertEqual([i.value for i in C.ioc_list(rep, "ip", "medium")], [F.PUBLIC_IP])
        pdb = C.ioc_list(rep, "pdb_path")[0]
        self.assertTrue(C.is_static_ioc(pdb))
        self.assertFalse(C.is_static_ioc(C.ioc_list(rep, "pipe")[0]))

    # --------------------------------------------------------------- paths
    def test_agnostic_path(self):
        self.assertEqual(C.agnostic_path(F.DROP_PATH), r"\AppData\Roaming\ADAPTTest_rules_drop.exe")
        self.assertEqual(C.agnostic_path(f'"{F.CFG_PATH}"'), r"\AppData\Roaming\ADAPTTest\cfg.dat")
        self.assertEqual(C.agnostic_path(r"%APPDATA%\ADAPTTest\x.exe"), r"\AppData\Roaming\ADAPTTest\x.exe")
        self.assertEqual(C.agnostic_path(r"\??\C:\Users\someone\AppData\Local\Temp\a.exe"),
                         r"\AppData\Local\Temp\a.exe")
        self.assertEqual(C.agnostic_path(r"\Device\HarddiskVolume3\Users\someone\ADAPTTest.exe"), r"\ADAPTTest.exe")
        self.assertEqual(C.agnostic_path("C:/Users/someone/Desktop/a.txt"), r"\Desktop\a.txt")
        self.assertEqual(C.agnostic_path(""), "")
        self.assertEqual(C.image_name(r'"C:\Windows\System32\CMD.EXE"'), "cmd.exe")

    def test_private_and_staging_paths(self):
        rep = F.build_pe_report(self.tmp)
        ctx = self.ctx_for(rep)
        markers = C.private_markers(ctx)
        self.assertIn(F.USERNAME.lower(), markers)
        self.assertIn(F.HOSTNAME.lower(), markers)
        self.assertTrue(C.contains_private(r"C:\Users\rulesuser\x.txt", markers))
        self.assertTrue(C.contains_private("ADAPTTEST-HOST", markers))
        self.assertFalse(C.contains_private("rulesusers", markers))                # whole words only
        self.assertFalse(C.contains_private(F.DROP_PATH.replace(F.USERNAME, "x"), markers))
        self.assertTrue(C.is_staging_path(ctx, F.STAGED))
        self.assertTrue(C.is_staging_path(ctx, str(ctx.output_dir / "artifacts" / "x.bin")))
        self.assertFalse(C.is_staging_path(ctx, F.DROP_PATH))
        self.assertFalse(C.is_staging_path(ctx, ""))
        self.assertTrue(C.mentions_analysis_path(ctx, f'"{F.STAGED}" --adapttest-flag'))
        self.assertFalse(C.mentions_analysis_path(ctx, f'"{F.DROP_PATH}" --adapttest-flag'))

    def test_dropped_files(self):
        rep = F.build_pe_report(self.tmp)
        ctx = self.ctx_for(rep)
        entries = C.dropped_files(ctx)
        self.assertEqual(len(entries), 1, entries)
        entry = entries[0]
        self.assertEqual(entry["sha256"], F.sha256_bytes(F.dropped_bytes()))
        self.assertEqual(entry["path"], F.DROP_PATH)
        self.assertEqual(entry["size"], len(F.dropped_bytes()))
        self.assertTrue(entry["runnable"] and entry["attributed"] and entry["is_executable"])
        self.assertTrue(Path(entry["copy"]).is_file())
        rep.dynamic["dropped_files"] = []
        rep.files = [ev for ev in rep.files if not ev.sha256]
        self.assertEqual(C.dropped_files(ctx), [])

    def test_dropped_files_prefer_mentioned(self):
        rep = self._bare_report("@echo off\r\ncopy /y x \"%APPDATA%\\ADAPTTest_net_payload.exe\"\r\n")
        named = FileEvent(action="created", path=r"C:\Users\x\AppData\Roaming\ADAPTTest_net_payload.exe",
                          sha256="a" * 64, size=10, is_executable=True)
        other = FileEvent(action="modified", path=r"C:\Users\x\.adapttool\state\journal.db", sha256="b" * 64,
                          size=20)
        rep.files += [named, other]
        ctx = self.ctx_for(rep)
        self.assertEqual([e["path"] for e in C.dropped_files(ctx)], [named.path])
        self.assertEqual([e["path"] for e in C.dropped_files(ctx, prefer=False)], [named.path, other.path])
        rep.files.remove(named)
        self.assertEqual([e["path"] for e in C.dropped_files(ctx)], [other.path])     # none named: all kept

    # ---------------------------------------------------------------- MITRE
    def test_attack_tags(self):
        rep = F.build_pe_report(self.tmp)
        self.assertEqual(C.mitre_techniques(rep), ["T1071.001", "T1547.001"])
        tags = C.attack_tags(rep)
        for tag in ("attack.persistence", "attack.command-and-control", "attack.t1071.001", "attack.t1547.001"):
            self.assertIn(tag, tags)
        first_technique = min(i for i, t in enumerate(tags) if t.startswith("attack.t1"))
        self.assertFalse([t for t in tags[first_technique:] if not t.startswith("attack.t1")],
                         "tactics come before techniques")
        self.assertEqual(len(tags), len(set(tags)))
        rep.findings.append(Finding(id="adapttest_discovery", name="Discovery", severity=3, category="discovery"))
        self.assertIn("attack.discovery", C.attack_tags(rep))
        self.assertIn("attack.t1105", C.attack_tags(rep, extra_techniques=["T1105", "bogus"]))
        self.assertLessEqual(len(C.attack_tags(rep, limit=2)), 2)
        self.assertEqual(C.normalize_technique("attack.t1059.001"), "T1059.001")
        self.assertEqual(C.normalize_technique("T59"), "")
        self.assertIn("execution", C.technique_tactics("T1059.001"))
        self.assertEqual(C.technique_tactics("T0000"), ())

    def test_mitre_table(self):
        self.assertTrue(M.ATTACK_VERSION)
        self.assertGreater(len(M.TECHNIQUE_TACTICS), 100)
        known = set(M.TACTICS) | set(M.TACTICS.values())
        for technique, tactics in M.TECHNIQUE_TACTICS.items():
            self.assertRegex(technique, r"^T\d{4}$")
            self.assertTrue(tactics and set(tactics) <= known, (technique, tactics))
        self.assertIn("persistence", M.TECHNIQUE_TACTICS["T1547"])
        self.assertIn("command-and-control", M.TECHNIQUE_TACTICS["T1071"])

    # -------------------------------------------------------------- scripts
    def test_script_snippets(self):
        ctx = self.ctx_for(F.build_script_report(self.tmp))
        snippets = C.script_snippets(ctx, F.PS_SCRIPT)
        self.assertTrue(snippets)
        for snippet in snippets:
            self.assertIn(snippet, F.PS_SCRIPT)                                   # verbatim fragments
            self.assertLessEqual(len(snippet), 100)
        self.assertTrue(any("http://adapttest.invalid/gate.php" in s for s in snippets), snippets)
        self.assertEqual(C.script_snippets(ctx, ""), [])
        self.assertEqual(C.script_snippets(ctx, f"IEX (iwr http://{F.WHITELISTED_DOMAIN}/x.ps1)"), [])


# --------------------------------------------------------------- registration
class RegistrationTests(F.RulesTestCase):

    def test_generators_register_as_rule_plugins(self):
        manager = PluginManager(F.make_config(self.tmp))
        for module, cls_name, name, rule_type, ext, produces in GENERATORS:
            with self.subTest(plugin=name):
                self.assertEqual(manager._register_module(module, origin="builtin"), [name])
                cls = manager.records[name].cls
                self.assertIs(cls, getattr(module, cls_name))
                self.assertTrue(issubclass(cls, RuleGenerator))
                self.assertEqual(cls.category, CATEGORY_RULES)
                self.assertEqual(cls.rule_type, rule_type)
                self.assertEqual(cls.file_extension, ext)
                if produces is not None:
                    self.assertEqual(list(cls.produces), produces)
                gen = cls(F.make_config(self.tmp))
                description = gen.describe()
                json.dumps(description)
                keys = [opt.key for opt in cls.options]
                self.assertEqual(len(keys), len(set(keys)), keys)
                for opt in cls.options:
                    self.assertIsInstance(opt, PluginOption)
                    self.assertIn(opt.type, ("bool", "int", "float", "str", "choice", "path", "dir", "list"))
                    self.assertEqual(gen.opt(opt.key, opt.default), opt.default)
        for helper in (C, M):
            self.assertEqual(manager._register_module(helper, origin="builtin"), [])

    def test_builtin_discovery_skips_helpers(self):
        manager = PluginManager(F.make_config(self.tmp))
        names = manager._builtin_module_names()
        for module in ("yara_rules", "sigma_rules", "snort_rules", "_common", "_mitre"):
            self.assertIn(f"adapt.plugins.rules.{module}", names)
        manager.discover()
        for _module, _cls, name, *_rest in GENERATORS:
            self.assertIn(name, manager.records)
        own_errors = [e for e in manager.load_errors if "adapt.plugins.rules" in e.get("source", "")]
        self.assertEqual(own_errors, [])


if __name__ == "__main__":
    unittest.main()
