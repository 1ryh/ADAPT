"""Live memory monitor tests: benign helper processes are scanned (and killed afterwards)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.hostmon_b._hm_fixtures import FakeTracker, kill, make_ctx, powershell, spawn, temp_dir  # noqa: E402

from adapt.plugins.dynamic import _memscan  # noqa: E402
from adapt.plugins.dynamic.memory_monitor import MemoryMonitor  # noqa: E402

WHOAMI = r"C:\Windows\System32\whoami.exe"

#: copies the first 4 KB of whoami.exe into private RWX memory - the code is never executed
INJECT_SIM = r"""
import ctypes, os, sys, time
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
with open(r"%s", "rb") as fh:
    data = fh.read(4096)
addr = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)   # MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE
if not addr:
    print("failed", ctypes.get_last_error(), flush=True)
    sys.exit(1)
ctypes.memmove(addr, data, len(data))
print("ready 0x%%x %%d" %% (addr, os.getpid()), flush=True)
time.sleep(40)
""" % WHOAMI

#: holds the text of ADAPT's Frida agent (as an instrumented process would) next to a sample string
AGENT_HOLDER = r"""
import os, sys, time
from pathlib import Path
src = Path(r"%s").read_text(encoding="utf-8")
lines = [line.strip() for line in src.splitlines()]
sample = "ADAPTTest-memory-sample-string http://evil-adapttest.top/gate.php"
print("ready %%d" %% os.getpid(), flush=True)
time.sleep(40)
"""


def _run_plugin(ctx) -> MemoryMonitor:
    plugin = MemoryMonitor(ctx.config)
    ok, reason = plugin.check_available(ctx)
    if not ok:
        raise unittest.SkipTest(reason)
    plugin.start(ctx)
    plugin.before_terminate(ctx)
    plugin.collect(ctx)
    return plugin


class MemoryLiveTests(unittest.TestCase):
    def test_sleeping_powershell_no_injected_pe(self):
        tmp = temp_dir(self)
        proc, _ = spawn(powershell("Write-Output ready; Start-Sleep 30"), "ready")
        self.addCleanup(kill, proc)
        import time
        time.sleep(2)                                        # let the runtime finish JIT-ing
        ctx = make_ctx(tmp, FakeTracker([proc.pid], {proc.pid: r"C:\Windows\System32\powershell.exe"}))
        ctx.execution.root_pid = proc.pid
        _run_plugin(ctx)
        mem = ctx.report.dynamic["memory"]
        self.assertGreater(mem["regions_scanned"], 0)
        self.assertGreater(mem["strings_total"], 100)
        self.assertEqual(mem["processes"][0]["pid"], proc.pid)
        self.assertEqual(mem["processes"][0]["pe_regions"], 0)
        self.assertFalse([d for d in mem["dumps"] if d["has_mz"]])
        self.assertNotIn("DYN-memory-injected-pe", [f.id for f in ctx.report.findings])
        self.assertIsInstance(ctx.shared.get("memory_strings"), list)
        self.assertLessEqual(len(mem["interesting_strings"]), 200)
        for key in ("strings_iocs", "errors", "dumps"):
            self.assertIn(key, mem)

    def test_injected_pe_simulation(self):
        tmp = temp_dir(self)
        proc, line = spawn([sys.executable, "-c", INJECT_SIM], "ready")
        self.addCleanup(kill, proc)
        addr, real_pid = int(line.split()[1], 16), int(line.split()[2])   # venv launcher -> real interpreter
        ctx = make_ctx(tmp, FakeTracker({proc.pid, real_pid}, {proc.pid: sys.executable}))
        ctx.execution.root_pid = proc.pid
        _run_plugin(ctx)
        mem = ctx.report.dynamic["memory"]
        mz = [d for d in mem["dumps"] if d["has_mz"]]
        self.assertTrue(mz, mem)
        dump = next((d for d in mz if int(d["base"], 16) == addr), None)
        self.assertIsNotNone(dump, mz)
        self.assertEqual(dump["pid"], real_pid)
        self.assertEqual(dump["protect"], "PAGE_EXECUTE_READWRITE")
        path = Path(dump["path"])
        self.assertTrue(path.is_file())
        self.assertEqual(path.name, f"{real_pid}_0x{addr:x}.bin")
        self.assertEqual(path.read_bytes()[:2], b"MZ")
        self.assertIn("memory", path.parts)
        self.assertTrue(any(a.kind == "memory_dump" and a.path == str(path) for a in ctx.report.artifacts))
        finding = next((f for f in ctx.report.findings if f.id == "DYN-memory-injected-pe"), None)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, 8)
        self.assertIn("T1055", finding.mitre)
        self.assertTrue(any(hex(addr) in e for e in finding.evidence), finding.evidence)

    def test_dump_none_writes_nothing(self):
        tmp = temp_dir(self)
        proc, line = spawn([sys.executable, "-c", INJECT_SIM], "ready")
        self.addCleanup(kill, proc)
        ctx = make_ctx(tmp, FakeTracker({proc.pid, int(line.split()[2])}, {proc.pid: sys.executable}),
                       {"plugins.memory.dump": "none", "plugins.memory.strings_max_mb": 0})
        _run_plugin(ctx)
        mem = ctx.report.dynamic["memory"]
        self.assertEqual(mem["dumps"], [])
        self.assertEqual(mem["strings_total"], 0)
        self.assertIn("DYN-memory-injected-pe", [f.id for f in ctx.report.findings])

    def test_environment_values_are_not_interesting(self):
        """Values inherited from ADAPT's own environment are host noise; sample paths below them are kept."""
        import os
        tmp = temp_dir(self)
        env_name, env_path = "ADAPTTEST_HOSTMON_B_ENV", r"C:\ADAPTTest_hostmon_b_env\AppData\Local\helper-agent.exe"
        kept = r"C:\ADAPTTest_hostmon_b_env\AppData\Local\dropped.exe"
        self.addCleanup(os.environ.pop, env_name, None)

        def picked() -> list[str]:
            ctx = make_ctx(tmp, FakeTracker([], {}))
            plugin = MemoryMonitor(ctx.config)
            plugin.start(ctx)
            plugin._strings = [env_path, env_path.upper(), kept]          # as if read from process memory
            plugin.collect(ctx)
            self.assertEqual(len(ctx.shared["memory_strings"]), 3)       # raw strings are shared unfiltered
            return ctx.report.dynamic["memory"]["interesting_strings"]

        os.environ.pop(env_name, None)
        self.assertIn(env_path, picked())                                # interesting on its own ...
        os.environ[env_name] = env_path
        result = picked()                                                # ... but not when it is ADAPT's env
        self.assertNotIn(env_path, result)
        self.assertNotIn(env_path.upper(), result)
        self.assertIn(kept, result)

    def test_no_tracker_is_harmless(self):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, None)
        _run_plugin(ctx)
        mem = ctx.report.dynamic["memory"]
        self.assertEqual(mem["regions_scanned"], 0)
        self.assertTrue(mem["errors"])

    def test_frida_agent_strings_are_dropped(self):
        """ADAPT's own agent source in a process' memory is not reported; the sample's strings are."""
        from adapt.core import paths
        tmp = temp_dir(self)
        agent = paths.resource("frida", "agent.js")
        proc, line = spawn([sys.executable, "-c", AGENT_HOLDER % agent], "ready")
        self.addCleanup(kill, proc)
        real_pid = int(line.split()[1])
        ctx = make_ctx(tmp, FakeTracker({proc.pid, real_pid}, {proc.pid: sys.executable}))
        ctx.execution.root_pid = proc.pid
        _run_plugin(ctx)
        mem = ctx.report.dynamic["memory"]
        strings = ctx.shared["memory_strings"]
        self.assertIn(real_pid, mem["agent_filtered_pids"])
        self.assertGreater(mem["agent_strings_dropped"], 100)
        self.assertTrue(any("ADAPTTest-memory-sample-string" in s for s in strings))
        source = agent.read_text(encoding="utf-8")
        leaked = [s for s in strings if len(s) >= 20 and s in source]
        self.assertEqual(leaked, [])
        for s in strings:
            self.assertNotIn("procHandles", s)
        self.assertNotIn("vboxguest", " ".join(mem["interesting_strings"]).lower())


class AgentStringFilterTests(unittest.TestCase):
    def setUp(self):
        self.flt = _memscan.AgentStringFilter.from_resource()
        self.assertIsNotNone(self.flt)

    def test_markers_exist_in_agent(self):
        for marker in self.flt.markers:
            self.assertIn(marker, self.flt.source, marker)

    def test_filter(self):
        agent_lines = [ln.strip() for ln in self.flt.source.splitlines()
                       if "WriteProcessMemory" in ln or "vbox" in ln.lower() or "procHandles" in ln]
        self.assertTrue(agent_lines)
        sample = ["http://evil-adapttest.top/gate.php", "ADAPTTest sample string", "Software\\ADAPTTest\\Run"]
        strings = agent_lines + ["WriteProcessMemory", "vmhgfs", 'const ADAPT_OPTIONS = {"x": 1};'] + sample
        self.assertTrue(self.flt.present(strings))
        self.assertFalse(self.flt.present(sample))
        self.assertEqual(self.flt.filter(strings), sample)

    def test_collector_extend_respects_cap(self):
        col = _memscan.StringCollector(6, 3)
        col.extend(["aaaaaa1", "aaaaaa1", "bbbbbb2", "cccccc3", "dddddd4"])
        self.assertEqual(col.strings(), ["aaaaaa1", "bbbbbb2", "cccccc3"])
        self.assertTrue(col.full)


class MemoryNoiseTests(unittest.TestCase):
    def setUp(self):
        self.flt = _memscan.MemoryNoiseFilter(None, known_domains=["microsoft.com", "digicert.com"],
                                              local_ips={"44.127.1.23"})

    def test_domains(self):
        ok = self.flt.domain_ok
        self.assertTrue(ok("evil-adapttest.top"))
        for noise in ("www.w3.org", "crl3.digicert.com", "osoft.com", "www.microsoft.co", "system.io",
                      "more.com", "10.0.26100.cat", "tem.PW", "asl.lB", "libwdi-cps.akeo.ie"):
            self.assertFalse(ok(noise), noise)

    def test_code_member_access_is_not_a_domain(self):
        from adapt.core import iocs
        for code in ("this.ph", "c.host", "this.a.name", "self.ma", "this.se", "window.location.host"):
            self.assertFalse(self.flt.domain_ok(code), code)
            self.assertFalse(iocs.is_valid_domain(code), code)
        for real in ("x.com", "evil-c2.ph", "update.host", "cdn.self-update.top"):
            self.assertTrue(iocs.is_valid_domain(real), real)
        self.assertTrue(iocs.is_valid_domain("c.host", in_url=True))          # URL hosts are taken as-is
        found = iocs.extract_iocs("if (this.ph) c.host = this.a.name; fetch('http://evil-c2.ph/x')")
        self.assertEqual(sorted(found.get("domains") or found.get("domain") or []), ["evil-c2.ph"])

    def test_ips_and_urls(self):
        self.assertTrue(self.flt.ip_ok("185.234.72.19"))
        for noise in ("1.3.6.1", "2.5.29.15", "100.70.32.92", "6.1.7.6", "44.127.1.23", "10.1.2.3"):
            self.assertFalse(self.flt.ip_ok(noise), noise)
        self.assertTrue(self.flt.url_ok("http://evil-adapttest.top/gate.php"))
        self.assertFalse(self.flt.url_ok("http://crl.example-ca.top/ca.crl"))
        self.assertFalse(self.flt.url_ok("http://www.w3.org/2001/XMLSchema"))

    def test_extract_requires_credible_context(self):
        strings = ["http://evil-adapttest.top/payload.bin", "connect to 'c2-adapttest.top' now",
                   "osoft.com/pki/certs/x.crt", "tem.bo", "185.234.72.19:4444", "System.IO.Stream"]
        found = self.flt.extract(strings)
        self.assertIn("http://evil-adapttest.top/payload.bin", found["url"])
        self.assertIn("evil-adapttest.top", found["domain"])
        self.assertIn("c2-adapttest.top", found["domain"])
        self.assertNotIn("osoft.com", found["domain"])
        self.assertNotIn("tem.bo", found["domain"])
        self.assertIn("185.234.72.19", found["ip"])

    def test_interesting_strings(self):
        strings = ["$u = 'http://evil-adapttest.top/payload.bin'", "Mozilla/5.0 (Windows NT 10.0; ADAPTTest)",
                   "VirtualAlloc", "System.Management.Automation.Host", "abc", "PATH=C:\\Windows"]
        picked = _memscan.interesting_strings(strings, domain_ok=self.flt.domain_ok, ip_ok=self.flt.ip_ok,
                                              url_ok=self.flt.url_ok, noise=self.flt.string_noise, exclude=[])
        self.assertEqual(picked[0], "$u = 'http://evil-adapttest.top/payload.bin'")
        self.assertIn("Mozilla/5.0 (Windows NT 10.0; ADAPTTest)", picked)
        self.assertNotIn("VirtualAlloc", picked)              # keyword alone is not enough
        self.assertNotIn("PATH=C:\\Windows", picked)

    def test_env_block_fragments_are_noise(self):
        strings = ["=C:=C:\\Users\\adapttest\\AppData", "#ADAPTTEST_HOST_TOOL_EXE=C:\\Tools\\helper-adapttest.exe",
                   "=ExitCode=00000000", "C:\\Users\\Public\\adapttest-dropped.exe"]
        picked = _memscan.interesting_strings(strings, domain_ok=self.flt.domain_ok, ip_ok=self.flt.ip_ok,
                                              url_ok=self.flt.url_ok, noise=self.flt.string_noise, exclude=[])
        self.assertEqual(picked, ["C:\\Users\\Public\\adapttest-dropped.exe"])


if __name__ == "__main__":
    unittest.main()
