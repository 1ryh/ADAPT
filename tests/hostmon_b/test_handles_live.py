"""Handle monitor tests: name normalisation / noise filter and a live benign mutex holder."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.hostmon_b._hm_fixtures import FakeTracker, kill, make_ctx, powershell, spawn, temp_dir  # noqa: E402

from adapt.plugins.dynamic import handle_monitor as hm  # noqa: E402

MUTEX = "ADAPTTest_hostmon_b_Mutex"
HOLDER = (f"$m = New-Object System.Threading.Mutex($true, '{MUTEX}'); "
          "$e = New-Object System.Threading.EventWaitHandle($false, 'AutoReset', 'ADAPTTest_hostmon_b_Event'); "
          "Write-Output ready; Start-Sleep 15; $m.ReleaseMutex(); $m.Dispose(); $e.Dispose()")


class HandleNameTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(hm.normalize_object_name(r"\Sessions\1\BaseNamedObjects\Foo"), "Foo")
        self.assertEqual(hm.normalize_object_name(r"\BaseNamedObjects\Foo"), r"Global\Foo")

    def test_noise(self):
        noise = hm.compile_noise(hm.DEFAULT_MUTEX_NOISE)
        for name in ("SM0:1234:304:WilStaging_02", "ZonesCacheCounterMutex", r"Global\ZonesLockedCacheCounterMutex",
                     "MSCTF.Asm.MutexDefault1", "DBWinMutex", "WininetStartupMutex"):
            self.assertTrue(hm.is_noise(name, noise), name)
        self.assertFalse(hm.is_noise(MUTEX, noise))
        self.assertFalse(hm.is_noise(r"Global\Evil_ADAPTTest", noise))


class HandleLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, reason = hm.HandleMonitor.__new__(hm.HandleMonitor).check_available()
        if not ok:
            raise unittest.SkipTest(reason)
        cls.proc, _ = spawn(powershell(HOLDER), "ready")

    @classmethod
    def tearDownClass(cls):
        kill(getattr(cls, "proc", None))

    def test_enumerate_finds_mutex(self):
        for method in ("system", "process"):
            found = hm.enumerate_named_objects([self.proc.pid], ["Mutant"], method)
            names = {rec["name"] for rec in found}
            self.assertIn(MUTEX, names, f"{method}: {names}")
            rec = next(r for r in found if r["name"] == MUTEX)
            self.assertEqual(rec["pid"], self.proc.pid)
            self.assertTrue(rec["full_name"].endswith("\\" + MUTEX))

    def test_plugin_reports_mutex_ioc(self):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, FakeTracker([self.proc.pid], {self.proc.pid: r"C:\Windows\System32\powershell.exe"}),
                       {"plugins.handles.object_types": ["Mutant", "Event"]})
        plugin = hm.HandleMonitor(ctx.config)
        plugin.start(ctx)
        plugin.tick(ctx, 0.0)
        plugin.tick(ctx, 0.5)                       # inside the interval: no second sample
        plugin.before_terminate(ctx)
        plugin.collect(ctx)
        data = ctx.report.dynamic["handles"]
        self.assertEqual(data["samples"], 2)
        mutex = next((m for m in data["mutexes"] if m["name"] == MUTEX), None)
        self.assertIsNotNone(mutex, data)
        self.assertEqual(mutex["pid"], self.proc.pid)
        self.assertEqual(mutex["process"].lower(), "powershell.exe")
        self.assertTrue(mutex["first_seen"])
        self.assertFalse([m for m in data["mutexes"] if m["name"].startswith("SM0:")])
        self.assertTrue(any(o["name"] == "ADAPTTest_hostmon_b_Event" and o["type"] == "Event"
                            for o in data["named_objects"]), data["named_objects"])
        ioc = next((i for i in ctx.report.iocs if i.type == "mutex" and i.value == MUTEX), None)
        self.assertIsNotNone(ioc)
        self.assertIn("dynamic:handles", ioc.sources)
        self.assertEqual(ioc.confidence, "high")
        self.assertFalse(any(i.type == "mutex" and "ADAPTTest_hostmon_b_Event" in i.value for i in ctx.report.iocs))

    def test_dead_or_foreign_pid_is_skipped(self):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, FakeTracker([4]))       # System process: access denied, never a crash
        plugin = hm.HandleMonitor(ctx.config)
        plugin.start(ctx)
        plugin.before_terminate(ctx)
        plugin.collect(ctx)
        data = ctx.report.dynamic["handles"]
        self.assertEqual(data["mutexes"], [])


if __name__ == "__main__":
    unittest.main()
