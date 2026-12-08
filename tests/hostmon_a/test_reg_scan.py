"""Live tests of the registry scanner and the ``registry`` monitor life cycle.

Everything happens below ``HKCU\\Software\\ADAPTTest_hostmon_a_unit`` (created in
setUp, removed recursively - and verified gone - when each test ends).
"""

from __future__ import annotations

import ctypes
import time
import unittest

from tests.hostmon_a._fixtures import (MARKER, assert_json_safe, make_ctx, pause, reg_create, reg_delete_tree,
                                       reg_delete_value, reg_exists, reg_set, temp_dir, winreg)

from adapt.plugins.dynamic import _reg_snapshot as rs  # noqa: E402
from adapt.plugins.dynamic.registry_monitor import RegistryMonitor  # noqa: E402

UNIT_SUB = rf"Software\{MARKER}_unit"
UNIT_ROOT = rf"HKCU\{UNIT_SUB}"


def triples(events) -> list[tuple[str, str, str]]:
    return [(e["action"], e["key"], e["value_name"]) for e in events]


def set_lastwrite(sub: str, filetime: int) -> int:
    """Forge the LastWriteTime of our own test key (NtSetInformationKey/KeyWriteTimeInformation)."""
    fn = ctypes.WinDLL("ntdll").NtSetInformationKey
    fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    fn.restype = ctypes.c_long
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_SET_VALUE) as key:
        value = ctypes.c_longlong(filetime)
        return fn(int(key), 0, ctypes.byref(value), 8)


def lastwrite(sub: str) -> int:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as key:
        return winreg.QueryInfoKey(key)[2]


@unittest.skipIf(winreg is None, "Windows only")
class _RegistryCase(unittest.TestCase):
    def setUp(self) -> None:
        reg_delete_tree(UNIT_SUB)
        reg_set(UNIT_SUB, "Keep", winreg.REG_DWORD, 1)
        reg_set(UNIT_SUB + r"\Stable", "S", winreg.REG_SZ, "x")
        reg_set(UNIT_SUB + r"\Unchanged", "U", winreg.REG_SZ, "u")
        self.addCleanup(self._cleanup)
        pause()

    def _cleanup(self) -> None:
        reg_delete_tree(UNIT_SUB)
        self.assertFalse(reg_exists(UNIT_SUB), "test registry key left behind")


class ScannerLiveTest(_RegistryCase):
    def test_full_and_incremental_snapshots(self):
        scanner = rs.RegistryScanner([UNIT_ROOT], max_seconds=10)
        before = scanner.snapshot(label="before")
        root = before.roots[UNIT_ROOT]
        self.assertIsNotNone(root)
        self.assertEqual(before.stats.keys, 3)
        self.assertEqual(before.stats.values, 3)
        self.assertEqual(set(root.children), {"stable", "unchanged"})
        self.assertEqual(before.stats.missing_roots, [])

        pause()
        reg_set(UNIT_SUB, "Keep", winreg.REG_DWORD, 2)
        reg_set(UNIT_SUB, "NewVal", winreg.REG_DWORD, 5)
        reg_set(UNIT_SUB + r"\Added\Deep", "M", winreg.REG_MULTI_SZ, ["a", "b"])
        reg_delete_tree(UNIT_SUB + r"\Stable")
        pause()

        after = scanner.snapshot(before, "after")
        events = rs.diff_snapshots(before, after).events
        self.assertEqual(set(triples(events)), {
            ("value_modified", UNIT_ROOT, "Keep"),
            ("value_set", UNIT_ROOT, "NewVal"),
            ("key_created", UNIT_ROOT + r"\Added", ""),
            ("key_created", UNIT_ROOT + r"\Added\Deep", ""),
            ("value_set", UNIT_ROOT + r"\Added\Deep", "M"),
            ("key_deleted", UNIT_ROOT + r"\Stable", ""),
        })
        self.assertEqual(len(events), 6)
        by = {(e["action"], e["value_name"]): e for e in events}
        keep = by[("value_modified", "Keep")]
        self.assertEqual((keep["data"], keep["old_data"], keep["type"]), (2, 1, winreg.REG_DWORD))
        self.assertEqual((by[("value_set", "NewVal")]["data"], by[("value_set", "NewVal")]["type"]),
                         (5, winreg.REG_DWORD))
        self.assertEqual(by[("value_set", "M")]["data"], "a\nb")
        self.assertEqual(by[("value_set", "M")]["type"], winreg.REG_MULTI_SZ)
        now = time.time()
        for ev in events:  # key / parent LastWriteTime -> recent
            self.assertGreater(rs.filetime_to_epoch(ev["lwt"]), now - 600, ev)
            self.assertLessEqual(rs.filetime_to_epoch(ev["lwt"]), now + 5, ev)
        # the untouched leaf is shared by reference (not even opened)
        self.assertIs(after.roots[UNIT_ROOT].children["unchanged"], root.children["unchanged"])
        self.assertGreaterEqual(after.stats.reused, 1)

        # nothing changed since -> the very same root node and an empty diff
        third = scanner.snapshot(after, "third")
        self.assertIs(third.roots[UNIT_ROOT], after.roots[UNIT_ROOT])
        self.assertEqual(rs.diff_snapshots(after, third).events, [])

    def test_forged_lastwrite_needs_trust_lastwrite_off(self):
        before = rs.RegistryScanner([UNIT_ROOT]).snapshot(label="before")
        old_lwt = before.roots[UNIT_ROOT].children["unchanged"].lwt
        pause()
        reg_set(UNIT_SUB + r"\Unchanged", "U", winreg.REG_SZ, "tampered")
        status = set_lastwrite(UNIT_SUB + r"\Unchanged", old_lwt)
        if status != 0 or lastwrite(UNIT_SUB + r"\Unchanged") != old_lwt:
            self.skipTest(f"could not forge LastWriteTime (NTSTATUS 0x{status & 0xFFFFFFFF:08x})")
        trusting = rs.RegistryScanner([UNIT_ROOT], trust_lastwrite=True).snapshot(before, "after")
        self.assertEqual(rs.diff_snapshots(before, trusting).events, [])  # documented limitation
        careful = rs.RegistryScanner([UNIT_ROOT], trust_lastwrite=False).snapshot(before, "after")
        events = rs.diff_snapshots(before, careful).events
        self.assertEqual(triples(events), [("value_modified", UNIT_ROOT + r"\Unchanged", "U")])
        self.assertEqual((events[0]["data"], events[0]["old_data"]), ("tampered", "u"))
        self.assertEqual(careful.stats.reused, 0)

    def test_excluded_subtrees_are_not_walked(self):
        reg_create(UNIT_SUB + r"\Skipped")
        pause()
        scanner = rs.RegistryScanner([UNIT_ROOT], exclude=rs.compile_patterns([r"\\Skipped"]))
        before = scanner.snapshot(label="before")
        self.assertEqual(before.stats.excluded, 1)
        self.assertNotIn("skipped", before.roots[UNIT_ROOT].children)
        pause()
        reg_set(UNIT_SUB + r"\Skipped", "X", winreg.REG_SZ, "1")
        reg_create(UNIT_SUB + r"\Skipped\Inner")
        reg_create(UNIT_SUB + r"\SkippedNew")
        reg_create(UNIT_SUB + r"\NewTop")
        pause()
        after = scanner.snapshot(before, "after")
        self.assertEqual(triples(rs.diff_snapshots(before, after).events),
                         [("key_created", UNIT_ROOT + r"\NewTop", "")])
        self.assertGreaterEqual(after.stats.excluded, 1)

    def test_max_depth_limits_coverage_without_false_events(self):
        scanner = rs.RegistryScanner([UNIT_ROOT], max_depth=1)
        before = scanner.snapshot(label="before")
        self.assertIsNone(before.roots[UNIT_ROOT].children["unchanged"].children)  # not enumerated
        pause()
        reg_create(UNIT_SUB + r"\Unchanged\Grand")  # depth 2: invisible
        reg_set(UNIT_SUB + r"\Unchanged", "U", winreg.REG_SZ, "u2")  # depth 1 values: visible
        reg_create(UNIT_SUB + r"\NewTop")  # depth 1 key: visible
        pause()
        after = scanner.snapshot(before, "after")
        self.assertEqual(set(triples(rs.diff_snapshots(before, after).events)), {
            ("value_modified", UNIT_ROOT + r"\Unchanged", "U"),
            ("key_created", UNIT_ROOT + r"\NewTop", ""),
        })

    def test_missing_root_created_later(self):
        later = UNIT_ROOT + r"\Later"
        scanner = rs.RegistryScanner([later])
        before = scanner.snapshot(label="before")
        self.assertIsNone(before.roots[later])
        self.assertEqual(before.stats.missing_roots, [later])
        reg_set(UNIT_SUB + r"\Later", "V", winreg.REG_SZ, "v")
        pause()
        after = scanner.snapshot(before, "after")
        self.assertEqual(triples(rs.diff_snapshots(before, after).events),
                         [("key_created", later, ""), ("value_set", later, "V")])
        reg_delete_tree(UNIT_SUB + r"\Later")
        pause()
        gone = scanner.snapshot(after, "gone")
        self.assertIsNone(gone.roots[later])
        self.assertEqual(triples(rs.diff_snapshots(after, gone).events), [("key_deleted", later, "")])

    def test_invalid_duplicate_and_nested_roots(self):
        child_root = UNIT_ROOT + r"\Unchanged"
        scanner = rs.RegistryScanner(["HKXX\\Bad", child_root, UNIT_ROOT,
                                      "HKEY_CURRENT_USER\\" + UNIT_SUB.lower()])
        self.assertEqual(scanner.invalid_roots, ["HKXX\\Bad"])
        self.assertEqual([r[0] for r in scanner.roots], [child_root, UNIT_ROOT])
        before = scanner.snapshot(label="before")
        self.assertNotIn("unchanged", before.roots[UNIT_ROOT].children)  # scanned as its own root
        self.assertIn("stable", before.roots[UNIT_ROOT].children)
        pause()
        reg_set(UNIT_SUB + r"\Unchanged", "U2", winreg.REG_SZ, "y")
        pause()
        after = scanner.snapshot(before, "after")
        self.assertEqual(triples(rs.diff_snapshots(before, after).events), [("value_set", child_root, "U2")])

    def test_budget_limits_never_create_false_events(self):
        first, second = UNIT_ROOT + r"\Stable", UNIT_ROOT + r"\Unchanged"
        scanner = rs.RegistryScanner([first, second], max_keys=1)
        before = scanner.snapshot(label="before")
        self.assertEqual(before.stats.truncated, "max_keys")
        self.assertTrue(before.roots[first].known)
        self.assertFalse(before.roots[second].known)  # never reached
        pause()
        reg_set(UNIT_SUB + r"\Unchanged", "U2", winreg.REG_SZ, "y")
        reg_create(UNIT_SUB + r"\Unchanged\Child")
        pause()
        after = scanner.snapshot(before, "after")
        self.assertEqual(after.stats.truncated, "max_keys")
        self.assertEqual(rs.diff_snapshots(before, after).events, [])

        cancelled = rs.RegistryScanner([UNIT_ROOT], cancelled=lambda: True).snapshot(label="before")
        self.assertEqual(cancelled.stats.truncated, "cancelled")
        self.assertFalse(cancelled.roots[UNIT_ROOT].known)


class RegistryMonitorLiveTest(_RegistryCase):
    def _ctx(self, **opts):
        overrides = {"plugins.registry.roots": [UNIT_ROOT], "plugins.registry.priority_keys": []}
        overrides.update({f"plugins.registry.{k}": v for k, v in opts.items()})
        return make_ctx(temp_dir(self), overrides=overrides)

    def test_life_cycle_alive_and_final_snapshots(self):
        ctx = self._ctx()
        mon = RegistryMonitor(ctx.config)
        self.assertEqual(mon.check_available(ctx), (True, ""))
        mon.start(ctx)
        pause()
        reg_set(UNIT_SUB, "Persist", winreg.REG_SZ, r"C:\Windows\System32\notepad.exe")
        reg_set(UNIT_SUB + r"\Transient", "T", winreg.REG_DWORD, 7)
        pause()
        mon.before_terminate(ctx)  # tree still alive
        pause()
        reg_delete_tree(UNIT_SUB + r"\Transient")  # e.g. the sample cleans up before it is killed
        pause()
        mon.stop(ctx)
        mon.collect(ctx)

        events = ctx.report.registry
        self.assertEqual([(e.action, e.key, e.value_name) for e in events], [
            ("value_set", UNIT_ROOT, "Persist"),
            ("key_created", UNIT_ROOT + r"\Transient", ""),
            ("value_set", UNIT_ROOT + r"\Transient", "T"),
            ("key_deleted", UNIT_ROOT + r"\Transient", ""),
        ])
        for ev in events:
            self.assertEqual((ev.source, ev.attributed, ev.noise), ("snapshot", False, False))
            self.assertTrue(ev.timestamp, ev)
        self.assertEqual((events[0].data, events[0].data_type), (r"C:\Windows\System32\notepad.exe", "REG_SZ"))
        self.assertEqual((events[2].data, events[2].data_type), ("7", "REG_DWORD"))
        self.assertEqual(events[1].data_type, "")

        info = ctx.report.dynamic["registry"]
        self.assertEqual(info["roots"], [UNIT_ROOT])
        self.assertEqual(info["configured_roots"], [UNIT_ROOT])
        self.assertEqual((info["events"], info["events_found"], info["noise_events"]), (4, 4, 0))
        self.assertFalse(info["truncated"])
        self.assertEqual(info["truncated_reasons"], [])
        self.assertEqual(info["errors"], [])
        self.assertEqual(info["keys_before"], 3)
        self.assertGreaterEqual(info["keys_after"], 3)
        self.assertLess(info["seconds_before"], 5)
        self.assertEqual(info["diff_counts"], {"before_vs_final": 1, "before_vs_alive": 3,
                                               "alive_vs_final_deletions": 1})
        self.assertEqual([s["label"] for s in info["snapshots"]], ["before", "alive", "final"])
        self.assertEqual(info["missing_roots"], [])
        assert_json_safe(self, info)
        self.assertIsNone(mon._before)  # snapshots freed after collect

    def test_max_events_cap_and_invalid_root(self):
        ctx = self._ctx(max_events=10, roots=[UNIT_ROOT, "HKXX\\Bad"])
        mon = RegistryMonitor(ctx.config)
        mon.start(ctx)
        pause()
        for i in range(15):
            reg_set(UNIT_SUB, f"V{i:02d}", winreg.REG_SZ, str(i))
        pause()
        mon.stop(ctx)  # no before_terminate: final diff only
        mon.collect(ctx)
        info = ctx.report.dynamic["registry"]
        self.assertEqual(len(ctx.report.registry), 10)
        self.assertEqual((info["events"], info["events_found"]), (10, 15))
        self.assertTrue(info["truncated"])
        self.assertIn("events capped at max_events=10 (15 found)", info["truncated_reasons"])
        self.assertEqual(info["invalid_roots"], ["HKXX\\Bad"])
        self.assertIn("registry: invalid registry roots ignored: HKXX\\Bad", ctx.report.warnings)
        self.assertEqual([s["label"] for s in info["snapshots"]], ["before", "final"])
        assert_json_safe(self, info)

    def test_noise_subtrees_skipped_or_flagged(self):
        reg_create(UNIT_SUB + r"\Microsoft\Tracing")
        noise_sub = UNIT_SUB + rf"\Microsoft\Tracing\{MARKER}_noise"
        for skip in (False, True):
            with self.subTest(skip_noise=skip):
                reg_delete_tree(noise_sub)
                reg_delete_value(UNIT_SUB, "Signal")
                pause()
                ctx = self._ctx(skip_noise=skip)
                mon = RegistryMonitor(ctx.config)
                mon.start(ctx)
                pause()
                reg_set(noise_sub, "EnableFileTracing", winreg.REG_DWORD, 1)
                reg_set(UNIT_SUB, "Signal", winreg.REG_SZ, "s")
                pause()
                mon.stop(ctx)
                mon.collect(ctx)
                info = ctx.report.dynamic["registry"]
                noisy = [e for e in ctx.report.registry if "\\Tracing\\" in e.key]
                signal = [e for e in ctx.report.registry if e.value_name == "Signal"]
                self.assertEqual(len(signal), 1)
                self.assertFalse(signal[0].noise)
                self.assertFalse(ctx.report.registry[0].noise)  # signal events first
                if skip:
                    self.assertEqual(noisy, [])
                    self.assertEqual(info["noise_events"], 0)
                    self.assertGreaterEqual(info["snapshots"][-1]["skipped_noise"], 1)
                else:
                    self.assertEqual({(e.action, e.value_name) for e in noisy},
                                     {("key_created", ""), ("value_set", "EnableFileTracing")})
                    self.assertTrue(all(e.noise for e in noisy))
                    self.assertEqual(info["noise_events"], 2)

    def test_priority_keys_inside_configured_roots_only(self):
        ctx = self._ctx(priority_keys=[UNIT_ROOT + r"\Unchanged", r"HKLM\SOFTWARE\Policies", "bogus"])
        mon = RegistryMonitor(ctx.config)
        self.assertEqual(mon._root_list(), [UNIT_ROOT + r"\Unchanged", UNIT_ROOT])

    def test_collect_without_start(self):
        ctx = self._ctx()
        mon = RegistryMonitor(ctx.config)
        mon.collect(ctx)
        info = ctx.report.dynamic["registry"]
        self.assertEqual(info["events"], 0)
        self.assertIn("no before-snapshot (plugin did not start)", info["errors"])
        self.assertEqual(ctx.report.registry, [])


if __name__ == "__main__":
    unittest.main()
