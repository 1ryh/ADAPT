"""enhanced_logging: backup -> enable -> exact restore, crash recovery - with a FAKE backend only.

The real :class:`SystemBackend` is replaced by a tripwire in every test, so no
registry value, audit policy or event channel of this machine is ever touched.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _hm_fixtures import CREATE_NO_WINDOW, make_ctx, temp_dir  # noqa: E402

from adapt.core.plugin import PluginSkipped, PluginUnavailable  # noqa: E402
from adapt.plugins.dynamic import enhanced_logging as el  # noqa: E402

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

PS_KEY = el.PS_POLICY_KEY
SBL_KEY = PS_KEY + r"\ScriptBlockLogging"
ML_KEY = PS_KEY + r"\ModuleLogging"
MN_KEY = ML_KEY + r"\ModuleNames"
AUDIT_KEY = el.AUDIT_POLICY_KEY
GUID = {name: guid for guid, name in el.AUDIT_SUBCATEGORIES}
DNS = "Microsoft-Windows-DNS-Client/Operational"
TASKS = "Microsoft-Windows-TaskScheduler/Operational"


class _Tripwire:
    """Stand-in for SystemBackend: constructing it fails the test."""

    def __init__(self, *args, **kwargs):
        raise AssertionError("the real enhanced-logging backend must never be used in tests")


class FakeBackend:
    """In-memory registry / audit policy / channel state with failure injection."""

    def __init__(self, keys=(), values=None, audit=None, channels=None, backup_path=None):
        self.keys: set[str] = set()
        for key in keys:
            self._add_key(key)
        self.values: dict[tuple[str, str], tuple[int, object]] = {}
        for (key, name), value in (values or {}).items():
            self._add_key(key)
            self.values[(key.lower(), name.lower())] = value
        self.audit = {g.upper(): tuple(v) for g, v in (audit or {}).items()}
        self.channels = {c.lower(): bool(v) for c, v in (channels or {}).items()}
        self.backup_path = backup_path
        self.fail: list[tuple] = []
        self.calls: list[tuple] = []
        self.changes_without_backup: list[tuple] = []

    # ------------------------------------------------------------- helpers
    def _add_key(self, key: str) -> None:
        parts = key.split("\\")
        for depth in range(1, len(parts) + 1):
            self.keys.add("\\".join(parts[:depth]).lower())

    def _check(self, method: str, *args) -> None:
        for rule in self.fail:
            if rule[0] == method and all(str(a).lower() == str(b).lower() for a, b in zip(rule[1:], args)):
                raise RuntimeError(f"injected failure in {method}")

    def _mutation(self, *call) -> None:
        self.calls.append(call)
        if self.backup_path is not None and not os.path.exists(self.backup_path):
            self.changes_without_backup.append(call)

    def snapshot(self):
        return copy.deepcopy((sorted(self.keys), self.values, self.audit, self.channels))

    # ------------------------------------------------------------ registry
    def reg_key_exists(self, key):
        self._check("reg_key_exists", key)
        return key.lower() in self.keys

    def reg_get(self, key, name):
        self._check("reg_get", key, name)
        return self.values.get((key.lower(), name.lower()))

    def reg_set(self, key, name, vtype, data):
        self._check("reg_set", key, name, data)
        self._mutation("reg_set", key, name, vtype, data)
        self._add_key(key)
        self.values[(key.lower(), name.lower())] = (vtype, data)

    def reg_delete_value(self, key, name):
        self._check("reg_delete_value", key, name)
        self._mutation("reg_delete_value", key, name)
        self.values.pop((key.lower(), name.lower()), None)

    def reg_create_key(self, key):
        self._check("reg_create_key", key)
        self._mutation("reg_create_key", key)
        self._add_key(key)

    def reg_delete_key_if_empty(self, key):
        self._check("reg_delete_key_if_empty", key)
        low = key.lower()
        if low not in self.keys:
            return True
        if any(k.startswith(low + "\\") for k in self.keys) or any(k == low for k, _ in self.values):
            return False
        self._mutation("reg_delete_key", key)
        self.keys.discard(low)
        return True

    # --------------------------------------------------------------- audit
    def audit_get(self, guids):
        self._check("audit_get")
        return {g.upper(): self.audit[g.upper()] for g in guids if g.upper() in self.audit}

    def audit_set(self, guid, success, failure):
        self._check("audit_set", guid, success, failure)
        self._mutation("audit_set", guid, success, failure)
        self.audit[guid.upper()] = (bool(success), bool(failure))

    # ------------------------------------------------------------ channels
    def channel_get(self, channel):
        self._check("channel_get", channel)
        if channel.lower() not in self.channels:
            raise RuntimeError("The specified channel could not be found")
        return self.channels[channel.lower()]

    def channel_set(self, channel, enabled):
        self._check("channel_set", channel, enabled)
        self._mutation("channel_set", channel, enabled)
        self.channels[channel.lower()] = bool(enabled)


def default_fake(backup: Path) -> FakeBackend:
    """Typical machine: nothing enabled, one pre-existing differing value, mixed audit flags."""
    return FakeBackend(
        keys=[r"SOFTWARE\Policies\Microsoft\Windows", AUDIT_KEY],
        values={(AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled"): (el.REG_DWORD, 0)},
        audit={GUID["Process Creation"]: (False, True), GUID["Other Object Access Events"]: (False, False),
               GUID["Security System Extension"]: (True, False), GUID["User Account Management"]: (False, False),
               GUID["Security Group Management"]: (False, False)},
        channels={DNS: False, TASKS: True},
        backup_path=backup,
    )


def all_enabled_fake(backup: Path) -> FakeBackend:
    return FakeBackend(
        keys=[SBL_KEY, MN_KEY, AUDIT_KEY],
        values={(SBL_KEY, "EnableScriptBlockLogging"): (el.REG_DWORD, 1),
                (ML_KEY, "EnableModuleLogging"): (el.REG_DWORD, 1),
                (MN_KEY, "*"): (el.REG_SZ, "*"),
                (AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled"): (el.REG_DWORD, 1)},
        audit={guid: (True, False) for guid, _ in el.AUDIT_SUBCATEGORIES},
        channels={DNS: True, TASKS: True},
        backup_path=backup,
    )


class EnhancedLoggingTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(el, "SystemBackend", _Tripwire)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = temp_dir(self)
        self.backup = self.tmp / "enhanced_logging_backup.json"
        self.ctx = make_ctx(self.tmp, overrides={"plugins.enhanced_logging.backup_path": str(self.backup)})

    def plugin(self, backend) -> el.EnhancedLogging:
        plugin = el.EnhancedLogging(self.ctx.config)
        plugin.backend = backend
        # never leave an active instance behind (would block other tests / restore at exit)
        self.addCleanup(plugin._atexit_restore)
        return plugin

    def state(self) -> dict:
        return self.ctx.report.dynamic["enhanced_logging"]

    # ----------------------------------------------------------------- tests
    def test_plugin_metadata(self):
        self.assertEqual(el.EnhancedLogging.name, "enhanced_logging")
        self.assertEqual(el.EnhancedLogging.order, 1)
        self.assertTrue(el.EnhancedLogging.requires_admin)
        self.assertTrue(el.EnhancedLogging.enabled_by_default)
        plugin = el.EnhancedLogging(self.ctx.config)
        self.assertEqual(plugin.backup_path(), self.backup)

    def test_backup_enable_and_exact_restore(self):
        fake = default_fake(self.backup)
        before = fake.snapshot()
        plugin = self.plugin(fake)
        plugin.start(self.ctx)

        # backup written before the first change, with the original values
        self.assertTrue(self.backup.exists())
        self.assertEqual(fake.changes_without_backup, [])
        data = json.loads(self.backup.read_text(encoding="utf-8"))
        self.assertEqual(data["pid"], os.getpid())
        self.assertEqual(data["created_keys"], [PS_KEY, SBL_KEY, ML_KEY, MN_KEY])
        reg = {(r["key"], r["name"]): r for r in data["registry"]}
        self.assertEqual(len(reg), 4)
        cmdline = reg[(AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled")]
        self.assertTrue(cmdline["existed"])
        self.assertEqual((cmdline["type"], cmdline["data"]), (el.REG_DWORD, 0))
        self.assertFalse(reg[(SBL_KEY, "EnableScriptBlockLogging")]["existed"])
        audit = {a["name"]: (a["success"], a["failure"]) for a in data["audit"]}
        self.assertEqual(audit, {"Process Creation": (False, True), "Other Object Access Events": (False, False),
                                 "User Account Management": (False, False),
                                 "Security Group Management": (False, False)})
        self.assertEqual(data["channels"], [{"channel": DNS, "enabled": False}])

        # settings enabled (failure flag kept)
        self.assertEqual(fake.values[(SBL_KEY.lower(), "enablescriptblocklogging")], (el.REG_DWORD, 1))
        self.assertEqual(fake.values[(MN_KEY.lower(), "*")], (el.REG_SZ, "*"))
        self.assertEqual(fake.values[(AUDIT_KEY.lower(), "processcreationincludecmdline_enabled")], (el.REG_DWORD, 1))
        self.assertEqual(fake.audit[GUID["Process Creation"]], (True, True))
        self.assertEqual(fake.audit[GUID["Other Object Access Events"]], (True, False))
        self.assertTrue(fake.channels[DNS.lower()])

        state = self.state()
        self.assertEqual(len(state["changed"]), 4 + 4 + 4 + 1, state["changed"])
        self.assertEqual(state["errors"], [])
        self.assertTrue(any("Security System Extension" in s for s in state["already_enabled"]))
        self.assertTrue(any(TASKS in s for s in state["already_enabled"]))
        self.assertTrue(any("(was: 0)" in s for s in state["changed"]))
        self.assertEqual(state["backup_file"], str(self.backup))

        plugin.stop(self.ctx)
        self.assertEqual(fake.snapshot(), before)
        self.assertFalse(self.backup.exists())
        self.assertEqual(state["errors"], [])
        self.assertTrue(any("removed key" in s for s in state["restored"]))
        self.assertTrue(any("restored to Failure" in s for s in state["restored"]))
        self.assertEqual(fake.changes_without_backup, [])

        calls = len(fake.calls)
        plugin.stop(self.ctx)  # idempotent
        plugin.collect(self.ctx)
        self.assertEqual(len(fake.calls), calls)
        self.assertIs(self.ctx.report.dynamic["enhanced_logging"], state)
        json.dumps(self.ctx.report.dynamic["enhanced_logging"])

    def test_already_enabled_changes_nothing(self):
        fake = all_enabled_fake(self.backup)
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        plugin.stop(self.ctx)
        state = self.state()
        self.assertEqual(state["changed"], [])
        self.assertEqual(state["errors"], [])
        self.assertEqual(len(state["already_enabled"]), 4 + 5 + 2)
        self.assertEqual(fake.calls, [])
        self.assertFalse(self.backup.exists())

    def test_options_limit_the_changes(self):
        ctx = make_ctx(self.tmp, overrides={"plugins.enhanced_logging.backup_path": str(self.backup),
                                            "plugins.enhanced_logging.audit_policies": False,
                                            "plugins.enhanced_logging.module_logging": False,
                                            "plugins.enhanced_logging.channels": []})
        fake = default_fake(self.backup)
        before = fake.snapshot()
        plugin = el.EnhancedLogging(ctx.config)
        plugin.backend = fake
        self.addCleanup(plugin._atexit_restore)
        plugin.start(ctx)
        kinds = {call[0] for call in fake.calls}
        self.assertEqual(kinds, {"reg_create_key", "reg_set"})
        self.assertFalse(any(ML_KEY.lower() in str(call).lower() for call in fake.calls))
        plugin.stop(ctx)
        self.assertEqual(fake.snapshot(), before)

    def test_stale_backup_is_restored_before_new_changes(self):
        # machine state left behind by a crashed run that had enabled logging
        original = default_fake(self.backup)
        before = original.snapshot()
        crashed = copy.deepcopy(original)
        crashed.reg_set(SBL_KEY, "EnableScriptBlockLogging", el.REG_DWORD, 1)
        crashed.audit[GUID["Process Creation"]] = (True, True)
        crashed.channels[DNS.lower()] = True
        crashed.calls.clear()
        crashed.changes_without_backup.clear()
        dead = subprocess.Popen([sys.executable, "-c", "pass"], creationflags=CREATE_NO_WINDOW)
        dead.wait(timeout=30)
        stale = {
            "tool": el.BACKUP_TOOL, "version": 1, "created": "2026-01-01T00:00:00", "pid": dead.pid,
            "process_create_time": 1.0, "instance": "crashed-run",
            "registry": [{"hive": "HKLM", "key": SBL_KEY, "name": "EnableScriptBlockLogging", "existed": False,
                          "type": None, "data": None, "new_type": el.REG_DWORD, "new_data": 1, "label": "x"}],
            "created_keys": [PS_KEY, SBL_KEY],
            "audit": [{"guid": GUID["Process Creation"], "name": "Process Creation", "success": False,
                       "failure": True}],
            "channels": [{"channel": DNS, "enabled": False}],
        }
        self.backup.write_text(json.dumps(stale), encoding="utf-8")

        plugin = self.plugin(crashed)
        plugin.start(self.ctx)
        state = self.state()
        self.assertTrue(state["stale_backup_restored"])
        self.assertTrue(any(s.startswith("previous run: ") for s in state["restored"]))
        self.assertTrue(any("interrupted previous ADAPT run" in w for w in self.ctx.report.warnings))
        self.assertEqual(crashed.changes_without_backup, [])
        # the new backup records the TRUE originals (not the leftovers of the crashed run)
        data = json.loads(self.backup.read_text(encoding="utf-8"))
        self.assertEqual(data["pid"], os.getpid())
        reg = {(r["key"], r["name"]): r for r in data["registry"]}
        self.assertFalse(reg[(SBL_KEY, "EnableScriptBlockLogging")]["existed"])
        audit = {a["name"]: (a["success"], a["failure"]) for a in data["audit"]}
        self.assertEqual(audit["Process Creation"], (False, True))
        self.assertIn({"channel": DNS, "enabled": False}, data["channels"])
        self.assertIn(PS_KEY, data["created_keys"])

        plugin.stop(self.ctx)
        self.assertEqual(crashed.snapshot(), before)
        self.assertFalse(self.backup.exists())
        self.assertEqual(state["errors"], [])

    @unittest.skipIf(psutil is None, "psutil not available")
    def test_backup_of_a_running_instance_is_left_alone(self):
        owner = os.getppid()
        stale = {"tool": el.BACKUP_TOOL, "version": 1, "pid": owner,
                 "process_create_time": psutil.Process(owner).create_time(), "instance": "other",
                 "registry": [], "created_keys": [], "audit": [], "channels": [{"channel": DNS, "enabled": False}]}
        text = json.dumps(stale)
        self.backup.write_text(text, encoding="utf-8")
        fake = default_fake(self.backup)
        plugin = self.plugin(fake)
        with self.assertRaises(PluginSkipped):
            plugin.start(self.ctx)
        self.assertEqual(fake.calls, [])
        self.assertEqual(self.backup.read_text(encoding="utf-8"), text)

    def test_restore_failure_keeps_backup_for_the_next_run(self):
        fake = default_fake(self.backup)
        before = fake.snapshot()
        fake.fail.append(("channel_set", DNS, False))
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        plugin.stop(self.ctx)
        state = self.state()
        self.assertTrue(any(DNS in e for e in state["errors"]), state["errors"])
        self.assertTrue(self.backup.exists())
        remaining = json.loads(self.backup.read_text(encoding="utf-8"))
        self.assertEqual(remaining["channels"], [{"channel": DNS, "enabled": False}])
        self.assertEqual(remaining["registry"], [])
        self.assertEqual(remaining["audit"], [])
        self.assertTrue(any("could not be restored" in w for w in self.ctx.report.warnings))

        # next elevated run: the leftover is restored first
        fake.fail.clear()
        ctx2 = make_ctx(self.tmp, overrides={"plugins.enhanced_logging.backup_path": str(self.backup)})
        plugin2 = el.EnhancedLogging(ctx2.config)
        plugin2.backend = fake
        self.addCleanup(plugin2._atexit_restore)
        plugin2.start(ctx2)
        self.assertTrue(ctx2.report.dynamic["enhanced_logging"]["stale_backup_restored"])
        plugin2.stop(ctx2)
        self.assertEqual(fake.snapshot(), before)
        self.assertFalse(self.backup.exists())
        self.assertEqual(fake.changes_without_backup, [])

    def test_failed_stale_restore_blocks_new_changes(self):
        fake = default_fake(self.backup)
        fake.channels[DNS.lower()] = True  # leftover of a crashed run
        stale = {"tool": el.BACKUP_TOOL, "version": 1, "pid": 0, "instance": "crashed",
                 "registry": [], "created_keys": [], "audit": [], "channels": [{"channel": DNS, "enabled": False}]}
        self.backup.write_text(json.dumps(stale), encoding="utf-8")
        fake.fail.append(("channel_set", DNS, False))
        plugin = self.plugin(fake)
        with self.assertRaises(PluginUnavailable):
            plugin.start(self.ctx)
        self.assertEqual([c for c in fake.calls if c[0] != "channel_set"], [])
        self.assertTrue(self.backup.exists())
        self.assertTrue(self.state()["errors"])

    def test_unreadable_audit_policy_is_never_changed(self):
        fake = default_fake(self.backup)
        before = fake.snapshot()
        fake.fail.append(("audit_get",))
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        self.assertFalse(any(call[0] == "audit_set" for call in fake.calls))
        self.assertTrue(any(call[0] == "channel_set" for call in fake.calls))
        self.assertTrue(any("audit" in e for e in self.state()["errors"]))
        data = json.loads(self.backup.read_text(encoding="utf-8"))
        self.assertEqual(data["audit"], [])
        plugin.stop(self.ctx)
        self.assertEqual(fake.snapshot(), before)

    def test_apply_failure_is_reported_and_restore_stays_exact(self):
        fake = default_fake(self.backup)
        before = fake.snapshot()
        fake.fail.append(("audit_set", GUID["Process Creation"], True))
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        self.assertTrue(any("Process Creation" in e for e in self.state()["errors"]))
        self.assertEqual(fake.audit[GUID["Process Creation"]], (False, True))
        plugin.stop(self.ctx)
        self.assertEqual(fake.snapshot(), before)
        self.assertFalse(self.backup.exists())

    def test_corrupt_backup_is_moved_aside(self):
        self.backup.write_text("{not json", encoding="utf-8")
        fake = default_fake(self.backup)
        before = fake.snapshot()
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        corrupt = list(self.tmp.glob("enhanced_logging_backup.json.corrupt-*"))
        self.assertEqual(len(corrupt), 1)
        self.assertTrue(any("unreadable" in e for e in self.state()["errors"]))
        self.assertTrue(self.backup.exists())
        plugin.stop(self.ctx)
        self.assertEqual(fake.snapshot(), before)

    def test_second_instance_in_same_process_is_skipped(self):
        fake = default_fake(self.backup)
        before = fake.snapshot()
        first = self.plugin(fake)
        first.start(self.ctx)
        second = self.plugin(fake)
        with self.assertRaises(PluginSkipped):
            second.start(self.ctx)
        first.stop(self.ctx)
        self.assertEqual(fake.snapshot(), before)

    def test_atexit_handler_restores_when_stop_is_missed(self):
        fake = default_fake(self.backup)
        before = fake.snapshot()
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        self.assertNotEqual(fake.snapshot(), before)
        plugin._atexit_restore()
        self.assertEqual(fake.snapshot(), before)
        self.assertFalse(self.backup.exists())
        calls = len(fake.calls)
        plugin.stop(self.ctx)
        self.assertEqual(len(fake.calls), calls)

    def test_real_backend_requires_admin(self):
        plugin = el.EnhancedLogging(self.ctx.config)
        self.assertFalse(self.ctx.is_admin)
        with self.assertRaises(PluginUnavailable):
            plugin.start(self.ctx)  # would raise AssertionError if SystemBackend were constructed
        self.assertFalse(self.backup.exists())

    def test_registry_binary_values_round_trip(self):
        fake = default_fake(self.backup)
        fake.values[(AUDIT_KEY.lower(), "processcreationincludecmdline_enabled")] = (el.REG_BINARY, b"\x00\x01")
        before = fake.snapshot()
        plugin = self.plugin(fake)
        plugin.start(self.ctx)
        data = json.loads(self.backup.read_text(encoding="utf-8"))
        item = [r for r in data["registry"] if r["name"] == "ProcessCreationIncludeCmdLine_Enabled"][0]
        self.assertEqual(item["data"], {"hex": "0001"})
        plugin.stop(self.ctx)
        self.assertEqual(fake.snapshot(), before)


class ParserTests(unittest.TestCase):
    def test_auditpol_backup_csv(self):
        text = (
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,"
            "Setting Value\r\n"
            "PC,System,Prozesserstellung,{0CCE922B-69AE-11D9-BED3-505054503030},Erfolg,,1\r\n"
            "PC,System,Other Object Access Events,{0cce9227-69ae-11d9-bed3-505054503030},No Auditing,,0\r\n"
            "PC,System,Security System Extension,{0CCE9211-69AE-11D9-BED3-505054503030},Failure,,2\r\n"
            "PC,System,User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n"
            "PC,,Option:CrashOnAuditFail,,Disabled,,0\r\n"
            "PC,,FileGlobalSacl,,,,\r\n"
        )
        parsed = el.parse_auditpol_backup(text)
        self.assertEqual(parsed, {
            GUID["Process Creation"]: (True, False),
            GUID["Other Object Access Events"]: (False, False),
            GUID["Security System Extension"]: (False, True),
            GUID["User Account Management"]: (True, True),
        })

    def test_auditpol_report_csv(self):
        text = ("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n"
                "PC,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success and Failure,\r\n"
                "PC,System,Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},No Auditing,\r\n"
                "PC,System,Andere,{0CCE9227-69AE-11D9-BED3-505054503030},Keine Ueberwachung,\r\n")
        parsed = el.parse_auditpol_report(text)
        self.assertEqual(parsed, {GUID["Process Creation"]: (True, True),
                                  GUID["Security Group Management"]: (False, False)})

    def test_wevtutil_and_decoding(self):
        out = "name: Microsoft-Windows-DNS-Client/Operational\r\nenabled: false\r\ntype: Operational\r\n"
        self.assertIs(el.parse_wevtutil_enabled(out), False)
        self.assertIs(el.parse_wevtutil_enabled(out.replace("false", "true")), True)
        self.assertIsNone(el.parse_wevtutil_enabled("garbage"))
        self.assertEqual(el.decode_text("a,b\r\n".encode("utf-16")), "a,b\r\n")
        self.assertEqual(el.decode_text(b"\xef\xbb\xbfx"), "x")
        self.assertEqual(el.audit_text(False, True), "Failure")
        self.assertTrue(el.same_value((el.REG_DWORD, 1), el.REG_DWORD, 1))
        self.assertFalse(el.same_value((el.REG_SZ, "1"), el.REG_DWORD, 1))


if __name__ == "__main__":
    unittest.main()
