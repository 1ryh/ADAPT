"""Windows Sandbox provider tests (adapt/core/vm/windows_sandbox.py).

Covers the constants and registration, the discovery helpers (launcher, wsb CLI,
.wsb association, optional-feature state, sandbox process list, ``wsb list``
parsing), the ``availability()`` matrix and its cache, ``guest_paths``, the
generated ``bootstrap.cmd`` (including a small simulation of its control flow),
the generated ``.wsb`` XML, ``prepare``, ``start``, ``is_running``, ``stop``,
``cleanup`` and ``info``.

Windows Sandbox is never started: every probe is patched, ``subprocess.Popen``,
``os.startfile``, ``run_command``, ``run_powershell`` and the psutil process
APIs are replaced by tripwires that fail the test when reached, and the
module's ``time`` is a fake clock so waits finish instantly. Fake process ids
are odd numbers, which never belong to a real Windows process.

    python -m unittest tests.core.test_vm_windows_sandbox -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import psutil

import adapt.core.vm as vm
from adapt.core.utils import CommandResult
from adapt.core.vm import windows_sandbox as ws
from adapt.core.vm.base import VMAvailability, VMError, VMJob, VMProvider
from adapt.core.vm.exchange import MAX_DONE_BYTES

# the real helpers, kept before any test patches the module attributes
REAL_FIND_LAUNCHER = ws.find_launcher
REAL_FIND_WSB_CLI = ws.find_wsb_cli
REAL_WSB_ASSOCIATION = ws.wsb_association
REAL_FEATURE_STATE = ws.feature_state
REAL_SANDBOX_PROCESSES = ws.sandbox_processes
REAL_WSB_IDS = ws._wsb_ids
REAL_FIRST_EXISTING = ws._first_existing
REAL_SYSTEM32 = ws._system32

WIN = SimpleNamespace(platform="win32")
LINUX = SimpleNamespace(platform="linux")
GUID_A = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
GUID_B = "12345678-90ab-cdef-1234-567890abcdef"
GUID_C = "aaaabbbb-cccc-dddd-eeee-ffff00001111"
LAUNCHER = r"C:\Windows\System32\WindowsSandbox.exe"
WSB_CLI = r"C:\Users\analyst\AppData\Local\Microsoft\WindowsApps\wsb.exe"
DETAIL_KEYS = {"enable_command", "launcher", "wsb_cli", "wsb_association", "feature_state"}


class FakeClock:
    """Replaces ``time`` inside windows_sandbox: ``sleep`` only advances the counter."""

    def __init__(self, start: float = 1000.0, wall: float = 1_700_000_000.0) -> None:
        self.now = float(start)
        self.offset = float(wall) - float(start)
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def time(self) -> float:
        return self.now + self.offset

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += max(0.0, float(seconds))

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _tripwire(name: str) -> mock.MagicMock:
    def boom(*args, **kwargs):
        raise AssertionError(f"{name} must not be reached in these tests (args={args!r})")
    return mock.MagicMock(side_effect=boom, name=name)


def entry(pid, name: str, create_time: float = 0.0) -> dict:
    """One row as returned by sandbox_processes()."""
    lname = name.lower()
    return {"pid": pid, "name": lname, "create_time": float(create_time),
            "client": lname in ws.CLIENT_PROCESS_NAMES}


def result(returncode: int = 0, stdout: str = "", stderr: str = "", timed_out: bool = False) -> CommandResult:
    return CommandResult(returncode, stdout, stderr, timed_out, 0.0)


class SandboxTestCase(unittest.TestCase):
    """Clears the availability cache and arms the tripwires for every test."""

    def setUp(self) -> None:
        ws.WindowsSandboxProvider.invalidate_cache()
        self.addCleanup(ws.WindowsSandboxProvider.invalidate_cache)
        self.tripwires: dict[str, mock.MagicMock] = {}
        self.addCleanup(self._check_tripwires)   # registered first -> runs last
        for target in ("subprocess.Popen", "adapt.core.utils.run_command", "adapt.core.utils.run_powershell",
                       "psutil.Process", "psutil.wait_procs", "psutil.process_iter"):
            self.tripwires[target] = self._patch(target, new=_tripwire(target))
        self.tripwires["os.startfile"] = self._patch("os.startfile", new=_tripwire("os.startfile"), create=True)
        self.clock = FakeClock()
        self._patch_obj(ws, "time", self.clock)
        self.find_launcher = self._patch_obj(ws, "find_launcher", mock.MagicMock(return_value=None))
        self.find_wsb_cli = self._patch_obj(ws, "find_wsb_cli", mock.MagicMock(return_value=None))
        self.wsb_association = self._patch_obj(ws, "wsb_association", mock.MagicMock(return_value=""))
        self.feature_state = self._patch_obj(ws, "feature_state", mock.MagicMock(return_value="disabled"))
        self.sandbox_processes = self._patch_obj(ws, "sandbox_processes", mock.MagicMock(return_value=[]))
        self.wsb_ids = self._patch_obj(ws, "_wsb_ids", mock.MagicMock(return_value=[]))
        self.provider = ws.WindowsSandboxProvider(None)

    # ------------------------------------------------------------ helpers
    def _patch(self, target: str, **kwargs):
        patcher = mock.patch(target, **kwargs)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def _patch_obj(self, obj, attr: str, new):
        patcher = mock.patch.object(obj, attr, new)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def _check_tripwires(self) -> None:
        for name, trip in self.tripwires.items():
            self.assertEqual(trip.call_count, 0, f"{name} was reached: {trip.call_args_list}")

    def tmp(self) -> Path:
        path = Path(tempfile.mkdtemp(prefix="adapt_wsb_test_"))
        self.addCleanup(shutil.rmtree, path, True)
        return path

    def make_job(self, root: Path | None = None, *, with_internal: bool = True, **kwargs) -> VMJob:
        root = Path(root) if root is not None else self.tmp()
        exchange = root / "exchange"
        in_dir, out_dir, adapt_dir = exchange / "in", exchange / "out", root / "build"
        for folder in (in_dir, out_dir, adapt_dir):
            folder.mkdir(parents=True, exist_ok=True)
        (adapt_dir / "adapt-cli.exe").write_bytes(b"MZ")
        if with_internal:
            (adapt_dir / "_internal").mkdir(exist_ok=True)
        return VMJob(run_id="run-1", exchange_dir=exchange, in_dir=in_dir, out_dir=out_dir, adapt_dir=adapt_dir,
                     **kwargs)


# ======================================================================= constants
class ConstantsAndRegistrationTests(SandboxTestCase):
    def test_feature_name_and_enable_command(self):
        self.assertEqual(ws.FEATURE_NAME, "Containers-DisposableClientVM")
        self.assertEqual(ws.ENABLE_COMMAND,
                         "Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All")

    def test_enable_hint_contains_command_and_mentions_administrator_and_restart(self):
        self.assertIn(ws.ENABLE_COMMAND, ws.ENABLE_HINT)
        self.assertIn("administrator", ws.ENABLE_HINT.lower())
        self.assertIn("restart", ws.ENABLE_HINT.lower())

    def test_file_names_and_sandbox_account(self):
        self.assertEqual(ws.WSB_FILE, "adapt.wsb")
        self.assertEqual(ws.BOOTSTRAP_FILE, "bootstrap.cmd")
        self.assertEqual(ws.SANDBOX_USER, "WDAGUtilityAccount")

    def test_provider_identity_and_guest_folders(self):
        cls = ws.WindowsSandboxProvider
        self.assertTrue(issubclass(cls, VMProvider))
        self.assertEqual(cls.name, "windows_sandbox")
        self.assertEqual(cls.title, "Windows Sandbox")
        self.assertEqual(cls.guest_in, r"C:\ADAPT_In")
        self.assertEqual(cls.guest_out, r"C:\ADAPT_Out")
        self.assertEqual(cls.guest_adapt, r"C:\ADAPT")
        self.assertEqual(cls.guest_run_fallback, r"C:\ADAPT_Run")
        self.assertTrue(cls.untrusted_output)

    def test_registered_in_vm_registry_as_default_provider(self):
        self.assertIn("windows_sandbox", vm.provider_names())
        self.assertEqual(vm.provider_titles()["windows_sandbox"], "Windows Sandbox")
        self.assertEqual(vm.DEFAULT_PROVIDER, "windows_sandbox")
        self.assertIs(vm._PROVIDERS["windows_sandbox"], ws.WindowsSandboxProvider)
        self.assertIsInstance(vm.get_provider("windows_sandbox", None), ws.WindowsSandboxProvider)
        self.assertIsInstance(vm.get_provider("", None), ws.WindowsSandboxProvider)

    def test_constructing_the_provider_probes_nothing(self):
        ws.WindowsSandboxProvider(SimpleNamespace())
        for probe in (self.find_launcher, self.find_wsb_cli, self.wsb_association, self.feature_state,
                      self.sandbox_processes, self.wsb_ids):
            probe.assert_not_called()

    def test_process_name_sets_are_lowercase_and_sandbox_specific(self):
        self.assertEqual(ws.CLIENT_PROCESS_NAMES, frozenset({"windowssandbox.exe", "windowssandboxclient.exe",
                                                             "windowssandboxremotesession.exe"}))
        self.assertEqual(ws.VM_PROCESS_PREFIXES, ("vmmemwindowssandbox",))
        self.assertEqual(ws.CACHE_SECONDS, 60.0)


# =============================================================== discovery helpers
class DiscoveryHelperTests(SandboxTestCase):
    """The real find_launcher / find_wsb_cli / _system32 / _first_existing with a fake environment."""

    def setUp(self) -> None:
        super().setUp()
        self._patch_obj(ws, "sys", WIN)
        root = self.tmp()
        self.sysroot, self.local = root / "Windows", root / "Local"
        (self.sysroot / "System32").mkdir(parents=True)
        (self.local / "Microsoft" / "WindowsApps").mkdir(parents=True)

    def fake_os(self, **env) -> None:
        self._patch_obj(ws, "os", SimpleNamespace(environ=dict(env), path=os.path))

    def fake_which(self, value=None) -> mock.MagicMock:
        which = mock.MagicMock(return_value=value)
        self._patch_obj(ws, "shutil", SimpleNamespace(which=which))
        return which

    @staticmethod
    def touch(path: Path) -> str:
        path.write_bytes(b"MZ")
        return str(path)

    def test_find_launcher_prefers_system32_over_app_alias(self):
        system = self.touch(self.sysroot / "System32" / "WindowsSandbox.exe")
        self.touch(self.local / "Microsoft" / "WindowsApps" / "WindowsSandbox.exe")
        self.fake_os(SystemRoot=str(self.sysroot), LOCALAPPDATA=str(self.local))
        which = self.fake_which(r"D:\elsewhere\WindowsSandbox.exe")
        self.assertEqual(REAL_FIND_LAUNCHER(), system)
        which.assert_not_called()

    def test_find_launcher_uses_app_alias_when_system32_has_none(self):
        alias = self.touch(self.local / "Microsoft" / "WindowsApps" / "WindowsSandbox.exe")
        self.fake_os(SystemRoot=str(self.sysroot), LOCALAPPDATA=str(self.local))
        self.fake_which(None)
        self.assertEqual(REAL_FIND_LAUNCHER(), alias)

    def test_find_launcher_falls_back_to_path_lookup(self):
        self.fake_os(SystemRoot=str(self.sysroot), LOCALAPPDATA=str(self.local))
        which = self.fake_which(r"D:\bin\WindowsSandbox.exe")
        self.assertEqual(REAL_FIND_LAUNCHER(), r"D:\bin\WindowsSandbox.exe")
        which.assert_called_once_with("WindowsSandbox.exe")

    def test_find_launcher_without_localappdata_ignores_app_alias(self):
        self.touch(self.local / "Microsoft" / "WindowsApps" / "WindowsSandbox.exe")
        self.fake_os(SystemRoot=str(self.sysroot))
        self.fake_which(None)
        self.assertIsNone(REAL_FIND_LAUNCHER())

    def test_find_wsb_cli_prefers_app_alias_over_system32(self):
        alias = self.touch(self.local / "Microsoft" / "WindowsApps" / "wsb.exe")
        self.touch(self.sysroot / "System32" / "wsb.exe")
        self.fake_os(SystemRoot=str(self.sysroot), LOCALAPPDATA=str(self.local))
        self.fake_which(None)
        self.assertEqual(REAL_FIND_WSB_CLI(), alias)

    def test_find_wsb_cli_uses_system32_then_path_lookup(self):
        system = self.touch(self.sysroot / "System32" / "wsb.exe")
        self.fake_os(SystemRoot=str(self.sysroot), LOCALAPPDATA=str(self.local))
        which = self.fake_which(r"D:\bin\wsb.exe")
        self.assertEqual(REAL_FIND_WSB_CLI(), system)
        which.assert_not_called()
        os.remove(system)
        self.assertEqual(REAL_FIND_WSB_CLI(), r"D:\bin\wsb.exe")
        which.assert_called_once_with("wsb.exe")

    def test_system32_uses_systemroot_then_windir_then_default(self):
        self.fake_os(SystemRoot=r"X:\Win", windir=r"Y:\Win")
        self.assertEqual(REAL_SYSTEM32(), Path(r"X:\Win") / "System32")
        self.fake_os(windir=r"Y:\Win")
        self.assertEqual(REAL_SYSTEM32(), Path(r"Y:\Win") / "System32")
        self.fake_os()
        self.assertEqual(REAL_SYSTEM32(), Path(r"C:\Windows") / "System32")

    def test_first_existing_skips_candidates_whose_check_raises(self):
        lexists = mock.MagicMock(side_effect=[OSError("boom"), ValueError("embedded null"), True])
        self._patch_obj(ws, "os", SimpleNamespace(environ={}, path=SimpleNamespace(lexists=lexists)))
        self.assertEqual(REAL_FIRST_EXISTING([Path("a"), Path("b"), Path("c")]), str(Path("c")))
        self.assertEqual(lexists.call_count, 3)

    def test_first_existing_accepts_app_execution_aliases(self):
        # reparse points in WindowsApps: lexists() sees them even when exists() does not
        path_ns = SimpleNamespace(lexists=mock.MagicMock(return_value=True), exists=mock.MagicMock(return_value=False))
        self._patch_obj(ws, "os", SimpleNamespace(environ={}, path=path_ns))
        self.assertEqual(REAL_FIRST_EXISTING([Path("alias.exe")]), str(Path("alias.exe")))
        path_ns.exists.assert_not_called()

    def test_first_existing_returns_none_when_nothing_exists(self):
        self.assertIsNone(REAL_FIRST_EXISTING([self.sysroot / "missing.exe", self.local / "missing.exe"]))

    def test_helpers_return_defaults_off_windows_without_running_anything(self):
        self._patch_obj(ws, "sys", LINUX)
        self.assertIsNone(REAL_FIND_LAUNCHER())
        self.assertIsNone(REAL_FIND_WSB_CLI())
        self.assertEqual(REAL_WSB_ASSOCIATION(), "")
        self.assertEqual(REAL_FEATURE_STATE(), "absent")


@unittest.skipUnless(sys.platform == "win32", "winreg is only available on Windows")
class WsbAssociationTests(SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._patch_obj(ws, "sys", WIN)
        import winreg

        self.winreg = winreg
        self.key = mock.MagicMock(name="hkcr_wsb")
        self.key.__enter__.return_value = self.key
        self.open_key = self._patch("winreg.OpenKey", return_value=self.key)
        self.query = self._patch("winreg.QueryValueEx", return_value=("Windows.Sandbox", 1))

    def test_reads_default_value_of_hkcr_wsb(self):
        self.assertEqual(REAL_WSB_ASSOCIATION(), "Windows.Sandbox")
        self.open_key.assert_called_once_with(self.winreg.HKEY_CLASSES_ROOT, ".wsb")
        self.query.assert_called_once_with(self.key, "")

    def test_empty_default_value_still_counts_as_registered(self):
        for value in ("", None):
            self.query.return_value = (value, 1)
            self.assertEqual(REAL_WSB_ASSOCIATION(), "registered")

    def test_missing_or_unreadable_key_means_no_association(self):
        for exc in (FileNotFoundError(2, "missing"), PermissionError(5, "denied")):
            self.open_key.side_effect = exc
            self.assertEqual(REAL_WSB_ASSOCIATION(), "")


class FeatureStateTests(SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._patch_obj(ws, "sys", WIN)

    @staticmethod
    def state_for(res: CommandResult) -> str:
        with mock.patch("adapt.core.utils.run_powershell", return_value=res):
            return REAL_FEATURE_STATE()

    def test_maps_install_state_values(self):
        cases = {"1\r\n": "enabled", "2\r\n": "disabled", "3\r\n": "absent", "none\r\n": "absent",
                 "4\r\n": "unknown", "0": "unknown", "": "unknown", "garbage": "unknown"}
        for stdout, expected in cases.items():
            with self.subTest(stdout=stdout):
                self.assertEqual(self.state_for(result(0, stdout)), expected)

    def test_reads_the_last_line_of_the_output(self):
        self.assertEqual(self.state_for(result(0, "WARNING: slow WMI\r\n1\r\n")), "enabled")
        self.assertEqual(self.state_for(result(0, "\r\n  2  \r\n\r\n")), "disabled")

    def test_timeout_or_missing_output_is_unknown(self):
        self.assertEqual(self.state_for(result(-1, "", "", timed_out=True)), "unknown")
        self.assertEqual(self.state_for(CommandResult(0, None, None)), "unknown")  # type: ignore[arg-type]

    def test_query_only_reads_the_feature_state(self):
        with mock.patch("adapt.core.utils.run_powershell", return_value=result(0, "2")) as ps:
            REAL_FEATURE_STATE()
            REAL_FEATURE_STATE(timeout=5)
        self.assertEqual(ps.call_count, 2)
        script = ps.call_args_list[0].args[0]
        self.assertIn("Get-CimInstance", script)
        self.assertIn("Win32_OptionalFeature", script)
        self.assertIn(f"Name='{ws.FEATURE_NAME}'", script)
        for forbidden in ("Enable-", "Disable-", "Start-Process", "RunAs"):
            self.assertNotIn(forbidden, script)
        self.assertEqual(ps.call_args_list[0].kwargs, {"timeout": 30.0})
        self.assertEqual(ps.call_args_list[1].kwargs, {"timeout": 5})


class _Proc:
    def __init__(self, **info) -> None:
        self.info = info


class _UnreadableProc:
    @property
    def info(self):
        raise psutil.AccessDenied(pid=7)


class SandboxProcessesTests(SandboxTestCase):
    def test_matches_only_windows_sandbox_processes(self):
        procs = [
            _Proc(pid=901, name="WindowsSandbox.exe", create_time=100.0),
            _Proc(pid=903, name="WindowsSandboxClient.exe", create_time=101.5),
            _Proc(pid=905, name="WindowsSandboxRemoteSession.exe", create_time=102.0),
            _Proc(pid=907, name="vmmemWindowsSandbox", create_time=103.0),
            _Proc(pid=909, name="vmmem", create_time=1.0),
            _Proc(pid=911, name="vmmemWSL", create_time=1.0),
            _Proc(pid=913, name="vmwp.exe", create_time=1.0),
            _Proc(pid=915, name="codex-windows-sandbox-service.exe", create_time=1.0),
            _Proc(pid=917, name="notepad.exe", create_time=1.0),
            _Proc(pid=919, name=None, create_time=None),
            _Proc(pid=921, name="WINDOWSSANDBOXCLIENT.EXE", create_time=None),
            _UnreadableProc(),
        ]
        with mock.patch("psutil.process_iter", return_value=iter(procs)) as process_iter:
            found = REAL_SANDBOX_PROCESSES()
        process_iter.assert_called_once_with(["pid", "name", "create_time"])
        self.assertEqual(found, [
            {"pid": 901, "name": "windowssandbox.exe", "create_time": 100.0, "client": True},
            {"pid": 903, "name": "windowssandboxclient.exe", "create_time": 101.5, "client": True},
            {"pid": 905, "name": "windowssandboxremotesession.exe", "create_time": 102.0, "client": True},
            {"pid": 907, "name": "vmmemwindowssandbox", "create_time": 103.0, "client": False},
            {"pid": 921, "name": "windowssandboxclient.exe", "create_time": 0.0, "client": True},
        ])

    def test_empty_when_no_sandbox_is_open(self):
        with mock.patch("psutil.process_iter", return_value=iter([_Proc(pid=931, name="explorer.exe")])):
            self.assertEqual(REAL_SANDBOX_PROCESSES(), [])


class WsbIdsTests(SandboxTestCase):
    def test_without_cli_nothing_is_run(self):
        self.assertEqual(REAL_WSB_IDS(None), [])
        self.assertEqual(REAL_WSB_IDS(""), [])

    def test_raw_listing_returns_unique_ids(self):
        raw = json.dumps({"WindowsSandboxEnvironments": [{"Id": GUID_A, "Status": "Running"}, {"Id": GUID_B},
                                                         {"Id": GUID_A}]})
        with mock.patch("adapt.core.utils.run_command", return_value=result(0, raw)) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [GUID_A, GUID_B])
        run.assert_called_once_with([WSB_CLI, "list", "--raw"], timeout=20)

    def test_falls_back_to_plain_listing_when_raw_is_rejected(self):
        replies = [result(1, "", "Unrecognized option '--raw'"), result(0, f"Id  Status\r\n{GUID_B}  Running\r\n")]
        with mock.patch("adapt.core.utils.run_command", side_effect=replies) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [GUID_B])
        self.assertEqual(run.call_args_list, [mock.call([WSB_CLI, "list", "--raw"], timeout=20),
                                              mock.call([WSB_CLI, "list"], timeout=20)])

    def test_timeout_stops_after_the_first_call(self):
        with mock.patch("adapt.core.utils.run_command", return_value=result(-1, "", "", timed_out=True)) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [])
        self.assertEqual(run.call_count, 1)

    def test_successful_listing_without_ids_is_empty(self):
        with mock.patch("adapt.core.utils.run_command", return_value=result(0, "No sandboxes are running.")) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [])
        self.assertEqual(run.call_count, 1)

    def test_both_listings_failing_is_empty(self):
        with mock.patch("adapt.core.utils.run_command", return_value=result(1, "", "error")) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [])
        self.assertEqual(run.call_count, 2)

    def test_stopped_sandboxes_in_the_raw_listing_are_ignored(self):
        raw = json.dumps({"WindowsSandboxEnvironments": [{"Status": "Stopped", "Id": GUID_A},
                                                         {"id": GUID_B, "status": "running"},
                                                         {"Id": GUID_C, "State": "Terminated"}]})
        with mock.patch("adapt.core.utils.run_command", return_value=result(0, raw)):
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [GUID_B])

    def test_only_stopped_sandboxes_listed_means_none_running(self):
        raw = json.dumps([{"Id": GUID_A, "Status": "Stopped"}])
        with mock.patch("adapt.core.utils.run_command", return_value=result(0, raw)) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [])
        self.assertEqual(run.call_count, 1)

    def test_stopped_rows_in_the_plain_listing_are_ignored(self):
        table = f"Id  Status\r\n{GUID_A}  Stopped\r\n{GUID_B}  Running\r\n"
        blocks = f"Id: {GUID_A}\nStatus: Running\n\nId: {GUID_B}\nStatus: Powered off\n"
        for text, expected in ((table, [GUID_B]), (blocks, [GUID_A])):
            with self.subTest(text=text):
                replies = [result(1, "", "Unrecognized option '--raw'"), result(0, text)]
                with mock.patch("adapt.core.utils.run_command", side_effect=replies):
                    self.assertEqual(REAL_WSB_IDS(WSB_CLI), expected)

    def test_raw_json_without_id_fields_falls_back_to_the_guids(self):
        with mock.patch("adapt.core.utils.run_command", return_value=result(0, json.dumps([GUID_A, GUID_B]))):
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [GUID_A, GUID_B])

    def test_a_guid_in_an_error_message_is_not_a_running_sandbox(self):
        replies = [result(1, "", f"failed, activity id {GUID_A}"), result(0, "No sandboxes are running.")]
        with mock.patch("adapt.core.utils.run_command", side_effect=replies) as run:
            self.assertEqual(REAL_WSB_IDS(WSB_CLI), [])
        self.assertEqual(run.call_count, 2)


# ==================================================================== availability
class AvailabilityTests(SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._patch_obj(ws, "sys", WIN)

    def probes(self, launcher=None, wsb=None, assoc="", state="disabled") -> None:
        self.find_launcher.return_value = launcher
        self.find_wsb_cli.return_value = wsb
        self.wsb_association.return_value = assoc
        self.feature_state.return_value = state

    def probe_counts(self) -> tuple:
        return (self.find_launcher.call_count, self.find_wsb_cli.call_count, self.wsb_association.call_count,
                self.feature_state.call_count)

    def test_launcher_found_is_available_without_querying_the_feature(self):
        self.probes(launcher=LAUNCHER, assoc="Windows.Sandbox")
        avail = self.provider.availability()
        self.assertIsInstance(avail, VMAvailability)
        self.assertTrue(avail.available)
        self.assertEqual((avail.reason, avail.hint), ("", ""))
        self.assertEqual(avail.details, {"enable_command": ws.ENABLE_COMMAND, "launcher": LAUNCHER, "wsb_cli": "",
                                         "wsb_association": "Windows.Sandbox", "feature_state": "enabled"})
        self.feature_state.assert_not_called()

    def test_wsb_cli_alone_is_available(self):
        self.probes(wsb=WSB_CLI)
        avail = self.provider.availability()
        self.assertTrue(avail.available)
        self.assertEqual((avail.details["launcher"], avail.details["wsb_cli"]), ("", WSB_CLI))
        self.assertEqual(avail.details["feature_state"], "enabled")
        self.feature_state.assert_not_called()

    def test_enabled_feature_with_association_is_available(self):
        self.probes(assoc="Windows.Sandbox", state="enabled")
        avail = self.provider.availability()
        self.assertTrue(avail.available)
        self.assertEqual(avail.details["feature_state"], "enabled")
        self.assertEqual(avail.details["wsb_association"], "Windows.Sandbox")
        self.feature_state.assert_called_once_with()

    def test_enabled_feature_without_association_needs_a_restart(self):
        self.probes(state="enabled")
        avail = self.provider.availability()
        self.assertFalse(avail.available)
        self.assertEqual(avail.reason, "Windows Sandbox is enabled but Windows has not been restarted yet")
        self.assertEqual(avail.hint, "Restart Windows to finish enabling Windows Sandbox.")

    def test_disabled_feature_suggests_the_enable_command(self):
        self.probes(state="disabled", assoc="Windows.Sandbox")   # a left-over association alone is not enough
        avail = self.provider.availability()
        self.assertFalse(avail.available)
        self.assertEqual(avail.reason, "Windows Sandbox is not enabled on this computer")
        self.assertEqual(avail.hint, ws.ENABLE_HINT)
        self.assertEqual(avail.details["feature_state"], "disabled")

    def test_absent_feature_means_an_unsupported_edition(self):
        self.probes(state="absent")
        avail = self.provider.availability()
        self.assertFalse(avail.available)
        self.assertTrue(avail.reason.startswith("this edition of Windows has no Windows Sandbox"), avail.reason)
        self.assertEqual(avail.details["feature_state"], "absent")

    def test_unknown_feature_state_reports_not_found(self):
        for state in ("unknown", "", "pending"):
            with self.subTest(state=state):
                ws.WindowsSandboxProvider.invalidate_cache()
                self.probes(state=state)
                avail = self.provider.availability()
                self.assertFalse(avail.available)
                self.assertEqual(avail.reason, "Windows Sandbox was not found on this computer")
                self.assertEqual(avail.hint, ws.ENABLE_HINT)
                self.assertEqual(avail.details["feature_state"], state)

    def test_details_always_carry_the_same_keys(self):
        scenarios = [dict(launcher=LAUNCHER), dict(wsb=WSB_CLI), dict(assoc="x", state="enabled"),
                     dict(state="enabled"), dict(state="disabled"), dict(state="absent"), dict(state="unknown")]
        for probes in scenarios:
            with self.subTest(**probes):
                ws.WindowsSandboxProvider.invalidate_cache()
                self.probes(**probes)
                avail = self.provider.availability()
                self.assertEqual(set(avail.details), DETAIL_KEYS)
                self.assertEqual(avail.details["enable_command"], ws.ENABLE_COMMAND)
                self.assertEqual(avail.to_dict()["details"], avail.details)

    def test_other_platforms_are_reported_without_probing(self):
        self._patch_obj(ws, "sys", LINUX)
        avail = self.provider.availability()
        self.assertFalse(avail.available)
        self.assertEqual(avail.reason, "Windows Sandbox only exists on Windows")
        self.assertEqual(avail.details, {"enable_command": ws.ENABLE_COMMAND})
        self.assertEqual(self.probe_counts(), (0, 0, 0, 0))

    # ------------------------------------------------------------- cache
    def test_second_call_within_the_cache_window_does_not_probe_again(self):
        self.probes(state="disabled")
        first = self.provider.availability()
        self.clock.advance(ws.CACHE_SECONDS - 1)
        self.assertIs(self.provider.availability(), first)
        self.assertEqual(self.probe_counts(), (1, 1, 1, 1))

    def test_cache_is_shared_by_all_provider_instances(self):
        self.probes(state="disabled")
        self.provider.availability()
        ws.WindowsSandboxProvider(None).availability()
        self.assertEqual(self.probe_counts(), (1, 1, 1, 1))

    def test_invalidate_cache_forces_a_new_check(self):
        self.probes(state="disabled")
        self.assertFalse(self.provider.availability().available)
        self.probes(launcher=LAUNCHER)
        self.assertFalse(self.provider.availability().available)   # still the cached answer
        ws.WindowsSandboxProvider.invalidate_cache()
        self.assertTrue(self.provider.availability().available)
        self.assertEqual(self.find_launcher.call_count, 2)

    def test_expired_cache_probes_again(self):
        self.probes(state="disabled")
        self.provider.availability()
        self.clock.advance(ws.CACHE_SECONDS + 1)
        self.probes(launcher=LAUNCHER)
        self.assertTrue(self.provider.availability().available)
        self.assertEqual(self.find_launcher.call_count, 2)

    def test_a_probe_that_raises_does_not_make_availability_raise(self):
        failures = [("find_launcher", RuntimeError("launcher lookup broke")),
                    ("wsb_association", PermissionError(5, "registry denied")),
                    ("feature_state", OSError("powershell missing"))]
        for attr, exc in failures:
            with self.subTest(probe=attr):
                ws.WindowsSandboxProvider.invalidate_cache()
                self.probes()
                getattr(self, attr).side_effect = exc
                try:
                    avail = self.provider.availability()
                finally:
                    getattr(self, attr).side_effect = None
                self.assertFalse(avail.available)
                self.assertIn("could not check Windows Sandbox", avail.reason)
                self.assertIn(str(exc), avail.reason)
                self.assertEqual(avail.hint, ws.ENABLE_HINT)

    def test_a_failed_check_is_cached_until_invalidated(self):
        self.find_launcher.side_effect = RuntimeError("transient")
        self.assertFalse(self.provider.availability().available)
        self.find_launcher.side_effect = None
        self.find_launcher.return_value = LAUNCHER
        self.assertFalse(self.provider.availability().available)
        self.assertEqual(self.find_launcher.call_count, 1)
        ws.WindowsSandboxProvider.invalidate_cache()
        self.assertTrue(self.provider.availability().available)

    # Regression: when a probe raised, availability() used to answer with details={} - no "enable_command",
    # unlike every other outcome - so the settings dialog showed the hint without the "copy command" button.
    def test_a_failed_check_still_reports_the_enable_command(self):
        self.feature_state.side_effect = OSError("powershell missing")
        avail = self.provider.availability()
        self.assertFalse(avail.available)
        self.assertEqual(avail.hint, ws.ENABLE_HINT)
        self.assertEqual(avail.details.get("enable_command"), ws.ENABLE_COMMAND)

    def test_availability_summary_refresh_discards_the_cache(self):
        build = self.make_job().adapt_dir   # contains adapt-cli.exe and _internal
        settings = {"vm.provider": "windows_sandbox", "vm.adapt_dir": str(build)}
        config = SimpleNamespace(get=lambda key, default=None: settings.get(key, default))
        self.probes(state="disabled")
        first = vm.availability_summary(config)
        self.assertFalse(first["available"])
        self.assertEqual((first["provider"], first["title"], first["build_error"]),
                         ("windows_sandbox", "Windows Sandbox", ""))
        self.probes(launcher=LAUNCHER)
        self.assertFalse(vm.availability_summary(config)["available"])   # cached
        self.assertTrue(vm.availability_summary(config, refresh=True)["available"])


# ============================================================ guest paths / info / cleanup
class GuestPathsInfoCleanupTests(SandboxTestCase):
    def test_guest_paths_add_the_run_fallback(self):
        expected = {"in": r"C:\ADAPT_In", "out": r"C:\ADAPT_Out", "adapt": r"C:\ADAPT", "run": r"C:\ADAPT_Run"}
        self.assertEqual(self.provider.guest_paths(), expected)
        self.assertEqual(self.provider.guest_paths(self.make_job()), expected)

    def test_guest_paths_returns_a_new_dict_each_time(self):
        self.provider.guest_paths()["run"] = "changed"
        self.assertEqual(self.provider.guest_paths()["run"], r"C:\ADAPT_Run")

    def test_info_reports_launcher_and_cli(self):
        self.find_launcher.return_value = LAUNCHER
        self.find_wsb_cli.return_value = WSB_CLI
        self.assertEqual(self.provider.info(), {"provider": "windows_sandbox", "title": "Windows Sandbox",
                                                "launcher": LAUNCHER, "wsb_cli": WSB_CLI})

    def test_info_uses_empty_strings_and_skips_slow_checks(self):
        self.assertEqual(self.provider.info(), {"provider": "windows_sandbox", "title": "Windows Sandbox",
                                                "launcher": "", "wsb_cli": ""})
        self.feature_state.assert_not_called()
        self.sandbox_processes.assert_not_called()

    def test_cleanup_drops_only_the_launcher_handle(self):
        job = self.make_job()
        handle = mock.MagicMock(name="launcher_proc")
        job.state.update(_launcher_proc=handle, wsb_file="x.wsb", launch_method="launcher", launcher_pid=901)
        self.provider.cleanup(job)
        self.assertEqual(job.state, {"wsb_file": "x.wsb", "launch_method": "launcher", "launcher_pid": 901})
        self.assertEqual(handle.method_calls, [])
        self.provider.cleanup(job)   # nothing left to drop: still fine


# =================================================================== bootstrap.cmd
GUARD_LINE = 'if /I not "%USERNAME%"=="WDAGUtilityAccount" goto notsandbox'
COPY_LINE = r"xcopy C:\ADAPT_In\adapt %RUN%\ /E /I /Q /Y /R >> C:\ADAPT_Out\bootstrap.log 2>&1"
LINK_LINE = r"mklink /J %RUN%\_internal C:\ADAPT\_internal >> C:\ADAPT_Out\bootstrap.log 2>&1"
AGENT_LINE = r"%RUN%\adapt-cli.exe guest C:\ADAPT_In\job.json --out C:\ADAPT_Out > C:\ADAPT_Out\guest_console.log 2>&1"
DONE_CHECK_LINE = r"if exist C:\ADAPT_Out\done.json goto end"
POWER_OFF_LINE = "shutdown /s /t 5 /f"


class CmdFlow:
    """A tiny interpreter for the few statements bootstrap.cmd uses (labels, goto, if, set, echo, redirects).

    Programs are never run: each one is recorded as an effect and the scenario decides what it leaves behind.
    """

    VAR = re.compile(r"%(\w+)%")
    REDIRECT = re.compile(r"(.*?)\s*(>>?)\s*(\S+)(?:\s+2>&1)?")

    def __init__(self, script: str, *, user: str, copy_works_into=(), agent_writes_done: bool = False,
                 agent_exit: int = 0) -> None:
        self.lines = script.split("\r\n")
        self.env = {"USERNAME": user, "DATE": "Mon 12/07/2026", "TIME": "10:00:00.00",
                    "COMPUTERNAME": "SANDBOX-PC", "ERRORLEVEL": "0"}
        self.copy_works_into = {p.lower() for p in copy_works_into}
        self.agent_writes_done = agent_writes_done
        self.agent_exit = agent_exit
        self.files: set[str] = set()          # lower-case guest paths that exist
        self.effects: list[tuple] = []
        self.labels = {line[1:].lower(): i for i, line in enumerate(self.lines) if line.startswith(":")}

    def expand(self, text: str) -> str:
        return self.VAR.sub(lambda m: self.env.get(m.group(1).upper(), ""), text)

    def run(self, max_steps: int = 200) -> list[tuple]:
        pc = 0
        for _ in range(max_steps):
            if pc >= len(self.lines):
                return self.effects
            line = self.expand(self.lines[pc])
            pc += 1
            label = self.step(line)
            if label is not None:
                pc = self.labels[label.lower()]
        raise AssertionError("bootstrap.cmd did not finish within the step limit")

    def step(self, line: str):
        match = re.fullmatch(r'if /I not "(.*)"=="(.*)" goto (\S+)', line)
        if match:
            return match.group(3) if match.group(1).lower() != match.group(2).lower() else None
        match = re.fullmatch(r"if exist (\S+) goto (\S+)", line)
        if match:
            return match.group(2) if match.group(1).lower() in self.files else None
        match = re.fullmatch(r"goto (\S+)", line)
        if match:
            return match.group(1)
        if not line or line.startswith((":", "title ")) or line in ("@echo off", "setlocal EnableExtensions",
                                                                     "endlocal"):
            return None
        if line.startswith("set "):
            name, _, value = line[4:].partition("=")
            self.env[name.upper()] = value
            return None
        redirect = self.REDIRECT.fullmatch(line)
        command, target = (redirect.group(1), redirect.group(3)) if redirect else (line, None)
        parts = command.split()
        if parts[0] == "echo":
            text = command[5:]
            if target:
                self.effects.append(("write", target, text))
                self.files.add(target.lower())
            else:
                self.effects.append(("echo", text))
        elif parts[0] == "xcopy":
            dest = parts[2].rstrip("\\")
            self.effects.append(("xcopy", parts[1], dest))
            if dest.lower() in self.copy_works_into:
                self.files.add(dest.lower() + "\\adapt-cli.exe")
        elif parts[0] == "mkdir":
            self.effects.append(("mkdir", parts[1]))
        elif parts[0] == "mklink":
            self.effects.append(("mklink", parts[1], parts[2], parts[3]))
        elif parts[0] == "shutdown":
            self.effects.append(("power_off", command))
        elif parts[0].lower().endswith("\\adapt-cli.exe"):
            self.effects.append(("agent", parts[0], parts[1:], target))
            if self.agent_writes_done:
                self.files.add(parts[parts.index("--out") + 1].lower() + "\\done.json")
            self.env["ERRORLEVEL"] = str(self.agent_exit)
        else:
            self.effects.append(("other", line))
        return None


class BootstrapScriptTests(SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.script = self.provider.bootstrap_script()
        self.lines = self.script.split("\r\n")[:-1]   # the script ends with CRLF

    def index(self, line: str) -> int:
        self.assertEqual(self.lines.count(line), 1, f"expected exactly one {line!r}")
        return self.lines.index(line)

    # ------------------------------------------------------------ encoding and syntax
    def test_script_is_plain_ascii_with_crlf_line_endings(self):
        self.assertTrue(self.script.isascii())
        self.assertTrue(all(ch in "\r\n" or " " <= ch <= "~" for ch in self.script), "control characters found")
        self.assertTrue(self.script.endswith("\r\n"))
        rest = self.script.replace("\r\n", "")
        self.assertNotIn("\n", rest, "bare LF found")
        self.assertNotIn("\r", rest, "bare CR found")

    def test_script_does_not_depend_on_the_job(self):
        self.assertEqual(self.provider.bootstrap_script(self.make_job(networking=True, memory_mb=8192)), self.script)

    def test_every_goto_has_a_label(self):
        labels = [line[1:].lower() for line in self.lines if line.startswith(":")]
        self.assertEqual(len(labels), len(set(labels)), "duplicate labels")
        self.assertEqual(set(labels), {"run", "notsandbox", "end"})
        for target in re.findall(r"\bgoto (\S+)", self.script):
            self.assertIn(target.lower(), labels)

    def test_percent_signs_only_appear_in_variable_references(self):
        for line in self.lines:
            self.assertNotIn("%", CmdFlow.VAR.sub("", line), line)

    def test_no_stray_cmd_metacharacters(self):
        # '&', '|', '^' or '<' inside an echo would split or break the command line
        for line in self.lines:
            rest = line.replace("2>&1", "")
            for ch in "&|^<":
                self.assertNotIn(ch, rest, line)

    def test_no_redirect_is_preceded_by_a_digit_or_a_variable(self):
        # cmd reads "1>" as a handle number: "%RC%>" would drop the text when RC is a single digit
        for line in self.lines:
            rest = line.replace(" 2>&1", "")
            for match in re.finditer(r"(?<!>)>", rest):
                before = rest[match.start() - 1] if match.start() else ""
                self.assertFalse(before.isdigit() or before == "%", line)

    # ------------------------------------------------------------ the sandbox guard
    def test_guard_runs_before_anything_else(self):
        guard = self.index(GUARD_LINE)
        self.assertEqual(guard, 3)
        self.assertEqual(self.lines[:2], ["@echo off", "setlocal EnableExtensions"])
        self.assertTrue(self.lines[2].startswith("title "))
        for line in self.lines[:guard]:
            for word in (">", "xcopy", "mkdir", "mklink", "shutdown", "adapt-cli"):
                self.assertNotIn(word, line)

    def test_not_sandbox_branch_only_prints_a_message(self):
        start = self.index(":notsandbox")
        self.assertGreater(start, self.index(POWER_OFF_LINE))
        for line in self.lines[start + 1:]:
            if line.startswith(":") or line == "endlocal":
                continue
            self.assertTrue(line.startswith("echo "), line)
            self.assertNotIn(">", line)

    # ------------------------------------------------------------ the sandbox branch
    def test_copies_adapt_next_to_the_runtime_with_a_fallback_folder(self):
        copies = [i for i, line in enumerate(self.lines) if line == COPY_LINE]
        self.assertEqual(len(copies), 2)
        first_set = self.index(r"set RUN=C:\ADAPT")
        check = self.index(r"if exist %RUN%\adapt-cli.exe goto run")
        fallback = self.index(r"set RUN=C:\ADAPT_Run")
        mkdir = self.index(r"mkdir %RUN% >> C:\ADAPT_Out\bootstrap.log 2>&1")
        link = self.index(LINK_LINE)
        run_label = self.index(":run")
        self.assertLess(self.index(GUARD_LINE), first_set)
        self.assertEqual(sorted([first_set, copies[0], check, fallback, mkdir, link, copies[1], run_label]),
                         [first_set, copies[0], check, fallback, mkdir, link, copies[1], run_label])

    def test_runs_the_guest_agent_with_its_console_captured(self):
        agent = self.index(AGENT_LINE)
        self.assertLess(self.index(":run"), agent)
        self.assertEqual(self.lines[agent + 1], "set RC=%ERRORLEVEL%")

    def test_writes_an_error_done_file_when_the_agent_left_none(self):
        check = self.index(DONE_CHECK_LINE)
        writes = [i for i, line in enumerate(self.lines) if line.endswith(r"> C:\ADAPT_Out\done.json")]
        self.assertEqual(len(writes), 1)
        self.assertLess(self.index(AGENT_LINE), check)
        self.assertLess(check, writes[0])
        line = self.lines[writes[0]]
        self.assertTrue(line.startswith("echo {"), line)
        payload = line[len("echo "):line.rindex("}") + 1].replace("%RC%", "9009")
        done = json.loads(payload)
        self.assertEqual((done["state"], done["ok"], done["shutdown"]), ("error", False, True))
        self.assertIn("9009", done["message"])
        self.assertIn("vm_guest_console.log", done["message"])
        self.assertIn("vm_bootstrap.log", done["message"])

    def test_powers_off_only_on_the_sandbox_branch(self):
        power_off = self.index(POWER_OFF_LINE)
        self.assertLess(self.index(GUARD_LINE), power_off)
        self.assertLess(power_off, self.index(":notsandbox"))
        self.assertEqual(self.lines[power_off + 1], "goto end")
        self.assertEqual(sum(line.split()[:1] == ["shutdown"] for line in self.lines), 1)

    def test_writes_only_into_the_output_folder(self):
        targets = re.findall(r">{1,2}\s*([^&\s]\S*)", self.script)
        self.assertTrue(targets)
        for target in targets:
            self.assertTrue(target.startswith("C:\\ADAPT_Out\\"), target)
        self.assertEqual(set(targets), {r"C:\ADAPT_Out\bootstrap.log", r"C:\ADAPT_Out\guest_console.log",
                                        r"C:\ADAPT_Out\done.json"})

    def test_only_uses_the_guest_folders(self):
        paths = re.findall(r"[A-Za-z]:\\[^\s>\"]*", self.script)
        self.assertTrue(paths)
        for path in paths:
            self.assertTrue(path.startswith("C:\\ADAPT"), path)

    # ------------------------------------------------------------ simulated runs
    def simulate(self, **scenario) -> list[tuple]:
        return CmdFlow(self.script, **scenario).run()

    @staticmethod
    def kinds(effects: list[tuple], *wanted: str) -> list[tuple]:
        return [effect for effect in effects if effect[0] in wanted]

    def test_simulated_run_outside_the_sandbox_does_nothing(self):
        for user in ("analyst", "Administrator", "", "WDAGUtilityAccount2", "xWDAGUtilityAccount"):
            with self.subTest(user=user):
                effects = self.simulate(user=user, copy_works_into=[r"C:\ADAPT"], agent_writes_done=True)
                self.assertEqual([effect[0] for effect in effects], ["echo"], effects)

    def test_simulated_sandbox_run_with_a_working_copy(self):
        # the account name comparison is case-insensitive (if /I)
        effects = self.simulate(user="wdagutilityaccount", copy_works_into=[r"C:\ADAPT"], agent_writes_done=True)
        self.assertEqual(self.kinds(effects, "xcopy", "mkdir", "mklink", "agent", "power_off"), [
            ("xcopy", r"C:\ADAPT_In\adapt", r"C:\ADAPT"),
            ("agent", r"C:\ADAPT\adapt-cli.exe", ["guest", r"C:\ADAPT_In\job.json", "--out", r"C:\ADAPT_Out"],
             r"C:\ADAPT_Out\guest_console.log"),
        ])
        # the agent wrote done.json itself: the script neither replaces it nor powers off
        self.assertEqual({effect[1] for effect in self.kinds(effects, "write")}, {r"C:\ADAPT_Out\bootstrap.log"})
        self.assertEqual(self.kinds(effects, "other"), [])

    def test_simulated_sandbox_run_uses_the_fallback_folder_and_reports_a_failed_agent(self):
        effects = self.simulate(user="WDAGUtilityAccount", copy_works_into=[r"C:\ADAPT_Run"], agent_exit=9009)
        self.assertEqual(self.kinds(effects, "xcopy", "mkdir", "mklink", "agent", "power_off"), [
            ("xcopy", r"C:\ADAPT_In\adapt", r"C:\ADAPT"),
            ("mkdir", r"C:\ADAPT_Run"),
            ("mklink", "/J", r"C:\ADAPT_Run\_internal", r"C:\ADAPT\_internal"),
            ("xcopy", r"C:\ADAPT_In\adapt", r"C:\ADAPT_Run"),
            ("agent", r"C:\ADAPT_Run\adapt-cli.exe", ["guest", r"C:\ADAPT_In\job.json", "--out", r"C:\ADAPT_Out"],
             r"C:\ADAPT_Out\guest_console.log"),
            ("power_off", POWER_OFF_LINE),
        ])
        done_writes = [effect for effect in effects if effect[:2] == ("write", r"C:\ADAPT_Out\done.json")]
        self.assertEqual(len(done_writes), 1)
        done = json.loads(done_writes[0][2])
        self.assertEqual((done["state"], done["ok"], done["shutdown"]), ("error", False, True))
        self.assertIn("code 9009", done["message"])
        self.assertLess(effects.index(done_writes[0]), effects.index(("power_off", POWER_OFF_LINE)))
        self.assertEqual(effects[-1], ("power_off", POWER_OFF_LINE))
        self.assertEqual(self.kinds(effects, "other"), [])

    def test_simulated_sandbox_run_without_done_file_after_a_working_copy(self):
        effects = self.simulate(user="WDAGUtilityAccount", copy_works_into=[r"C:\ADAPT"], agent_exit=1)
        self.assertEqual([effect[0] for effect in self.kinds(effects, "xcopy", "mkdir", "mklink", "agent",
                                                             "power_off")], ["xcopy", "agent", "power_off"])
        self.assertIn(r"C:\ADAPT_Out\done.json", {effect[1] for effect in self.kinds(effects, "write")})


# ====================================================================== the .wsb file
class WsbConfigTests(SandboxTestCase):
    def config(self, job: VMJob) -> tuple[str, ET.Element]:
        text = self.provider.wsb_config(job)
        return text, ET.fromstring(text)

    @staticmethod
    def mapped(root: ET.Element) -> dict[str, tuple[str, str]]:
        return {folder.findtext("SandboxFolder"): (folder.findtext("HostFolder"), folder.findtext("ReadOnly"))
                for folder in root.iter("MappedFolder")}

    def test_hardened_defaults(self):
        _text, root = self.config(self.make_job())
        self.assertEqual(root.tag, "Configuration")
        expected = {"VGpu": "Disable", "Networking": "Disable", "AudioInput": "Disable", "VideoInput": "Disable",
                    "PrinterRedirection": "Disable", "ClipboardRedirection": "Disable", "ProtectedClient": "Enable",
                    "MemoryInMB": "4096"}
        for tag, value in expected.items():
            with self.subTest(tag=tag):
                self.assertEqual(root.findtext(tag), value)

    def test_each_setting_appears_once(self):
        _text, root = self.config(self.make_job())
        tags = [child.tag for child in root]
        self.assertEqual(len(tags), len(set(tags)), tags)
        self.assertEqual(set(tags), {"VGpu", "Networking", "MappedFolders", "LogonCommand", "MemoryInMB",
                                     "AudioInput", "VideoInput", "ProtectedClient", "PrinterRedirection",
                                     "ClipboardRedirection"})

    def test_networking_is_enabled_only_when_requested(self):
        self.assertEqual(self.config(self.make_job())[1].findtext("Networking"), "Disable")
        self.assertEqual(self.config(self.make_job(networking=True))[1].findtext("Networking"), "Enable")

    def test_memory_and_protected_client_follow_the_job(self):
        _text, root = self.config(self.make_job(memory_mb=6144, protected_client=False))
        self.assertEqual(root.findtext("MemoryInMB"), "6144")
        self.assertEqual(root.findtext("ProtectedClient"), "Disable")
        _text, root = self.config(self.make_job(memory_mb=3072, protected_client=True))
        self.assertEqual(root.findtext("MemoryInMB"), "3072")
        self.assertEqual(root.findtext("ProtectedClient"), "Enable")

    def test_exactly_three_mapped_folders(self):
        job = self.make_job()
        _text, root = self.config(job)
        self.assertEqual(len(root.findall("MappedFolders/MappedFolder")), 3)
        self.assertEqual(len(list(root.iter("MappedFolder"))), 3)
        for folder in root.iter("MappedFolder"):
            self.assertEqual(sorted(child.tag for child in folder), ["HostFolder", "ReadOnly", "SandboxFolder"])
        folders = self.mapped(root)
        expected = {r"C:\ADAPT_In": (job.in_dir, "true"), r"C:\ADAPT_Out": (job.out_dir, "false"),
                    r"C:\ADAPT\_internal": (job.adapt_dir / "_internal", "true")}
        self.assertEqual(set(folders), set(expected))
        for guest, (host_dir, read_only) in expected.items():
            with self.subTest(guest=guest):
                host, flag = folders[guest]
                self.assertEqual(flag, read_only)
                self.assertEqual(host, str(Path(host_dir).resolve()))
                self.assertTrue(os.path.isabs(host))
                self.assertTrue(os.path.samefile(host, host_dir))

    def test_logon_command_starts_the_bootstrap_from_the_read_only_share(self):
        _text, root = self.config(self.make_job())
        self.assertEqual(len(root.findall("LogonCommand/Command")), 1)
        self.assertEqual(root.findtext("LogonCommand/Command"), r"cmd.exe /c C:\ADAPT_In\bootstrap.cmd")
        self.assertEqual(self.mapped(root)[r"C:\ADAPT_In"][1], "true")

    def test_exchange_root_and_build_folder_are_not_shared(self):
        job = self.make_job()
        _text, root = self.config(job)
        private = [(job.exchange_dir / ws.WSB_FILE).resolve(), (job.adapt_dir / "adapt-cli.exe").resolve()]
        for host, _flag in self.mapped(root).values():
            host = Path(host)
            self.assertNotEqual(host, job.exchange_dir.resolve())
            self.assertNotEqual(host, job.adapt_dir.resolve())
            for path in private:
                self.assertNotIn(host, path.parents, f"{path} would be visible inside the sandbox")

    def test_relative_segments_are_resolved(self):
        job = self.make_job()
        job.in_dir = job.exchange_dir / "out" / ".." / "in"
        _text, root = self.config(job)
        host = self.mapped(root)[r"C:\ADAPT_In"][0]
        self.assertNotIn("..", host)
        self.assertTrue(os.path.samefile(host, job.exchange_dir / "in"))

    def test_xml_special_characters_in_an_existing_folder_name(self):
        job = self.make_job(self.tmp() / "R&D 'lab' (1)")
        text, root = self.config(job)
        self.assertIn("R&amp;D", text)
        self.assertNotIn("R&D", text)
        folders = self.mapped(root)
        self.assertEqual(folders[r"C:\ADAPT_In"][0], str(job.in_dir.resolve()))
        for host, _flag in folders.values():
            self.assertIn("R&D 'lab' (1)", host)
            self.assertTrue(os.path.isdir(host), host)

    def test_characters_windows_cannot_store_still_give_valid_xml(self):
        # '<', '>' and '"' cannot occur in real Windows folder names; the XML must stay well-formed regardless
        base = self.tmp() / 'a&b <c> "d"'
        job = VMJob(run_id="run-1", exchange_dir=base / "exchange", in_dir=base / "exchange" / "in",
                    out_dir=base / "exchange" / "out", adapt_dir=base / "build")
        text, root = self.config(job)
        for entity in ("&amp;", "&lt;", "&gt;", "&quot;"):
            self.assertIn(entity, text)
        folders = self.mapped(root)
        for guest, host_dir in ((r"C:\ADAPT_In", job.in_dir), (r"C:\ADAPT_Out", job.out_dir),
                                (r"C:\ADAPT\_internal", job.adapt_dir / "_internal")):
            expected = str(Path(host_dir).resolve())
            self.assertIn('a&b <c> "d"', expected)
            self.assertEqual(folders[guest][0], expected)

    def test_non_ascii_folder_names_survive_as_utf8(self):
        job = self.make_job(self.tmp() / "Analyse \u00dcn\u00efc\u00f8d\u00e9 \u2713")
        text = self.provider.wsb_config(job)
        root = ET.fromstring(text.encode("utf-8"))   # no XML declaration: parsers assume UTF-8
        self.assertEqual(self.mapped(root)[r"C:\ADAPT_Out"][0], str(job.out_dir.resolve()))
        self.assertTrue(os.path.samefile(self.mapped(root)[r"C:\ADAPT_Out"][0], job.out_dir))


# ========================================================================== prepare
class PrepareTests(SandboxTestCase):
    @staticmethod
    def files_under(root: Path) -> set[str]:
        return {p.relative_to(root).as_posix() for p in Path(root).rglob("*") if p.is_file()}

    def test_missing_runtime_folder_is_refused(self):
        job = self.make_job(with_internal=False)
        before = self.files_under(job.exchange_dir)
        with self.assertRaises(VMError) as ctx:
            self.provider.prepare(job)
        message = str(ctx.exception)
        self.assertTrue(message.startswith("ADAPT's runtime folder is missing: "), message)
        self.assertIn(str(job.adapt_dir / "_internal"), message)
        self.assertEqual(self.files_under(job.exchange_dir), before)
        self.assertNotIn("wsb_file", job.state)

    def test_runtime_folder_that_is_a_file_is_refused(self):
        job = self.make_job(with_internal=False)
        (job.adapt_dir / "_internal").write_bytes(b"not a folder")
        with self.assertRaises(VMError):
            self.provider.prepare(job)
        self.assertFalse((job.in_dir / ws.BOOTSTRAP_FILE).exists())
        self.assertNotIn("wsb_file", job.state)

    def test_writes_the_bootstrap_script_and_the_wsb_file(self):
        job = self.make_job(networking=True, memory_mb=5120)
        self.provider.prepare(job)
        bootstrap = (job.in_dir / ws.BOOTSTRAP_FILE).read_bytes()
        self.assertEqual(bootstrap, self.provider.bootstrap_script(job).encode("ascii"))
        self.assertIn(b"\r\n", bootstrap)
        wsb_file = job.exchange_dir / ws.WSB_FILE
        raw = wsb_file.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "unexpected BOM")
        self.assertEqual(raw, self.provider.wsb_config(job).encode("utf-8"))
        root = ET.fromstring(raw)
        self.assertEqual(root.findtext("Networking"), "Enable")
        self.assertEqual(root.findtext("MemoryInMB"), "5120")
        self.assertEqual(job.state, {"wsb_file": str(wsb_file)})
        self.assertEqual(self.files_under(job.exchange_dir), {"in/bootstrap.cmd", "adapt.wsb"})

    def test_the_wsb_file_is_outside_the_shared_folders(self):
        job = self.make_job()
        self.provider.prepare(job)
        wsb_file = Path(job.state["wsb_file"]).resolve()
        for shared in (job.in_dir, job.out_dir, job.adapt_dir / "_internal"):
            self.assertNotIn(shared.resolve(), wsb_file.parents)

    def test_preparing_again_rewrites_the_files(self):
        job = self.make_job()
        self.provider.prepare(job)
        job.networking = True
        self.provider.prepare(job)
        self.assertEqual(ET.parse(job.state["wsb_file"]).getroot().findtext("Networking"), "Enable")
        self.assertEqual(self.files_under(job.exchange_dir), {"in/bootstrap.cmd", "adapt.wsb"})

    def test_prepare_does_not_look_for_or_start_a_sandbox(self):
        self.provider.prepare(self.make_job())
        for probe in (self.find_launcher, self.find_wsb_cli, self.feature_state, self.sandbox_processes,
                      self.wsb_ids):
            probe.assert_not_called()


# ============================================================================ start
class StartTests(SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.job = self.make_job()
        self.provider.prepare(self.job)
        self.wsb_file = self.job.state["wsb_file"]

    def assert_not_started(self, job: VMJob | None = None) -> None:
        job = job or self.job
        self.assertEqual(job.started_at, 0.0)
        self.assertNotIn("launch_method", job.state)
        self.assertNotIn("_launcher_proc", job.state)

    def test_unprepared_job_is_refused_before_anything_runs(self):
        job = self.make_job()
        with self.assertRaises(VMError) as ctx:
            self.provider.start(job)
        self.assertEqual(str(ctx.exception), "the sandbox configuration was not prepared")
        self.sandbox_processes.assert_not_called()
        self.find_launcher.assert_not_called()
        self.assert_not_started(job)

    def test_missing_wsb_file_is_refused(self):
        os.remove(self.wsb_file)
        with self.assertRaises(VMError) as ctx:
            self.provider.start(self.job)
        self.assertEqual(str(ctx.exception), "the sandbox configuration was not prepared")
        self.assert_not_started()

    def test_default_wsb_location_is_used_without_recorded_state(self):
        self.job.state.clear()
        with mock.patch("os.startfile", create=True) as startfile:
            self.provider.start(self.job)
        startfile.assert_called_once_with(str(self.job.exchange_dir / ws.WSB_FILE))

    def test_open_sandbox_window_refuses_to_start(self):
        self.sandbox_processes.return_value = [entry(901, "WindowsSandboxRemoteSession.exe", 50.0),
                                               entry(903, "vmmemWindowsSandbox", 49.0)]
        with self.assertRaises(VMError) as ctx:
            self.provider.start(self.job)
        message = str(ctx.exception)
        self.assertIn("Windows Sandbox is already running", message)
        self.assertIn("Only one sandbox can run at a time", message)
        self.assertIn("windowssandboxremotesession.exe", message)
        self.assertNotIn("vmmemwindowssandbox", message)
        self.assertEqual(self.clock.sleeps, [])
        self.wsb_ids.assert_not_called()
        self.find_launcher.assert_not_called()
        self.assert_not_started()

    def test_waits_for_the_previous_sandbox_to_go_away(self):
        leftover = [entry(905, "vmmemWindowsSandbox", 10.0)]
        self.sandbox_processes.side_effect = [leftover, leftover, []]
        with mock.patch("os.startfile", create=True) as startfile:
            self.provider.start(self.job)
        self.assertEqual(self.clock.sleeps, [1.0, 1.0])
        startfile.assert_called_once_with(self.wsb_file)
        self.assertEqual(self.job.started_at, self.clock.time())   # taken after the wait

    def test_a_memory_process_that_never_goes_away_is_reported(self):
        self.sandbox_processes.return_value = [entry(905, "vmmemWindowsSandbox", 10.0)]
        begin = self.clock.now
        with self.assertRaises(VMError) as ctx:
            self.provider.start(self.job)
        message = str(ctx.exception)
        self.assertIn("is already running (vmmemwindowssandbox)", message)
        self.assertIn("Only one sandbox can run at a time", message)
        self.assertGreater(self.clock.now - begin, 45.0)
        self.assertLess(self.clock.now - begin, 48.0)
        self.assert_not_started()

    def test_running_sandbox_listed_by_wsb_refuses_to_start(self):
        self.find_wsb_cli.return_value = WSB_CLI
        self.wsb_ids.return_value = [GUID_A]
        with self.assertRaises(VMError) as ctx:
            self.provider.start(self.job)
        message = str(ctx.exception)
        self.assertIn("is already running (see 'wsb list')", message)
        self.assertIn("Only one sandbox can run at a time", message)
        self.wsb_ids.assert_called_once_with(WSB_CLI)
        self.find_launcher.assert_not_called()
        self.assert_not_started()

    def test_launches_the_wsb_file_with_the_launcher(self):
        self.find_launcher.return_value = LAUNCHER
        proc = mock.MagicMock(name="launcher_proc", pid=901)
        with mock.patch("subprocess.Popen", return_value=proc) as popen:
            self.provider.start(self.job)
        popen.assert_called_once_with([LAUNCHER, self.wsb_file], stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
        self.assertEqual({k: v for k, v in self.job.state.items() if k != "_launcher_proc"},
                         {"wsb_file": self.wsb_file, "launch_method": "launcher", "launcher": LAUNCHER,
                          "launcher_pid": 901})
        self.assertIs(self.job.state["_launcher_proc"], proc)
        self.assertEqual(self.job.started_at, self.clock.time())
        self.wsb_ids.assert_called_once_with(None)

    def test_uses_the_file_association_without_a_launcher(self):
        with mock.patch("os.startfile", create=True) as startfile:
            self.provider.start(self.job)
        startfile.assert_called_once_with(self.wsb_file)
        self.assertEqual(self.job.state["launch_method"], "file association")
        self.assertNotIn("_launcher_proc", self.job.state)
        self.assertEqual(self.job.started_at, self.clock.time())

    def test_launcher_errors_become_vm_errors(self):
        self.find_launcher.return_value = LAUNCHER
        error = FileNotFoundError(2, "The system cannot find the file specified")
        with mock.patch("subprocess.Popen", side_effect=error):
            with self.assertRaises(VMError) as ctx:
                self.provider.start(self.job)
        self.assertTrue(str(ctx.exception).startswith("could not start Windows Sandbox: "), str(ctx.exception))
        self.assertIs(ctx.exception.__cause__, error)
        self.assertNotIn("_launcher_proc", self.job.state)

    def test_file_association_errors_become_vm_errors(self):
        error = OSError(22, "No application is associated with the specified file")
        with mock.patch("os.startfile", create=True, side_effect=error):
            with self.assertRaises(VMError) as ctx:
                self.provider.start(self.job)
        self.assertTrue(str(ctx.exception).startswith("could not start Windows Sandbox: "), str(ctx.exception))
        self.assertNotIn("launch_method", self.job.state)

    def test_platform_without_startfile_is_refused(self):
        self._patch_obj(ws, "os", SimpleNamespace(environ={}, path=os.path))
        with self.assertRaises(VMError) as ctx:
            self.provider.start(self.job)
        self.assertEqual(str(ctx.exception), "Windows Sandbox cannot be started on this platform")


# ================================================================ is_running / stop
class IsRunningTests(SandboxTestCase):
    def test_true_while_sandbox_processes_exist(self):
        job = self.make_job()
        job.state["_launcher_proc"] = handle = mock.MagicMock(name="launcher_proc")
        self.sandbox_processes.return_value = [entry(907, "vmmemWindowsSandbox", 5.0)]
        self.assertIs(self.provider.is_running(job), True)
        handle.poll.assert_not_called()

    def test_false_when_nothing_is_left(self):
        self.assertIs(self.provider.is_running(self.make_job()), False)

    def test_a_launcher_that_is_still_running_counts(self):
        job = self.make_job()
        job.state["_launcher_proc"] = handle = mock.MagicMock(name="launcher_proc")
        handle.poll.return_value = None
        self.assertIs(self.provider.is_running(job), True)
        handle.poll.return_value = 0
        self.assertIs(self.provider.is_running(job), False)


class FakeWorld:
    """Sandbox processes that come and go on the fake clock, and psutil stand-ins that can only reach them."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.procs: dict = {}
        self.process_calls: list = []
        self.terminated: list = []
        self.killed: list = []

    def add(self, pid, name: str, create_time: float = 0.0, *, vanish_at: float | None = None, after=None,
            delay: float = 0.0, ignores_terminate: bool = False, immortal: bool = False, denied: bool = False,
            missing: bool = False) -> None:
        self.procs[pid] = {"entry": entry(pid, name, create_time), "vanish_at": vanish_at, "after": after,
                           "delay": delay, "ignores_terminate": ignores_terminate, "immortal": immortal,
                           "denied": denied, "missing": missing}

    def remove(self, pid) -> None:
        self.procs.pop(pid, None)
        for info in self.procs.values():   # e.g. the VM process ends a little after its window
            if info["after"] == pid and info["vanish_at"] is None:
                info["vanish_at"] = self.clock.now + info["delay"]

    def listing(self) -> list[dict]:
        for pid in [pid for pid, info in self.procs.items()
                    if info["vanish_at"] is not None and self.clock.now >= info["vanish_at"]]:
            self.remove(pid)
        return [dict(info["entry"]) for info in self.procs.values()]

    def process(self, pid):
        self.process_calls.append(pid)
        if pid not in self.procs or self.procs[pid]["missing"]:
            raise psutil.NoSuchProcess(pid)
        return FakeProcess(self, pid)

    def wait_procs(self, procs, timeout=None):
        if any(proc.pid in self.procs for proc in procs):
            self.clock.advance(timeout or 0.0)
        return ([proc for proc in procs if proc.pid not in self.procs],
                [proc for proc in procs if proc.pid in self.procs])


class FakeProcess:
    def __init__(self, world: FakeWorld, pid) -> None:
        self.world, self.pid = world, pid

    def _info(self) -> dict:
        info = self.world.procs.get(self.pid)
        if info is None:
            raise psutil.NoSuchProcess(self.pid)
        if info["denied"]:
            raise psutil.AccessDenied(self.pid)
        return info

    def terminate(self) -> None:
        self.world.terminated.append(self.pid)
        info = self._info()
        if not (info["ignores_terminate"] or info["immortal"]):
            self.world.remove(self.pid)

    def kill(self) -> None:
        self.world.killed.append(self.pid)
        if not self._info()["immortal"]:
            self.world.remove(self.pid)


class StopTests(SandboxTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.world = FakeWorld(self.clock)
        self.sandbox_processes.side_effect = self.world.listing
        self._patch("psutil.Process", new=self.world.process)
        self._patch("psutil.wait_procs", new=self.world.wait_procs)
        self.job = self.make_job()
        self.job.started_at = self.clock.time()
        self.t0 = self.clock.now
        self.ours = self.job.started_at + 1.5   # create time of the window this run opened

    def write_done(self, payload) -> None:
        (self.job.out_dir / "done.json").write_text(json.dumps(payload), encoding="utf-8")

    def elapsed(self) -> float:
        return self.clock.now - self.t0

    def assert_nothing_touched(self) -> None:
        self.assertEqual((self.world.process_calls, self.world.terminated, self.world.killed), ([], [], []))

    def test_never_started_returns_true_without_looking(self):
        self.job.started_at = 0.0
        self.world.add(903, "WindowsSandbox.exe", self.ours)
        self.assertTrue(self.provider.stop(self.job))
        self.sandbox_processes.assert_not_called()
        self.find_wsb_cli.assert_not_called()
        self.assertEqual(self.elapsed(), 0.0)
        self.assert_nothing_touched()

    def test_sandbox_that_is_already_gone_returns_true_at_once(self):
        self.assertTrue(self.provider.stop(self.job))
        self.assertEqual(self.sandbox_processes.call_count, 1)
        self.assertEqual(self.clock.sleeps, [])
        self.find_wsb_cli.assert_not_called()
        self.assert_nothing_touched()

    def test_guest_power_off_gets_most_of_the_timeout(self):
        self.write_done({"state": "done", "ok": True, "shutdown": True})
        self.world.add(903, "WindowsSandboxRemoteSession.exe", self.ours, vanish_at=self.t0 + 40)
        self.world.add(907, "vmmemWindowsSandbox", self.ours, vanish_at=self.t0 + 41)
        self.assertTrue(self.provider.stop(self.job, timeout=60))
        self.assertGreaterEqual(self.elapsed(), 41)
        self.assertLessEqual(self.elapsed(), 42)
        self.find_wsb_cli.assert_not_called()
        self.assert_nothing_touched()

    def test_without_a_done_file_it_closes_its_own_window_after_a_short_grace(self):
        self.world.add(903, "WindowsSandbox.exe", self.ours)
        self.world.add(907, "vmmemWindowsSandbox", self.ours, after=903, delay=2.0)
        self.assertTrue(self.provider.stop(self.job, timeout=60))
        self.assertEqual(self.world.terminated, [903])
        self.assertEqual(self.world.killed, [])
        self.assertEqual(self.world.process_calls, [903])
        self.assertAlmostEqual(self.elapsed(), 5.0)
        self.wsb_ids.assert_not_called()

    def test_done_file_without_power_off_uses_the_short_grace(self):
        self.write_done({"state": "done", "shutdown": False})
        self.world.add(903, "WindowsSandbox.exe", self.ours, vanish_at=self.t0 + 20)
        self.assertTrue(self.provider.stop(self.job, timeout=60))
        self.assertEqual(self.world.terminated, [903])
        self.assertAlmostEqual(self.elapsed(), 3.0)

    def test_wsb_cli_stops_every_listed_sandbox(self):
        self.find_wsb_cli.return_value = WSB_CLI
        self.wsb_ids.return_value = [GUID_A, GUID_B]
        self.world.add(903, "WindowsSandboxRemoteSession.exe", self.ours)
        self.world.add(907, "vmmemWindowsSandbox", self.ours, after=903, delay=1.0)

        def wsb_stop(args, timeout):
            if args[-1] == GUID_B:
                self.world.remove(903)
            return result(0)

        with mock.patch("adapt.core.utils.run_command", side_effect=wsb_stop) as run:
            self.assertTrue(self.provider.stop(self.job, timeout=60))
        self.assertEqual(run.call_args_list, [mock.call([WSB_CLI, "stop", "--id", GUID_A], timeout=30),
                                              mock.call([WSB_CLI, "stop", "--id", GUID_B], timeout=30)])
        self.wsb_ids.assert_called_once_with(WSB_CLI)
        self.assert_nothing_touched()

    def test_failed_wsb_stop_falls_back_to_closing_the_window(self):
        self.find_wsb_cli.return_value = WSB_CLI
        self.wsb_ids.return_value = [GUID_A]
        self.world.add(903, "WindowsSandboxRemoteSession.exe", self.ours)
        with mock.patch("adapt.core.utils.run_command", return_value=result(1, "", "access denied")) as run:
            self.assertTrue(self.provider.stop(self.job, timeout=60))
        run.assert_called_once_with([WSB_CLI, "stop", "--id", GUID_A], timeout=30)
        self.assertEqual(self.world.terminated, [903])
        self.assertAlmostEqual(self.elapsed(), 18.0)   # 3 s grace + 15 s after 'wsb stop'

    def test_only_windows_opened_by_this_run_are_closed(self):
        self.world.add(905, "WindowsSandboxClient.exe", self.job.started_at - 300)   # older than this run
        self.world.add(903, "WindowsSandbox.exe", self.ours)
        self.world.add(907, "vmmemWindowsSandbox", self.ours)
        self.assertFalse(self.provider.stop(self.job, timeout=60))   # the older window is still open
        self.assertEqual(self.world.terminated, [903])
        self.assertEqual(self.world.process_calls, [903])
        self.assertIn(905, self.world.procs)
        self.assertLess(self.elapsed(), 75)

    def test_window_that_ignores_the_close_request_is_forced(self):
        self.world.add(903, "WindowsSandbox.exe", self.ours, ignores_terminate=True)
        self.assertTrue(self.provider.stop(self.job, timeout=60))
        self.assertEqual((self.world.terminated, self.world.killed), ([903], [903]))

    def test_lingering_memory_process_after_the_window_closed_is_not_a_failure(self):
        self.world.add(903, "WindowsSandbox.exe", self.ours)
        self.world.add(907, "vmmemWindowsSandbox", self.ours)   # never ends by itself
        self.assertTrue(self.provider.stop(self.job, timeout=60))
        self.assertEqual(self.world.terminated, [903])
        self.assertNotIn(907, self.world.process_calls)
        self.assertIn(907, self.world.procs)
        self.assertLess(self.elapsed(), 75)

    def test_window_that_cannot_be_closed_reports_failure(self):
        self.world.add(903, "WindowsSandbox.exe", self.ours, immortal=True)
        self.assertFalse(self.provider.stop(self.job, timeout=60))
        self.assertEqual((self.world.terminated, self.world.killed), ([903], [903]))
        self.assertLess(self.elapsed(), 75)

    def test_timeout_is_clamped_to_at_least_five_seconds(self):
        self.write_done({"state": "done", "shutdown": True})
        for timeout in (0, -10, 1.0):
            with self.subTest(timeout=timeout):
                begin = self.clock.now
                self.world.add(903, "WindowsSandbox.exe", self.ours, vanish_at=begin + 3.2)
                self.assertTrue(self.provider.stop(self.job, timeout=timeout))
                self.assertAlmostEqual(self.clock.now - begin, 3.5)   # grace = 0.7 * 5 s
        self.find_wsb_cli.assert_not_called()
        self.assert_nothing_touched()

    def test_guest_powering_off_reads_the_done_file_defensively(self):
        done = self.job.out_dir / "done.json"
        self.assertIs(self.provider._guest_powering_off(self.job), False)   # no file yet
        script = self.provider.bootstrap_script()
        line = next(l for l in script.split("\r\n") if l.endswith(r"> C:\ADAPT_Out\done.json"))
        written_by_bootstrap = line[len("echo "):line.rindex("}") + 1].replace("%RC%", "1") + "\r\n"
        cases = [(json.dumps({"shutdown": True}), True), (json.dumps({"shutdown": False}), False),
                 (json.dumps({"state": "done"}), False), (json.dumps([1, 2]), False), ("{not json", False),
                 ("\ufeff" + json.dumps({"shutdown": True}), True), (written_by_bootstrap, True)]
        for text, expected in cases:
            with self.subTest(text=text[:30]):
                done.write_text(text, encoding="utf-8", newline="")
                self.assertIs(self.provider._guest_powering_off(self.job), expected)
        done.write_bytes(b" " * (MAX_DONE_BYTES + 1))
        self.assertIs(self.provider._guest_powering_off(self.job), False)

    # ------------------------------------------------------------ _close_clients
    def test_close_clients_selects_recent_client_processes_only(self):
        started = self.job.started_at
        self.world.add(901, "WindowsSandbox.exe", started - 4.9)               # just before the launch: ours
        self.world.add(903, "WindowsSandboxClient.exe", started - 5.1)         # older: not ours
        self.world.add(905, "WindowsSandboxRemoteSession.exe", started + 10)   # ours
        self.world.add(907, "vmmemWindowsSandbox", started + 1)                # VM process: never targeted
        self.world.add(909, "WindowsSandboxClient.exe", 0.0)                   # unknown create time
        self.world.add(None, "WindowsSandboxClient.exe", started + 1)          # unusable pids
        self.world.add("abc", "WindowsSandboxClient.exe", started + 1)
        self.world.add(911, "WindowsSandboxClient.exe", started + 2, missing=True)   # gone before it was opened
        self.assertEqual(self.provider._close_clients(self.job), 2)
        self.assertEqual(self.world.terminated, [901, 905])
        self.assertEqual(self.world.process_calls, [901, 905, 911])
        self.assertEqual(self.world.killed, [])
        for pid in (903, 907, 909):
            self.assertIn(pid, self.world.procs)

    def test_close_clients_without_a_start_time_only_considers_the_last_seconds(self):
        self.job.started_at = 0.0
        now = self.clock.time()
        self.world.add(901, "WindowsSandbox.exe", now - 1)
        self.world.add(903, "WindowsSandbox.exe", now - 60)
        self.assertEqual(self.provider._close_clients(self.job), 1)
        self.assertEqual(self.world.terminated, [901])

    def test_close_clients_tolerates_access_denied(self):
        self.world.add(903, "WindowsSandbox.exe", self.ours, denied=True)
        self.assertEqual(self.provider._close_clients(self.job), 1)
        self.assertEqual((self.world.terminated, self.world.killed), ([903], [903]))

    def test_close_clients_with_nothing_to_close(self):
        self.world.add(907, "vmmemWindowsSandbox", self.ours)
        self.assertEqual(self.provider._close_clients(self.job), 0)
        self.assert_nothing_touched()
        self.assertEqual(self.elapsed(), 0.0)


if __name__ == "__main__":
    unittest.main()
