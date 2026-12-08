"""Tests for the guest agent that runs inside the disposable VM (adapt/core/vm/guest.py).

Covered:

* constants - exit codes and the staging folder used inside the VM;
* ``_StatusWriter`` - the first ``status.json``, rate limiting (skipped updates are kept and written by the
  next forced or later update), plugin entries, UTF-8 output, failed writes and the heartbeat thread;
* ``_safe_child`` - paths inside the job folder, path traversal, absolute, drive-relative, UNC and device
  paths and a directory junction that leads out of the job folder;
* ``_install_sysmon`` - not provided, already installed, outside Windows Sandbox, missing or unsafe binary,
  the exact Sysmon command line, success, failure, timeout and output truncation;
* ``_disable_defender`` - not requested, refused outside Windows Sandbox, the PowerShell script and its
  arguments, the three outcomes, output truncation and quoting of the staging folder;
* ``_write_done`` / ``run_guest`` - invalid, oversized and BOM-prefixed job files, refusing to run outside a
  VM, ``allow_host``, the arguments passed to ``_run_job``, exceptions, ``done.json`` and exactly when the
  sandbox is shut down;
* ``_run_job`` with a fake analysis pipeline - forced options, the guest ``config.yaml``, the log level,
  sample checks (missing, outside the job folder, unreadable, SHA-256), ``report.json``, ``status.json``,
  ``done.json``, the guest log file, the cancel watcher (``in\\cancel.flag``), Sysmon and Defender inside the
  sandbox, crashes - and ``run_guest`` driving the real ``_run_job``;
* the command line - ``python -m adapt guest <job> --out <folder> [--allow-host]``.

Safety: nothing is executed and nothing is shut down. Every test replaces ``guest._shutdown_sandbox`` and
``logging.shutdown`` with recording mocks, makes ``guest.subprocess.Popen`` raise and turns ``run_command`` /
``run_powershell`` into mocks; the dynamic pipeline is a fake. The command line tests only pass an invalid
job, which the agent rejects before it would run anything, and the child process can never look like Windows
Sandbox because its user name is overridden.

Run with::

    python -m unittest tests.core.test_vm_guest -v
"""

from __future__ import annotations

import copy
import datetime as _dt
import inspect
import io
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt import APP_NAME, REPORT_FORMAT_VERSION, __version__, cli  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.events import EV_PLUGIN_STATUS, EV_PROGRESS  # noqa: E402
from adapt.core.filetypes import identify  # noqa: E402
from adapt.core.models import (Artifact, CommandEvent, Connection, DnsRecord, FileEvent, HttpRequest,  # noqa: E402
                               ProcessInfo, RegistryEvent, TlsSession)
from adapt.core.utils import CommandResult, hash_file  # noqa: E402
from adapt.core.vm import guest  # noqa: E402
from adapt.core.vm.exchange import (CANCEL_FILE, DONE_FILE, JOB_FILE, MAX_DONE_BYTES, MAX_STATUS_BYTES,  # noqa: E402
                                    REPORT_FILE, RESULT_DIR, SAMPLE_DIR, STATUS_FILE, build_job,
                                    read_json_limited)

#: the originals, captured before any test patches the module
REAL_RUN_JOB = guest._run_job
ORIGINAL_STATUS_WRITER = guest._StatusWriter

RUN_ID = "guest_test_run"
MAX_REPORT_BYTES = 64 * 1024 * 1024

REFUSED_MESSAGE = ("refusing to run: this computer does not look like a virtual machine. The guest agent only "
                   "runs inside a disposable VM.")
DEFENDER_FAILED = ("could not turn off real-time protection inside the VM (Tamper Protection?) - known malware "
                   "may be quarantined before it runs")
MISSING_SAMPLE = "the sample is missing from the job folder (removed by antivirus in the VM?)"
AV_HINT = " - see the vm.disable_guest_defender setting"
NO_SYSMON = {"provided": False, "installed": False, "message": "Sysmon was not provided by the host"}
NO_DEFENDER = {"requested": False, "disabled": False, "message": ""}

GUEST_ENV_KEYS = ("hostname", "username", "os_name", "os_version", "architecture", "is_admin", "is_vm", "vm_type",
                  "is_windows_sandbox", "sysmon_installed", "sysmon_running", "frozen")
SUMMARY_ZERO = {key: 0 for key in ("processes", "commands", "registry", "files", "dns", "http", "tls",
                                   "connections", "artifacts", "errors")}
DONE_KEYS = {"state", "ok", "message", "finished", "tool_version", "shutdown"}
DONE_KEYS_FINISHED = DONE_KEYS | {"report", "summary", "environment", "sysmon", "defender", "exit_reason",
                                  "duration_seconds"}
DONE_KEYS_JOB_FAILED = DONE_KEYS | {"sysmon", "defender"}
STATUS_KEYS = {"state", "percent", "stage", "message", "plugins", "pid", "started", "time"}

FAKE_TOOLS = {"tshark": r"C:\Tools\Wireshark\tshark.exe", "sysmon": None}
GUEST_TEMP = r"C:\Users\WDAGUtilityAccount\AppData\Local\Temp"
PHASE_LOGGER = "adapt.fake_guest_phase"
BAD_SAMPLE_PATHS = ("../sample.exe", "..\\sample.exe", "sample/../../x.exe", "/Windows/x.exe",
                    "\\\\server\\share\\x.exe", "C:\\Windows\\x.exe", "C:x.exe")

_MISSING = object()     # invalid-job case: the job file does not exist
_FOLDER = object()      # invalid-job case: the job path is a folder
_DROP = object()        # remove the key from the job

#: build parameters -> (job, sample file on the "host", sample name). Building a job parses the bundled
#: configuration and hashes a fresh copy of the sample (slow with real-time antivirus scanning), so every
#: distinct job is built once per run of this module; the tests always get a deep copy.
_BUILT_JOBS: dict[str, tuple[dict, Path, str]] = {}


def setUpModule() -> None:
    F.WORK.mkdir(parents=True, exist_ok=True)


def tearDownModule() -> None:
    _BUILT_JOBS.clear()
    F.cleanup()


# ----------------------------------------------------------------- helpers
def sandbox_env(**overrides) -> EnvironmentInfo:
    """What detect_environment() reports inside Windows Sandbox."""
    data = copy.deepcopy(F.GUEST_ENV)
    data.update(overrides)
    return EnvironmentInfo(**data)


def other_vm_env(**overrides) -> EnvironmentInfo:
    """A normal (not disposable) virtual machine."""
    data = dict(hostname="ANALYSIS-VM", is_admin=True, is_vm=True, vm_type="VirtualBox",
                vm_indicators=["BIOS SystemProductName = VirtualBox"])
    data.update(overrides)
    return F.host_env(**data)


def physical_env(**overrides) -> EnvironmentInfo:
    return F.host_env(**overrides)


def read_json(path: Path, limit: int = MAX_DONE_BYTES, timeout: float = 2.0) -> dict:
    """``read_json_limited`` that waits a moment for the file (None while it is being replaced)."""
    box: dict = {}

    def ready() -> bool:
        box["data"] = read_json_limited(path, limit)
        return box["data"] is not None

    if not F.wait_for(ready, timeout=timeout, step=0.01):
        raise AssertionError(f"{Path(path).name} was not written")
    return box["data"]


def live_threads(name: str) -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == name and t.is_alive()]


def built_job(*, sysmon, shutdown_when_done: bool, guest_settings, config_settings: dict) -> tuple[dict, Path, str]:
    """``build_job`` for these parameters, the way the host builds it (cached, see ``_BUILT_JOBS``)."""
    key = json.dumps([sysmon, shutdown_when_done, guest_settings, config_settings], sort_keys=True, default=str)
    cached = _BUILT_JOBS.get(key)
    if cached is None or not cached[1].is_file():
        host = F.temp_dir("guest_host")               # below F.WORK - removed by tearDownModule
        cfg = F.make_config(host, **config_settings)
        ctx = F.make_ctx(host, cfg)
        job = build_job(ctx, RUN_ID, sysmon=sysmon, shutdown_when_done=shutdown_when_done, guest=guest_settings)
        cached = _BUILT_JOBS[key] = (json.loads(json.dumps(job)), Path(ctx.sample.path), ctx.sample.name)
    job, source, name = cached
    return copy.deepcopy(job), source, name


def unused_drive():
    for letter in "QRSTUVWXYJKLMNOP":
        if not os.path.exists(f"{letter}:\\"):
            return f"{letter}:"
    return None


def _refuse_popen(*args, **kwargs):
    raise AssertionError(f"the guest agent tried to start a process: {args!r}")


class FakeToolLocator:
    def __init__(self, config) -> None:
        self.config = config

    def detect_all(self) -> dict:
        return dict(FAKE_TOOLS)


class _GuestCase(unittest.TestCase):
    """Temp folders plus the safety net every test needs (no shutdown, no processes, quiet logging)."""

    def setUp(self) -> None:
        self.tmp = F.temp_dir("guest")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.exchange = self.tmp / "exchange"
        self.in_dir = self.exchange / "in"
        self.out = self.exchange / "out"
        self.calls: list[str] = []
        self.done_at_shutdown = None
        # never shut anything down, never start a process
        self.shutdown = self.patch(guest, "_shutdown_sandbox", side_effect=self._record_shutdown)
        self.logging_shutdown = self.patch("logging.shutdown",
                                           side_effect=lambda *a, **k: self.calls.append("logging.shutdown"))
        self.patch(guest, "subprocess", new=SimpleNamespace(Popen=_refuse_popen, CREATE_NO_WINDOW=0))
        self.run_command = self.patch("adapt.core.utils.run_command",
                                      side_effect=AssertionError("run_command must not be called"))
        self.run_powershell = self.patch("adapt.core.utils.run_powershell",
                                         side_effect=AssertionError("run_powershell must not be called"))
        self._isolate_loggers()

    # ------------------------------------------------------------ plumbing
    def _record_shutdown(self) -> bool:
        self.calls.append("shutdown")
        self.done_at_shutdown = read_json_limited(self.out / DONE_FILE, MAX_DONE_BYTES)
        return True

    def _isolate_loggers(self) -> None:
        for name, handlers, level, propagate in (("adapt", [logging.NullHandler()], logging.DEBUG, False),
                                                 ("adapt.vm.guest", [], logging.NOTSET, True)):
            logger = logging.getLogger(name)
            saved = (list(logger.handlers), logger.level, logger.propagate, logger.disabled)
            self.addCleanup(self._restore_logger, logger, saved)
            logger.handlers = list(handlers)
            logger.setLevel(level)
            logger.propagate = propagate
            logger.disabled = False

    @staticmethod
    def _restore_logger(logger: logging.Logger, saved: tuple) -> None:
        logger.handlers = saved[0]
        logger.setLevel(saved[1])
        logger.propagate = saved[2]
        logger.disabled = saved[3]

    def patch(self, target, attribute=None, *, new=mock.DEFAULT, **kwargs):
        patcher = (mock.patch(target, new, **kwargs) if attribute is None
                   else mock.patch.object(target, attribute, new, **kwargs))
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def patch_environ(self, **values: str) -> None:
        patcher = mock.patch.dict(os.environ, values)
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---------------------------------------------------------------- jobs
    def make_job(self, *, copy_sample: bool = True, sysmon=None, shutdown_when_done: bool = True,
                 guest_settings=None, **config_settings) -> dict:
        """A job built by the host side (``build_job``), written to in\\job.json with the sample next to it."""
        job, self.sample_source, name = built_job(sysmon=sysmon, shutdown_when_done=shutdown_when_done,
                                                  guest_settings=guest_settings, config_settings=config_settings)
        sample_dir = self.in_dir / SAMPLE_DIR
        sample_dir.mkdir(parents=True, exist_ok=True)
        if copy_sample:
            shutil.copyfile(self.sample_source, sample_dir / name)     # as the runner stages it
        self.job_file = self.write_job(job)
        return json.loads(self.job_file.read_text(encoding="utf-8"))

    def write_job(self, job, path=None) -> Path:
        path = Path(path) if path is not None else self.in_dir / JOB_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        text = job if isinstance(job, str) else json.dumps(job, indent=2, ensure_ascii=False)
        path.write_bytes(text.encode("utf-8"))
        return path


# =============================================================== constants
class ConstantsTests(_GuestCase):
    def test_exit_codes(self):
        self.assertEqual((guest.EXIT_OK, guest.EXIT_BAD_JOB, guest.EXIT_REFUSED, guest.EXIT_ERROR), (0, 2, 3, 4))

    def test_staging_folder_inside_the_vm_is_below_the_guest_temp_folder(self):
        self.assertEqual(guest.GUEST_STAGING_DIR, r"%TEMP%\ADAPT_Staging")
        self.patch_environ(TEMP=GUEST_TEMP)
        self.assertEqual(os.path.expandvars(guest.GUEST_STAGING_DIR), GUEST_TEMP + r"\ADAPT_Staging")
        defaults = Config(user_file=self.tmp / "no_user_config.yaml")
        self.assertEqual(defaults.get_default("dynamic.staging_dir"), guest.GUEST_STAGING_DIR)


# ============================================================ status writer
class StatusWriterTests(_GuestCase):
    def setUp(self) -> None:
        super().setUp()
        self.tmp_status = self.tmp / "status_test"
        self.tmp_status.mkdir()
        self.path = self.tmp_status / STATUS_FILE

    def fake_clock(self, start: float = 1000.0) -> SimpleNamespace:
        clock = SimpleNamespace(now=start)
        self.patch(guest, "time", new=SimpleNamespace(time=lambda: clock.now))
        return clock

    def read_status(self) -> dict:
        return read_json(self.path, MAX_STATUS_BYTES)

    def stop_later(self, writer) -> None:
        def stop() -> None:
            writer.stop()
            if writer._thread is not None:
                writer._thread.join(2)
        self.addCleanup(stop)

    def test_constructor_does_not_write_and_the_first_update_writes_the_initial_document(self):
        self.fake_clock()
        writer = guest._StatusWriter(self.path)
        self.assertEqual((writer.path, writer.min_interval, writer.heartbeat), (self.path, 0.4, 2.0))
        self.assertIsNone(writer._thread)
        self.assertFalse(self.path.exists())
        writer.update()                                 # nothing was written yet -> not rate limited
        self.assertEqual(self.read_status(), {"state": "starting", "percent": 0.0, "stage": "starting",
                                              "message": "", "plugins": {}, "pid": os.getpid(),
                                              "started": 1000.0, "time": 1000.0})
        self.assertEqual([p.name for p in self.tmp_status.iterdir()], [STATUS_FILE])   # no .tmp left behind

    def test_updates_within_min_interval_are_kept_and_written_by_the_next_forced_or_later_update(self):
        clock = self.fake_clock()
        writer = guest._StatusWriter(self.path)
        writer.update(state="running", percent=10.0, message="one")
        first = self.read_status()
        self.assertEqual((first["state"], first["percent"], first["message"], first["time"]),
                         ("running", 10.0, "one", 1000.0))

        clock.now = 1000.1                              # too soon: kept in memory, not written
        writer.update(percent=20.0, message="two")
        self.assertEqual(self.read_status(), first)
        self.assertEqual((writer.data["percent"], writer.data["message"]), (20.0, "two"))

        clock.now = 1000.2                              # forced: the kept fields are written as well
        writer.update(force=True, stage="dynamic")
        second = self.read_status()
        self.assertEqual((second["percent"], second["message"], second["stage"], second["time"]),
                         (20.0, "two", "dynamic", 1000.2))

        clock.now = 1000.5                              # 0.3 s after the forced write -> skipped
        writer.update(message="three")
        self.assertEqual(self.read_status(), second)

        clock.now = 1000.65                             # 0.45 s after it -> written
        writer.update(message="four")
        third = self.read_status()
        self.assertEqual((third["message"], third["time"], third["started"]), ("four", 1000.65, 1000.0))

    def test_rate_limit_with_the_real_clock(self):
        writer = guest._StatusWriter(self.path, min_interval=0.5)
        began = time.monotonic()
        writer.update(message="one")
        writer.update(message="two")
        if time.monotonic() - began > 0.4:
            self.skipTest("this machine is too slow for a timing test")
        self.assertEqual(self.read_status()["message"], "one")
        time.sleep(0.6)
        writer.update(message="three")
        self.assertEqual(self.read_status()["message"], "three")

    def test_status_file_is_utf8_json(self):
        writer = guest._StatusWriter(self.path)
        text = "Échantillon démarré – 試料 ✓"
        writer.update(force=True, message=text)
        raw = self.path.read_bytes()
        self.assertIn(text.encode("utf-8"), raw)
        self.assertEqual(json.loads(raw.decode("utf-8"))["message"], text)
        self.assertEqual(self.read_status()["message"], text)

    def test_plugin_entries_are_recorded_and_truncated_without_writing(self):
        clock = self.fake_clock()
        writer = guest._StatusWriter(self.path)
        writer.update(force=True)
        before = self.path.read_bytes()
        writer.plugin("network", "running", "capturing")
        writer.plugin("n" * 100, "s" * 30, "m" * 400)
        writer.plugin("registry", "ok", None)
        writer.plugin(7, "ok")
        self.assertEqual(self.path.read_bytes(), before)       # plugin() never writes by itself
        self.assertEqual(writer.data["plugins"], {
            "network": {"status": "running", "message": "capturing"},
            "n" * 80: {"status": "s" * 20, "message": "m" * 300},
            "registry": {"status": "ok", "message": ""},
            "7": {"status": "ok", "message": ""},
        })
        writer.plugin("network", "ok", "1 connection")        # replaces the earlier entry
        clock.now = 1000.1
        writer.update(force=True)
        plugins = self.read_status()["plugins"]
        self.assertEqual(len(plugins), 4)
        self.assertEqual(plugins["network"], {"status": "ok", "message": "1 connection"})

    def test_heartbeat_rewrites_the_file_with_a_fresh_time_until_stopped(self):
        writer = guest._StatusWriter(self.path, heartbeat=0.05)
        writer.update(force=True, state="running", message="hello")
        first = self.read_status()
        writer.start()
        self.stop_later(writer)
        thread = writer._thread
        self.assertEqual(thread.name, "vm-status")
        self.assertTrue(thread.daemon)
        self.assertTrue(thread.is_alive())

        times = [first["time"]]

        def two_more_beats() -> bool:
            data = read_json_limited(self.path, MAX_STATUS_BYTES)
            if data and data["time"] > times[-1]:
                times.append(data["time"])
            return len(times) >= 3

        self.assertTrue(F.wait_for(two_more_beats, timeout=5), times)
        latest = self.read_status()
        self.assertEqual({k: v for k, v in latest.items() if k != "time"},
                         {k: v for k, v in first.items() if k != "time"})

        writer.stop()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        frozen = self.path.read_bytes()
        time.sleep(0.15)
        self.assertEqual(self.path.read_bytes(), frozen)

    def test_failed_write_is_ignored_and_retried_by_the_next_update(self):
        clock = self.fake_clock()
        attempts: list[str] = []
        real_write = guest.write_json_atomic

        def flaky(path, data):
            attempts.append(data["message"])
            if len(attempts) == 1:
                raise PermissionError(13, "The process cannot access the file")
            real_write(path, data)

        self.patch(guest, "write_json_atomic", new=flaky)
        writer = guest._StatusWriter(self.path)
        writer.update(force=True, message="first")             # must not raise
        self.assertFalse(self.path.exists())
        clock.now = 1000.1                                       # the failed write did not count
        writer.update(message="second")
        self.assertEqual(attempts, ["first", "second"])
        self.assertEqual(self.read_status()["message"], "second")

    def test_heartbeat_survives_failing_writes(self):
        failures: list[float] = []
        real_write = guest.write_json_atomic

        def flaky(path, data):
            if len(failures) < 2:
                failures.append(data["time"])
                raise PermissionError(13, "locked by the host")
            real_write(path, data)

        self.patch(guest, "write_json_atomic", new=flaky)
        writer = guest._StatusWriter(self.path, heartbeat=0.03)
        writer.start()
        self.stop_later(writer)
        self.assertTrue(F.wait_for(self.path.exists, timeout=5))
        self.assertEqual(len(failures), 2)
        self.assertTrue(writer._thread.is_alive())
        writer.stop()
        writer._thread.join(2)
        self.assertFalse(writer._thread.is_alive())


# ================================================================ safe child
class SafeChildTests(_GuestCase):
    def setUp(self) -> None:
        super().setUp()
        self.root = self.tmp / "in"
        (self.root / "sample").mkdir(parents=True)
        (self.root / "sample" / "a.exe").write_bytes(b"MZ")
        self.outside = self.tmp / "outside.exe"
        self.outside.write_bytes(b"MZ")
        self.resolved_root = self.root.resolve()

    def assertInside(self, result, expected=None) -> None:
        self.assertIsNotNone(result)
        self.assertTrue(result.is_absolute(), result)
        result.relative_to(self.resolved_root)          # raises ValueError when outside
        if expected is not None:
            self.assertEqual(result, expected)

    def test_relative_paths_inside_the_job_folder(self):
        a_exe = (self.root / "sample" / "a.exe").resolve()
        cases = {
            "sample/a.exe": a_exe,
            "sample\\a.exe": a_exe,
            "sample/./a.exe": a_exe,
            "sample/sub/../a.exe": a_exe,
            "./sample/a.exe": a_exe,
            "sample/not_there_yet.exe": self.resolved_root / "sample" / "not_there_yet.exe",
            "tools/Sysmon64.exe": self.resolved_root / "tools" / "Sysmon64.exe",
            "sample": self.resolved_root / "sample",
            ".": self.resolved_root,
        }
        for rel, expected in cases.items():
            with self.subTest(rel=rel):
                self.assertInside(guest._safe_child(self.root, rel), expected)

    def test_absolute_path_that_points_inside_the_job_folder_is_accepted(self):
        target = self.root / "sample" / "a.exe"
        for rel in (str(target), target.as_posix(), str(target.resolve())):
            with self.subTest(rel=rel):
                self.assertInside(guest._safe_child(self.root, rel), target.resolve())

    def test_paths_that_leave_the_job_folder_are_rejected(self):
        drive = self.resolved_root.drive
        cases = ["", "..", "..\\x", "../x", "..\\outside.exe", "sample/../../outside.exe", "sample\\..\\..\\x",
                 "/x", "\\x", "/Windows/System32/cmd.exe", "C:\\x", "C:/x", f"{drive}\\x", f"{drive}/x",
                 f"{drive}..\\x", str(self.outside), self.outside.as_posix(), str(self.tmp),
                 str(self.root) + "_sibling\\x.exe", "../in_sibling/x.exe"]
        other = unused_drive()
        if other:
            cases += [f"{other}x", f"{other}\\x", f"{other}/x", other]
        for rel in cases:
            with self.subTest(rel=rel):
                self.assertIsNone(guest._safe_child(self.root, rel))

    def test_drive_relative_path_on_the_same_drive_stays_inside(self):
        drive = self.resolved_root.drive
        self.assertEqual(guest._safe_child(self.root, f"{drive}x.exe"), self.resolved_root / "x.exe")
        result = guest._safe_child(self.root, "C:x")      # root is on C: normally -> root\x, otherwise None
        if result is not None:
            self.assertInside(result, self.resolved_root / "x")

    def test_unc_and_device_paths_are_rejected(self):
        calls: list[str] = []

        def offline_realpath(path, *args, **kwargs):   # never touches the network
            calls.append(os.fspath(path))
            return os.path.normpath(os.path.abspath(path))

        self.patch("os.path.realpath", new=offline_realpath)
        for rel in (r"\\server\share\x.exe", "//server/share/x.exe", r"\\server\share", r"\\?\C:\Windows\x.exe",
                    r"\\.\PhysicalDrive0", r"\\?\UNC\server\share\x.exe", r"\\localhost\c$\x.exe"):
            with self.subTest(rel=rel):
                self.assertIsNone(guest._safe_child(self.root, rel))
        self.assertTrue(any(c.lower().startswith(r"\\server\share") for c in calls), calls)

    def test_directory_junction_that_leads_out_of_the_job_folder_is_rejected(self):
        try:
            import _winapi
        except ImportError:  # pragma: no cover - Windows only
            self.skipTest("junctions need Windows")
        target = self.tmp / "elsewhere"
        target.mkdir()
        (target / "x.exe").write_bytes(b"MZ")
        link = self.root / "link"
        try:
            _winapi.CreateJunction(str(target), str(link))
        except OSError as exc:
            self.skipTest(f"cannot create a junction here: {exc}")
        self.addCleanup(os.rmdir, link)                # removes the junction only (runs before rmtree)
        self.assertTrue((link / "x.exe").is_file())
        self.assertIsNone(guest._safe_child(self.root, "link/x.exe"))
        self.assertIsNone(guest._safe_child(self.root, "link"))


# ============================================================ install sysmon
class InstallSysmonTests(_GuestCase):
    def setUp(self) -> None:
        super().setUp()
        tools = self.in_dir / "tools"
        tools.mkdir(parents=True)
        self.binary = tools / "Sysmon64.exe"
        self.binary.write_bytes(b"MZ fake sysmon")
        self.cfg = tools / "sysmonconfig.xml"
        self.cfg.write_text("<Sysmon schemaversion=\"4.90\"/>", encoding="utf-8")
        (self.exchange / "x.exe").write_bytes(b"MZ outside the job folder")
        (self.exchange / "outside.xml").write_text("<Sysmon/>", encoding="utf-8")
        self.out.mkdir(parents=True)
        self.status = guest._StatusWriter(self.out / STATUS_FILE)
        self.sysmon_status = self.patch("adapt.core.environment.sysmon_status",
                                        side_effect=AssertionError("sysmon_status must not be called"))
        self.spec = {"binary": "tools/Sysmon64.exe", "config": "tools/sysmonconfig.xml"}
        self.status_at_run = None

    def answer(self, result: CommandResult) -> None:
        def run(*args, **kwargs):
            self.status_at_run = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
            return result
        self.run_command.side_effect = run

    def service(self, installed: bool, name: str, running: bool) -> None:
        self.sysmon_status.side_effect = None
        self.sysmon_status.return_value = (installed, name, running)

    def install(self, spec, env=None) -> dict:
        return guest._install_sysmon(self.in_dir, {"sysmon": spec}, env or sandbox_env(), self.status)

    def assertNothingRan(self) -> None:
        self.run_command.assert_not_called()
        self.sysmon_status.assert_not_called()
        self.assertFalse((self.out / STATUS_FILE).exists())

    def test_nothing_happens_when_the_host_did_not_provide_sysmon(self):
        jobs = ({}, {"sysmon": {}}, {"sysmon": None}, {"sysmon": {"binary": ""}},
                {"sysmon": {"config": "tools/sysmonconfig.xml"}})
        for job in jobs:
            for env in (sandbox_env(), physical_env()):
                with self.subTest(job=job, env=env.hostname):
                    self.assertEqual(guest._install_sysmon(self.in_dir, job, env, self.status), NO_SYSMON)
        self.assertNothingRan()

    def test_sysmon_that_is_already_installed_is_not_installed_again(self):
        for env in (sandbox_env(sysmon_installed=True, sysmon_service="Sysmon64", sysmon_running=True),
                    other_vm_env(sysmon_installed=True, sysmon_service="Sysmon"),
                    physical_env(sysmon_installed=True, sysmon_service="Sysmon64")):
            with self.subTest(env=env.hostname):
                self.assertEqual(self.install(self.spec, env),
                                 {"provided": True, "installed": True,
                                  "message": f"already installed ({env.sysmon_service})"})
        self.assertNothingRan()

    def test_sysmon_is_only_installed_inside_windows_sandbox(self):
        for env in (other_vm_env(), physical_env(), physical_env(is_admin=True)):
            with self.subTest(env=env.hostname, admin=env.is_admin):
                self.assertEqual(self.install(self.spec, env),
                                 {"provided": True, "installed": False,
                                  "message": "Sysmon is only installed automatically inside Windows Sandbox"})
        self.assertNothingRan()

    def test_missing_or_unsafe_binary_is_never_run(self):
        for binary in ("tools/missing.exe", "..\\x.exe", "../x.exe", str(self.exchange / "x.exe"), "tools",
                       "C:\\Windows\\System32\\cmd.exe", "C:x.exe"):
            with self.subTest(binary=binary):
                self.assertEqual(self.install({"binary": binary, "config": "tools/sysmonconfig.xml"}),
                                 {"provided": True, "installed": False,
                                  "message": "Sysmon binary missing from the job folder"})
        self.assertNothingRan()

    def test_sysmon_is_installed_with_the_configuration_from_the_job(self):
        self.answer(CommandResult(0, "\r\nSystem Monitor v15.15\r\nSysmon64 installed.\r\n", ""))
        self.service(True, "Sysmon64", True)
        with self.assertLogs("adapt.vm.guest", "INFO") as logs:
            info = self.install(self.spec)
        self.run_command.assert_called_once_with(
            [str(self.binary.resolve()), "-accepteula", "-i", str(self.cfg.resolve())], timeout=120)
        self.sysmon_status.assert_called_once_with()
        self.assertEqual(info, {"provided": True, "installed": True, "message": "installed", "exit_code": 0,
                                "output": "System Monitor v15.15\r\nSysmon64 installed.", "service": "Sysmon64",
                                "running": True})
        self.assertEqual((self.status_at_run["stage"], self.status_at_run["message"]),
                         ("setup", "Installing Sysmon in the VM"))
        self.assertEqual(logs.output, ["INFO:adapt.vm.guest:Sysmon in the VM: installed"])

    def test_missing_or_unsafe_configuration_is_left_out_of_the_command_line(self):
        self.answer(CommandResult(0, "installed", ""))
        self.service(True, "Sysmon64", True)
        for config in (_DROP, "", "tools/missing.xml", "..\\outside.xml", str(self.exchange / "outside.xml"),
                       "tools"):
            with self.subTest(config=config):
                self.run_command.reset_mock()
                spec = {"binary": "tools/Sysmon64.exe"}
                if config is not _DROP:
                    spec["config"] = config
                self.assertEqual(self.install(spec)["message"], "installed")
                self.run_command.assert_called_once_with([str(self.binary.resolve()), "-accepteula", "-i"],
                                                         timeout=120)

    def test_failed_installation_reports_the_exit_code_and_output(self):
        self.answer(CommandResult(5, "Sysmon v15\r\n", "Access is denied.\r\n"))
        self.service(False, "", False)
        with self.assertLogs("adapt.vm.guest", "INFO") as logs:
            info = self.install(self.spec)
        self.assertEqual(info, {"provided": True, "installed": False, "message": "installation failed (exit code 5)",
                                "exit_code": 5, "output": "Sysmon v15\r\nAccess is denied.", "service": "",
                                "running": False})
        self.assertEqual(logs.output, ["INFO:adapt.vm.guest:Sysmon in the VM: installation failed (exit code 5)"])

    def test_timeout_is_reported_without_asking_for_the_service(self):
        self.answer(CommandResult(-1, "partial output", "", timed_out=True))
        with self.assertLogs("adapt.vm.guest", "INFO") as logs:
            info = self.install(self.spec)
        self.assertEqual(info, {"provided": True, "installed": False, "message": "Sysmon installation timed out",
                                "exit_code": -1, "output": "partial output"})
        self.sysmon_status.assert_not_called()
        self.assertEqual(logs.output, ["INFO:adapt.vm.guest:Sysmon in the VM: Sysmon installation timed out"])

    def test_long_output_keeps_the_last_1500_characters(self):
        output = "".join(f"line {i:05d}\n" for i in range(1000))
        self.answer(CommandResult(0, output, ""))
        self.service(True, "Sysmon64", True)
        info = self.install(self.spec)
        self.assertEqual(len(info["output"]), 1500)
        self.assertEqual(info["output"], output.strip()[-1500:])
        self.assertTrue(info["output"].endswith("line 00999"))


# ========================================================= disable defender
class DisableDefenderTests(_GuestCase):
    def setUp(self) -> None:
        super().setUp()
        self.patch_environ(TEMP=GUEST_TEMP)
        self.out.mkdir(parents=True)
        self.status = guest._StatusWriter(self.out / STATUS_FILE)
        self.status_at_run = None

    def answer(self, stdout: str, stderr: str = "") -> None:
        def run(*args, **kwargs):
            self.status_at_run = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
            return CommandResult(0, stdout, stderr)
        self.run_powershell.side_effect = run

    def disable(self, env=None) -> dict:
        return guest._disable_defender({"guest": {"disable_defender": True}}, env or sandbox_env(), self.status)

    def script(self) -> str:
        self.run_powershell.assert_called_once()
        args, kwargs = self.run_powershell.call_args
        self.assertEqual(kwargs, {"timeout": 90})
        self.assertEqual(len(args), 1)
        return args[0]

    def test_nothing_happens_when_not_requested(self):
        jobs = ({}, {"guest": {}}, {"guest": {"disable_defender": False}}, {"guest": {"disable_defender": None}},
                {"guest": "disable_defender"}, {"guest": ["disable_defender"]}, {"guest": None})
        for job in jobs:
            for env in (sandbox_env(), physical_env()):
                with self.subTest(job=job, env=env.hostname):
                    self.assertEqual(guest._disable_defender(job, env, self.status), NO_DEFENDER)
        self.run_powershell.assert_not_called()
        self.assertFalse((self.out / STATUS_FILE).exists())

    def test_defender_is_only_changed_inside_windows_sandbox(self):
        for label, env in (("physical", physical_env()), ("physical admin", physical_env(is_admin=True)),
                           ("other VM", other_vm_env()), ("sandbox user, not a VM", sandbox_env(is_vm=False)),
                           ("VM, not the sandbox", sandbox_env(is_windows_sandbox=False))):
            with self.subTest(env=label):
                self.assertEqual(self.disable(env), {"requested": True, "disabled": False,
                                                     "message": "Defender settings are only changed inside "
                                                                "Windows Sandbox"})
        self.run_powershell.assert_not_called()
        self.assertFalse((self.out / STATUS_FILE).exists())

    def test_real_time_protection_is_turned_off_inside_the_sandbox(self):
        self.answer("RTP=False\r\n")
        with self.assertLogs("adapt.vm.guest", "INFO") as logs:
            info = self.disable()
        self.assertEqual(info, {"requested": True, "disabled": True,
                                "message": "real-time protection turned off inside the VM", "output": "RTP=False"})
        script = self.script()
        for fragment in ("Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true "
                         "-DisableIOAVProtection $true -DisableScriptScanning $true -DisableBlockAtFirstSeen $true "
                         "-MAPSReporting Disabled -SubmitSamplesConsent NeverSend -ErrorAction Stop",
                         "catch { Write-Output ('ERROR=' + $_.Exception.Message) }",
                         "Add-MpPreference -ExclusionPath 'C:\\ADAPT_In','C:\\ADAPT_Out','" + GUEST_TEMP
                         + "\\ADAPT_Staging' -ErrorAction SilentlyContinue",
                         "Get-MpComputerStatus",
                         "Write-Output ('RTP=' + $s.RealTimeProtectionEnabled)",
                         "Write-Output 'RTP=unknown'"):
            self.assertIn(fragment, script)
        self.assertNotIn("%TEMP%", script)
        self.assertEqual((self.status_at_run["stage"], self.status_at_run["message"]),
                         ("setup", "Turning off Microsoft Defender inside the VM"))
        self.assertEqual(logs.output,
                         ["INFO:adapt.vm.guest:Defender in the VM: real-time protection turned off inside the VM"])

    def test_defender_that_is_not_active_counts_as_disabled(self):
        self.answer("RTP=unknown\r\n")
        self.assertEqual(self.disable(), {"requested": True, "disabled": True,
                                          "message": "Defender is not active inside the VM", "output": "RTP=unknown"})

    def test_failure_is_reported_with_the_output(self):
        for stdout, stderr in (("RTP=True\r\n", ""), ("ERROR=Operation failed (Tamper Protection)\r\nRTP=True", ""),
                               ("", ""), ("", "Set-MpPreference : Access denied")):
            with self.subTest(stdout=stdout, stderr=stderr):
                self.run_powershell.reset_mock()
                self.answer(stdout, stderr)
                info = self.disable()
                self.assertEqual(info, {"requested": True, "disabled": False, "message": DEFENDER_FAILED,
                                        "output": (stdout + stderr).strip()})
                self.assertTrue(info["message"].startswith("could not turn off real-time protection inside the VM"))

    def test_stderr_counts_and_the_output_keeps_the_last_1000_characters(self):
        self.answer("x" * 1500, "\r\nRTP=False\r\n")
        info = self.disable()
        self.assertTrue(info["disabled"])
        self.assertEqual(len(info["output"]), 1000)
        self.assertTrue(info["output"].endswith("x\r\nRTP=False"))

    def test_quote_in_the_temp_folder_is_escaped_for_powershell(self):
        self.patch_environ(TEMP=r"C:\Users\O'Brien\AppData\Local\Temp")
        self.answer("RTP=False")
        self.disable()
        script = self.script()
        self.assertIn(r"'C:\Users\O''Brien\AppData\Local\Temp\ADAPT_Staging'", script)
        self.assertNotIn("O'Brien", script)


# =============================================================== write done
class WriteDoneTests(_GuestCase):
    def test_done_json_fields(self):
        self.out.mkdir(parents=True)
        for state in ("done", "error", "refused", "cancelled"):
            with self.subTest(state=state):
                guest._write_done(self.out, state, f"{state} message", shutdown=True, summary={"processes": 1})
                done = read_json(self.out / DONE_FILE)
                self.assertEqual(set(done), DONE_KEYS | {"summary"})
                self.assertEqual((done["state"], done["ok"], done["message"], done["tool_version"], done["shutdown"],
                                  done["summary"]),
                                 (state, state == "done", f"{state} message", __version__, True, {"processes": 1}))
                self.assertIsNotNone(_dt.datetime.fromisoformat(done["finished"]).tzinfo)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [DONE_FILE])


# ================================================================ run_guest
class RunGuestTests(_GuestCase):
    """``run_guest`` with ``detect_environment`` and ``_run_job`` replaced."""

    def setUp(self) -> None:
        super().setUp()
        self.env = physical_env()
        self.writers: list = []
        self.run_job_calls: list = []
        self.run_job_result = 0
        self.run_job_error = None
        self.heartbeat_alive = None
        self.status_at_run_job = None
        self.done_at_run_job = None
        self.status_before_detect = None
        self.detect = self.patch("adapt.core.environment.detect_environment", side_effect=self._fake_detect)
        self.patch(guest, "_run_job", new=self._fake_run_job)
        test = self

        class RecordingStatusWriter(ORIGINAL_STATUS_WRITER):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                test.writers.append(self)

            def stop(self):
                test.calls.append("status.stop")
                super().stop()

        self.patch(guest, "_StatusWriter", new=RecordingStatusWriter)

    def _fake_detect(self):
        self.calls.append("detect")
        self.status_before_detect = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        return self.env

    def _fake_run_job(self, *args, **kwargs):
        self.calls.append("run_job")
        self.run_job_calls.append((args, kwargs))
        self.heartbeat_alive = self.writers[-1]._thread.is_alive()
        self.status_at_run_job = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.done_at_run_job = (self.out / DONE_FILE).exists()
        if self.run_job_error is not None:
            raise self.run_job_error
        return self.run_job_result

    def reset(self) -> None:
        self.calls.clear()
        self.writers.clear()
        self.run_job_calls.clear()
        self.run_job_error = None
        self.status_before_detect = self.status_at_run_job = self.heartbeat_alive = None
        self.done_at_run_job = self.done_at_shutdown = None
        for m in (self.detect, self.shutdown, self.logging_shutdown):
            m.reset_mock()

    def start_guest(self, job_path=None, *, allow_host: bool = False, verbose: bool = False, out=None) -> int:
        if out is not None:
            self.out = Path(out)
        job_path = self.job_file if job_path is None else job_path
        code = guest.run_guest(str(job_path), str(self.out), allow_host=allow_host, verbose=verbose)
        for writer in self.writers:
            self.assertIsNotNone(writer._thread, "the status heartbeat was never started")
            writer._thread.join(5)
            self.assertFalse(writer._thread.is_alive(), "the status heartbeat thread is still running")
        return code

    def run_job_arguments(self) -> dict:
        self.assertEqual(len(self.run_job_calls), 1)
        args, kwargs = self.run_job_calls[0]
        return inspect.signature(REAL_RUN_JOB).bind(*args, **kwargs).arguments

    def assertDone(self, done: dict, state: str, message: str, shutdown: bool, extra_keys=()) -> None:
        self.assertEqual(set(done), DONE_KEYS | set(extra_keys))
        self.assertEqual(done["state"], state)
        self.assertIs(done["ok"], state == "done")
        self.assertEqual(done["message"], message)
        self.assertIs(done["shutdown"], shutdown)
        self.assertEqual(done["tool_version"], __version__)
        _dt.datetime.fromisoformat(done["finished"])

    def assertStatus(self, out: Path, state: str, message: str) -> None:
        status = read_json(out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((status["state"], status["message"]), (state, message))

    # ------------------------------------------------------------ bad jobs
    def test_invalid_job_files_are_rejected_with_exit_code_2(self):
        valid = self.make_job()

        def variant(**changes) -> dict:
            job = copy.deepcopy(valid)
            for key, value in changes.items():
                if value is _DROP:
                    job.pop(key)
                else:
                    job[key] = value
            return job

        def sample_file(path: str) -> dict:
            job = copy.deepcopy(valid)
            job["sample"]["file"] = path
            return job

        cases = [
            ("missing file", _MISSING, "not an ADAPT VM job file"),
            ("empty file", "", "not an ADAPT VM job file"),
            ("not JSON", "{ this is not json", "not an ADAPT VM job file"),
            ("JSON array", "[1, 2, 3]", "job.json does not contain a JSON object"),
            ("folder", _FOLDER, "not an ADAPT VM job file"),
            ("wrong format", variant(format="adapt-report"), "not an ADAPT VM job file"),
            ("version 2", variant(version=2), "unsupported job version 2 (expected 1)"),
            ("version text", variant(version="one"), "unsupported job version 'one' (expected 1)"),
            ("no sample", variant(sample=_DROP), "job.json does not describe a sample"),
            ("empty sample file", sample_file(""), "job.json does not describe a sample"),
            ("options list", variant(options=[]), "job.json: 'options' must be an object"),
            ("config text", variant(config="x"), "job.json: 'config' must be an object"),
            ("sysmon text", variant(sysmon="tools/Sysmon64.exe"), "job.json: 'sysmon' must be an object"),
            ("guest list", variant(guest=["disable_defender"]), "job.json: 'guest' must be an object"),
        ] + [(f"sample path {p}", sample_file(p), "job.json: invalid sample path") for p in BAD_SAMPLE_PATHS]
        for index, (label, content, reason) in enumerate(cases):
            with self.subTest(label):
                self.reset()
                case_dir = self.tmp / f"case{index:02d}"
                job_path = case_dir / "in" / JOB_FILE
                if content is _FOLDER:
                    job_path.mkdir(parents=True)
                elif content is not _MISSING:
                    self.write_job(content, job_path)
                code = self.start_guest(job_path, out=case_dir / "out", allow_host=True)
                self.assertEqual(code, guest.EXIT_BAD_JOB)
                self.assertDone(read_json(self.out / DONE_FILE), "error", f"invalid job file: {reason}", False)
                self.assertStatus(self.out, "error", f"invalid job: {reason}")
                self.assertEqual(self.run_job_calls, [])
                self.assertEqual(self.calls, ["detect", "status.stop"])
                self.shutdown.assert_not_called()
                self.logging_shutdown.assert_not_called()

    def test_job_file_larger_than_the_limit_is_rejected(self):
        self.make_job()
        self.patch(guest, "MAX_JOB_BYTES", new=256)
        size = self.job_file.stat().st_size
        self.assertGreater(size, 256)
        self.assertEqual(self.start_guest(allow_host=True), guest.EXIT_BAD_JOB)
        self.assertDone(read_json(self.out / DONE_FILE), "error",
                        f"invalid job file: job.json is too large ({size} bytes, limit 256)", False)
        self.assertEqual(self.run_job_calls, [])

    def test_job_file_with_a_utf8_bom_is_accepted(self):
        job = self.make_job()
        self.job_file.write_bytes(b"\xef\xbb\xbf" + self.job_file.read_bytes())
        self.assertEqual(self.start_guest(allow_host=True), guest.EXIT_OK)
        self.assertEqual(self.run_job_arguments()["job"], job)

    def test_invalid_job_inside_the_sandbox_still_shuts_the_sandbox_down(self):
        self.env = sandbox_env()
        job_path = self.write_job('{"format": "not-an-adapt-job", "version": 1}')
        self.assertEqual(self.start_guest(job_path), guest.EXIT_BAD_JOB)
        done = read_json(self.out / DONE_FILE)
        self.assertDone(done, "error", "invalid job file: not an ADAPT VM job file", True)
        self.assertEqual(self.calls, ["detect", "status.stop", "logging.shutdown", "shutdown"])
        self.shutdown.assert_called_once_with()
        self.assertEqual(self.done_at_shutdown, done)      # done.json was complete before the shutdown

    # ------------------------------------------------------- VM detection
    def test_refuses_to_run_on_a_computer_that_is_not_a_vm(self):
        self.make_job()
        envs = (("physical", physical_env()), ("physical admin", physical_env(is_admin=True)),
                ("sandbox user, not a VM", sandbox_env(is_vm=False)))
        for index, (label, env) in enumerate(envs):
            with self.subTest(env=label):
                self.reset()
                self.env = env
                code = self.start_guest(out=self.tmp / f"refused{index}")
                self.assertEqual(code, guest.EXIT_REFUSED)
                self.assertDone(read_json(self.out / DONE_FILE), "refused", REFUSED_MESSAGE, False)
                self.assertStatus(self.out, "refused", REFUSED_MESSAGE)
                self.assertEqual(self.run_job_calls, [])
                self.assertEqual(self.calls, ["detect", "status.stop"])
                self.shutdown.assert_not_called()

    def test_allow_host_runs_the_job_on_a_physical_computer(self):
        job = self.make_job()
        self.assertEqual(self.start_guest(allow_host=True, verbose=True), guest.EXIT_OK)
        args = self.run_job_arguments()
        self.assertEqual(args["job"], job)
        self.assertEqual(args["in_dir"], self.in_dir)
        self.assertEqual(args["out"], self.out)
        self.assertIs(args["env"], self.env)
        self.assertEqual(len(self.writers), 1)
        status = args["status"]
        self.assertIs(status, self.writers[0])
        self.assertEqual((status.path, status.min_interval, status.heartbeat), (self.out / STATUS_FILE, 0.4, 2.0))
        self.assertIs(args["allow_host"], True)
        self.assertIs(args["verbose"], True)
        self.assertTrue(self.heartbeat_alive)
        self.assertEqual((self.status_at_run_job["state"], self.status_at_run_job["message"]),
                         ("starting", "Guest agent started"))
        self.assertFalse(self.done_at_run_job)
        self.assertFalse((self.out / DONE_FILE).exists())  # _run_job writes done.json, run_guest does not
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop"])
        self.shutdown.assert_not_called()

    def test_inside_another_vm_the_job_runs_and_its_exit_code_is_returned(self):
        self.env = other_vm_env()
        self.make_job()
        self.run_job_result = guest.EXIT_ERROR
        self.assertEqual(self.start_guest(), guest.EXIT_ERROR)
        args = self.run_job_arguments()
        self.assertIs(args["allow_host"], False)
        self.assertIs(args["verbose"], False)
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop"])
        self.shutdown.assert_not_called()

    def test_out_folder_is_created_and_status_written_before_the_environment_is_checked(self):
        self.make_job()
        out = self.tmp / "deep" / "nested" / "out"
        self.assertEqual(self.start_guest(out=out, allow_host=True), guest.EXIT_OK)
        self.assertTrue(out.is_dir())
        status = self.status_before_detect
        self.assertEqual(set(status), STATUS_KEYS)
        self.assertEqual({k: status[k] for k in ("state", "percent", "stage", "message", "plugins", "pid")},
                         {"state": "starting", "percent": 0.0, "stage": "starting", "message": "Guest agent started",
                          "plugins": {}, "pid": os.getpid()})

    # ------------------------------------------------------------ shutdown
    def test_sandbox_is_shut_down_after_the_job(self):
        self.make_job()
        for result in (guest.EXIT_OK, guest.EXIT_ERROR):
            with self.subTest(result=result):
                self.reset()
                self.env = sandbox_env()
                self.run_job_result = result
                self.assertEqual(self.start_guest(out=self.tmp / f"out{result}"), result)
                self.assertEqual(self.calls, ["detect", "run_job", "status.stop", "logging.shutdown", "shutdown"])
                self.shutdown.assert_called_once_with()
                self.logging_shutdown.assert_called_once_with()

    def test_shutdown_when_done_false_keeps_the_sandbox_running(self):
        self.env = sandbox_env()
        self.make_job(shutdown_when_done=False)
        self.assertEqual(self.start_guest(), guest.EXIT_OK)
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop"])
        self.shutdown.assert_not_called()
        self.logging_shutdown.assert_not_called()

    def test_missing_shutdown_when_done_means_shut_down(self):
        self.env = sandbox_env()
        job = self.make_job()
        del job["shutdown_when_done"]
        self.write_job(job)
        self.assertEqual(self.start_guest(), guest.EXIT_OK)
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop", "logging.shutdown", "shutdown"])

    def test_never_shuts_down_outside_windows_sandbox(self):
        self.make_job()
        envs = (("other VM", other_vm_env()), ("sandbox user, not a VM", sandbox_env(is_vm=False)),
                ("physical", physical_env()), ("physical admin", physical_env(is_admin=True)))
        for index, (label, env) in enumerate(envs):
            for fail in (False, True):
                with self.subTest(env=label, fail=fail):
                    self.reset()
                    self.env = env
                    self.run_job_error = RuntimeError("boom") if fail else None
                    code = self.start_guest(out=self.tmp / f"never{index}{int(fail)}", allow_host=True)
                    self.assertEqual(code, guest.EXIT_ERROR if fail else guest.EXIT_OK)
                    if fail:
                        self.assertIs(read_json(self.out / DONE_FILE)["shutdown"], False)
                    self.assertEqual(self.calls, ["detect", "run_job", "status.stop"])
                    self.shutdown.assert_not_called()
                    self.logging_shutdown.assert_not_called()

    # ---------------------------------------------------------- exceptions
    def test_exception_in_the_job_is_reported_in_done_json(self):
        self.env = other_vm_env()
        self.make_job()
        self.run_job_error = RuntimeError("boom")
        with self.assertLogs("adapt.vm.guest", "ERROR") as logs:
            code = self.start_guest()
        self.assertEqual(code, guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertDone(done, "error", "guest agent failed: boom", False, extra_keys=("details",))
        self.assertIn("Traceback (most recent call last)", done["details"])
        self.assertTrue(done["details"].endswith("RuntimeError: boom\n"), done["details"])
        self.assertLessEqual(len(done["details"]), 4000)
        self.assertStatus(self.out, "error", "boom")
        self.assertEqual(len(logs.records), 1)
        record = logs.records[0]
        self.assertEqual(record.getMessage(), "Guest agent failed")
        self.assertIsNotNone(record.exc_info)
        self.assertIs(record.exc_info[1], self.run_job_error)
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop"])

    def test_traceback_in_done_json_is_limited_to_4000_characters(self):
        self.env = other_vm_env()
        self.make_job()
        self.run_job_error = RuntimeError("x" * 5000)
        with self.assertLogs("adapt.vm.guest", "ERROR"):
            self.assertEqual(self.start_guest(), guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual(done["details"], "x" * 3999 + "\n")
        self.assertEqual(done["message"], "guest agent failed: " + "x" * 5000)   # the message is not shortened

    def test_exception_inside_the_sandbox_writes_done_json_before_shutting_down(self):
        self.env = sandbox_env()
        self.make_job()
        self.run_job_error = RuntimeError("boom")
        with self.assertLogs("adapt.vm.guest", "ERROR"):
            self.assertEqual(self.start_guest(), guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertDone(done, "error", "guest agent failed: boom", True, extra_keys=("details",))
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop", "logging.shutdown", "shutdown"])
        self.assertEqual(self.done_at_shutdown, done)

    def test_exception_with_shutdown_when_done_false_keeps_the_sandbox_running(self):
        self.env = sandbox_env()
        self.make_job(shutdown_when_done=False)
        self.run_job_error = RuntimeError("boom")
        with self.assertLogs("adapt.vm.guest", "ERROR"):
            self.assertEqual(self.start_guest(), guest.EXIT_ERROR)
        self.assertDone(read_json(self.out / DONE_FILE), "error", "guest agent failed: boom", False,
                        extra_keys=("details",))
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop"])

    def test_failure_to_write_done_json_after_an_exception_is_swallowed(self):
        self.env = sandbox_env()
        self.make_job()
        self.run_job_error = RuntimeError("boom")
        write_done = self.patch(guest, "_write_done", side_effect=OSError("disk full"))
        with self.assertLogs("adapt.vm.guest", "ERROR"):
            self.assertEqual(self.start_guest(), guest.EXIT_ERROR)
        write_done.assert_called_once()
        call = write_done.call_args
        self.assertEqual(call.args, (self.out, "error", "guest agent failed: boom"))
        self.assertEqual(set(call.kwargs), {"details", "shutdown"})
        self.assertIs(call.kwargs["shutdown"], True)
        self.assertFalse((self.out / DONE_FILE).exists())
        self.assertEqual(self.calls, ["detect", "run_job", "status.stop", "logging.shutdown", "shutdown"])


# ================================================================== run_job
class RunJobTests(_GuestCase):
    """The real ``_run_job`` with a fake ``AnalysisPipeline`` (nothing is executed)."""

    def setUp(self) -> None:
        super().setUp()
        self.pipelines: list = []
        self.pipeline_error = None
        self.phase = self.full_phase
        self.ctx = None
        self.status = None
        self.status_during_phase = None
        self.data_during_phase = None
        test = self

        class FakePipeline:
            def __init__(self, config, **kwargs):
                if test.pipeline_error is not None:
                    raise test.pipeline_error
                self.config = config
                self.kwargs = kwargs
                test.pipelines.append(self)

            def run_dynamic_phase(self, ctx):
                test.ctx = ctx
                test.phase(ctx)

        self.patch("adapt.core.pipeline.AnalysisPipeline", new=FakePipeline)
        self.patch("adapt.core.tools.ToolLocator", new=FakeToolLocator)
        self.setup_logging = self.patch("adapt.core.logsetup.setup_logging")
        self.detect = mock.Mock(name="detect_environment",
                                side_effect=AssertionError("detect_environment must not be called"))
        self.detect.cache_clear = mock.Mock(name="cache_clear",
                                            side_effect=AssertionError("cache_clear must not be called"))
        self.patch("adapt.core.environment.detect_environment", new=self.detect)

    def run_job(self, job: dict, env=None, *, allow_host: bool = False, verbose: bool = False) -> int:
        self.out.mkdir(parents=True, exist_ok=True)
        self.status = ORIGINAL_STATUS_WRITER(self.out / STATUS_FILE)
        self.env = env or other_vm_env()
        code = REAL_RUN_JOB(job, self.in_dir, self.out, self.env, self.status, allow_host, verbose)
        self.assertNoWatcher()
        return code

    def assertNoWatcher(self) -> None:
        self.assertTrue(F.wait_for(lambda: not live_threads("vm-cancel"), timeout=5),
                        "the cancel watcher thread is still running")

    def full_phase(self, ctx) -> None:
        """A pretend dynamic phase: progress events, log lines and some results."""
        self.status_during_phase = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        ctx.bus.emit(EV_PROGRESS, sample_index=0, sample_count=1, percent=50, stage="dynamic",
                     message="Sample running (pid 4242)")
        ctx.bus.emit(EV_PLUGIN_STATUS, sample_index=0, plugin="network", category="dynamic", status="running",
                     message="capturing")
        if self.status is not None:
            self.data_during_phase = copy.deepcopy(self.status.data)
        logging.getLogger(PHASE_LOGGER).warning("fake dynamic phase warning")
        logging.getLogger(PHASE_LOGGER).debug("fake dynamic phase debug line")
        rep = ctx.report
        rep.processes.append(ProcessInfo(pid=4242, ppid=1000, name="sample.exe"))
        rep.commands.extend(CommandEvent(kind="process", command=f"cmd.exe /c echo {i}") for i in range(2))
        rep.registry.extend(RegistryEvent(action="value_set", key=f"HKCU\\Software\\Test\\{i}") for i in range(3))
        rep.files.extend(FileEvent(action="created", path=f"C:\\Users\\Public\\f{i}.txt") for i in range(4))
        rep.network.dns.extend(DnsRecord(query=f"host{i}.example.com") for i in range(5))
        rep.network.http.extend(HttpRequest(method="GET", host="example.com", uri=f"/p{i}") for i in range(6))
        rep.network.tls.extend(TlsSession(sni=f"tls{i}.example.com") for i in range(7))
        rep.network.connections.extend(Connection(protocol="tcp", dst_ip=f"203.0.113.{i}") for i in range(8))
        rep.artifacts.extend(Artifact(kind="log", path=f"artifact{i}.log") for i in range(9))
        for i in range(10):
            rep.add_error(f"plugin{i}", "failed")
        rep.dynamic["execution"] = {"exit_reason": "all_exited"}

    def guest_log(self) -> Path:
        return self.out / RESULT_DIR / "artifacts" / "logs" / "vm_guest.log"

    def release_leaked_watchers(self) -> None:
        """Stop cancel watchers that _run_job left running (the cancel flag makes them return)."""
        leaked = live_threads("vm-cancel")
        if not leaked:
            return
        try:
            self.in_dir.mkdir(parents=True, exist_ok=True)
            (self.in_dir / CANCEL_FILE).write_text("stop", encoding="utf-8")
        except OSError:
            pass
        for thread in leaked:
            thread.join(5)

    # ------------------------------------------------------------- options
    def test_options_are_forced_to_a_dynamic_only_run(self):
        base = self.make_job()
        base["options"].update(static=True, dynamic=False, output_dir=r"D:\host\reports", vm_mode="always",
                               allow_physical_host=True, timeout=7, bogus_option="ignored")
        for allow_host in (False, True):
            with self.subTest(allow_host=allow_host):
                self.ctx = None
                self.out = self.tmp / f"out_{allow_host}"
                self.assertEqual(self.run_job(copy.deepcopy(base), allow_host=allow_host), guest.EXIT_OK)
                opts = self.ctx.options
                self.assertEqual((opts.static, opts.dynamic, opts.output_dir, opts.vm_mode, opts.allow_physical_host,
                                  opts.timeout), (False, True, "", "never", allow_host, 7))
                self.assertFalse(hasattr(opts, "bogus_option"))
                self.assertEqual(self.ctx.report.meta["options"], opts.to_dict())

    def test_pipeline_and_context_are_wired_to_the_job(self):
        job = self.make_job()
        job["file_type"] = {"description": "PE32+ executable (console) x86-64", "category": "pe"}
        job["pe_exports"] = ["DllMain", 7]
        self.assertEqual(self.run_job(job), guest.EXIT_OK)
        self.assertEqual(len(self.pipelines), 1)
        pipeline, ctx = self.pipelines[0], self.ctx
        self.assertIs(pipeline.config, ctx.config)
        self.assertEqual(set(pipeline.kwargs), {"bus", "cancel", "environment"})
        self.assertIs(pipeline.kwargs["bus"], ctx.bus)
        self.assertIs(pipeline.kwargs["cancel"], ctx.cancel)
        self.assertIs(pipeline.kwargs["environment"], self.env)
        self.assertIs(ctx.environment, self.env)
        self.assertIsInstance(ctx.tools, FakeToolLocator)
        self.assertIs(ctx.tools.config, ctx.config)
        self.assertEqual(ctx.output_dir, self.out / RESULT_DIR)

        sample_path = (self.in_dir / SAMPLE_DIR / "sample.exe").resolve()
        s, spec = ctx.report.sample, job["sample"]
        self.assertEqual(s.path, str(sample_path))
        for key in ("name", "size", "md5", "sha1", "sha256", "file_type", "category", "extension", "mime"):
            self.assertEqual(getattr(s, key), spec[key], key)
        head = sample_path.read_bytes()[:65536]
        self.assertEqual(ctx.shared["file_head"], head)
        self.assertEqual(ctx.shared["filetype"], identify(sample_path, head))
        self.assertEqual(ctx.shared["pe_exports"], ["DllMain", "7"])

        meta = ctx.report.meta
        self.assertEqual((meta["tool"], meta["tool_version"], meta["analysis_id"], meta["vm_guest"]),
                         (APP_NAME, __version__, job["analysis_id"], True))
        self.assertEqual(meta["host"], self.env.to_dict())
        self.assertEqual(meta["file_type"], job["file_type"])
        self.assertEqual(meta["tools"], FAKE_TOOLS)
        self.assertLessEqual(_dt.datetime.fromisoformat(meta["started"]), _dt.datetime.fromisoformat(meta["finished"]))
        self.assertGreaterEqual(meta["duration_seconds"], 0)
        self.assertEqual(ctx.report.report_version, REPORT_FORMAT_VERSION)
        self.assertEqual(read_json(self.out / RESULT_DIR / REPORT_FILE, MAX_REPORT_BYTES), ctx.report.to_dict())

    def test_analysis_id_falls_back_to_the_run_id(self):
        base = self.make_job()
        cases = (("empty", {"analysis_id": ""}, RUN_ID), ("missing", {"analysis_id": _DROP}, RUN_ID),
                 ("both empty", {"analysis_id": "", "run_id": ""}, ""))
        for index, (label, changes, expected) in enumerate(cases):
            with self.subTest(label):
                job = copy.deepcopy(base)
                for key, value in changes.items():
                    if value is _DROP:
                        job.pop(key)
                    else:
                        job[key] = value
                self.out = self.tmp / f"id{index}"
                self.assertEqual(self.run_job(job), guest.EXIT_OK)
                self.assertEqual(self.ctx.report.meta["analysis_id"], expected)

    def test_sample_description_falls_back_to_the_file_itself(self):
        job = self.make_job()
        path = self.in_dir / SAMPLE_DIR / "Dropper.EXE"
        shutil.copyfile(self.sample_source, path)
        job["sample"].update(file="sample/Dropper.EXE", name="", size=0, file_type="", category="", extension="",
                             mime="")
        self.assertEqual(self.run_job(job), guest.EXIT_OK)
        s = self.ctx.report.sample
        resolved = path.resolve()
        self.assertEqual((s.path, s.name, s.size, s.file_type, s.category, s.extension, s.mime),
                         (str(resolved), "Dropper.EXE", resolved.stat().st_size, "", "unknown", ".exe", ""))
        hashes = hash_file(resolved, ("md5", "sha1", "sha256"))
        self.assertEqual((s.md5, s.sha1, s.sha256), (hashes["md5"], hashes["sha1"], hashes["sha256"]))

    def test_guest_configuration_file_and_log_level(self):
        job = self.make_job(general__log_level="WARNING", dynamic__staging_dir=r"D:\HostOnly\Staging")
        original = copy.deepcopy(job)
        self.assertNotIn("staging_dir", job["config"].get("dynamic", {}))     # host-only, never sent
        self.assertEqual(self.run_job(job), guest.EXIT_OK)
        cfg_path = self.out / "guest" / "config.yaml"
        expected = copy.deepcopy(job["config"])
        expected.setdefault("dynamic", {})["staging_dir"] = guest.GUEST_STAGING_DIR
        self.assertEqual(yaml.safe_load(cfg_path.read_text(encoding="utf-8")), expected)
        self.assertEqual(job, original)                                        # the job is not modified
        config = self.ctx.config
        self.assertEqual(Path(config.user_file), cfg_path)
        self.assertEqual(config.get("dynamic.staging_dir"), r"%TEMP%\ADAPT_Staging")
        self.assertEqual(config.get("general.log_level"), "WARNING")
        self.setup_logging.assert_called_once_with("WARNING", console=True)

    # ------------------------------------------------------------- results
    def test_results_status_and_done_json_after_a_finished_run(self):
        job = self.make_job()
        with self.assertLogs("adapt.vm.guest", "INFO") as logs:
            code = self.run_job(job)
        self.assertEqual(code, guest.EXIT_OK)
        self.assertEqual(logs.output, [f"INFO:adapt.vm.guest:{APP_NAME} {__version__} guest agent - job {RUN_ID}",
                                       "INFO:adapt.vm.guest:Guest agent finished: dynamic analysis finished"])
        during = self.status_during_phase
        self.assertEqual({k: during[k] for k in ("state", "percent", "stage", "message")},
                         {"state": "running", "percent": 31, "stage": "dynamic", "message": "Dynamic analysis"})
        plugins = {"network": {"status": "running", "message": "capturing"}}
        data = self.data_during_phase
        self.assertEqual({k: data[k] for k in ("state", "percent", "stage", "message", "plugins")},
                         {"state": "running", "percent": 50.0, "stage": "dynamic",
                          "message": "Sample running (pid 4242)", "plugins": plugins})

        final = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual(set(final), STATUS_KEYS)
        self.assertEqual({k: final[k] for k in ("state", "percent", "stage", "message", "plugins")},
                         {"state": "done", "percent": 75, "stage": "collect", "message": "dynamic analysis finished",
                          "plugins": plugins})

        report = read_json(self.out / RESULT_DIR / REPORT_FILE, MAX_REPORT_BYTES)
        self.assertEqual(report["sample"]["sha256"], job["sample"]["sha256"])
        self.assertEqual(len(report["network"]["connections"]), 8)

        done = read_json(self.out / DONE_FILE)
        self.assertEqual(set(done), DONE_KEYS_FINISHED)
        self.assertEqual((done["state"], done["ok"], done["message"], done["tool_version"], done["report"]),
                         ("done", True, "dynamic analysis finished", __version__, "result/report.json"))
        self.assertEqual(done["summary"], {"processes": 1, "commands": 2, "registry": 3, "files": 4, "dns": 5,
                                           "http": 6, "tls": 7, "connections": 8, "artifacts": 9, "errors": 10})
        self.assertEqual(done["environment"], {k: getattr(self.env, k) for k in GUEST_ENV_KEYS})
        self.assertEqual((done["sysmon"], done["defender"]), (NO_SYSMON, NO_DEFENDER))
        self.assertEqual(done["exit_reason"], "all_exited")
        self.assertIs(done["shutdown"], False)
        self.assertGreaterEqual(done["duration_seconds"], 0)
        _dt.datetime.fromisoformat(done["finished"])
        self.setup_logging.assert_called_once_with("INFO", console=True)
        self.assertEqual(self.calls, [])                  # _run_job itself never shuts anything down

    def test_guest_log_file_collects_the_dynamic_phase_only(self):
        job = self.make_job()
        adapt_logger = logging.getLogger("adapt")
        handlers_before = list(adapt_logger.handlers)
        self.assertEqual(self.run_job(job), guest.EXIT_OK)
        text = self.guest_log().read_text(encoding="utf-8")
        self.assertIn(f"[WARNING] {PHASE_LOGGER}: fake dynamic phase warning", text)
        self.assertIn(f"[DEBUG] {PHASE_LOGGER}: fake dynamic phase debug line", text)
        self.assertNotIn("guest agent - job", text)
        self.assertNotIn("Guest agent finished", text)
        self.assertEqual(adapt_logger.handlers, handlers_before)
        self.guest_log().unlink()                         # the file handler was closed

    def test_skipped_dynamic_phase_and_verbose_logging(self):
        job = self.make_job()

        def phase(ctx):
            ctx.report.dynamic["execution"] = {"skipped": True, "reason": "unsupported file type"}

        self.phase = phase
        self.assertEqual(self.run_job(job, verbose=True), guest.EXIT_OK)
        self.setup_logging.assert_called_once_with("DEBUG", console=True)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual((done["state"], done["ok"], done["message"], done["exit_reason"]),
                         ("done", True, "dynamic analysis skipped in the VM: unsupported file type", ""))
        self.assertEqual(done["summary"], SUMMARY_ZERO)

    # -------------------------------------------------------------- cancel
    def test_cancel_flag_from_the_host_stops_the_run(self):
        job = self.make_job()
        seen = {}

        def phase(ctx):
            (self.in_dir / CANCEL_FILE).write_text("stop", encoding="utf-8")
            began = time.monotonic()
            seen["cancelled"] = ctx.cancel.wait(5)
            seen["delay"] = time.monotonic() - began
            seen["status"] = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)

        self.phase = phase
        self.assertEqual(self.run_job(job), guest.EXIT_OK)
        self.assertTrue(seen["cancelled"])
        self.assertLess(seen["delay"], 3)
        self.assertEqual(seen["status"]["message"], "Stop requested by the host")
        self.assertIn("[WARNING] adapt.vm.guest: The host asked to stop the run",
                      self.guest_log().read_text(encoding="utf-8"))
        done = read_json(self.out / DONE_FILE)
        self.assertEqual((done["state"], done["ok"], done["message"], done["exit_reason"]),
                         ("cancelled", False, "stopped by the host", ""))
        final = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((final["state"], final["percent"], final["message"]), ("cancelled", 75, "stopped by the host"))

    def test_cancel_watcher_runs_only_while_the_phase_runs(self):
        job = self.make_job()
        seen = {}

        def phase(ctx):
            seen["watchers"] = len(live_threads("vm-cancel"))
            seen["cancelled"] = ctx.cancel.wait(0.7)

        self.phase = phase
        self.assertEqual(self.run_job(job), guest.EXIT_OK)      # run_job checks that the watcher stopped
        self.assertEqual(seen, {"watchers": 1, "cancelled": False})
        self.assertEqual(read_json(self.out / DONE_FILE)["state"], "done")

    def test_cancel_watcher_stops_when_setting_up_the_phase_fails(self):
        # Regression: _run_job used to start the "vm-cancel" watcher thread before AnalysisPipeline(...),
        # ToolLocator(...), AnalysisContext(...), identify(...), tools.detect_all() and logging.FileHandler(...) were
        # created, but stop_watch was only set in the try/finally that followed them. If one of those calls raised,
        # the daemon thread kept polling in\cancel.flag every 0.5 s for the rest of the process (and could still
        # rewrite status.json after done.json was written). The watcher is now started inside the try.
        job = self.make_job()
        self.pipeline_error = RuntimeError("pipeline setup failed")
        self.addCleanup(self.release_leaked_watchers)     # runs before the temp folder is removed
        with self.assertRaisesRegex(RuntimeError, "pipeline setup failed"):
            self.run_job(job)
        self.assertTrue(F.wait_for(lambda: not live_threads("vm-cancel"), timeout=1.0),
                        "the cancel watcher thread is still running after _run_job failed")

    def test_cancel_watcher_has_stopped_when_run_job_returns(self):
        # The finally joins the watcher, so it cannot rewrite status.json after the final status update.
        job = self.make_job()
        self.out.mkdir(parents=True, exist_ok=True)
        status = ORIGINAL_STATUS_WRITER(self.out / STATUS_FILE)
        code = REAL_RUN_JOB(job, self.in_dir, self.out, other_vm_env(), status, False, False)
        self.assertEqual(code, guest.EXIT_OK)
        self.assertEqual(live_threads("vm-cancel"), [])
        self.assertEqual(read_json(self.out / DONE_FILE)["state"], "done")

    # -------------------------------------------------------------- sample
    def test_missing_sample_fails_with_an_antivirus_hint(self):
        job = self.make_job(copy_sample=False)
        self.assertEqual(self.run_job(job), guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual(set(done), DONE_KEYS_JOB_FAILED)
        self.assertEqual((done["state"], done["ok"], done["message"], done["shutdown"], done["tool_version"]),
                         ("error", False, MISSING_SAMPLE + AV_HINT, False, __version__))
        self.assertEqual((done["sysmon"], done["defender"]), (NO_SYSMON, NO_DEFENDER))
        status = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((status["state"], status["message"]), ("error", MISSING_SAMPLE + AV_HINT))
        self.assertEqual(self.pipelines, [])
        self.assertFalse((self.out / RESULT_DIR).exists())
        self.assertTrue((self.out / "guest" / "config.yaml").is_file())

    def test_sample_path_outside_the_job_folder_counts_as_missing(self):
        job = self.make_job()
        shutil.copyfile(self.sample_source, self.exchange / "outside.exe")
        job["sample"]["file"] = "../outside.exe"
        self.assertEqual(self.run_job(job), guest.EXIT_ERROR)
        self.assertEqual(read_json(self.out / DONE_FILE)["message"], MISSING_SAMPLE + AV_HINT)
        self.assertEqual(self.pipelines, [])

    def test_sample_that_does_not_match_the_host_sha256_is_not_run(self):
        job = self.make_job()
        job["sample"]["sha256"] = "0" * 64
        self.assertEqual(self.run_job(job), guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual((done["state"], done["message"]),
                         ("error", "the sample inside the VM does not match the host's SHA-256"))
        self.assertEqual(self.pipelines, [])

    def test_sha256_comparison_ignores_case_and_is_skipped_without_a_hash(self):
        base = self.make_job()
        for index, value in enumerate((base["sample"]["sha256"].upper(), "", None)):
            with self.subTest(sha256=value):
                job = copy.deepcopy(base)
                job["sample"]["sha256"] = value
                self.out = self.tmp / f"sha{index}"
                self.assertEqual(self.run_job(job), guest.EXIT_OK)

    def test_unreadable_sample_fails_with_an_antivirus_hint(self):
        job = self.make_job()
        self.patch("adapt.core.utils.hash_file", side_effect=PermissionError(13, "Access is denied"))
        self.assertEqual(self.run_job(job), guest.EXIT_ERROR)
        self.assertEqual(read_json(self.out / DONE_FILE)["message"],
                         "cannot read the sample inside the VM (blocked by antivirus in the VM?): "
                         "[Errno 13] Access is denied" + AV_HINT)
        self.assertEqual(self.pipelines, [])

    # ------------------------------------------------- sandbox: defender
    def test_defender_turned_off_in_the_sandbox_removes_the_antivirus_hint(self):
        job = self.make_job(copy_sample=False, guest_settings={"disable_defender": True})
        self.run_powershell.side_effect = None
        self.run_powershell.return_value = CommandResult(0, "RTP=False\r\n", "")
        self.assertEqual(self.run_job(job, env=sandbox_env()), guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual(done["message"], MISSING_SAMPLE)
        self.assertEqual(done["defender"], {"requested": True, "disabled": True, "output": "RTP=False",
                                            "message": "real-time protection turned off inside the VM"})
        self.assertIs(done["shutdown"], True)
        self.run_powershell.assert_called_once()
        self.assertEqual(self.calls, [])

    # --------------------------------------------------- sandbox: sysmon
    def test_sysmon_installed_in_the_sandbox_refreshes_the_environment(self):
        job = self.make_job(sysmon={"binary": "tools/Sysmon64.exe", "config": "tools/missing.xml"})
        (self.in_dir / "tools").mkdir()
        binary = self.in_dir / "tools" / "Sysmon64.exe"
        binary.write_bytes(b"MZ fake sysmon")
        self.run_command.side_effect = None
        self.run_command.return_value = CommandResult(0, "System Monitor installed.", "")
        self.patch("adapt.core.environment.sysmon_status", return_value=(True, "Sysmon64", True))
        env = sandbox_env()
        refreshed = sandbox_env(sysmon_installed=True, sysmon_service="Sysmon64", sysmon_running=True)
        order: list[str] = []
        self.detect.cache_clear.side_effect = lambda: order.append("cache_clear")
        self.detect.side_effect = lambda: order.append("detect") or refreshed

        self.assertEqual(self.run_job(job, env=env), guest.EXIT_OK)
        self.assertEqual(order, ["cache_clear", "detect"])
        self.run_command.assert_called_once_with([str(binary.resolve()), "-accepteula", "-i"], timeout=120)
        self.assertIs(self.pipelines[0].kwargs["environment"], refreshed)
        self.assertIs(self.ctx.environment, refreshed)
        self.assertEqual(self.ctx.report.meta["host"], refreshed.to_dict())
        done = read_json(self.out / DONE_FILE)
        self.assertEqual(done["sysmon"], {"provided": True, "installed": True, "message": "installed", "exit_code": 0,
                                          "output": "System Monitor installed.", "service": "Sysmon64",
                                          "running": True})
        self.assertEqual((done["environment"]["sysmon_installed"], done["environment"]["sysmon_running"]),
                         (True, True))
        self.assertIs(done["shutdown"], True)
        self.assertEqual(self.calls, [])

    def test_sysmon_already_installed_in_the_sandbox_is_not_reinstalled(self):
        env = sandbox_env(sysmon_installed=True, sysmon_service="Sysmon64", sysmon_running=True)
        job = self.make_job(sysmon={"binary": "tools/Sysmon64.exe"})
        self.assertEqual(self.run_job(job, env=env), guest.EXIT_OK)
        self.run_command.assert_not_called()
        self.detect.assert_not_called()
        self.detect.cache_clear.assert_not_called()
        self.assertIs(self.ctx.environment, env)
        self.assertEqual(read_json(self.out / DONE_FILE)["sysmon"],
                         {"provided": True, "installed": True, "message": "already installed (Sysmon64)"})

    # ------------------------------------------------------------- crashes
    def test_exception_in_the_dynamic_phase_propagates_and_cleans_up(self):
        job = self.make_job()

        def phase(ctx):
            logging.getLogger(PHASE_LOGGER).warning("about to crash")
            raise RuntimeError("phase crashed")

        self.phase = phase
        adapt_logger = logging.getLogger("adapt")
        handlers_before = list(adapt_logger.handlers)
        with self.assertRaisesRegex(RuntimeError, "phase crashed"):
            self.run_job(job)
        self.assertEqual(adapt_logger.handlers, handlers_before)
        self.assertNoWatcher()
        self.assertFalse((self.out / RESULT_DIR / REPORT_FILE).exists())
        self.assertFalse((self.out / DONE_FILE).exists())
        self.assertIn("about to crash", self.guest_log().read_text(encoding="utf-8"))
        self.guest_log().unlink()                         # the file handler was closed

    # ------------------------------------------- run_guest + real _run_job
    def test_run_guest_with_the_real_job_runner_inside_the_sandbox(self):
        env = sandbox_env()
        self.detect.side_effect = lambda: env
        self.make_job()
        with self.assertLogs("adapt.vm.guest", "INFO"):
            code = guest.run_guest(str(self.job_file), str(self.out))
        self.assertEqual(code, guest.EXIT_OK)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual(set(done), DONE_KEYS_FINISHED)
        self.assertEqual((done["state"], done["ok"], done["message"], done["shutdown"]),
                         ("done", True, "dynamic analysis finished", True))
        self.assertEqual(self.calls, ["logging.shutdown", "shutdown"])
        self.assertEqual(self.done_at_shutdown, done)
        final = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((final["state"], final["percent"], final["stage"]), ("done", 75, "collect"))
        self.assertIs(self.ctx.environment, env)
        self.assertIs(self.ctx.options.allow_physical_host, False)
        self.assertTrue(F.wait_for(lambda: not live_threads("vm-status") and not live_threads("vm-cancel"), 5))

    def test_run_guest_reports_a_crash_of_the_dynamic_phase_and_shuts_the_sandbox_down(self):
        env = sandbox_env()
        self.detect.side_effect = lambda: env
        self.make_job()

        def phase(ctx):
            raise RuntimeError("phase crashed")

        self.phase = phase
        with self.assertLogs("adapt.vm.guest", "ERROR") as logs:
            code = guest.run_guest(str(self.job_file), str(self.out))
        self.assertEqual(code, guest.EXIT_ERROR)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual(set(done), DONE_KEYS | {"details"})
        self.assertEqual((done["state"], done["ok"], done["message"], done["shutdown"]),
                         ("error", False, "guest agent failed: phase crashed", True))
        self.assertTrue(done["details"].endswith("RuntimeError: phase crashed\n"), done["details"])
        self.assertEqual(self.calls, ["logging.shutdown", "shutdown"])
        self.assertEqual(self.done_at_shutdown, done)
        status = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((status["state"], status["message"]), ("error", "phase crashed"))
        self.assertEqual([r.getMessage() for r in logs.records], ["Guest agent failed"])
        self.assertTrue(F.wait_for(lambda: not live_threads("vm-status") and not live_threads("vm-cancel"), 5))


# ============================================================= command line
class CommandLineTests(_GuestCase):
    BAD_JOB = '{"format": "not-an-adapt-job", "version": 1}'

    def setUp(self) -> None:
        super().setUp()
        self.job_path = self.write_job(self.BAD_JOB)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, PYTHONPATH=str(F.ROOT), PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
                   LOGNAME="adapt_guest_cli_test")      # getpass.getuser() -> never the sandbox account
        return subprocess.run([sys.executable, "-m", "adapt", *args], cwd=str(F.ROOT), env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=120,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def test_guest_command_rejects_an_invalid_job_with_exit_code_2(self):
        res = self.run_cli("guest", str(self.job_path), "--out", str(self.out))
        self.assertEqual(res.returncode, guest.EXIT_BAD_JOB, res.stdout + res.stderr)
        done = read_json(self.out / DONE_FILE)
        self.assertEqual((done["state"], done["ok"], done["message"], done["shutdown"], done["tool_version"]),
                         ("error", False, "invalid job file: not an ADAPT VM job file", False, __version__))
        status = read_json(self.out / STATUS_FILE, MAX_STATUS_BYTES)
        self.assertEqual((status["state"], status["message"]), ("error", "invalid job: not an ADAPT VM job file"))

    def test_allow_host_option_is_accepted(self):
        out = self.tmp / "out_allow_host"
        res = self.run_cli("guest", str(self.job_path), "--out", str(out), "--allow-host")
        self.assertEqual(res.returncode, guest.EXIT_BAD_JOB, res.stdout + res.stderr)
        self.assertNotIn("unrecognized arguments", res.stderr)
        self.assertNotIn("usage:", res.stderr)
        self.assertEqual(read_json(out / DONE_FILE)["state"], "error")

    def test_main_passes_the_options_to_run_guest(self):
        run_guest = self.patch("adapt.core.vm.guest.run_guest", return_value=7)
        self.assertEqual(cli.main(["-v", "guest", str(self.job_path), "--out", str(self.out), "--allow-host"]), 7)
        run_guest.assert_called_once_with(str(self.job_path), str(self.out), allow_host=True, verbose=True)
        run_guest.reset_mock()
        self.assertEqual(cli.main(["guest", "job.json", "--out", "exchange_out"]), 7)
        run_guest.assert_called_once_with("job.json", "exchange_out", allow_host=False, verbose=False)

    def test_out_option_is_required(self):
        run_guest = self.patch("adapt.core.vm.guest.run_guest", return_value=0)
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            cli.main(["guest", str(self.job_path)])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--out", stderr.getvalue())
        run_guest.assert_not_called()


if __name__ == "__main__":
    unittest.main()
