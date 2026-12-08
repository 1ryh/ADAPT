"""Process tracker and executor tests: job object tracking, the polling fallback,
console handling and cleanup.

Only benign programs are started (cmd.exe, whoami.exe, ping.exe to 127.0.0.1
and the test's own Python interpreter). Every test stops its tracker and kills
what it started.

    python -m unittest tests.core.test_process_tracker -v
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import psutil

from adapt.core import _jobobject, executor
from adapt.core.executor import LaunchPlan
from adapt.core.pipeline import AnalysisPipeline, is_adapt_helper
from adapt.core.process_tracker import SOURCE_JOB, SOURCE_POLL, ProcessTracker

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
CMD = os.path.join(SYSTEM32, "cmd.exe")


def _plan(command: str) -> LaunchPlan:
    # list2cmdline quotes the command; cmd /c strips the outer quotes again because of the special characters
    return LaunchPlan("cmd", [CMD, "/d", "/c", command], cwd=SYSTEM32, new_console=False)


def _wait(predicate, timeout: float, step: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


def _named(tracker: ProcessTracker, name: str) -> list:
    return [p for p in tracker.processes(only_tree=True) if (p.name or "").lower() == name]


def _kill_quietly(pids) -> None:
    for pid in pids:
        try:
            psutil.Process(pid).kill()
        except psutil.Error:
            pass


def _busy_threads(test: unittest.TestCase, count: int):
    """Start ``count`` threads that keep asking for the GIL (like busy monitors); returns a function stopping them."""
    stop = threading.Event()

    def busy() -> None:
        x = 0
        while not stop.is_set():
            for i in range(20000):
                x += i * i

    threads = [threading.Thread(target=busy, name=f"busy-{i}", daemon=True) for i in range(count)]
    for thread in threads:
        thread.start()

    def stop_all() -> None:
        stop.set()
        for thread in threads:
            thread.join(5)

    test.addCleanup(stop_all)
    return stop_all


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class JobTrackingTests(unittest.TestCase):
    def _tracker(self, **kwargs) -> ProcessTracker:
        tracker = ProcessTracker(**kwargs)
        tracker.start()
        self.addCleanup(self._cleanup, tracker)
        return tracker

    @staticmethod
    def _cleanup(tracker: ProcessTracker) -> None:
        try:
            tracker.kill_all()  # the production clean-up path (job first, then the remaining tree PIDs)
        finally:
            tracker.stop()

    def _launch(self, tracker: ProcessTracker, command: str, job: bool = True) -> int:
        pid = executor.launch(_plan(command), on_created=tracker.attach if job else None)
        self.assertGreater(pid, 0)
        tracker.add_root(pid)
        return pid

    def test_job_records_children_that_polling_misses(self):
        # polling every 5 s cannot see whoami.exe (it lives for a few dozen milliseconds)
        tracker = self._tracker(poll_interval=5.0, use_job=True)
        root = self._launch(tracker, "whoami >nul & whoami /user >nul")
        self.assertTrue(_wait(tracker.all_exited, 20), "the sample tree did not finish")
        tracker.stop()

        whoami = _named(tracker, "whoami.exe")
        self.assertEqual(len(whoami), 2, [(p.pid, p.name, p.sources, p.command_line)
                                          for p in tracker.processes(only_tree=True)])
        for proc in whoami:
            self.assertTrue(proc.in_tree)
            self.assertIn(SOURCE_JOB, proc.sources)
            self.assertEqual(proc.ppid, root)
            self.assertEqual(proc.exit_code, 0)
            self.assertTrue(proc.end_time)
            self.assertTrue(proc.image.lower().endswith("whoami.exe"), proc.image)
        # the command line is read when the job reports the process; it is almost always still readable
        self.assertTrue(any("whoami" in p.command_line.lower() for p in whoami),
                        [p.command_line for p in whoami])

        root_info = tracker.get(root)
        self.assertIsNotNone(root_info)
        self.assertTrue(root_info.is_root)
        self.assertEqual(root_info.exit_code, 0)
        self.assertIn("whoami", root_info.command_line.lower())

        summary = tracker.job_summary()
        self.assertTrue(summary["enabled"])
        self.assertTrue(summary["active"])
        self.assertEqual(summary["attached"], 1)
        self.assertGreaterEqual(summary["missed_by_polling"], 2)
        self.assertGreaterEqual(summary["notifications"]["new"], 3)
        self.assertGreaterEqual(summary["notifications"]["empty"], 1)
        self.assertEqual(summary["error"], "")

    def test_sample_is_resumed_and_exit_code_recorded(self):
        tracker = self._tracker(poll_interval=0.1, use_job=True)
        root = self._launch(tracker, "exit 7")
        self.assertTrue(_wait(tracker.all_exited, 15), "the sample did not exit")
        info = tracker.get(root)
        self.assertIsNotNone(info, "a sample that exits immediately must still be recorded")
        self.assertEqual(info.exit_code, 7)
        self.assertIn(SOURCE_JOB, info.sources)
        self.assertTrue(info.is_root)
        self.assertIn("exit 7", info.command_line)

    def test_polling_fallback_without_job(self):
        tracker = self._tracker(poll_interval=0.05, use_job=False)
        root = self._launch(tracker, "ping -n 2 127.0.0.1 >nul", job=False)
        self.assertFalse(tracker.attach(root))
        self.assertTrue(_wait(tracker.all_exited, 20), "the sample tree did not finish")
        tracker.stop()
        ping = _named(tracker, "ping.exe")
        self.assertEqual(len(ping), 1)
        self.assertEqual(ping[0].sources, [SOURCE_POLL])
        self.assertEqual(ping[0].ppid, root)
        self.assertTrue(ping[0].in_tree)
        summary = tracker.job_summary()
        self.assertFalse(summary["enabled"])
        self.assertFalse(summary["active"])
        self.assertNotIn("notifications", summary)

    def test_kill_all_terminates_the_job(self):
        tracker = self._tracker(poll_interval=0.1, use_job=True)
        root = self._launch(tracker, "ping -n 30 127.0.0.1 >nul")
        self.assertTrue(_wait(lambda: bool(_named(tracker, "ping.exe")), 10), "ping.exe was not recorded")
        ping_pid = _named(tracker, "ping.exe")[0].pid
        killed = tracker.kill_all()
        self.assertIn(root, killed)
        self.assertIn(ping_pid, killed)
        self.assertTrue(_wait(tracker.all_exited, 10), "the job members are still running")
        self.assertEqual(tracker.get(root).exit_code, 1)  # TerminateJobObject exit code
        self.assertEqual(tracker.get(ping_pid).exit_code, 1)

    def test_attach_refuses_excluded_and_system_pids(self):
        tracker = self._tracker(poll_interval=1.0, use_job=True, exclude_pids={1234567})
        for pid in (0, 4, os.getpid(), 1234567):
            self.assertFalse(tracker.attach(pid), pid)
        self.assertEqual(tracker.job_summary()["attached"], 0)

    def test_attach_after_stop_is_refused(self):
        tracker = self._tracker(poll_interval=1.0, use_job=True)
        tracker.stop()
        pid = executor.launch(_plan("exit 0"))
        try:
            self.assertFalse(tracker.attach(pid))
        finally:
            _kill_quietly([pid])

    def test_command_lines_of_quick_children_while_other_threads_are_busy(self):
        # a script's children often live for 20-50 ms: the job reader must capture their command line at once,
        # even while other threads (busy monitors) compete for the GIL
        stop_busy = _busy_threads(self, 2)
        commands = []
        for i in range(3):
            commands += ["whoami /user >nul", f"reg query HKCU\\Environment /v ADAPTNoSuchValue{i} >nul 2>&1",
                         f"cmd /d /c exit {i + 3}"]
        commands.append("whoami >nul")
        tracker = self._tracker(poll_interval=5.0, use_job=True)
        root = self._launch(tracker, " & ".join(commands))
        self.assertTrue(_wait(tracker.all_exited, 30), "the sample tree did not finish")
        stop_busy()
        tracker.stop()

        procs = [p for p in tracker.processes(only_tree=True) if (p.name or "").lower() != "conhost.exe"]
        details = [(p.pid, p.name, p.sources, p.command_line) for p in procs]
        self.assertEqual(len(_named(tracker, "whoami.exe")), 4, details)
        self.assertEqual(len(_named(tracker, "reg.exe")), 3, details)
        self.assertEqual(len(_named(tracker, "cmd.exe")), 4, details)  # the root and its three children
        for proc in procs:
            self.assertIn(SOURCE_JOB, proc.sources, details)
            if proc.pid != root:
                self.assertEqual(proc.ppid, root, details)
        missing = [p for p in procs if not p.command_line]
        self.assertLessEqual(len(missing), 1, details)  # before the fix, a third of them were lost under load
        for proc in procs:
            if proc.command_line and proc.pid != root:
                self.assertIn(proc.name.lower()[:-4], proc.command_line.lower(), details)
        for proc in _named(tracker, "reg.exe"):
            if proc.command_line:
                self.assertIn(r"query hkcu\environment /v adaptnosuchvalue", proc.command_line.lower(), details)

    def test_switch_interval_is_lowered_only_while_the_job_is_active(self):
        before = sys.getswitchinterval()
        self.assertGreater(before, 0.001, "an earlier test left the switch interval lowered")
        tracker = self._tracker(poll_interval=1.0, use_job=True)
        self.assertEqual(sys.getswitchinterval(), before)  # no job yet
        self._launch(tracker, "exit 0")
        self.assertLess(sys.getswitchinterval(), 0.001)
        self.assertTrue(_wait(tracker.all_exited, 15), "the sample did not exit")
        tracker.stop()
        self.assertTrue(tracker.stopped)
        self.assertEqual(sys.getswitchinterval(), before)
        tracker.stop()  # idempotent: must not restore anything twice
        self.assertEqual(sys.getswitchinterval(), before)

    def test_two_trackers_share_the_lowered_interval(self):
        before = sys.getswitchinterval()
        first = self._tracker(poll_interval=1.0, use_job=True)
        second = self._tracker(poll_interval=1.0, use_job=True)
        self._launch(first, "exit 0")
        self._launch(second, "exit 0")
        lowered = sys.getswitchinterval()
        self.assertLess(lowered, 0.001)
        self.assertTrue(_wait(lambda: first.all_exited() and second.all_exited(), 15), "the samples did not exit")
        first.stop()
        self.assertEqual(sys.getswitchinterval(), lowered)  # the second tracker still reads its job
        second.stop()
        self.assertEqual(sys.getswitchinterval(), before)

    def test_fast_switching_can_be_turned_off(self):
        before = sys.getswitchinterval()
        tracker = self._tracker(poll_interval=1.0, use_job=True, fast_switching=False)
        root = self._launch(tracker, "exit 0")
        self.assertEqual(sys.getswitchinterval(), before)
        self.assertTrue(_wait(tracker.all_exited, 15), "the sample did not exit")
        tracker.stop()
        self.assertIn(SOURCE_JOB, tracker.get(root).sources)
        self.assertEqual(sys.getswitchinterval(), before)

    def test_stop_without_start_records_nothing(self):
        tracker = ProcessTracker(poll_interval=1.0)
        tracker.stop()
        tracker.stop()
        self.assertTrue(tracker.stopped)
        self.assertEqual(tracker.processes(), [])  # no final poll: every running process would look new
        self.assertTrue(tracker.all_exited())

    def test_all_exited_waits_for_queued_job_notifications(self):
        tracker = ProcessTracker(poll_interval=1.0)
        self.assertTrue(tracker.all_exited())
        with tracker._pending_lock:
            tracker._job_pending[4242] = 1  # reported by the job, not inspected by the worker yet
        self.assertFalse(tracker.all_exited())


class PipelineSafetyNetTests(unittest.TestCase):
    def test_a_failed_dynamic_phase_still_stops_the_tracker(self):
        for kill_after in (True, False):
            tracker = mock.Mock(stopped=False)
            ctx = SimpleNamespace(tracker=tracker, options=SimpleNamespace(kill_after=kill_after))
            AnalysisPipeline._release_tracker(ctx)
            tracker.stop.assert_called_once_with()
            self.assertEqual(tracker.kill_all.called, kill_after)

    def test_nothing_to_do_after_a_normal_run(self):
        tracker = mock.Mock(stopped=True)
        AnalysisPipeline._release_tracker(SimpleNamespace(tracker=tracker, options=SimpleNamespace(kill_after=True)))
        tracker.stop.assert_not_called()
        tracker.kill_all.assert_not_called()
        AnalysisPipeline._release_tracker(SimpleNamespace(tracker=None, options=None))  # no dynamic phase


class AdaptHelperProcessTests(unittest.TestCase):
    """ADAPT's own helpers (Frida's idund.exe, ...) are kept apart from the other processes started."""

    def test_own_helpers_are_recognised(self):
        own = os.getpid()
        for name in ("idund.exe", "IDUND.EXE", "dumpcap.exe", "frida-helper-64.exe"):
            self.assertTrue(is_adapt_helper(SimpleNamespace(name=name, ppid=own)), name)
        self.assertTrue(is_adapt_helper(SimpleNamespace(name="tshark.exe", ppid=1234), own_pid=1234))

    def test_lookalikes_stay_visible(self):
        own = os.getpid()
        self.assertFalse(is_adapt_helper(SimpleNamespace(name="idund.exe", ppid=own + 4)))  # another tool's idund
        self.assertFalse(is_adapt_helper(SimpleNamespace(name="payload.exe", ppid=own)))  # spoofed parent
        self.assertFalse(is_adapt_helper(SimpleNamespace(name="", ppid=own)))
        self.assertFalse(is_adapt_helper(SimpleNamespace(name=None, ppid=None)))
        self.assertFalse(is_adapt_helper(object()))


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class ExecutorSuspendTests(unittest.TestCase):
    def test_on_created_runs_while_suspended(self):
        seen: dict = {}

        def on_created(pid: int) -> None:
            seen["pid"] = pid
            seen["status"] = psutil.Process(pid).status()
            seen["cmdline"] = " ".join(psutil.Process(pid).cmdline())
            seen["handle"] = _jobobject.open_process(pid)  # keeps the exit code readable

        pid = executor.launch(_plan("exit 3"), on_created=on_created)
        handle = seen.get("handle", 0)
        self.addCleanup(_jobobject.close_handle, handle)
        self.assertEqual(seen.get("pid"), pid)
        self.assertEqual(seen.get("status"), psutil.STATUS_STOPPED)
        self.assertIn("exit 3", seen.get("cmdline", ""))
        self.assertTrue(handle)
        self.assertTrue(_wait(lambda: _jobobject.has_exited(handle), 15), "the sample was not resumed")
        self.assertEqual(_jobobject.process_basics(handle)["exit_code"], 3)

    def test_callback_errors_do_not_block_the_sample(self):
        handles: list = []

        def boom(pid: int) -> None:
            handles.append(_jobobject.open_process(pid))
            raise RuntimeError("callback failure")

        with self.assertLogs("adapt.executor", level="WARNING"):
            executor.launch(_plan("exit 4"), on_created=boom)
        self.assertTrue(handles and handles[0])
        self.addCleanup(_jobobject.close_handle, handles[0])
        self.assertTrue(_wait(lambda: _jobobject.has_exited(handles[0]), 15), "the sample was not resumed")
        self.assertEqual(_jobobject.process_basics(handles[0])["exit_code"], 4)


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class ExecutorConsoleTests(unittest.TestCase):
    def test_console_plans_do_not_redirect_standard_handles(self):
        calls: list = []

        class FakePopen:
            def __init__(self, argv, **kwargs):
                calls.append(kwargs)
                self.pid = 4242

        with mock.patch.object(executor.subprocess, "Popen", FakePopen):
            executor.launch(LaunchPlan("cmd", [CMD, "/c", "sample.bat"], new_console=True))
            executor.launch(LaunchPlan("direct", ["gui_sample.exe"], new_console=False))
        console, gui = calls
        self.assertTrue(console["creationflags"] & executor.CREATE_NEW_CONSOLE)
        self.assertFalse(gui["creationflags"] & executor.CREATE_NEW_CONSOLE)
        for key in ("stdin", "stdout", "stderr"):
            # a windowed ADAPT.exe has no standard handles: redirecting only some of them would hand
            # the sample a broken pipe for the others (cmd.exe then aborts a batch file at its first echo)
            self.assertNotIn(key, console)
            self.assertIs(gui[key], subprocess.DEVNULL)

    def test_console_sample_writes_to_its_own_console(self):
        folder = Path(tempfile.mkdtemp(prefix="adapt_console_t_"))
        self.addCleanup(shutil.rmtree, folder, True)
        seen = folder / "seen.txt"
        code = ("import sys; open(sys.argv[1], 'w').write(' '.join(str(bool(s) and s.isatty()) "
                "for s in (sys.stdout, sys.stderr)))")
        plan = LaunchPlan("direct", [sys.executable, "-c", code, str(seen)], cwd=str(folder), new_console=True)
        handles: list = []
        pid = executor.launch(plan, on_created=lambda p: handles.append(_jobobject.open_process(p)))
        self.assertTrue(handles and handles[0], "could not open the sample process")
        self.addCleanup(_jobobject.close_handle, handles[0])
        finished = _wait(lambda: _jobobject.has_exited(handles[0]), 30)
        if not finished:
            try:  # the venv's python.exe is a launcher: kill the interpreter it started as well
                _kill_quietly([c.pid for c in psutil.Process(pid).children(recursive=True)] + [pid])
            except psutil.Error:
                pass
        self.assertTrue(finished, "the console sample did not finish")
        self.assertTrue(_wait(seen.exists, 5), "the console sample did not run")
        self.assertEqual(seen.read_text(), "True True")  # stdout and stderr are its console, not ADAPT's pipes


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class JobObjectPrimitiveTests(unittest.TestCase):
    def test_empty_job_open_and_close(self):
        job = _jobobject.ProcessJob()
        self.assertFalse(job.closed)
        self.assertEqual(job.pids(), [])
        job.close()
        job.close()  # idempotent
        self.assertTrue(job.closed)
        self.assertEqual(job.pids(), [])
        self.assertFalse(job.terminate())
        with self.assertRaises(OSError):
            job.assign(os.getpid())

    def test_process_basics_of_a_running_process(self):
        me = psutil.Process()
        handle = _jobobject.open_process(me.pid)
        self.assertTrue(handle)
        try:
            basics = _jobobject.process_basics(handle)
        finally:
            _jobobject.close_handle(handle)
        self.assertTrue(basics["image"].lower().endswith(".exe"), basics["image"])
        self.assertTrue(os.path.isabs(basics["image"]), basics["image"])
        self.assertEqual(basics["ppid"], me.ppid())
        self.assertAlmostEqual(basics["create_time"], me.create_time(), delta=0.01)
        self.assertIsNone(basics["exit_code"])
        self.assertEqual(basics["exit_time"], 0.0)
        self.assertFalse(_jobobject.has_exited(0))

    def test_process_basics_after_exit(self):
        handles: list = []
        executor.launch(_plan("exit 5"), on_created=lambda pid: handles.append(_jobobject.open_process(pid)))
        handle = handles[0] if handles else 0
        self.assertTrue(handle, "could not open the child process")
        try:
            self.assertTrue(_wait(lambda: _jobobject.has_exited(handle), 15))
            basics = _jobobject.process_basics(handle)
        finally:
            _jobobject.close_handle(handle)
        self.assertEqual(basics["exit_code"], 5)
        self.assertGreater(basics["create_time"], 0)
        self.assertGreaterEqual(basics["exit_time"], basics["create_time"])
        self.assertEqual(basics["image"].lower(), CMD.lower())  # NT path converted back to a drive path
        self.assertEqual(basics["ppid"], os.getpid())

    def test_nt_to_dos_path(self):
        drive = os.path.splitdrive(SYSTEM32)[0].upper()  # "C:"
        buf = ctypes.create_unicode_buffer(1024)
        self.assertTrue(ctypes.windll.kernel32.QueryDosDeviceW(drive, buf, len(buf)))
        device = buf.value  # \Device\HarddiskVolumeN
        self.assertEqual(_jobobject.nt_to_dos_path(device + r"\Windows\notepad.exe").lower(),
                         (drive + r"\Windows\notepad.exe").lower())
        self.assertEqual(_jobobject.nt_to_dos_path(r"C:\already\dos.exe"), r"C:\already\dos.exe")
        self.assertEqual(_jobobject.nt_to_dos_path(r"\Device\NoSuchDevice42\x.exe"), r"\Device\NoSuchDevice42\x.exe")

    def test_command_line_and_user_of_a_running_process(self):
        me = psutil.Process()
        handle = _jobobject.open_process(me.pid)
        self.assertTrue(handle)
        try:
            raw = _jobobject.command_line(handle)
            user = _jobobject.process_user(handle)
        finally:
            _jobobject.close_handle(handle)
        self.assertTrue(raw)
        self.assertEqual(_jobobject.split_command_line(raw), me.cmdline())  # the same split psutil uses
        self.assertEqual(user, me.username())
        self.assertIsNone(_jobobject.command_line(0))
        self.assertEqual(_jobobject.process_user(0), "")

    def test_command_line_is_gone_after_exit_but_the_user_is_not(self):
        seen: dict = {}

        def on_created(pid: int) -> None:
            seen["handle"] = _jobobject.open_process(pid)
            seen["cmdline"] = _jobobject.command_line(seen["handle"])  # still suspended

        executor.launch(_plan("exit 6"), on_created=on_created)
        handle = seen.get("handle", 0)
        self.assertTrue(handle, "could not open the child process")
        self.addCleanup(_jobobject.close_handle, handle)
        self.assertIn("exit 6", seen.get("cmdline") or "")
        self.assertTrue(_wait(lambda: _jobobject.has_exited(handle), 15), "the child did not exit")
        self.assertIsNone(_jobobject.command_line(handle))  # it lived in the process's memory
        self.assertEqual(_jobobject.process_user(handle), psutil.Process().username())  # the token is kept

    def test_split_command_line(self):
        self.assertEqual(_jobobject.split_command_line('a "b c" d'), ["a", "b c", "d"])
        self.assertEqual(_jobobject.split_command_line(r'"C:\Program Files\x.exe" /k "q\"uote"'),
                         [r"C:\Program Files\x.exe", "/k", 'q"uote'])
        self.assertEqual(_jobobject.split_command_line(""), [])
        self.assertEqual(_jobobject.split_command_line("   "), [])  # never the path of this executable


if __name__ == "__main__":
    unittest.main()
