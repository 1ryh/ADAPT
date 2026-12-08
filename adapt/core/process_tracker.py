"""Tracks the process tree spawned by the analysed sample.

Two mechanisms feed the tracker, and each covers the other's blind spots:

* **Job object** (``use_job``, on by default). The pipeline creates the sample
  suspended, :meth:`ProcessTracker.attach` puts it into a private Windows job
  object, and only then is the sample resumed. Windows adds every descendant to
  the job and reports its creation and exit through an I/O completion port. This
  records even processes that live for a few milliseconds (``whoami.exe`` or
  ``curl.exe`` run by a script), almost always with their command line. See
  :mod:`adapt.core._jobobject`.

  The command line is the one detail that disappears with the process, so the
  job's reader thread does nothing but open the new process and read its command
  line (well under a millisecond) before it queues the notification. A second
  thread inspects the queued processes in order. One slow inspection therefore
  never delays the capture of the next process: a script's children often live
  for only 20-50 ms.

  The reader also needs the GIL first. By default a thread waits 5 ms before it
  asks for it, and on Windows that wait lasts until the next timer tick
  (15.6 ms), so with a few busy threads (an API trace of a chatty sample) the
  reader could be late by more than a child's lifetime. While the job is active
  the tracker therefore lowers the interpreter's switch interval below 1 ms,
  which CPython rounds down to no wait at all (``fast_switching``,
  ``dynamic.job_fast_switching``). It costs CPU time only while two or more
  ADAPT threads compete for the GIL, and :meth:`ProcessTracker.stop` restores it.
* **Polling** the process list (every 100 ms by default) records every process
  created during the analysis window. It sees what the job cannot: processes
  that broke away from the job, and processes started indirectly (WMI, the task
  scheduler, services) whose parent chain does not lead back to the sample.

A process belongs to the sample's tree when

* it is a registered root (the process ADAPT launched), or
* it is (or was) a member of the job, or
* its parent belongs to the tree, or
* it was *adopted*: its image/command line references a watched path (the
  sample or a file it dropped), or it was spawned by ``wmiprvse.exe`` while
  the sample was alive (WMI based execution breaks the parent chain).

Other monitors use :meth:`ProcessTracker.is_tracked` to attribute events to
the sample, and the pipeline uses :meth:`kill_all` to clean up.

Limits of the job object: a sample can detect it (``IsProcessInJob``), and these
processes never become members: those started through WMI, the task scheduler
or a service, those created with ``CREATE_BREAKAWAY_FROM_JOB`` (UAC elevation
does this), and those created with a spoofed parent
(``PROC_THREAD_ATTRIBUTE_PARENT_PROCESS``). Polling and adoption remain the
fallback for them. ``dynamic.job_tracking: false`` turns the job off; the sample
is then started without the brief suspension.
"""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

import psutil

from adapt.core import _jobobject
from adapt.core.models import ProcessInfo, ts_to_iso
from adapt.core.utils import run_command

log = logging.getLogger("adapt.tracker")

WMI_HOSTS = {"wmiprvse.exe"}
INDIRECT_LAUNCHERS = {"wmiprvse.exe", "svchost.exe", "taskeng.exe", "taskhostw.exe", "services.exe", "explorer.exe"}

SOURCE_POLL = "psutil"
SOURCE_JOB = "job"

# psutil and GetProcessTimes return the same creation time (bit for bit). A small slack absorbs float noise
# without ever merging a process with a later one that reused its PID.
_SAME_PROCESS_SLACK = 0.002
# a process that no snapshot ever listed (job member without a handle, or registered while another poll ran)
# is considered gone once it is missing from a snapshot taken this long after its registration
_UNLISTED_GRACE = 0.5
# how long stop() waits for queued job notifications to be processed
_JOB_DRAIN_TIMEOUT = 30.0
# switch interval while a job is read (see the module docstring): anything below 1 ms means no wait on Windows
_FAST_SWITCH_INTERVAL = 0.0005
_switch_lock = threading.Lock()
_switch_users = 0                         # trackers whose job is active
_switch_saved: Optional[float] = None     # interval to restore, if it was lowered


def _fast_switching(enable: bool) -> None:
    """Lower the interpreter's switch interval while at least one tracker reads a job (reference counted)."""
    global _switch_users, _switch_saved
    with _switch_lock:
        if enable:
            _switch_users += 1
            if _switch_users == 1 and sys.getswitchinterval() > _FAST_SWITCH_INTERVAL:
                _switch_saved = sys.getswitchinterval()
                sys.setswitchinterval(_FAST_SWITCH_INTERVAL)
        elif _switch_users > 0:
            _switch_users -= 1
            if _switch_users == 0 and _switch_saved is not None:
                sys.setswitchinterval(_switch_saved)
                _switch_saved = None


@dataclass
class _Tracked:
    info: ProcessInfo
    create_time: float
    alive: bool = True
    exit_time: float = 0.0
    children: set[int] = field(default_factory=set)
    registered: float = field(default_factory=time.monotonic)


@dataclass
class _Snapshot:
    """What :meth:`ProcessTracker._gather` learned about a process (collected without holding the lock)."""

    info: ProcessInfo
    create_time: float
    exit_time: float = 0.0          # > 0 when the process had already exited
    exit_code: Optional[int] = None


class ProcessTracker:
    def __init__(self, poll_interval: float = 0.1, exclude_pids: Optional[set[int]] = None,
                 on_new_process: Optional[Callable[[ProcessInfo], None]] = None, use_job: bool = True,
                 fast_switching: bool = True):
        self.poll_interval = max(0.02, float(poll_interval))
        self.exclude_pids = set(exclude_pids or set()) | {os.getpid()}
        self.on_new_process = on_new_process
        self.use_job = bool(use_job) and _jobobject.AVAILABLE
        self.fast_switching = bool(fast_switching)
        self.window_start = 0.0
        self.roots: set[int] = set()
        self._procs: dict[tuple[int, float], _Tracked] = {}
        self._by_pid: dict[int, tuple[int, float]] = {}
        self._last_pids: set[int] = set()
        self._watch_paths: list[str] = []
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._stopped = False
        self._thread: Optional[threading.Thread] = None
        # job object (created by the first attach())
        self._job: Optional[_jobobject.ProcessJob] = None
        self._job_closed = False
        self._switching = False  # this tracker lowered the switch interval (undone by stop())
        self._attached: set[int] = set()
        self._job_handles: dict[int, int] = {}  # pid -> handle kept while the member runs (pins the PID)
        self._job_unknown: set[int] = set()     # members not reported yet (see _reconcile_job)
        # notifications captured by the job's reader thread, processed in order by the worker thread
        self._job_queue: "queue.SimpleQueue[Optional[tuple]]" = queue.SimpleQueue()
        self._job_worker: Optional[threading.Thread] = None
        self._pending_lock = threading.Lock()   # never held together with _lock
        self._job_pending: dict[int, int] = {}  # pid -> queued creation notifications not inspected yet
        self.job_stats: dict = {"enabled": self.use_job, "attached": 0, "seen": 0, "missed": 0, "error": ""}

    # ------------------------------------------------------------ control
    def start(self) -> None:
        self.window_start = time.time()
        self._last_pids = set(psutil.pids())
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="adapt-process-tracker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop tracking: process the pending job notifications, close the job, record exits. Idempotent."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = self._job_closed = True
            job, worker, self._job_worker = self._job, self._job_worker, None
            switching, self._switching = self._switching, False
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if job is not None:
            job.close()  # the reader queues the notifications posted so far, then stops
        if switching:
            _fast_switching(False)
        if worker is not None:
            self._job_queue.put(None)  # processed after everything the reader queued
            worker.join(_JOB_DRAIN_TIMEOUT)
            if worker.is_alive():
                log.warning("Job notifications were still being processed after %.0f s", _JOB_DRAIN_TIMEOUT)
        if self._thread is not None:
            self._poll_once()  # final update of exit states
        with self._lock:
            handles = list(self._job_handles.values())
            self._job_handles.clear()
        for handle in handles:
            _jobobject.close_handle(handle)

    @property
    def stopped(self) -> bool:
        return self._stopped

    def attach(self, pid: int) -> bool:
        """Put ``pid`` into the tracker's job object so that every descendant is reported.

        Call it while the process is still suspended, so that it cannot start
        children first. Returns True when the process is in the job. Never raises:
        failures are recorded in :attr:`job_stats` and the tracker keeps polling.
        """
        if not self.use_job or not pid or pid in self.exclude_pids or pid in (0, 4):
            return False
        with self._lock:
            if pid in self._attached:
                return True
            if self._job_closed:
                return False
            job = self._job
            if job is None:
                try:
                    job = self._job = _jobobject.ProcessJob(on_new=self._on_job_new, on_exit=self._on_job_exit,
                                                            on_empty=self._on_job_empty)
                except Exception as exc:
                    self.use_job = False
                    self.job_stats["error"] = f"job object unavailable: {exc}"
                    log.info("Job object tracking unavailable (%s) - polling only", exc)
                    return False
                self._job_worker = threading.Thread(target=self._job_worker_loop, name="adapt-job-worker",
                                                    daemon=True)
                self._job_worker.start()
                if self.fast_switching:
                    _fast_switching(True)  # the reader must get the GIL at once (see the module docstring)
                    self._switching = True
        try:
            job.assign(pid)
        except Exception as exc:
            with self._lock:
                self.job_stats["error"] = f"could not add PID {pid} to the job: {exc}"
            log.info("Could not add PID %d to the job object (%s) - polling only", pid, exc)
            return False
        with self._lock:
            self._attached.add(pid)
            self.job_stats["attached"] = len(self._attached)
        try:
            # register it right away: while it is suspended its command line is readable, and the handle kept
            # by _job_new pins the process, so even a sample that exits at once keeps its exit code
            self._job_new(pid)
        except Exception:  # pragma: no cover - defensive, the reader thread reports it again anyway
            log.debug("Could not register job member %d", pid, exc_info=True)
        return True

    def add_root(self, pid: int) -> None:
        with self._lock:
            self.roots.add(pid)
            known = pid in self._by_pid
        snap = None if known else self._gather(pid, force=True)
        added: list[ProcessInfo] = []
        fresh = False
        with self._lock:
            if snap is not None:
                info, is_new = self._insert(snap, SOURCE_POLL)
                if is_new:
                    added.append(info)
            key = self._by_pid.get(pid)
            if key:
                tracked = self._procs[key]
                tracked.info.is_root = True
                tracked.info.in_tree = True
                fresh = tracked.create_time >= self.window_start - 1.0
            self._propagate()
        self._notify(added)
        if fresh:
            # roots that were not created suspended (ShellExecute, other launchers) join the job late: children
            # they already started are only seen by polling. No-op if already attached or the job is disabled.
            self.attach(pid)

    def add_watch_path(self, path: str) -> None:
        """Adopt future processes whose image or command line contains ``path``."""
        if not path:
            return
        low = path.lower()
        with self._lock:
            if low not in self._watch_paths:
                self._watch_paths.append(low)
            # retro-actively adopt already seen processes
            for tracked in self._procs.values():
                if not tracked.info.in_tree and self._references_watch(tracked.info):
                    tracked.info.in_tree = True
                    tracked.info.adopted = True
            self._propagate()

    # ------------------------------------------------------------ queries
    def is_tracked(self, pid: int) -> bool:
        with self._lock:
            key = self._by_pid.get(pid)
            return bool(key and self._procs[key].info.in_tree)

    def tree_pids(self) -> set[int]:
        with self._lock:
            return {k[0] for k, t in self._procs.items() if t.info.in_tree}

    def alive_tree_pids(self) -> list[int]:
        with self._lock:
            return [k[0] for k, t in self._procs.items() if t.info.in_tree and t.alive]

    def all_exited(self) -> bool:
        with self._pending_lock:
            if self._job_pending:
                return False  # job members that were reported but not inspected yet
        return not self.alive_tree_pids()

    def processes(self, only_tree: bool = False) -> list[ProcessInfo]:
        with self._lock:
            items = sorted(self._procs.values(), key=lambda t: t.create_time)
            return [t.info for t in items if t.info.in_tree or not only_tree]

    def get(self, pid: int) -> Optional[ProcessInfo]:
        with self._lock:
            key = self._by_pid.get(pid)
            return self._procs[key].info if key else None

    def image_of(self, pid: int) -> str:
        info = self.get(pid)
        return info.image if info else ""

    def job_summary(self) -> dict:
        """Job object statistics for the report (``missed_by_polling``: processes only the job saw)."""
        with self._lock:
            out = dict(self.job_stats)
            out["active"] = bool(self._attached)
            out["missed_by_polling"] = sum(1 for t in self._procs.values() if t.info.sources == [SOURCE_JOB])
            job = self._job
        if job is not None:
            out["notifications"] = dict(job.counts)
        return out

    # ------------------------------------------------------------ cleanup
    def kill_all(self) -> list[int]:
        killed: list[int] = []
        job = self._job
        if job is not None:
            members = job.pids()
            if members and not set(members) & self.exclude_pids and job.terminate():
                killed.extend(members)
                log.debug("Terminated the job object (%d process(es))", len(members))
        pids = set(self.alive_tree_pids())
        # include children we may have missed between polls
        for pid in list(pids):
            try:
                for child in psutil.Process(pid).children(recursive=True):
                    if child.pid not in self.exclude_pids:
                        pids.add(child.pid)
            except psutil.Error:
                continue
        for pid in sorted(pids - set(killed), reverse=True):
            if pid in self.exclude_pids:
                continue
            try:
                proc = psutil.Process(pid)
                proc.kill()
                killed.append(pid)
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                res = run_command(["taskkill", "/F", "/T", "/PID", str(pid)], timeout=15)
                if res.ok:
                    killed.append(pid)
            except psutil.Error:
                continue
        if killed:
            psutil.wait_procs([p for p in (self._safe_proc(x) for x in killed) if p], timeout=5)
        self._poll_once()
        return killed

    @staticmethod
    def _safe_proc(pid: int):
        try:
            return psutil.Process(pid)
        except psutil.Error:
            return None

    # ------------------------------------------------------------ polling
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._poll_once()
            except Exception:  # pragma: no cover - never let the tracker thread die
                log.debug("tracker poll failed", exc_info=True)
            self._stop.wait(self.poll_interval)

    def _poll_once(self) -> None:
        snapshot_at = time.monotonic()
        try:
            current = set(psutil.pids())
        except Exception:
            return
        with self._lock:
            new = current - self._last_pids
            gone = self._last_pids - current
            self._last_pids = current
            # running job members (their handle is held) were already inspected by the job worker: just note
            # that polling saw them too, and spare the busy moment the expensive psutil inspection
            held = {pid for pid in new if pid in self._job_handles}
            for pid in held:
                sources = self._procs[self._by_pid[pid]].info.sources
                if SOURCE_POLL not in sources:
                    sources.append(SOURCE_POLL)
        snaps = [s for s in (self._gather(pid) for pid in sorted(new - held)) if s is not None]  # no lock
        added: list[ProcessInfo] = []
        with self._lock:
            for snap in snaps:
                info, is_new = self._insert(snap, SOURCE_POLL)
                if is_new:
                    added.append(info)
            now = time.time()
            for pid in gone:
                key = self._by_pid.get(pid)
                if key and self._procs[key].alive:
                    handle = self._job_handles.pop(pid, 0)
                    if handle:
                        self._close_member(self._procs[key], handle, now)
                    else:
                        self._mark_exited(self._procs[key], now)
            # job members we hold a handle for (the handle is authoritative, even if an exited process is still
            # listed because of open handles), and entries that no snapshot listed (job members without a handle,
            # processes registered while another poll was running)
            for key, tracked in self._procs.items():
                if not tracked.alive:
                    continue
                handle = self._job_handles.get(key[0], 0)
                if handle:
                    if _jobobject.has_exited(handle):
                        self._close_member(tracked, self._job_handles.pop(key[0]), now)
                elif key[0] not in current and snapshot_at - tracked.registered > _UNLISTED_GRACE:
                    self._mark_exited(tracked, now)
            if snaps:
                self._propagate()
        self._notify(added)
        self._reconcile_job()

    def _gather(self, pid: int, force: bool = False, handle: int = 0,
                command_line: Optional[str] = None) -> Optional[_Snapshot]:
        """Collect what is known about ``pid``. Runs without the lock (the system calls can be slow).

        With ``handle`` (a job member: the handle held by the caller pins the process and its PID) everything is
        read through the handle, which also works once the process has exited - except its command line.
        ``command_line`` is the raw command line captured when the job reported the process. Without a handle
        (polling) psutil is used.
        """
        if pid in self.exclude_pids or pid in (0, 4):
            return None
        snap = self._gather_handle(pid, handle, command_line) if handle else None
        if snap is None:
            snap = self._gather_psutil(pid, force)
        if snap is None:
            return None
        if snap.info.ppid and snap.info.ppid not in self._by_pid:  # otherwise taken from the parent's entry
            snap.info.parent_image = _parent_image(snap.info.ppid, snap.create_time)
        return snap

    @staticmethod
    def _gather_handle(pid: int, handle: int, command_line: Optional[str]) -> Optional[_Snapshot]:
        basics = _jobobject.process_basics(handle)
        if not basics["create_time"]:
            return None
        running = basics["exit_code"] is None
        if not command_line and running:
            command_line = _jobobject.command_line(handle) or command_line  # could not be read on arrival
        image = basics["image"]
        info = ProcessInfo(pid=pid, ppid=basics["ppid"], name=os.path.basename(image), image=image,
                           start_time=ts_to_iso(basics["create_time"]),
                           command_line=_join_cmdline(_jobobject.split_command_line(command_line or "")))
        info.user = _jobobject.process_user(handle)
        snap = _Snapshot(info, basics["create_time"])
        if not running:
            snap.exit_code = basics["exit_code"]
            snap.exit_time = basics["exit_time"] or time.time()
        return snap

    def _gather_psutil(self, pid: int, force: bool) -> Optional[_Snapshot]:
        try:
            proc = psutil.Process(pid)
            command_line = _read_cmdline(proc)  # first: a short-lived process may be gone a moment later
            with proc.oneshot():
                ctime = proc.create_time()
                ppid = proc.ppid()
                name = proc.name()
        except psutil.Error:
            return None
        if not force and ctime < self.window_start - 1.0:
            return None  # pre-existing process (pid appeared because of enumeration jitter)
        info = ProcessInfo(pid=pid, ppid=ppid, name=name, start_time=ts_to_iso(ctime), command_line=command_line)
        try:
            info.image = proc.exe()
        except psutil.Error:
            pass
        try:
            info.user = proc.username()
        except psutil.Error:
            pass
        return _Snapshot(info, ctime)

    def _insert(self, snap: _Snapshot, source: str) -> tuple[ProcessInfo, bool]:
        """Store ``snap`` or merge it into the entry of the same process. Caller holds the lock.

        Returns ``(stored info, is_new)``.
        """
        info, ctime = snap.info, snap.create_time
        from_job = source == SOURCE_JOB
        key = self._find_key(info.pid, ctime)
        if key is not None:
            tracked = self._procs[key]
            cur = tracked.info
            if source not in cur.sources:
                cur.sources.append(source)
                if from_job:
                    self.job_stats["seen"] += 1
            for attr in ("name", "image", "command_line", "user", "parent_image"):
                if not getattr(cur, attr) and getattr(info, attr):
                    setattr(cur, attr, getattr(info, attr))
            if from_job:
                cur.in_tree = True
            self._apply_snapshot_exit(tracked, snap)
            return cur, False
        old_key = self._by_pid.get(info.pid)
        if old_key is not None and self._procs[old_key].alive:
            self._mark_exited(self._procs[old_key], ctime)  # the PID was reused: the earlier process is gone
        info.sources = [source]
        if from_job:
            self.job_stats["seen"] += 1
        parent_key = self._by_pid.get(info.ppid)
        if parent_key and self._procs[parent_key].create_time <= ctime + 0.5:
            parent = self._procs[parent_key]
            info.parent_image = parent.info.image or parent.info.name or info.parent_image
            parent.children.add(info.pid)
        info.is_root = info.pid in self.roots
        info.in_tree = from_job or info.is_root or self._parent_in_tree(info.ppid, ctime)
        info.adopted = False
        if not info.in_tree and self._should_adopt(info):
            info.in_tree = True
            info.adopted = True
        tracked = _Tracked(info=info, create_time=ctime)
        self._procs[(info.pid, ctime)] = tracked
        self._by_pid[info.pid] = (info.pid, ctime)
        self._apply_snapshot_exit(tracked, snap)
        return info, True

    def _find_key(self, pid: int, ctime: float) -> Optional[tuple[int, float]]:
        key = self._by_pid.get(pid)
        if key is not None and abs(key[1] - ctime) <= _SAME_PROCESS_SLACK:
            return key
        return None

    def _apply_snapshot_exit(self, tracked: _Tracked, snap: _Snapshot) -> None:
        if snap.exit_code is not None and tracked.info.exit_code is None:
            tracked.info.exit_code = snap.exit_code
        if snap.exit_time and tracked.alive:
            self._mark_exited(tracked, snap.exit_time)

    @staticmethod
    def _mark_exited(tracked: _Tracked, when: float) -> None:
        tracked.alive = False
        tracked.exit_time = when
        tracked.info.end_time = ts_to_iso(when)

    def _close_member(self, tracked: _Tracked, handle: int, fallback_time: float) -> None:
        """Record an exited job member's exit code and exact exit time, then close its handle.

        Caller holds the lock, so the exit and its code become visible together (two cheap system calls).
        """
        code, when = _jobobject.exit_status(handle)
        _jobobject.close_handle(handle)
        if code is not None and tracked.info.exit_code is None:
            tracked.info.exit_code = code
        if tracked.alive or when:
            self._mark_exited(tracked, when or fallback_time)

    def _notify(self, infos: list[ProcessInfo]) -> None:
        if not self.on_new_process:
            return
        for info in infos:
            try:
                self.on_new_process(info)
            except Exception:
                log.debug("on_new_process callback failed", exc_info=True)

    # ------------------------------------------------------------ job object notifications
    # The reader thread of the job (ProcessJob) calls the _on_job_* callbacks in the order Windows posted the
    # notifications. They only capture what vanishes with the process and queue the rest for the worker thread.
    def _on_job_new(self, pid: int) -> None:
        """A process joined the job (reader thread): open it and read its command line at once."""
        if pid in self.exclude_pids:
            return
        handle = _jobobject.open_process(pid)  # pins the process object (and its PID) until it has exited
        command_line = _jobobject.command_line(handle) if handle else None
        with self._pending_lock:
            self._job_pending[pid] = self._job_pending.get(pid, 0) + 1
        self._job_queue.put(("new", pid, handle, command_line))

    def _on_job_exit(self, pid: int, abnormal: bool = False) -> None:
        self._job_queue.put(("exit", pid, abnormal))

    def _on_job_empty(self) -> None:
        self._job_queue.put(("empty",))

    def _job_worker_loop(self) -> None:
        """Process the queued notifications in order (worker thread; ends at the None that stop() queues)."""
        while True:
            item = self._job_queue.get()
            if item is None:
                return
            kind = item[0]
            try:
                if kind == "new":
                    self._job_new(item[1], item[2], item[3])
                elif kind == "exit":
                    self._job_exit(item[1], item[2])
                else:
                    self._job_empty()
            except Exception:  # pragma: no cover - never let the worker die
                log.debug("job notification %r failed", item[:2], exc_info=True)
            finally:
                if kind == "new":
                    with self._pending_lock:
                        left = self._job_pending.pop(item[1], 0) - 1
                        if left > 0:
                            self._job_pending[item[1]] = left

    def _job_new(self, pid: int, handle: int = 0, command_line: Optional[str] = None) -> None:
        """Register a job member (worker thread; attach() and _reconcile_job() call it directly).

        ``handle`` and ``command_line`` were captured by the reader thread when the job reported the
        process; this method owns the handle from then on. Without them the process is opened here.
        """
        if pid in self.exclude_pids:
            _jobobject.close_handle(handle)
            return
        if not handle:
            handle = _jobobject.open_process(pid)  # pins the process object (and its PID) until it has exited
            if handle and command_line is None:
                command_line = _jobobject.command_line(handle)  # first: the process may be gone a moment later
        keep = False
        try:
            job = self._job
            if handle and job is not None and job.contains(handle) is False:
                return  # the PID already belongs to another process
            snap = self._gather(pid, force=True, handle=handle, command_line=command_line)
            if snap is None:
                with self._lock:
                    self.job_stats["missed"] += 1
                log.debug("Job member PID %d exited before it could be inspected", pid)
                return
            with self._lock:
                info, is_new = self._insert(snap, SOURCE_JOB)
                # keep the handle while the member runs, unless this is a duplicate notification
                keep = bool(handle) and pid not in self._job_handles and not snap.exit_time
                if keep:
                    self._job_handles[pid] = handle
                self._propagate()
        finally:
            if not keep:
                _jobobject.close_handle(handle)
        if is_new:
            self._notify([info])

    def _job_exit(self, pid: int, abnormal: bool = False) -> None:
        """A member exited (worker thread). The exit code is already readable at this point."""
        with self._lock:
            handle = self._job_handles.pop(pid, 0)
            key = self._by_pid.get(pid)
            tracked = self._procs.get(key) if key else None
            if tracked is None or SOURCE_JOB not in tracked.info.sources:
                _jobobject.close_handle(handle)  # unknown, or a member whose creation could not be inspected
                return
            if handle:
                self._close_member(tracked, handle, time.time())
            elif tracked.alive:
                self._mark_exited(tracked, time.time())
            code = tracked.info.exit_code
        if abnormal:
            log.debug("Job member PID %d terminated abnormally (exit code %s)", pid, code)

    def _job_empty(self) -> None:
        """The last member exited (worker thread). Members still marked alive lost their exit notification."""
        now = time.time()
        with self._lock:
            for key, tracked in self._procs.items():
                if tracked.alive and SOURCE_JOB in tracked.info.sources:
                    handle = self._job_handles.pop(key[0], 0)
                    if handle:
                        self._close_member(tracked, handle, now)
                    else:
                        self._mark_exited(tracked, now)

    def _reconcile_job(self) -> None:
        """Add members whose JOB_OBJECT_MSG_NEW_PROCESS notification was lost.

        Windows does not guarantee delivery. A member that is still unknown one poll
        after it was first listed is inspected here.
        """
        job = self._job
        if job is None or job.closed:
            return
        try:
            members = set(job.pids())
        except Exception:
            return
        with self._pending_lock:
            queued = set(self._job_pending)  # reported, waiting for the worker thread
        with self._lock:
            unknown = {pid for pid in members if not self._is_job_entry(pid) and pid not in queued}
            overdue = unknown & self._job_unknown
            self._job_unknown = unknown - overdue
        for pid in sorted(overdue):
            log.debug("Job member PID %d was not reported - inspecting it now", pid)
            self._job_new(pid)

    def _is_job_entry(self, pid: int) -> bool:
        key = self._by_pid.get(pid)
        return bool(key) and SOURCE_JOB in self._procs[key].info.sources

    # ------------------------------------------------------------ tree membership
    def _parent_in_tree(self, ppid: int, child_ctime: float) -> bool:
        key = self._by_pid.get(ppid)
        if not key:
            return False
        parent = self._procs[key]
        return parent.info.in_tree and parent.create_time <= child_ctime + 0.5

    def _references_watch(self, info: ProcessInfo) -> bool:
        hay = f"{info.image}\n{info.command_line}".lower()
        return any(w in hay for w in self._watch_paths)

    def _should_adopt(self, info: ProcessInfo) -> bool:
        if self._watch_paths and self._references_watch(info):
            return True
        parent_name = os.path.basename(info.parent_image or "").lower()
        if parent_name in WMI_HOSTS and self.roots and any(
            t.alive and t.info.in_tree for t in self._procs.values()
        ):
            return True
        return False

    def _propagate(self) -> None:
        """Mark descendants of tree processes as part of the tree (fixed point)."""
        changed = True
        while changed:
            changed = False
            for key, tracked in self._procs.items():
                if tracked.info.in_tree:
                    continue
                if key[0] in self.roots or self._parent_in_tree(tracked.info.ppid, tracked.create_time):
                    tracked.info.in_tree = True
                    changed = True


def _read_cmdline(proc: psutil.Process) -> str:
    for attempt in range(2):
        try:
            parts = proc.cmdline()
        except psutil.Error:
            return ""
        if parts:
            return _join_cmdline(parts)
        if attempt == 0:
            time.sleep(0.01)  # created a moment ago: the process parameters may not be readable yet
    return ""


def _parent_image(ppid: int, child_ctime: float) -> str:
    try:
        parent = psutil.Process(ppid)
        if parent.create_time() > child_ctime + 0.5:
            return ""  # the real parent exited and its PID was reused
        return parent.exe()
    except psutil.Error:
        return ""


def _join_cmdline(parts: list[str]) -> str:
    out = []
    for part in parts:
        if not part or any(c in part for c in ' \t"'):
            out.append('"' + part.replace('"', '\\"') + '"')
        else:
            out.append(part)
    return " ".join(out)
