"""Frida session management for the ``api_trace`` plugin.

Helper module (the leading underscore keeps it out of plugin discovery).
:class:`FridaTracer` spawns the sample suspended, injects ``agent.js`` into it
and - through Frida child gating - into every child process, and collects the
API call batches the agents send back.

All Frida calls that may block are executed with a timeout
(:func:`_timed`), and Frida signal callbacks never call back into Frida
directly: child processes are handled on a worker thread.

Frida 17.25+ also starts ``idund.exe --background`` (its Apple-device daemon,
unused by ADAPT) from a ``frida-<version>-<hash>`` folder in %TEMP% as a child
of this process. The daemon outlives us by ~30 s and keeps the inherited
stdout/stderr handles open, so a caller that reads ADAPT's output through a
pipe would wait for it. :func:`register_daemon_reaper` (called by
:meth:`FridaTracer.start`) therefore shuts Frida down at interpreter exit and
terminates *our own* idund child (:func:`stop_frida_daemon`).
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import queue
import threading
import time
from collections import Counter
from typing import Any, Callable, Optional

try:  # optional dependency
    import frida  # type: ignore
except Exception:  # pragma: no cover - frida missing / broken
    frida = None  # type: ignore[assignment]

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

log = logging.getLogger("adapt.plugin.api_trace")


def frida_version() -> str:
    return str(getattr(frida, "__version__", "")) if frida is not None else ""


def _decode(data: bytes) -> str:
    for codec in ("utf-8", "oem", "mbcs"):
        try:
            return data.decode(codec)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1", "replace")


def _timed(func: Callable, timeout: float, *args: Any, **kwargs: Any) -> Any:
    """Run a (blocking) Frida API call, cancelling it after ``timeout`` seconds."""
    if frida is None:
        raise RuntimeError("frida is not available")
    cancellable = frida.Cancellable()
    timer = threading.Timer(max(0.5, float(timeout)), cancellable.cancel)
    timer.daemon = True
    timer.start()
    try:
        with cancellable:
            return func(*args, **kwargs)
    finally:
        timer.cancel()


def _flag(obj: Any, name: str) -> bool:
    """Read a boolean state flag (``is_destroyed`` / ``is_detached``; property or method)."""
    try:
        value = getattr(obj, name, False)
        return bool(value() if callable(value) else value)
    except Exception:
        return False


def _rpc(script: Any, method: str, timeout: float) -> Any:
    """Call an agent RPC export with a hard timeout.

    Frida's synchronous RPC waits on a plain condition variable (no Cancellable
    support), so the request runs on a helper thread that is abandoned when the
    agent does not answer in time (it completes once the script is destroyed).
    """
    if script is None or _flag(script, "is_destroyed"):
        return None
    result: dict[str, Any] = {}

    def worker() -> None:
        try:
            result["value"] = getattr(script.exports_sync, method)()
        except Exception as exc:  # script destroyed, process gone, ...
            result["error"] = exc

    thread = threading.Thread(target=worker, name=f"adapt-frida-rpc-{method}", daemon=True)
    thread.start()
    thread.join(max(0.5, float(timeout)))
    return result.get("value")


# ------------------------------------------------------------ Frida's idund helper
DAEMON_IMAGE = "idund.exe"
_reaper_lock = threading.Lock()
_reaper_registered = False
_shutdown_worker: Optional["_ShutdownWorker"] = None


class _ShutdownWorker:
    """Runs ``frida.shutdown()`` on a daemon thread that is started ahead of time.

    Python 3.12+ refuses to start threads from atexit handlers, and a hanging
    ``frida.shutdown()`` must never be able to block the interpreter's exit.
    """

    def __init__(self) -> None:
        self._go = threading.Event()
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._run, name="adapt-frida-shutdown", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        self._go.wait()
        try:
            if frida is not None:
                frida.shutdown()
        except Exception:
            pass
        finally:
            self._done.set()

    def shutdown(self, timeout: float) -> bool:
        """Trigger the shutdown; True when it finished within ``timeout`` seconds."""
        self._go.set()
        return self._done.wait(max(0.1, float(timeout)))


def _shutdown_frida(timeout: float) -> bool:
    worker = _shutdown_worker
    if worker is None:
        try:
            worker = _ShutdownWorker()
        except RuntimeError:  # interpreter shutdown: no new threads - skip rather than risk a hang
            return False
    return worker.shutdown(timeout)


def _frida_daemons(proc: Any) -> list:
    """Direct children of ``proc`` that are Frida's idund helper (image inside a ``frida-*`` folder)."""
    found = []
    try:
        children = proc.children()
    except (psutil.Error, OSError):
        return found
    for child in children:
        try:
            if str(child.name()).lower() != DAEMON_IMAGE:
                continue
            folder = os.path.basename(os.path.dirname(str(child.exe()))).lower()
        except (psutil.Error, OSError):
            continue
        if folder.startswith("frida-"):
            found.append(child)
    return found


def stop_frida_daemon(timeout: float = 2.0) -> list[int]:
    """Shut Frida down, then terminate the idund helper it started as *our* child; returns its pid(s).

    Registered with :mod:`atexit` by :func:`register_daemon_reaper`. Processes that are not our
    children (e.g. an idund started by another Frida user) are never touched.
    """
    if frida is None or psutil is None:
        return []
    _shutdown_frida(timeout)  # first, so that Frida does not respawn the daemon
    try:
        victims = _frida_daemons(psutil.Process(os.getpid()))
    except (psutil.Error, OSError):
        return []
    if not victims:
        return []
    for proc in victims:
        try:
            proc.terminate()
        except (psutil.Error, OSError):
            pass
    try:
        _gone, alive = psutil.wait_procs(victims, timeout=max(0.1, float(timeout)))
    except (psutil.Error, OSError):
        alive = victims
    for proc in alive:
        try:
            proc.kill()
        except (psutil.Error, OSError):
            pass
    return sorted(int(p.pid) for p in victims)


def register_daemon_reaper() -> None:
    """Run :func:`stop_frida_daemon` at interpreter exit (idempotent; call before Frida is first used)."""
    global _reaper_registered, _shutdown_worker
    if frida is None:
        return
    with _reaper_lock:
        if _reaper_registered:
            return
        if _shutdown_worker is None:
            try:
                _shutdown_worker = _ShutdownWorker()
            except RuntimeError:  # pragma: no cover - interpreter is shutting down
                return
        atexit.register(stop_frida_daemon)
        _reaper_registered = True


class FridaTracer:
    """Spawn + instrument a process tree with the ADAPT Frida agent."""

    def __init__(self, agent_source: str, agent_options: dict[str, Any], *, follow_children: bool = True,
                 max_children: int = 30, capture_output: bool = True, attach_timeout: float = 10.0,
                 max_stored_calls: int = 5000, max_event_calls: int = 20000,
                 event_filter: Optional[Callable[[dict], bool]] = None, max_errors: int = 100,
                 output_limit: int = 16384, logger: Optional[logging.Logger] = None,
                 stop_daemon_at_exit: bool = True):
        self.source = f"const ADAPT_OPTIONS = {json.dumps(agent_options)};\n{agent_source}"
        self.stop_daemon_at_exit = bool(stop_daemon_at_exit)
        self.follow_children = follow_children
        self.max_children = max(0, int(max_children))
        self.capture_output = capture_output
        self.attach_timeout = float(attach_timeout)
        self.max_stored_calls = max(0, int(max_stored_calls))
        self.max_event_calls = max(0, int(max_event_calls))
        self.event_filter = event_filter
        self.max_errors = max(1, int(max_errors))
        self.output_limit = max(0, int(output_limit))
        self.log = logger or log

        self.device: Any = None
        self.root_pid = 0
        self.sessions: dict[int, Any] = {}
        self.scripts: dict[int, Any] = {}
        self.processes: dict[int, dict[str, Any]] = {}
        self.calls: list[dict] = []
        self.event_calls: list[dict] = []
        self.summary: Counter = Counter()
        self.categories: Counter = Counter()
        self.calls_total = 0
        self.pid_stats: dict[int, dict] = {}
        self.ready: dict[int, dict] = {}
        self.errors: list[str] = []
        self.output: dict[int, bytearray] = {}
        self.children_seen = 0

        self._lock = threading.RLock()
        self._owned: set[int] = set()
        self._queue: "queue.Queue[Any]" = queue.Queue()
        self._closing = threading.Event()
        self._worker: Optional[threading.Thread] = None
        # bound methods are stored once so that device.off() receives the same object
        self._child_cb = self._on_child_added
        self._output_cb = self._on_output
        self._registered: list[tuple[str, Callable]] = []
        # exit-hang watchdog: pid -> (psutil.Process, time it was first seen with a single thread)
        self._single_since: dict[int, tuple[Any, float]] = {}

    # ------------------------------------------------------------ helpers
    def _error(self, message: str) -> None:
        with self._lock:
            if len(self.errors) < self.max_errors:
                self.errors.append(message)
        self.log.debug("api_trace: %s", message)

    def owns(self, pid: int) -> bool:
        with self._lock:
            return pid in self._owned

    # -------------------------------------------------------------- start
    def start(self, argv: list[str], cwd: str = "",
              on_spawned: Optional[Callable[[int], object]] = None) -> int:
        """Spawn ``argv`` suspended, instrument it and resume it; returns the PID.

        ``on_spawned(pid)`` runs while the process is still suspended, before the
        agent is injected (the pipeline puts the process into its job object there).
        """
        if frida is None:
            raise RuntimeError("frida is not available")
        if self.stop_daemon_at_exit:
            register_daemon_reaper()  # before Frida's first use starts the idund helper
        self.device = frida.get_local_device()
        self._register("child-added", self._child_cb)
        if self.capture_output:
            self._register("output", self._output_cb)
        self._worker = threading.Thread(target=self._worker_loop, name="adapt-frida-children", daemon=True)
        self._worker.start()
        pid = 0
        try:
            kwargs: dict[str, Any] = {}
            if cwd:
                kwargs["cwd"] = cwd
            if self.capture_output:
                kwargs["stdio"] = "pipe"
            pid = int(_timed(self.device.spawn, self.attach_timeout, list(argv), **kwargs))
            with self._lock:
                self.root_pid = pid
                self._owned.add(pid)
                self.processes[pid] = {"pid": pid, "image": argv[0] if argv else "", "parent_pid": 0,
                                       "argv": list(argv), "is_root": True, "instrumented": False}
            if on_spawned is not None:
                try:
                    on_spawned(pid)
                except Exception as exc:
                    self._error(f"on_spawned callback failed: {exc}")
            self._instrument(pid)
            _timed(self.device.resume, self.attach_timeout, pid)
            return pid
        except BaseException:
            if pid:
                self._kill(pid)
            self.stop(timeout=2.0)
            raise

    def _register(self, signal: str, callback: Callable) -> None:
        self.device.on(signal, callback)
        self._registered.append((signal, callback))

    def _instrument(self, pid: int) -> None:
        session = _timed(self.device.attach, self.attach_timeout, pid)
        with self._lock:
            self.sessions[pid] = session
        session.on("detached", lambda reason, crash, _pid=pid: self._on_detached(_pid, reason, crash))
        script = _timed(session.create_script, self.attach_timeout, self.source, name="adapt_api_trace")
        script.on("message", lambda message, data, _pid=pid: self._on_message(_pid, message, data))
        try:
            script.set_log_handler(lambda level, text, _pid=pid: self._on_log(_pid, level, text))
        except Exception:
            pass
        _timed(script.load, max(self.attach_timeout, 20.0))
        with self._lock:
            self.scripts[pid] = script
            if pid in self.processes:
                self.processes[pid]["instrumented"] = True
        # after load(): our CreateProcessInternalW hook sees the original creation flags
        if self.follow_children:
            _timed(session.enable_child_gating, self.attach_timeout)

    def _kill(self, pid: int) -> None:
        try:
            _timed(self.device.kill, 5, pid)
            return
        except Exception as exc:
            self._error(f"kill {pid} via frida failed: {exc}")
        if psutil is not None:
            try:
                psutil.Process(pid).kill()
            except Exception:
                pass

    # ------------------------------------------------------------ signals
    def _on_child_added(self, child: Any) -> None:
        self._queue.put(child)

    def _on_output(self, pid: int, fd: int, data: bytes) -> None:
        if not data or self.output_limit <= 0:
            return
        with self._lock:
            if pid not in self._owned:
                return
            buf = self.output.setdefault(pid, bytearray())
            room = self.output_limit - len(buf)
            if room > 0:
                buf.extend(data[:room])

    def _on_detached(self, pid: int, reason: Any, crash: Any) -> None:
        with self._lock:
            proc = self.processes.get(pid)
            if proc is not None:
                proc["detach_reason"] = str(reason)
                if crash is not None:
                    proc["crash"] = str(getattr(crash, "summary", crash))[:500]

    def _on_log(self, pid: int, level: str, text: str) -> None:
        if level == "error":
            self._error(f"pid {pid}: {text}"[:1000])

    def _on_message(self, pid: int, message: dict, data: Any) -> None:
        try:
            mtype = message.get("type")
            if mtype == "error":
                self._error(f"pid {pid}: script error: {message.get('description') or message.get('stack')}"[:1000])
                return
            if mtype != "send":
                return
            payload = message.get("payload")
            if not isinstance(payload, dict) or payload.get("type") != "adapt":
                return
            event = payload.get("event")
            if event == "batch":
                self._on_batch(pid, payload)
            elif event == "ready":
                with self._lock:
                    self.ready[pid] = {k: payload.get(k) for k in ("arch", "main", "hooks", "hook_failures")}
            elif event == "error":
                self._error(f"pid {pid}: agent: {payload.get('where')}: {payload.get('message')}"[:1000])
        except Exception as exc:  # never let a bad message kill Frida's thread
            self._error(f"pid {pid}: message handling failed: {exc}")

    def _on_batch(self, pid: int, payload: dict) -> None:
        calls = payload.get("calls") or []
        with self._lock:
            stats = payload.get("stats")
            if isinstance(stats, dict):
                self.pid_stats[pid] = dict(stats)
            for call in calls:
                if not isinstance(call, dict):
                    continue
                self.calls_total += 1
                self.summary[str(call.get("api"))] += 1
                self.categories[str(call.get("cat"))] += 1
                if len(self.calls) < self.max_stored_calls:
                    self.calls.append(call)
                if len(self.event_calls) < self.max_event_calls:
                    try:
                        relevant = self.event_filter(call) if self.event_filter else True
                    except Exception:
                        relevant = False
                    if relevant:
                        self.event_calls.append(call)

    # ----------------------------------------------------- child handling
    def _worker_loop(self) -> None:
        while True:
            child = self._queue.get()
            if child is None:
                break
            try:
                self._handle_child(child)
            except Exception as exc:
                self._error(f"child handling failed: {exc}")

    def _handle_child(self, child: Any) -> None:
        pid = int(getattr(child, "pid", 0) or 0)
        ppid = int(getattr(child, "parent_pid", 0) or 0)
        if not pid:
            return
        with self._lock:
            if ppid not in self._owned and pid not in self._owned:
                return  # another tracer's child (shared device) - not ours to touch
            self._owned.add(pid)
            self.children_seen += 1
            argv = list(getattr(child, "argv", None) or [])
            image = getattr(child, "path", None) or (argv[0] if argv else "")
            self.processes.setdefault(pid, {"pid": pid, "image": image or "", "parent_pid": ppid, "argv": argv,
                                            "is_root": False, "instrumented": False,
                                            "origin": str(getattr(child, "origin", ""))})
            instrument = (not self._closing.is_set() and self.follow_children
                          and self.children_seen <= self.max_children)
        try:
            if instrument:
                self._instrument(pid)
            elif self.children_seen > self.max_children:
                self._error(f"child {pid}: not instrumented (max_children={self.max_children} reached)")
        except Exception as exc:
            self._error(f"child {pid} ({image}): instrumentation failed: {exc}")
        finally:
            try:
                _timed(self.device.resume, self.attach_timeout, pid)
            except Exception as exc:
                self._error(f"child {pid}: resume failed: {exc}")

    def _resume_pending(self) -> None:
        if self.device is None:
            return
        try:
            pending = _timed(self.device.enumerate_pending_children, 5)
        except Exception:
            return
        for child in pending or []:
            pid = int(getattr(child, "pid", 0) or 0)
            ppid = int(getattr(child, "parent_pid", 0) or 0)
            if pid and (self.owns(pid) or self.owns(ppid)):
                try:
                    _timed(self.device.resume, 5, pid)
                except Exception as exc:
                    self._error(f"child {pid}: resume failed: {exc}")

    # ------------------------------------------------------------ watchdog
    def reap_exit_hangs(self, min_seconds: float = 3.0) -> list[int]:
        """Kill instrumented processes that hang in their exit path; returns the killed pids.

        A traced process that is down to a single thread while its Frida session is still attached is
        inside ExitProcess: every other thread - Frida's agent threads included - was already killed by
        NtTerminateProcess. Frida's agent can then spin forever in its DLL_PROCESS_DETACH handler (a
        thread was killed inside the interceptor). Such a process has nothing left to do but exit, so it
        is killed once it stayed like this for ``min_seconds``. Call this periodically while the sample runs.
        """
        if psutil is None or min_seconds <= 0:
            return []
        now = time.time()
        with self._lock:
            candidates = [pid for pid, proc in self.processes.items()
                          if proc.get("instrumented") and not proc.get("detach_reason") and not proc.get("exit_hang")]
        for pid in list(self._single_since):
            if pid not in candidates:
                del self._single_since[pid]
        killed: list[int] = []
        for pid in candidates:
            entry = self._single_since.get(pid)
            try:
                proc_obj = entry[0] if entry else psutil.Process(pid)
                threads = proc_obj.num_threads()
            except Exception:  # gone, pid reused or not accessible
                self._single_since.pop(pid, None)
                continue
            if threads != 1:
                self._single_since.pop(pid, None)
                continue
            if entry is None:
                self._single_since[pid] = (proc_obj, now)
                continue
            stuck_for = now - entry[1]
            if stuck_for < min_seconds:
                continue
            del self._single_since[pid]
            try:
                proc_obj.kill()  # psutil refuses to kill a reused pid
            except Exception as exc:
                self._error(f"pid {pid}: hung while exiting, kill failed: {exc}")
                continue
            with self._lock:
                proc = self.processes.get(pid)
                if proc is not None:
                    proc["exit_hang"] = True
            killed.append(pid)
            self._error(f"pid {pid}: hung in its exit path for {stuck_for:.0f}s (Frida agent unload) - killed")
        return killed

    # --------------------------------------------------------------- stop
    def flush_all(self, timeout: float = 2.0) -> None:
        """Ask every live agent to send its pending calls (e.g. before the tree is killed)."""
        with self._lock:
            scripts = list(self.scripts.values())
        threads = [threading.Thread(target=_rpc, args=(s, "flush", timeout), daemon=True) for s in scripts]
        for t in threads:
            t.start()
        deadline = time.time() + max(0.5, float(timeout)) + 0.5
        for t in threads:
            t.join(max(0.0, deadline - time.time()))
        time.sleep(0.1)  # let the batch messages be dispatched

    def stop(self, timeout: float = 5.0) -> None:
        """Flush, unload and detach everything. Safe to call repeatedly / on dead processes."""
        self._closing.set()
        self._resume_pending()
        self.flush_all(timeout=min(3.0, timeout))
        with self._lock:
            scripts = list(self.scripts.items())
            sessions = list(self.sessions.items())
            self.scripts.clear()
            self.sessions.clear()
        for pid, script in scripts:
            try:  # unload() runs the agent's rpc dispose() -> final flush
                if not _flag(script, "is_destroyed"):
                    _timed(script.unload, timeout)
            except Exception:
                pass
        for pid, session in sessions:
            try:
                if not _flag(session, "is_detached"):
                    _timed(session.detach, timeout)
            except Exception:
                pass
        time.sleep(0.2)  # let in-flight message callbacks finish
        self.close()

    def close(self) -> None:
        self._closing.set()
        if self._worker is not None:
            self._queue.put(None)
            self._worker.join(timeout=max(5.0, self.attach_timeout))
            self._worker = None
        self._resume_pending()
        if self.device is not None:
            for signal, callback in self._registered:
                try:
                    self.device.off(signal, callback)
                except Exception:
                    pass
        self._registered.clear()

    # ------------------------------------------------------------ results
    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            dropped = sum(int(s.get("dropped") or 0) for s in self.pid_stats.values())
            return {
                "processes": [dict(p) for p in self.processes.values()],
                "calls": list(self.calls),
                "event_calls": list(self.event_calls),
                "calls_total": self.calls_total,
                "summary": dict(self.summary.most_common()),
                "categories": dict(self.categories.most_common()),
                "pid_stats": {str(k): v for k, v in self.pid_stats.items()},
                "ready": {str(k): v for k, v in self.ready.items()},
                "dropped": dropped,
                "errors": list(self.errors),
                "output": {str(k): _decode(bytes(v)) for k, v in self.output.items()},
            }
