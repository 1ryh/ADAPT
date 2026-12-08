"""API tracer: launches the sample under Frida and follows its child processes.

* ``launch()`` spawns the sample suspended (``frida.get_local_device().spawn``),
  injects ``adapt/resources/frida/agent.js`` (32- and 64-bit targets), enables
  child gating - every child is instrumented the same way and *always*
  resumed - and resumes the sample. On any failure the spawned process is
  killed before the exception reaches the pipeline (which then falls back to
  the default executor).
* The agent hooks ~200 Win32/NT APIs (process creation, code injection, files,
  registry, network, mutexes, services, crypto, anti-analysis/discovery,
  privileges, loading, input/clipboard, sleeps), shortens long sleeps and sends batched
  call records ``{t, pid, tid, api, cat, caller, caller_sys, args, ret}``.
* ``before_terminate()`` flushes and detaches (hooks are reverted and the Frida
  agent is unloaded) *before* the memory/handle monitors scan the tree, so
  they do not mistake Frida's trampolines/pipes for sample behaviour.
* At interpreter exit Frida is shut down and the ``idund.exe`` helper that
  Frida 17.25+ starts as our child is terminated (option ``stop_frida_daemon``),
  otherwise it keeps ADAPT's stdout/stderr open for ~30 s after exit.
* ``collect()`` turns the calls into normalised events (processes, commands,
  registry, files, DNS, connections, HTTP, mutex/service IOCs; ``source=frida``,
  attributed to the calling PID) and stores the trace in
  ``report.dynamic["api_trace"]``. No findings are raised here - behaviour
  signatures read ``report.dynamic["api_trace"]``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from typing import Any, Optional

from adapt.core import paths
from adapt.core.filetypes import SCRIPT_CATEGORIES
from adapt.core.models import ProcessInfo
from adapt.core.plugin import DynamicMonitor, PluginOption
from adapt.plugins.dynamic import _frida_mapping as fm

try:
    from adapt.plugins.dynamic import _frida_tracer as ft
except Exception:  # pragma: no cover - broken frida installation
    ft = None  # type: ignore[assignment]

PE_CATEGORIES = ("pe_exe", "pe_dll")
AGENT_CATEGORIES = ["process", "injection", "file", "registry", "network", "sync", "service", "crypto",
                    "anti_analysis", "discovery", "privilege", "loading", "input", "sleep"]


def frida_available() -> bool:
    return ft is not None and getattr(ft, "frida", None) is not None


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


class ApiTrace(DynamicMonitor):
    name = "api_trace"
    title = "API tracer (Frida)"
    description = ("Launches the sample under Frida, follows child processes (child gating) and records "
                   "process/injection/file/registry/network/service/anti-analysis API calls; long sleeps are "
                   "shortened.")
    order = 5
    version = "1.0"
    options = [
        PluginOption("trace_scripts", "bool", False, "Trace script samples",
                     "Also launch script samples (ps1/vbs/js/bat/hta/wsf/py) under Frida (traces the interpreter)."),
        PluginOption("follow_children", "bool", True, "Follow child processes",
                     "Instrument child processes through Frida child gating."),
        PluginOption("max_children", "int", 30, "Max. instrumented children",
                     "Further children are still resumed and listed, but not instrumented.", minimum=0, maximum=500),
        PluginOption("sleep_skip_ms", "int", 3000, "Shorten sleeps of at least (ms)",
                     "Sleep/SleepEx/NtDelayExecution calls this long are shortened to ~100 ms (0 = never).",
                     minimum=0),
        PluginOption("max_string", "int", 1024, "Max. string length", "Strings captured from API arguments are "
                     "truncated to this many characters.", minimum=64, maximum=65536),
        PluginOption("max_calls_per_api", "int", 500, "Max. calls per API (per process)",
                     "Further calls of the same API are only counted as dropped.", minimum=1),
        PluginOption("max_total_calls", "int", 100000, "Max. calls per process", minimum=100),
        PluginOption("max_stored_calls", "int", 5000, "Calls stored in the report",
                     "Size of report.dynamic.api_trace.calls (summary/categories always count every call).",
                     minimum=0),
        PluginOption("max_event_calls", "int", 20000, "Max. calls turned into events",
                     "Upper bound of event-relevant calls (registry/file/network/...) kept for normalisation.",
                     minimum=0),
        PluginOption("categories", "list", [], "Hooked API categories",
                     "Empty = all: " + ", ".join(AGENT_CATEGORIES) + "."),
        PluginOption("filter_system_callers", "bool", True, "Ignore read-only calls made by Windows DLLs",
                     "Discovery/privilege/loading/crypto/sync/input/registry-read APIs are only recorded when "
                     "called from non-system code (writes and process creation are always recorded)."),
        PluginOption("capture_output", "bool", True, "Capture console output",
                     "Spawn with redirected stdio (no console window); stdout/stderr is stored in the report."),
        PluginOption("attach_timeout", "int", 10, "Frida operation timeout (s)", minimum=2, maximum=120),
        PluginOption("max_output", "int", 16384, "Captured output per process (bytes)", minimum=0),
        PluginOption("hook_self_vmem", "bool", False, "Trace VirtualAlloc/VirtualProtect on the sample itself",
                     "Also hook the hot, process-local VirtualAlloc/VirtualProtect (executable protections only). "
                     "Can make .NET processes very slow or hang; executable memory is still found by the memory "
                     "monitor, and the remote (Ex) variants used for injection are always traced."),
        PluginOption("exit_hang_seconds", "int", 3, "Kill processes stuck while exiting after (s)",
                     "A traced process that is down to one thread is inside ExitProcess; when Frida's agent keeps "
                     "it from finishing, it is killed after this many seconds (0 = never).", minimum=0, maximum=60),
        PluginOption("stop_frida_daemon", "bool", True, "Stop Frida's idund helper on exit",
                     "Frida 17.25+ starts idund.exe (its Apple-device daemon, unused here) as a child of ADAPT. It "
                     "lingers ~30 s after ADAPT exits and keeps ADAPT's output handles open, which delays scripts "
                     "that read ADAPT's output through a pipe. When enabled, Frida is shut down and ADAPT's own "
                     "idund child is terminated at exit."),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._tracer: Optional[Any] = None
        self._argv: list[str] = []
        self._launch_error = ""
        self._launched_at = 0.0
        self._detached = False
        self._extra_errors: list[str] = []

    # ------------------------------------------------------------ checks
    def check_available(self, ctx=None) -> tuple[bool, str]:
        if not frida_available():
            return False, "frida is not installed (pip install frida)"
        agent = paths.resource("frida", "agent.js")
        if not agent.is_file():
            return False, f"Frida agent script not found: {agent}"
        return True, ""

    def _launchable(self, ctx) -> bool:
        if (getattr(ctx.options, "execution_method", "auto") or "auto") == "shell":
            return False
        category = ctx.sample.category
        if category in PE_CATEGORIES:
            return True
        return category in SCRIPT_CATEGORIES and bool(self.opt("trace_scripts"))

    def applies_to(self, ctx) -> bool:
        return self._launchable(ctx)

    def wants_to_launch(self, ctx) -> bool:
        if not frida_available() or not self._launchable(ctx):
            return False
        return getattr(ctx.execution, "method", "") != "shell"

    # ------------------------------------------------------------ life-cycle
    def start(self, ctx) -> None:
        if self._tracer is not None:  # instance reused for another sample
            self._shutdown()
        self._reset()

    def _agent_options(self) -> dict[str, Any]:
        categories = [c for c in _as_list(self.opt("categories")) if c in AGENT_CATEGORIES]
        return {
            "sleep_skip_ms": int(self.opt("sleep_skip_ms")),
            "sleep_short_ms": 100,
            "max_string": int(self.opt("max_string")),
            "max_calls_per_api": int(self.opt("max_calls_per_api")),
            "max_total_calls": int(self.opt("max_total_calls")),
            "filter_system_callers": bool(self.opt("filter_system_callers")),
            "hook_self_vmem": bool(self.opt("hook_self_vmem")),
            "categories": categories,
        }

    def launch(self, ctx, argv: list[str], cwd: str) -> int:
        if not frida_available():
            raise RuntimeError("frida is not available")
        if not argv:
            raise RuntimeError("no command line (ShellExecute launch plans cannot be traced)")
        argv = [str(a) for a in argv]
        if not os.path.isabs(argv[0]):
            argv[0] = shutil.which(argv[0]) or argv[0]
        source = paths.resource("frida", "agent.js").read_text(encoding="utf-8")
        tracer = ft.FridaTracer(
            source, self._agent_options(),
            follow_children=bool(self.opt("follow_children")),
            max_children=int(self.opt("max_children")),
            capture_output=bool(self.opt("capture_output")),
            attach_timeout=float(self.opt("attach_timeout")),
            max_stored_calls=int(self.opt("max_stored_calls")),
            max_event_calls=int(self.opt("max_event_calls")),
            event_filter=fm.is_event_call,
            output_limit=int(self.opt("max_output")),
            logger=self.log,
            stop_daemon_at_exit=bool(self.opt("stop_frida_daemon")),
        )
        self._tracer = tracer
        self._argv = argv
        self._launched_at = time.time()
        try:
            # attach: puts the still suspended process into the tracker's job object (short-lived children)
            attach = getattr(getattr(ctx, "tracker", None), "attach", None)
            pid = tracer.start(argv, cwd or "", on_spawned=attach)  # kills the spawned process itself on failure
        except Exception as exc:
            self._launch_error = f"{type(exc).__name__}: {exc}"
            raise
        ctx.shared["api_trace"] = {"root_pid": pid, "instrumented_pids": [pid], "detached": False}
        self.log.info("Sample spawned under Frida %s as PID %d", ft.frida_version(), pid)
        return pid

    def tick(self, ctx, elapsed: float) -> None:
        tracer = self._tracer
        if tracer is None or self._detached:
            return
        seconds = float(self.opt("exit_hang_seconds") or 0)
        if seconds > 0:
            for pid in tracer.reap_exit_hangs(seconds):
                self.log.warning("PID %d hung while exiting (Frida agent unload) - killed", pid)

    def before_terminate(self, ctx) -> None:
        # detach while the tree is still alive: reverts the hooks and unloads the Frida agent before the
        # memory / handle monitors (higher order) inspect the processes
        self._shutdown(ctx)

    def stop(self, ctx) -> None:
        self._shutdown(ctx)

    def _shutdown(self, ctx=None) -> None:
        tracer = self._tracer
        if tracer is None or self._detached:
            return
        self._detached = True
        try:
            tracer.stop(timeout=float(self.opt("attach_timeout")))
        except Exception as exc:  # never let cleanup errors escape
            self._extra_errors.append(f"stop failed: {exc}")
            self.log.debug("api_trace stop failed: %s", exc)
        if ctx is not None:
            pids = sorted(p["pid"] for p in tracer.snapshot()["processes"] if p.get("instrumented"))
            ctx.shared["api_trace"] = {"root_pid": tracer.root_pid, "instrumented_pids": pids, "detached": True}

    # ------------------------------------------------------------ results
    def collect(self, ctx) -> None:
        engine = f"frida {ft.frida_version()}" if frida_available() else "frida"
        tracer = self._tracer
        if tracer is None and not self._launch_error:
            return  # never launched (cancelled before launch, ...)
        if tracer is not None:
            self._shutdown(ctx)  # normally already done in before_terminate()/stop()
        snap = tracer.snapshot() if tracer is not None else {}
        errors = list(snap.get("errors") or []) + self._extra_errors
        if self._launch_error:
            # the spawned process was killed, the pipeline re-launched the sample with the default executor
            ctx.report.dynamic["api_trace"] = {
                "engine": engine, "launched": False, "processes": [], "calls_total": 0, "calls": [],
                "summary": {}, "categories": {}, "sleep_skipped": 0, "dropped_messages": 0,
                "errors": [f"launch failed: {self._launch_error}"] + errors[:50]}
            return

        procs = snap["processes"]
        event_calls = snap["event_calls"]
        ready = snap["ready"]
        # command lines of children as seen by the parent's CreateProcess* call
        cmdlines: dict[int, str] = {}
        for call in event_calls:
            if call.get("api") in fm.PROCESS_APIS:
                args = call.get("args") or {}
                child = int(args.get("child_pid") or 0)
                if child and args.get("cmdline"):
                    cmdlines.setdefault(child, str(args.get("cmdline")))
        images = {int(p["pid"]): str(p.get("image") or "") for p in procs}
        out_procs: list[dict[str, Any]] = []
        for p in procs:
            pid = int(p["pid"])
            ppid = int(p.get("parent_pid") or 0)
            argv = [str(x) for x in (p.get("argv") or [])]
            image = str(p.get("image") or (argv[0] if argv else ""))
            is_root = bool(p.get("is_root"))
            if is_root:
                cmd = subprocess.list2cmdline(self._argv or argv)
            else:
                cmd = cmdlines.get(pid) or (subprocess.list2cmdline(argv) if argv else image)
            # start_time is left empty on purpose: the tracker's entry (same pid + image) merges into this one
            ctx.report.add_process(ProcessInfo(pid=pid, ppid=ppid, image=image, command_line=cmd,
                                               parent_image=images.get(ppid, ""), is_root=is_root,
                                               sources=["frida"]))
            info = ready.get(str(pid)) or {}
            entry: dict[str, Any] = {"pid": pid, "image": image, "parent_pid": ppid, "command_line": cmd,
                                     "is_root": is_root, "instrumented": bool(p.get("instrumented")),
                                     "arch": info.get("arch") or "", "hooks": info.get("hooks") or 0}
            for key in ("origin", "detach_reason", "crash", "exit_hang"):
                if p.get(key):
                    entry[key] = p[key]
            out_procs.append(entry)

        try:
            counts = fm.apply_calls(ctx.report, event_calls, user_sid=ctx.environment.user_sid,
                                    hostname=ctx.environment.hostname, images=images, whitelist=ctx.whitelist)
        except Exception as exc:  # pragma: no cover - defensive
            counts = {}
            errors.append(f"event mapping failed: {exc}")
        if counts.get("mapping_errors"):
            errors.append(f"{counts['mapping_errors']} call record(s) could not be mapped")

        pid_stats = snap["pid_stats"]
        dropped_per_api: dict[str, int] = {}
        for stats in pid_stats.values():
            for api, n in ((stats or {}).get("dropped_per_api") or {}).items():
                dropped_per_api[api] = dropped_per_api.get(api, 0) + int(n or 0)
        hook_failures = {pid: (info or {}).get("hook_failures") for pid, info in ready.items()
                         if (info or {}).get("hook_failures")}
        options = self._agent_options()
        options.update({"follow_children": bool(self.opt("follow_children")),
                        "max_children": int(self.opt("max_children")),
                        "max_stored_calls": int(self.opt("max_stored_calls")),
                        "capture_output": bool(self.opt("capture_output"))})
        data = {
            "engine": engine,
            "launched": True,
            "root_pid": tracer.root_pid,
            "command_line": subprocess.list2cmdline(self._argv),
            "processes": out_procs,
            "calls_total": int(snap["calls_total"]),
            "calls_stored": len(snap["calls"]),
            "calls": snap["calls"],
            "summary": snap["summary"],
            "categories": snap["categories"],
            "sleep_skipped": sum(int((s or {}).get("sleep_skipped") or 0) for s in pid_stats.values()),
            "sleep_requested_ms": int(sum(float((s or {}).get("sleep_total_ms") or 0) for s in pid_stats.values())),
            "dropped_messages": int(snap["dropped"]),
            "dropped_per_api": dict(sorted(dropped_per_api.items(), key=lambda kv: -kv[1])[:100]),
            "event_counts": counts,
            "children": sum(1 for p in out_procs if not p["is_root"]),
            "hook_failures": hook_failures,
            "stats": pid_stats,
            "output": snap["output"],
            "options": options,
            "errors": errors[:100],
        }
        ctx.report.dynamic["api_trace"] = data
        self.log.info("API trace: %d call(s) from %d process(es) -> %s", data["calls_total"], len(out_procs),
                      ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no events")
