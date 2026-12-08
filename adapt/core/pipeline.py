"""Analysis orchestration.

:class:`AnalysisPipeline` runs every enabled plugin for each sample::

    static -> dynamic -> post (order < 500) -> signatures -> post (order >= 500)
           -> rules -> reports

Plugins never call each other directly; they communicate through the
:class:`~adapt.core.context.AnalysisContext` (``ctx.report`` and
``ctx.shared``). Failures are isolated: an exception in one plugin is
recorded in ``report.errors`` / ``report.plugin_status`` and the analysis
continues.
"""

from __future__ import annotations

import datetime as _dt
import logging
import os
import shutil
import sys
import time
import traceback
from pathlib import Path
from typing import Callable, Optional

from adapt import APP_NAME, REPORT_FORMAT_VERSION, __version__
from adapt.core import executor, paths
from adapt.core.config import Config
from adapt.core.context import AnalysisContext, AnalysisOptions
from adapt.core.environment import EnvironmentInfo, detect_environment, new_run_id
from adapt.core.events import (EV_BATCH_FINISHED, EV_PLUGIN_STATUS, EV_SAMPLE_FINISHED, EV_SAMPLE_STARTED,
                               CancelToken, EventBus)
from adapt.core.filetypes import EXECUTABLE_CATEGORIES, identify
from adapt.core.logsetup import LOG_FORMAT
from adapt.core.models import AnalysisReport, PluginStatus, Sample, now_iso
from adapt.core.plugin import (CATEGORY_DYNAMIC, CATEGORY_POST, CATEGORY_REPORT, CATEGORY_RULES,
                               CATEGORY_SIGNATURE, CATEGORY_STATIC, DynamicMonitor, Plugin, PluginSkipped,
                               PluginUnavailable)
from adapt.core.process_tracker import ProcessTracker
from adapt.core.registry import PluginManager
from adapt.core.tools import ToolLocator
from adapt.core.utils import hash_file, safe_filename

log = logging.getLogger("adapt.pipeline")

SIGNATURE_PHASE_ORDER = 500

#: Programs ADAPT itself may start while a sample runs: Frida's helpers (``idund.exe`` since Frida 17.25), the
#: packet capture and the tools the monitors call when they start or stop.
ADAPT_HELPER_IMAGES = frozenset({"idund.exe", "dumpcap.exe", "tshark.exe", "pktmon.exe", "auditpol.exe",
                                 "wevtutil.exe", "schtasks.exe", "ipconfig.exe", "taskkill.exe"})


def is_adapt_helper(proc, own_pid: Optional[int] = None) -> bool:
    """True for a helper program that ADAPT started itself, not the sample or the rest of the system.

    The process must be a direct child of ADAPT *and* have a known helper image (or a ``frida-*`` name). A program
    that only matches one of the two, such as another tool's ``idund.exe`` or a process whose parent was spoofed
    as ADAPT, stays among the other processes started during the run.
    """
    name = str(getattr(proc, "name", "") or "").lower()
    parent = getattr(proc, "ppid", None)
    return bool(name) and parent == (os.getpid() if own_pid is None else own_pid) and \
        (name in ADAPT_HELPER_IMAGES or name.startswith("frida-"))


class AnalysisPipeline:
    def __init__(self, config: Config, plugins: Optional[PluginManager] = None, bus: Optional[EventBus] = None,
                 cancel: Optional[CancelToken] = None, environment: Optional[EnvironmentInfo] = None):
        self.config = config
        self.plugins = plugins or PluginManager(config)
        self.plugins.discover()
        self.bus = bus or EventBus()
        self.cancel = cancel or CancelToken()
        self.environment = environment or detect_environment()
        #: optional callback(ctx) -> bool asked before dynamic analysis on a physical host
        self.confirm_physical_host: Optional[Callable[[AnalysisContext], bool]] = None

    # ================================================================ batch
    def analyze_batch(self, sample_paths: list[str], options: AnalysisOptions) -> list[AnalysisContext]:
        output_root = Path(options.output_dir or self.config.get("general.output_dir") or paths.default_output_dir())
        output_root = Path(os.path.expandvars(str(output_root)))
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        batch_dir: Optional[Path] = None
        if len(sample_paths) > 1:
            batch_dir = output_root / f"{stamp}_batch_{len(sample_paths)}_samples"
            batch_dir.mkdir(parents=True, exist_ok=True)
        results: list[AnalysisContext] = []
        for index, sample_path in enumerate(sample_paths):
            if self.cancel.cancelled:
                log.warning("Batch cancelled - %d sample(s) not analysed", len(sample_paths) - index)
                break
            parent = batch_dir if batch_dir else output_root
            ctx = self.analyze(sample_path, options, index=index, count=len(sample_paths), parent_dir=parent,
                               stamp=None if batch_dir else stamp)
            if ctx is not None:
                results.append(ctx)
        if batch_dir and results:
            self._write_batch_outputs(results, batch_dir)
        self.bus.emit(EV_BATCH_FINISHED, output_dir=str(batch_dir or (results[0].output_dir if results else output_root)),
                      results=[_summary(c) for c in results], cancelled=self.cancel.cancelled)
        return results

    # =============================================================== sample
    def analyze(self, sample_path: str, options: AnalysisOptions, index: int = 0, count: int = 1,
                parent_dir: Optional[Path] = None, stamp: Optional[str] = None) -> Optional[AnalysisContext]:
        cfg = self.config.copy()
        src = Path(sample_path)
        if not src.is_file():
            log.error("Sample not found: %s", sample_path)
            return None
        hashes = hash_file(src, ("md5", "sha1", "sha256"))
        try:
            with open(src, "rb") as fh:
                head = fh.read(65536)
        except OSError as exc:
            log.error("Cannot read sample %s: %s", src, exc)
            return None
        ftype = identify(src, head)
        sample = Sample(path=str(src.resolve()), name=src.name, size=src.stat().st_size,
                        md5=hashes.get("md5", ""), sha1=hashes.get("sha1", ""), sha256=hashes.get("sha256", ""),
                        file_type=ftype.description, category=ftype.category, extension=src.suffix.lower(),
                        mime=ftype.mime)
        parent = parent_dir or Path(options.output_dir or cfg.get("general.output_dir") or paths.default_output_dir())
        parent = Path(os.path.expandvars(str(parent)))
        folder = f"{safe_filename(src.name, 60)}_{sample.sha256[:8]}"
        if stamp:
            folder = f"{stamp}_{folder}"
        out_dir = parent / folder
        if out_dir.exists():
            out_dir = parent / f"{folder}_{new_run_id()[:4]}"

        report = AnalysisReport(sample=sample, report_version=REPORT_FORMAT_VERSION)
        report.meta = {
            "tool": APP_NAME,
            "tool_version": __version__,
            "analysis_id": new_run_id(),
            "started": now_iso(),
            "host": self.environment.to_dict(),
            "options": options.to_dict(),
            "file_type": {"extension_mismatch": ftype.extension_mismatch, "is_64bit": ftype.is_64bit,
                          "is_dotnet": ftype.is_dotnet, "subsystem": ftype.subsystem},
        }
        tools = ToolLocator(cfg)
        ctx = AnalysisContext(report=report, config=cfg, options=options, output_dir=out_dir,
                              environment=self.environment, tools=tools, bus=self.bus, cancel=self.cancel,
                              sample_index=index, sample_count=count)
        ctx.shared["file_head"] = head
        ctx.shared["filetype"] = ftype
        report.meta["tools"] = {name: path for name, path in tools.detect_all().items()}
        if tools.invalid:
            report.meta["tools_invalid"] = dict(tools.invalid)
            for name, value in tools.invalid.items():
                report.add_warning(f"Setting tools.{name} = {value} is not valid - auto-detection was used instead")

        file_handler = logging.FileHandler(ctx.artifact_path("logs", "adapt.log"), encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        root_logger = logging.getLogger("adapt")
        root_logger.addHandler(file_handler)
        for handler in root_logger.handlers:
            if hasattr(handler, "sample"):
                handler.sample = sample.name  # type: ignore[attr-defined]

        self.bus.emit(EV_SAMPLE_STARTED, sample_index=index, sample_count=count, path=sample.path, name=sample.name,
                      output_dir=str(out_dir))
        log.info("=== Analysing %s (%s, %s) ===", sample.name, sample.file_type, sample.sha256)
        try:
            if options.static:
                ctx.progress(1, "static", "Static analysis")
                self._run_simple_phase(ctx, CATEGORY_STATIC, "run", 1, 30)
            else:
                log.info("Static analysis disabled for this run")
            if options.dynamic and not self.cancel.cancelled:
                self._run_dynamic(ctx)
            ctx.progress(76, "post", "Correlating results")
            self._run_post_and_signatures(ctx)
            ctx.progress(86, "rules", "Generating detection rules")
            self._run_rules(ctx)
            ctx.progress(93, "report", "Writing reports")
            report.meta["finished"] = now_iso()
            report.meta["duration_seconds"] = round(time.time() - ctx.started, 2)
            self._run_reports(ctx)
        except Exception as exc:  # pragma: no cover - last line of defence
            log.exception("Analysis pipeline failed for %s", sample.name)
            report.add_error("pipeline", str(exc), traceback.format_exc())
        finally:
            self._release_tracker(ctx)
            report.meta.setdefault("finished", now_iso())
            report.meta.setdefault("duration_seconds", round(time.time() - ctx.started, 2))
            root_logger.removeHandler(file_handler)
            file_handler.close()
        ctx.progress(100, "done", "Finished")
        log.info("=== %s finished: verdict=%s score=%s -> %s ===", sample.name, report.verdict, report.score, out_dir)
        self.bus.emit(EV_SAMPLE_FINISHED, sample_index=index, sample_count=count, path=sample.path, name=sample.name,
                      output_dir=str(out_dir), verdict=report.verdict, score=report.score, report=report,
                      html_report=ctx.shared.get("html_report", ""), cancelled=self.cancel.cancelled)
        return ctx

    # ======================================================= plugin calling
    def _status(self, ctx: AnalysisContext, plugin: Plugin) -> PluginStatus:
        st = ctx.report.plugin_status.get(plugin.name)
        if st is None:
            st = PluginStatus(name=plugin.name, category=plugin.category)
            ctx.report.plugin_status[plugin.name] = st
        return st

    def _set_status(self, ctx: AnalysisContext, plugin: Plugin, status: str, message: str = "") -> None:
        st = self._status(ctx, plugin)
        # never downgrade an error to ok
        if st.status == "error" and status == "ok":
            return
        st.status = status
        if message:
            st.message = message
        self.bus.emit(EV_PLUGIN_STATUS, sample_index=ctx.sample_index, plugin=plugin.name, category=plugin.category,
                      status=status, message=message)

    def _prepare(self, ctx: AnalysisContext, plugin: Plugin) -> bool:
        """Admin/availability/applicability checks. Returns True if the plugin should run."""
        try:
            if not plugin.applies_to(ctx):
                self._set_status(ctx, plugin, "skipped", "not applicable to this sample")
                return False
        except Exception as exc:
            self._set_status(ctx, plugin, "error", f"applies_to failed: {exc}")
            return False
        if plugin.requires_admin and not ctx.is_admin:
            self._set_status(ctx, plugin, "unavailable", "requires administrator privileges")
            log.info("Skipping %s: requires administrator privileges", plugin.name)
            return False
        try:
            ok, reason = plugin.check_available(ctx)
        except Exception as exc:
            ok, reason = False, f"availability check failed: {exc}"
        if not ok:
            self._set_status(ctx, plugin, "unavailable", reason)
            log.info("Skipping %s: %s", plugin.name, reason)
            return False
        return True

    def _invoke(self, ctx: AnalysisContext, plugin: Plugin, func: Callable, *args, stage: str = "") -> bool:
        st = self._status(ctx, plugin)
        t0 = time.time()
        try:
            func(*args)
            ok = True
            if st.status in ("pending", "running"):
                self._set_status(ctx, plugin, "running")
        except PluginUnavailable as exc:
            self._set_status(ctx, plugin, "unavailable", str(exc))
            log.info("%s unavailable: %s", plugin.name, exc)
            ok = False
        except PluginSkipped as exc:
            self._set_status(ctx, plugin, "skipped", str(exc) or "skipped")
            log.info("%s skipped: %s", plugin.name, exc)
            ok = False
        except Exception as exc:
            details = traceback.format_exc()
            label = f"{plugin.name}.{stage or getattr(func, '__name__', 'run')}"
            log.error("Plugin %s failed: %s", label, exc)
            log.debug(details)
            ctx.report.add_error(plugin.name, f"{stage or getattr(func, '__name__', 'run')}: {exc}", details)
            self._set_status(ctx, plugin, "error", str(exc))
            ok = False
        st.duration = round(st.duration + (time.time() - t0), 3)
        return ok

    def _finish(self, ctx: AnalysisContext, plugin: Plugin) -> None:
        st = self._status(ctx, plugin)
        if st.status in ("pending", "running"):
            self._set_status(ctx, plugin, "cancelled" if self.cancel.cancelled else "ok")

    def _run_simple_phase(self, ctx: AnalysisContext, category: str, method: str, pct_from: float, pct_to: float,
                          plugins: Optional[list[Plugin]] = None) -> None:
        plugins = plugins if plugins is not None else self.plugins.instances(category, ctx.config)
        total = max(1, len(plugins))
        for i, plugin in enumerate(plugins):
            if self.cancel.cancelled:
                self._set_status(ctx, plugin, "cancelled", "analysis cancelled")
                continue
            ctx.progress(pct_from + (pct_to - pct_from) * i / total, category, plugin.title or plugin.name)
            if not self._prepare(ctx, plugin):
                continue
            log.info("[%s] %s", category, plugin.title or plugin.name)
            self._invoke(ctx, plugin, getattr(plugin, method), ctx, stage=method)
            self._finish(ctx, plugin)

    # ============================================================== dynamic
    def _dynamic_unsupported_reason(self, ctx: AnalysisContext) -> str:
        """Why the sample cannot be executed at all (platform / file type), empty when it can."""
        if sys.platform != "win32":
            return "dynamic analysis is only supported on Windows"
        category = ctx.sample.category
        if ctx.options.execution_method == "auto" and category not in EXECUTABLE_CATEGORIES:
            return f"sample category '{category}' is not executable (choose an execution method to force)"
        return ""

    def _physical_host_reason(self, ctx: AnalysisContext) -> str:
        """Why the sample may not be executed on *this* machine (physical host, not confirmed), empty when allowed."""
        if self.environment.is_vm or ctx.options.allow_physical_host or \
                ctx.config.get("dynamic.allow_physical_host", False):
            return ""
        if self.confirm_physical_host is not None:
            try:
                if self.confirm_physical_host(ctx):
                    ctx.options.allow_physical_host = True
                    return ""
            except Exception:
                pass
        return ("ADAPT is running on a physical host. Dynamic analysis executes the sample and could infect "
                "this machine. Run ADAPT inside an isolated VM, or explicitly allow physical-host execution.")

    def _dynamic_blocked_reason(self, ctx: AnalysisContext) -> str:
        """Why the sample may not be executed locally (kept for plugins / tests that call it)."""
        return self._dynamic_unsupported_reason(ctx) or self._physical_host_reason(ctx)

    @staticmethod
    def _skip_dynamic(ctx: AnalysisContext, reason: str) -> None:
        log.warning("Dynamic analysis skipped: %s", reason)
        ctx.report.add_warning(f"Dynamic analysis skipped: {reason}")
        ctx.report.dynamic["execution"] = {"skipped": True, "reason": reason}

    def _stage_sample(self, ctx: AnalysisContext) -> str:
        staging_root = Path(os.path.expandvars(ctx.config.get("dynamic.staging_dir") or "%TEMP%\\ADAPT_Staging"))
        staging = staging_root / ctx.report.meta.get("analysis_id", new_run_id())
        staging.mkdir(parents=True, exist_ok=True)
        name = ctx.sample.name
        # make sure scripts keep an extension their interpreter accepts
        staged = staging / name
        shutil.copy2(ctx.sample.path, staged)
        ctx.sample.staged_path = str(staged)
        return str(staged)

    def _run_dynamic(self, ctx: AnalysisContext) -> None:
        """Dynamic phase: in a disposable VM when configured/available, otherwise on this machine (VM or
        confirmed physical host). A failed VM run never falls back to executing the sample on the host."""
        reason = self._dynamic_unsupported_reason(ctx)
        if reason:
            self._skip_dynamic(ctx, reason)
            return
        from adapt.core import vm

        decision = vm.decide(ctx.config, ctx.options, self.environment)
        ctx.shared["vm_decision"] = decision
        if decision.use:
            self._run_dynamic_vm(ctx, decision)
            return
        if decision.mode == "always":
            what = f"{decision.title} cannot be used" if decision.provider is not None else "none can be used"
            message = (f"a disposable VM is required (VM mode 'always' / --vm) but {what}: "
                       f"{decision.reason}" + (f". {decision.hint}" if decision.hint else ""))
            ctx.report.add_error("vm", message)
            ctx.report.dynamic["vm"] = {"provider": decision.provider.name if decision.provider else "",
                                        "title": decision.title, "mode": decision.mode, "state": "unavailable",
                                        "ok": False, "message": decision.reason, "hint": decision.hint,
                                        "imported": None}
            self._skip_dynamic(ctx, message)
            return
        reason = self._physical_host_reason(ctx)
        if reason:
            if decision.provider is not None and decision.reason:
                reason += f" A disposable {decision.title} could not be used: {decision.reason}."
                if decision.hint:
                    reason += f" {decision.hint}"
            self._skip_dynamic(ctx, reason)
            return
        self._run_dynamic_local(ctx)

    def run_dynamic_phase(self, ctx: AnalysisContext) -> None:
        """Only the dynamic phase, on this machine (used by the guest agent inside a disposable VM)."""
        try:
            reason = self._dynamic_unsupported_reason(ctx) or self._physical_host_reason(ctx)
            if reason:
                self._skip_dynamic(ctx, reason)
                return
            self._run_dynamic_local(ctx)
        finally:
            self._release_tracker(ctx)

    def _run_dynamic_vm(self, ctx: AnalysisContext, decision) -> None:
        """Run the dynamic monitors inside a fresh disposable VM and import what they recorded."""
        from adapt.core.vm import VMError
        from adapt.core.vm.runner import VMRunner

        title = decision.title
        dyn_plugins = {p.name: p for p in self.plugins.instances(CATEGORY_DYNAMIC, ctx.config)}

        def plugin_status(name: str, status: str, message: str) -> None:
            plugin = dyn_plugins.get(name)
            if plugin is not None:
                self._set_status(ctx, plugin, status, message)

        for plugin in dyn_plugins.values():
            self._set_status(ctx, plugin, "pending", f"runs in {title}")
        runner = VMRunner(ctx, decision.provider, mode=decision.mode, plugin_status=plugin_status,
                          known_dynamic=set(dyn_plugins))
        info = None
        failure = "no result"
        try:
            info = runner.run()
        except VMError as exc:
            log.error("%s: %s", title, exc)
            ctx.report.add_error("vm", str(exc))
            failure = str(exc)
        except Exception as exc:
            log.exception("The disposable VM run failed")
            ctx.report.add_error("vm", f"{title} failed: {exc}", traceback.format_exc())
            failure = f"{type(exc).__name__}: {exc}"
        if info is None:
            info = runner.base_info()
            info.update({"state": "failed", "ok": False, "message": failure, "imported": None})
        ctx.report.dynamic["vm"] = info
        if info.get("imported") is None:
            reason = f"the dynamic phase in {title} produced no results ({info.get('state')}: {info.get('message')})"
            log.warning("Dynamic analysis skipped: %s", reason)
            ctx.report.add_warning(f"Dynamic analysis failed: {reason}. The sample was NOT executed on this computer.")
            ctx.report.dynamic.setdefault("execution", {"skipped": True, "reason": reason})
        elif not info.get("ok"):
            ctx.report.add_warning(f"{title}: the run ended early ({info.get('state')}: {info.get('message')}) - "
                                   "results may be incomplete")
        for name, plugin in dyn_plugins.items():
            st = ctx.report.plugin_status.get(name)
            if st is None or st.status in ("pending", "running"):
                if self.cancel.cancelled:
                    self._set_status(ctx, plugin, "cancelled", "analysis cancelled")
                else:
                    self._set_status(ctx, plugin, "skipped", f"did not run in {title}")

    def _run_dynamic_local(self, ctx: AnalysisContext) -> None:
        """Execute the sample on this machine under all dynamic monitors."""
        opts = ctx.options
        if not ctx.environment.is_vm:
            ctx.report.add_warning("Dynamic analysis was performed on a PHYSICAL host (user override).")
        ctx.progress(31, "dynamic", "Preparing dynamic analysis")
        monitors: list[DynamicMonitor] = []
        for plugin in self.plugins.instances(CATEGORY_DYNAMIC, ctx.config):
            if self._prepare(ctx, plugin):
                monitors.append(plugin)  # type: ignore[arg-type]

        staged = self._stage_sample(ctx)
        exports = ctx.shared.get("pe_exports") or []
        plan = executor.build_launch_plan(staged, ctx.sample.category, opts.execution_method, opts.arguments,
                                          opts.dll_export, exports, ctx.report.meta.get("file_type", {}).get("subsystem", ""))
        ex = ctx.execution
        ex.method, ex.argv, ex.cwd, ex.staged_path = plan.method, plan.argv, plan.cwd, staged
        ex.command_line = plan.command_line
        ctx.shared["launch_plan"] = plan  # launcher plugins may consult new_console / method / shell target

        tracker = ProcessTracker(poll_interval=float(ctx.config.get("dynamic.process_poll_interval", 0.1)),
                                 use_job=bool(ctx.config.get("dynamic.job_tracking", True)),
                                 fast_switching=bool(ctx.config.get("dynamic.job_fast_switching", True)))
        tracker.add_watch_path(staged)
        ctx.tracker = tracker
        ex.monitor_start = time.time()

        started: list[DynamicMonitor] = []
        for mon in monitors:
            if self.cancel.cancelled:
                break
            ctx.progress(32, "dynamic", f"Starting {mon.title or mon.name}")
            if self._invoke(ctx, mon, mon.start, ctx, stage="start"):
                started.append(mon)
        if opts.baseline_seconds > 0 and not self.cancel.cancelled:
            ctx.progress(34, "dynamic", f"Recording {opts.baseline_seconds}s of baseline activity")
            log.info("Recording %ss of baseline (noise) activity", opts.baseline_seconds)
            self.cancel.wait(opts.baseline_seconds)
        ex.baseline_end = time.time()

        if self.cancel.cancelled:
            ex.exit_reason = "cancelled"
        else:
            tracker.start()
            launcher = None
            for mon in started:
                try:
                    if mon.wants_to_launch(ctx):
                        launcher = mon
                        break
                except Exception:
                    continue
            pid = 0
            ctx.progress(35, "dynamic", f"Launching sample ({plan.method})")
            log.info("Launching sample: %s", plan.command_line)
            ex.launch_time = time.time()
            if launcher is not None:
                try:
                    pid = int(launcher.launch(ctx, plan.argv if not plan.use_shell_execute else [], plan.cwd) or 0)
                    ex.launcher = launcher.name
                except Exception as exc:
                    log.error("Launcher %s failed (%s) - falling back to default executor", launcher.name, exc)
                    ctx.report.add_error(launcher.name, f"launch failed: {exc}", traceback.format_exc())
                    pid = 0
            if not pid:  # no launcher plugin, or the launcher failed -> default executor
                try:
                    ex.launch_time = time.time()
                    # created suspended and put into the tracker's job object before it runs
                    pid = executor.launch(plan, on_created=tracker.attach if tracker.use_job else None)
                    ex.launcher = "executor"
                except Exception as exc:
                    ex.error = str(exc)
                    ex.exit_reason = "launch_failed"
                    log.error("Failed to launch sample: %s", exc)
                    ctx.report.add_error("executor", f"failed to launch sample: {exc}", traceback.format_exc())
            ex.root_pid = pid
            if pid:
                tracker.add_root(pid)
                log.info("Sample running as PID %d", pid)
            elif not ex.error:
                log.warning("Root PID unknown (document handler / DDE) - relying on path based adoption")
            for mon in started:
                self._invoke(ctx, mon, mon.on_launched, ctx, pid, stage="on_launched")

            if ex.exit_reason != "launch_failed":
                self._wait_for_sample(ctx, started)

        ex.end_time = time.time()
        for mon in started:
            self._invoke(ctx, mon, mon.before_terminate, ctx, stage="before_terminate")
        if opts.kill_after:
            killed = tracker.kill_all()
            if killed:
                log.info("Terminated %d process(es) of the sample tree", len(killed))
        settle = max(0, int(opts.settle_seconds))
        if settle:
            ctx.progress(74, "dynamic", "Waiting for logs to settle")
            time.sleep(settle if not self.cancel.cancelled else min(settle, 1))
        tracker.stop()
        ex.monitor_end = time.time()
        for mon in reversed(started):
            self._invoke(ctx, mon, mon.stop, ctx, stage="stop")
        for mon in started:
            if mon.name not in ctx.report.plugin_status or ctx.report.plugin_status[mon.name].status != "error":
                ctx.progress(75, "dynamic", f"Collecting {mon.title or mon.name}")
            self._invoke(ctx, mon, mon.collect, ctx, stage="collect")
            self._finish(ctx, mon)

        for proc in tracker.processes(only_tree=True):
            ctx.report.add_process(proc)
        own_pid = os.getpid()
        others: list = []
        helpers: list = []
        for proc in tracker.processes():
            if not proc.in_tree:
                (helpers if is_adapt_helper(proc, own_pid) else others).append(proc)

        def brief(p) -> dict:
            return {"pid": p.pid, "ppid": p.ppid, "name": p.name, "image": p.image, "command_line": p.command_line,
                    "start_time": p.start_time}

        ctx.report.dynamic["execution"] = ex.to_dict()
        ctx.report.dynamic["process_tracker"] = {
            "tree_size": len(tracker.tree_pids()),
            "job_tracking": tracker.job_summary(),
            "other_processes_started": [brief(p) for p in others[:300]],
            # ADAPT's own helpers (e.g. Frida's idund.exe): kept for transparency, not listed as other activity
            "adapt_helper_processes": [brief(p) for p in helpers[:50]],
        }
        if ctx.config.get("dynamic.cleanup_staging", True):
            try:
                shutil.rmtree(Path(staged).parent, ignore_errors=True)
            except Exception:
                pass

    @staticmethod
    def _release_tracker(ctx: AnalysisContext) -> None:
        """Safety net for a dynamic phase that failed half-way: never leave the sample's processes, its job object
        or the lowered switch interval (see :mod:`adapt.core.process_tracker`) behind."""
        tracker = ctx.tracker
        if tracker is None or tracker.stopped:
            return
        try:
            if ctx.options.kill_after:
                tracker.kill_all()
            tracker.stop()
        except Exception:  # pragma: no cover - defensive
            log.debug("Could not stop the process tracker", exc_info=True)

    def _wait_for_sample(self, ctx: AnalysisContext, monitors: list[DynamicMonitor]) -> None:
        ex = ctx.execution
        tracker = ctx.tracker
        assert tracker is not None
        timeout = max(1, int(ctx.options.timeout))
        grace = max(0, int(ctx.options.exit_grace_seconds))
        deadline = ex.launch_time + timeout
        last_tick = 0.0
        exited_since: Optional[float] = None
        while True:
            now = time.time()
            if self.cancel.cancelled:
                ex.exit_reason = "cancelled"
                break
            if now >= deadline:
                ex.exit_reason = "timeout"
                break
            if ex.root_pid and tracker.all_exited():
                exited_since = exited_since or now
                if now - exited_since >= grace:
                    ex.exit_reason = "all_exited"
                    log.info("All sample processes exited")
                    break
            else:
                exited_since = None
            if now - last_tick >= 1.0:
                last_tick = now
                for mon in monitors:
                    try:
                        mon.tick(ctx, now - ex.launch_time)
                    except Exception as exc:
                        log.debug("tick failed for %s: %s", mon.name, exc)
                elapsed = now - ex.launch_time
                ctx.progress(35 + 38 * min(1.0, elapsed / timeout), "dynamic",
                             f"Sample running {int(elapsed)}s / {timeout}s "
                             f"({len(tracker.alive_tree_pids())} live process(es))")
            self.cancel.wait(0.2)

    # ================================================= post / signatures
    def _run_post_and_signatures(self, ctx: AnalysisContext) -> None:
        post = self.plugins.instances(CATEGORY_POST, ctx.config)
        early = [p for p in post if p.order < SIGNATURE_PHASE_ORDER]
        late = [p for p in post if p.order >= SIGNATURE_PHASE_ORDER]
        self._run_simple_phase(ctx, CATEGORY_POST, "run", 76, 80, early)
        signatures = self.plugins.instances(CATEGORY_SIGNATURE, ctx.config)
        for sig in signatures:
            if self.cancel.cancelled:
                break
            if not self._prepare(ctx, sig):
                continue

            def _evaluate(c, s=sig):
                for finding in s.evaluate(c) or []:
                    if not finding.source:
                        finding.source = s.name
                    c.report.add_finding(finding)

            self._invoke(ctx, sig, _evaluate, ctx, stage="evaluate")
            self._finish(ctx, sig)
        self._run_simple_phase(ctx, CATEGORY_POST, "run", 82, 85, late)

    # ================================================================ rules
    def _run_rules(self, ctx: AnalysisContext) -> None:
        wanted = {t.lower() for t in (ctx.options.rule_types or [])}
        generators = self.plugins.instances(CATEGORY_RULES, ctx.config)
        base = safe_filename(Path(ctx.sample.name).stem or "sample", 50)
        for gen in generators:
            if self.cancel.cancelled:
                break
            if gen.rule_type and gen.rule_type.lower() not in wanted:
                self._set_status(ctx, gen, "skipped", "rule type not selected")
                continue
            if not self._prepare(ctx, gen):
                continue
            log.info("[rules] %s", gen.title or gen.name)

            def _generate(c, g=gen):
                rules = g.generate(c) or []
                c.report.rules.extend(rules)
                if not rules:
                    return
                c.rules_dir.mkdir(parents=True, exist_ok=True)
                header = _rule_header(c, g)
                for suffix, subset in g.output_files(rules).items():
                    target = c.rules_dir / f"{base}{suffix}"
                    target.write_text(g.render_file(subset, header), encoding="utf-8", errors="replace")
                    c.add_artifact("rules", target, f"{g.title or g.name} ({len(subset)} rule(s))")

            self._invoke(ctx, gen, _generate, ctx, stage="generate")
            self._finish(ctx, gen)

    # ============================================================ reprocess
    def reprocess(self, report_path: str, options: Optional[AnalysisOptions] = None, *, signatures: bool = False,
                  rules: bool = True, reports: bool = True, output_dir: Optional[str] = None) -> AnalysisContext:
        """Re-run signatures, rule generators and/or reporters on a saved ``report.json``.

        Useful after adding YAML signatures, tuning rule settings or installing
        a new reporter plugin - no need to execute the sample again.
        """
        path = Path(report_path)
        if path.is_dir():
            path = path / "report.json"
        report = AnalysisReport.load(path)
        cfg = self.config.copy()
        if options is None:
            saved = report.meta.get("options") or {}
            fields = AnalysisOptions.__dataclass_fields__
            options = AnalysisOptions(**{k: v for k, v in saved.items() if k in fields})
        out_dir = Path(output_dir) if output_dir else path.parent
        ctx = AnalysisContext(report=report, config=cfg, options=options, output_dir=out_dir,
                              environment=self.environment, tools=ToolLocator(cfg), bus=self.bus, cancel=self.cancel)
        ctx.shared["reprocessed"] = True
        for key, value in (report.dynamic.get("execution") or {}).items():
            if not key.endswith("_iso") and hasattr(ctx.execution, key):
                try:
                    setattr(ctx.execution, key, value)
                except Exception:
                    pass
        log.info("Re-processing %s (%s)", report.sample.name, path)
        if signatures:
            self._run_post_and_signatures(ctx)
        if rules:
            report.rules = []
            self._run_rules(ctx)
        if reports:
            report.meta["reprocessed"] = now_iso()
            self._run_reports(ctx)
        return ctx

    # ============================================================== reports
    def _run_reports(self, ctx: AnalysisContext) -> None:
        reporters = self.plugins.instances(CATEGORY_REPORT, ctx.config)
        for rep in reporters:
            if not self._prepare(ctx, rep):
                continue

            def _write(c, r=rep):
                for written in r.write(c) or []:
                    c.add_artifact("report", written, r.title or r.name)

            self._invoke(ctx, rep, _write, ctx, stage="write")
            self._finish(ctx, rep)

    def _write_batch_outputs(self, results: list[AnalysisContext], batch_dir: Path) -> None:
        cfg = self.config
        for gen in self.plugins.instances(CATEGORY_RULES, cfg):
            combined = [r for c in results for r in c.report.rules if _rule_belongs(gen, r)]
            if not combined:
                continue
            try:
                header = f"Combined {gen.title or gen.name} for {len(results)} samples - generated by {APP_NAME} {__version__}"
                for suffix, subset in gen.output_files(_dedupe_rules(combined)).items():
                    (batch_dir / f"combined{suffix}").write_text(gen.render_file(subset, _comment(gen, header)),
                                                                 encoding="utf-8", errors="replace")
            except Exception as exc:
                log.error("Failed to write combined %s rules: %s", gen.name, exc)
        for rep in self.plugins.instances(CATEGORY_REPORT, cfg):
            try:
                rep.write_batch(results, str(batch_dir))
            except Exception as exc:
                log.error("Batch report %s failed: %s", rep.name, exc)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _summary(ctx: AnalysisContext) -> dict:
    r = ctx.report
    return {"name": r.sample.name, "sha256": r.sample.sha256, "verdict": r.verdict, "score": r.score,
            "output_dir": str(ctx.output_dir), "findings": len(r.findings), "rules": len(r.rules),
            "html_report": ctx.shared.get("html_report", "")}


def _comment(gen, text: str) -> str:
    prefix = "#" if gen.file_extension in (".rules", ".yml", ".yaml") or "snort" in gen.rule_type else "//"
    return "\n".join(f"{prefix} {line}" for line in text.splitlines())


def _rule_header(ctx: AnalysisContext, gen) -> str:
    s = ctx.sample
    text = (f"{gen.title or gen.name} generated by {APP_NAME} {__version__} on {now_iso()}\n"
            f"Sample: {s.name}  SHA256: {s.sha256}\n"
            "Auto-generated content: review and test before deploying to production.")
    return _comment(gen, text)


def _rule_belongs(gen, rule) -> bool:
    produced = getattr(gen, "produces", None) or [gen.rule_type]
    return any(rule.rule_type == p or rule.rule_type.startswith(p) for p in produced if p)


def _dedupe_rules(rules: list) -> list:
    seen = set()
    out = []
    for rule in rules:
        key = (rule.rule_type, rule.name)
        if key in seen:
            continue
        seen.add(key)
        out.append(rule)
    return out
