"""System state monitor: before/after diffs of persistence-relevant system state.

``start()`` snapshots services and drivers, scheduled tasks, WMI event
subscriptions, startup items (Run keys, Winlogon, IFEO, AppInit, Active Setup,
Startup folders, ...), named pipes, local users / privileged group members,
listening ports, shares, the hosts file, Defender exclusions (read-only) and
BITS jobs; ``stop()`` (after the kill) takes the after-snapshot and
``collect()`` reports the diffs.  Named pipes and listening ports are often
short-lived, so they are additionally polled while the sample runs
(``poll_interval``).

Every collector runs in its own daemon thread with a time cap
(``category_timeout``) - a hanging WMI / COM / RPC call never blocks the
analysis, a failing category only produces an entry in ``errors``.

Nothing is modified: collectors only read (Defender exclusions are read from
the registry - access denied is normal without administrator rights), the
pipe namespace is only listed (pipes are never opened) and the BITS service is
not activated when it is stopped (see option ``bits_activate``): while it is
stopped no BITS job can be created, so the job list is only read once the
service runs (jobs are then classified by their creation time).

Objects are system-wide and unattributed (a new pipe / task / service may come
from any process); listening ports owned by the sample's process tree are
flagged ``in_tree``, pipe / service names matching ``pipe_noise`` /
``service_noise`` are flagged ``noise`` and produce no IOC.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional

from adapt.core.models import CommandEvent
from adapt.core.plugin import DynamicMonitor, PluginOption, PluginUnavailable
from adapt.plugins.dynamic import _sysstate_collect as sc
from adapt.plugins.dynamic import _sysstate_derive as sd

SOURCE = "dynamic:system_state"
BITS_SERVICE = "BITS"
DEFAULT_WMI_NAMESPACES = [r"root\subscription", r"root\cimv2"]


def _empty() -> dict:
    return {"added": [], "removed": [], "changed": []}


def _iso_epoch(text: Any) -> float:
    if not text:
        return 0.0
    try:
        dt = datetime.fromisoformat(str(text))
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.astimezone()  # naive ISO strings are local time
    return dt.astimezone(timezone.utc).timestamp()


class SystemStateMonitor(DynamicMonitor):
    name = "system_state"
    title = "System state diff"
    description = ("Before/after diff of services, drivers, scheduled tasks, WMI subscriptions, startup items, named "
                   "pipes, local users, listening ports, shares, hosts file, Defender exclusions (read-only) and BITS "
                   "jobs; pipes and ports are also polled while the sample runs.")
    order = 40
    version = "1.0"
    options = [
        PluginOption("categories", "list", list(sc.ALL_CATEGORIES), "Categories",
                     "Snapshot categories: " + ", ".join(sc.ALL_CATEGORIES) + "."),
        PluginOption("pipe_noise", "list", list(sc.DEFAULT_PIPE_NOISE), "Named-pipe noise",
                     "Regular expressions (case-insensitive search) on pipe names; matching new pipes are flagged "
                     "noise and produce no IOC. The default treats bare GUID names as noise (they are created by "
                     "many applications) - remove that pattern to see them (some malware uses GUID pipe names)."),
        PluginOption("service_noise", "list", list(sc.DEFAULT_SERVICE_NOISE), "Service noise",
                     "Regular expressions on service / driver names that appear transiently on a normal system or "
                     "are installed by ADAPT's own tools; matching new services are flagged noise (no IOC)."),
        PluginOption("poll_interval", "float", 1.0, "Poll interval (s)",
                     "How often named pipes and listening ports are re-listed while the sample runs.",
                     minimum=0.2, maximum=30),
        PluginOption("category_timeout", "float", 20.0, "Snapshot time cap (s)",
                     "Maximum time per snapshot; collectors that do not finish in time are reported in errors.",
                     minimum=2, maximum=300),
        PluginOption("max_items", "int", 500, "Maximum items per list",
                     "Cap of every added / removed / changed list.", minimum=10),
        PluginOption("wmi_namespaces", "list", list(DEFAULT_WMI_NAMESPACES), "WMI namespaces",
                     "Namespaces searched for permanent event subscriptions (__EventFilter, __EventConsumer, "
                     "__FilterToConsumerBinding)."),
        PluginOption("include_udp", "bool", True, "Include UDP sockets",
                     "Also list bound UDP sockets (not only listening TCP sockets)."),
        PluginOption("bits_activate", "bool", False, "Activate BITS for the before-snapshot",
                     "Start (COM-activate) the BITS service for the before-snapshot when it is stopped (~4 s and a "
                     "service start). Off: the job list is read only once the service runs."),
        PluginOption("bits_all_users", "bool", True, "BITS jobs of all users",
                     "Enumerate the BITS jobs of all users (administrator only; current user otherwise)."),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._enabled: list[str] = []
        self._invalid_categories: list[str] = []
        self._opts: dict[str, Any] = {}
        self._timeout = 20.0
        self._poll_interval = 1.0
        self._before: dict[str, dict] = {}
        self._after: dict[str, dict] = {}
        self._missing_before: set[str] = set()
        self._missing_after: set[str] = set()
        self._errors: dict[str, list[str]] = {}
        self._notes: dict[str, str] = {}
        self._timings: dict[str, dict[str, Optional[float]]] = {}
        self._seconds = 0.0
        self._volatile: list[sc.Collector] = []
        self._observed: dict[str, dict[str, dict]] = {}
        self._observed_dropped: dict[str, int] = {}
        self._observed_cap = 2000
        self._lock = threading.Lock()
        self._poll_stop = threading.Event()
        self._poller: Optional[threading.Thread] = None
        self._polls = 0
        self._poll_failures = 0
        self._pipe_noise: list = []
        self._service_noise: list = []
        self._invalid_noise: list[str] = []
        self._bits_mode = ""
        self._bits_seen_running = False
        self._before_time = 0.0
        self._after_time = 0.0
        self._started = False
        self._tracker = None

    def check_available(self, ctx=None):
        if sc.winreg is None:
            return False, "system state snapshots need Windows"
        return True, ""

    # ------------------------------------------------------------------ setup
    def _configure(self, ctx) -> None:
        wanted: list[str] = []
        for raw in self.opt("categories") or []:
            name = str(raw).strip().lower()
            if not name:
                continue
            if name in sc.ALL_CATEGORIES:
                wanted.append(name)
            else:
                self._invalid_categories.append(str(raw))
        self._enabled = [c for c in sc.ALL_CATEGORIES if c in wanted]
        if self._invalid_categories:
            ctx.report.add_warning("system_state: unknown categories ignored: " + ", ".join(self._invalid_categories))
        self._pipe_noise, bad_pipe = sc.compile_noise(self.opt("pipe_noise") or [])
        self._service_noise, bad_service = sc.compile_noise(self.opt("service_noise") or [])
        self._invalid_noise = bad_pipe + bad_service
        if self._invalid_noise:
            ctx.report.add_warning("system_state: invalid noise patterns ignored: " + ", ".join(self._invalid_noise))
        self._timeout = max(2.0, float(self.opt("category_timeout") or 20.0))
        self._poll_interval = max(0.2, float(self.opt("poll_interval") or 1.0))
        self._observed_cap = max(100, int(self.opt("max_items") or 500) * 4)
        self._opts = {
            "wmi_namespaces": [str(n) for n in (self.opt("wmi_namespaces") or DEFAULT_WMI_NAMESPACES)],
            "include_udp": bool(self.opt("include_udp")),
            "bits_all_users": bool(self.opt("bits_all_users")),
            "is_admin": bool(getattr(ctx, "is_admin", False)),
            "timeout": self._timeout,
        }
        self._tracker = getattr(ctx, "tracker", None)

    def _error(self, category: str, message: str) -> None:
        msgs = self._errors.setdefault(category, [])
        if message and message not in msgs:
            msgs.append(message)

    # -------------------------------------------------------------- snapshots
    def _snapshot(self, ctx, collectors: list[sc.Collector], label: str) -> tuple[dict, set]:
        """Run *collectors* in parallel daemon threads (time-capped); returns ``(data, failed categories)``."""
        data: dict[str, dict] = {}
        failed: set[str] = set()
        if not collectors:
            return data, failed
        results: dict[str, tuple] = {}
        guard = threading.Lock()
        opts = dict(self._opts)

        def worker(col: sc.Collector) -> None:
            try:
                res: tuple = ("ok",) + sc.run_collector(col, opts)
            except sc.CollectorError as exc:
                res = ("error", str(exc) or "collector failed")
            except BaseException as exc:  # noqa: BLE001 - a collector must never kill the run
                res = ("error", sc.describe_error(exc))
            with guard:
                results[col.name] = res

        t0 = time.perf_counter()
        threads = []
        for col in collectors:
            th = threading.Thread(target=worker, args=(col,), name=f"adapt-sysstate-{col.name}", daemon=True)
            th.start()
            threads.append(th)
        deadline = t0 + self._timeout
        for th in threads:
            while th.is_alive() and not ctx.cancelled:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    break
                th.join(min(0.25, remaining))
        with guard:
            done = dict(results)  # late results of timed-out collectors are discarded
        self._seconds += time.perf_counter() - t0
        enabled = set(self._enabled)
        for col in collectors:
            cats = [c for c in col.categories if c in enabled]
            timing = self._timings.setdefault(col.name, {})
            res = done.get(col.name)
            if res is None:
                msg = "cancelled" if ctx.cancelled else f"{label} snapshot timed out after {self._timeout:g}s"
                timing[label] = None
                for cat in cats:
                    failed.add(cat)
                    self._error(cat, msg)
                if not ctx.cancelled:
                    self.log.warning("system_state: %s collector %s", col.name, msg)
                    ctx.report.add_warning(f"system_state: {col.name} {msg}")
                continue
            if res[0] == "error":
                timing[label] = None
                for cat in cats:
                    failed.add(cat)
                    self._error(cat, f"{label} snapshot failed: {res[1]}")
                self.log.info("system_state: %s %s snapshot failed: %s", col.name, label, res[1])
                continue
            _, cdata, cerrors, seconds = res
            timing[label] = round(seconds, 3)
            for cat, msg in (cerrors or {}).items():
                if cat in enabled and msg:
                    self._error(cat, str(msg))
            for cat in cats:
                if isinstance(cdata.get(cat), dict):
                    data[cat] = cdata[cat]
                else:
                    failed.add(cat)
                    if cat not in (cerrors or {}):
                        self._error(cat, f"{label} snapshot returned no data")
        return data, failed

    # ---------------------------------------------------------------- polling
    def _poll_loop(self, ctx) -> None:
        while not self._poll_stop.wait(self._poll_interval):
            if ctx.cancelled:
                break
            self._poll()

    def _poll(self) -> None:
        now = time.time()
        for col in self._volatile:
            try:
                cdata, _errors, _seconds = sc.run_collector(col, self._opts)
            except Exception:  # noqa: BLE001 - CollectorError or anything unexpected
                with self._lock:
                    self._poll_failures += 1
                continue
            self._merge_observed(cdata, now)
        if self._bits_mode == "deferred" and not self._bits_seen_running:
            if sc.service_running(BITS_SERVICE) is True:
                self._bits_seen_running = True
        with self._lock:
            self._polls += 1

    def _is_tree_pid(self, pid: int) -> bool:
        if not pid or self._tracker is None:
            return False
        try:
            return bool(self._tracker.is_tracked(pid))
        except Exception:  # noqa: BLE001
            return False

    def _merge_observed(self, cdata: dict, when: float) -> None:
        stamp = sc.iso(when)
        with self._lock:
            for cat, items in (cdata or {}).items():
                seen = self._observed.get(cat)
                if seen is None or not isinstance(items, dict):
                    continue
                before = self._before.get(cat) or {}
                for key, item in items.items():
                    if key in before:
                        continue
                    entry = seen.get(key)
                    if entry is not None:
                        entry["last_seen"] = stamp
                        continue
                    if len(seen) >= self._observed_cap and not self._is_tree_pid(int(item.get("pid") or 0)):
                        self._observed_dropped[cat] = self._observed_dropped.get(cat, 0) + 1
                        continue
                    seen[key] = dict(item, first_seen=stamp, last_seen=stamp)

    def _stop_poller(self, final_poll: bool) -> None:
        th = self._poller
        if th is None:
            return
        self._poll_stop.set()
        th.join(timeout=5.0)
        self._poller = None
        if final_poll:
            self._poll()

    # ------------------------------------------------------------ life cycle
    def start(self, ctx) -> None:
        self._reset()
        if sc.winreg is None:
            raise PluginUnavailable("system state snapshots need Windows")
        self._configure(ctx)
        sc.reset_caches()
        collectors = sc.collectors_for(self._enabled)
        if "bits_jobs" in self._enabled:
            running = sc.service_running(BITS_SERVICE)
            if running is False and not bool(self.opt("bits_activate")):
                self._bits_mode = "deferred"
                collectors = [c for c in collectors if c.name != "bits_jobs"]
            else:
                self._bits_mode = "diff"
        self._before_time = time.time()
        self._before, self._missing_before = self._snapshot(ctx, collectors, "before")
        self._started = True
        self._volatile = [c for c in sc.collectors_for(self._enabled)
                          if c.volatile and not set(c.categories) <= self._missing_before]
        for col in self._volatile:
            for cat in col.categories:
                if cat in self._enabled and cat not in self._missing_before:
                    self._observed.setdefault(cat, {})
        if (self._volatile or self._bits_mode == "deferred") and not ctx.cancelled:
            self._poll_stop.clear()
            self._poller = threading.Thread(target=self._poll_loop, args=(ctx,), name="adapt-sysstate-poll",
                                            daemon=True)
            self._poller.start()
        counts = ", ".join(f"{cat}={len(self._before.get(cat) or {})}" for cat in self._enabled
                           if cat in self._before)
        self.log.info("System state before-snapshot in %.2fs: %s%s", self._seconds, counts,
                      f" (failed: {', '.join(sorted(self._missing_before))})" if self._missing_before else "")

    def before_terminate(self, ctx) -> None:
        self._stop_poller(final_poll=True)

    def stop(self, ctx) -> None:
        if not self._started:
            return
        self._stop_poller(final_poll=False)
        collectors = [c for c in sc.collectors_for(self._enabled)
                      if not set(c.categories) & set(self._enabled) <= self._missing_before]
        if self._bits_mode == "deferred":
            running_now = sc.service_running(BITS_SERVICE)
            if self._bits_seen_running or running_now is not False:
                self._bits_mode = "creation_time"
                self._notes["bits_jobs"] = ("BITS service was stopped at the before-snapshot (not activated); "
                                            "jobs created after the before-snapshot are reported as added "
                                            "(by creation time), removed/changed are unknown")
            else:
                self._bits_mode = "not_running"
                self._notes["bits_jobs"] = ("BITS service did not run during the analysis - no BITS job can have "
                                            "been created (service not activated to avoid side effects; see "
                                            "option bits_activate)")
                collectors = [c for c in collectors if c.name != "bits_jobs"]
        self._after_time = time.time()
        before_seconds = self._seconds
        self._after, self._missing_after = self._snapshot(ctx, collectors, "after")
        self.log.info("System state after-snapshot in %.2fs", self._seconds - before_seconds)

    def collect(self, ctx) -> None:
        try:
            self._publish(ctx)
        finally:
            self._before, self._after, self._observed = {}, {}, {}
            sc.reset_caches()

    # ------------------------------------------------------------------ diffs
    def _diff(self, cat: str, tree: set, after_iso: str) -> dict:
        fields = sc.COMPARE_FIELDS.get(cat, ())
        before = self._before.get(cat)
        after = self._after.get(cat)
        if cat == "bits_jobs" and self._bits_mode in ("creation_time", "not_running"):
            return self._bits_by_creation(after)
        if before is None or cat in self._missing_before:
            return _empty()
        if cat in sc.VOLATILE:
            observed = self._observed.get(cat, {})
            if after is None or cat in self._missing_after:
                diff = _empty()
                diff["added"] = [dict(v, present_at_end=None) for _k, v in sorted(observed.items())]
            else:
                for key, item in after.items():
                    if key not in before and key not in observed:
                        observed[key] = dict(item, first_seen=after_iso, last_seen=after_iso)
                diff = sc.diff_volatile(before, observed, after, fields)
            self._flag_volatile(cat, diff, tree)
            return diff
        if after is None or cat in self._missing_after:
            return _empty()
        diff = sc.diff_items(before, after, fields)
        if cat in ("services", "drivers"):
            for item in diff["added"]:
                item["noise"] = (sc.is_noise(item.get("name", ""), self._service_noise)
                                 or "user_service_instance" in str(item.get("type") or ""))
            diff["added"].sort(key=lambda i: bool(i.get("noise")))
            diff["state_changes"] = sc.state_changes(before, after)
        elif cat == "hosts_file":
            diff["sha256_before"] = (before.get(sc.HOSTS_FILE_KEY) or {}).get("sha256", "")
            diff["sha256_after"] = (after.get(sc.HOSTS_FILE_KEY) or {}).get("sha256", "")
        return diff

    def _flag_volatile(self, cat: str, diff: dict, tree: set) -> None:
        added = diff["added"]
        if cat == "named_pipes":
            for item in added:
                item["noise"] = sc.is_noise(item.get("name", ""), self._pipe_noise)
        elif cat == "listening_ports":
            for item in added:
                item["in_tree"] = int(item.get("pid") or 0) in tree
                item["noise"] = not item["in_tree"]
        added.sort(key=lambda i: bool(i.get("noise")))  # stable: signal first, then noise (cap drops noise)

    def _bits_by_creation(self, after: Optional[dict]) -> dict:
        diff = _empty()
        if self._bits_mode != "creation_time" or not after or "bits_jobs" in self._missing_after:
            return diff
        threshold = self._before_time - 5.0
        for key in sorted(after):
            item = after[key]
            created = _iso_epoch(item.get("created"))
            if created and created >= threshold:
                diff["added"].append(item)
        return diff

    # ----------------------------------------------------------------- report
    def _publish(self, ctx) -> None:
        info: dict[str, Any] = {}
        ctx.report.dynamic["system_state"] = info
        if not self._started:
            for cat in self._enabled or sc.ALL_CATEGORIES:
                info[cat] = _empty()
            info.update({"errors": {"general": "before-snapshot was not taken (plugin did not start)"},
                         "seconds": 0.0})
            return
        max_items = max(10, int(self.opt("max_items") or 500))
        tree: set[int] = set()
        if self._tracker is not None:
            try:
                tree = set(self._tracker.tree_pids())
            except Exception:  # noqa: BLE001
                tree = set()
        after_iso = sc.iso(self._after_time) if self._after_time else ""
        truncated: dict[str, int] = {}
        counts: dict[str, dict] = {}
        for cat in self._enabled:
            try:
                diff = self._diff(cat, tree, after_iso)
            except Exception as exc:  # noqa: BLE001 - one broken category must not hide the others
                self.log.warning("system_state: diff of %s failed: %s", cat, exc)
                self._error(cat, f"diff failed: {sc.describe_error(exc)}")
                diff = _empty()
            dropped = sc.cap_diff(diff, max_items) + self._observed_dropped.get(cat, 0)
            if dropped:
                truncated[cat] = dropped
            info[cat] = diff
            counts[cat] = {
                "before": None if cat not in self._before else len(self._before[cat]),
                "after": None if cat not in self._after else len(self._after[cat]),
            }
        try:
            self._emit(ctx, info, after_iso)
        except Exception as exc:  # noqa: BLE001
            self.log.warning("system_state: IOC/command derivation failed: %s", exc)
            self._error("general", f"IOC/command derivation failed: {sc.describe_error(exc)}")
        info.update({
            "errors": {cat: "; ".join(msgs)[:800] for cat, msgs in self._errors.items() if msgs},
            "seconds": round(self._seconds, 3),
            "notes": dict(self._notes),
            "timings": {k: dict(v) for k, v in self._timings.items()},
            "counts": counts,
            "polls": self._polls,
            "poll_failures": self._poll_failures,
            "truncated": truncated,
            "categories": list(self._enabled),
            "settings": {
                "poll_interval": self._poll_interval,
                "category_timeout": self._timeout,
                "max_items": max_items,
                "wmi_namespaces": list(self._opts.get("wmi_namespaces") or []),
                "include_udp": bool(self._opts.get("include_udp")),
                "bits_activate": bool(self.opt("bits_activate")),
                "bits_all_users": bool(self._opts.get("bits_all_users")) and bool(self._opts.get("is_admin")),
                "bits_mode": self._bits_mode,
                "pipe_noise": [p.pattern for p in self._pipe_noise],
                "service_noise": [p.pattern for p in self._service_noise],
            },
        })
        if self._invalid_categories:
            info["invalid_categories"] = list(self._invalid_categories)
        if self._invalid_noise:
            info["invalid_noise_patterns"] = list(self._invalid_noise)
        summary = []
        for cat in self._enabled:
            d = info.get(cat) or {}
            n_add = sum(1 for i in d.get("added", []) if not i.get("noise"))
            n_rem, n_chg = len(d.get("removed", [])), len(d.get("changed", []))
            if n_add or n_rem or n_chg:
                summary.append(f"{cat} +{n_add}/-{n_rem}/~{n_chg}")
        self.log.info("System state diff: %s", ", ".join(summary) or "no changes")

    # --------------------------------------------------------- IOCs/commands
    @staticmethod
    def _ioc(report, ioc_type: str, value: Any, context: str, confidence: str = "medium") -> None:
        value = sc.clean(value, 1000).strip()
        if value:
            report.add_ioc(ioc_type, value, SOURCE, context=sc.clean(context, 500), confidence=confidence)

    @staticmethod
    def _command(report, kind: str, command: Any, ts: str, tags: list[str], interpreter: Optional[str] = None) -> None:
        command = sc.clean(command, 8000).strip()
        if not command:
            return
        interp = sd.interpreter_of(command) if interpreter is None else interpreter
        decoded = sd.decode_powershell(command) if interp in sd.POWERSHELL else ""
        report.add_command(CommandEvent(kind=kind, command=command, interpreter=interp, decoded=decoded, pid=0,
                                        timestamp=ts, source=SOURCE, tags=["system_state"] + tags))

    def _emit(self, ctx, info: dict, ts: str) -> None:
        report = ctx.report

        def part(cat: str, name: str) -> list:
            return (info.get(cat) or {}).get(name) or []

        # services and drivers -> service IOC + service command
        for cat, label in (("services", "service"), ("drivers", "kernel driver")):
            after = self._after.get(cat) or {}
            for item in part(cat, "added"):
                if item.get("noise"):
                    continue
                name = item.get("name") or ""
                binpath = item.get("binary_path") or ""
                self._ioc(report, "service", name,
                          f"new {label} created during the analysis: {binpath or 'binary path unknown'}"
                          f" (start: {item.get('start_type') or '?'})")
                tags = [f"service:{name}", f"start_type:{item.get('start_type') or 'unknown'}"]
                self._command(report, "service", binpath, ts, tags + (["driver"] if cat == "drivers" else []))
            for ch in part(cat, "changed"):
                if "binary_path" not in ch.get("fields", []):
                    continue
                full = after.get(ch.get("key")) or {}
                name = full.get("name") or ch.get("name") or ""
                new_path = (ch.get("after") or {}).get("binary_path") or ""
                self._ioc(report, "service", name,
                          f"{label} binary path modified during the analysis: "
                          f"{(ch.get('before') or {}).get('binary_path')} -> {new_path}")
                tags = [f"service:{name}", f"start_type:{full.get('start_type') or 'unknown'}", "modified"]
                self._command(report, "service", new_path, ts, tags + (["driver"] if cat == "drivers" else []))

        # scheduled tasks -> scheduled_task IOC + scheduled_task commands
        for item in part("scheduled_tasks", "added"):
            path = item.get("path") or item.get("name") or ""
            self._ioc(report, "scheduled_task", path, sd.task_summary(item))
            for cmd in sd.exec_commands(item.get("actions")):
                self._command(report, "scheduled_task", cmd, ts, [f"task:{path}"])
        tasks_after = self._after.get("scheduled_tasks") or {}
        for ch in part("scheduled_tasks", "changed"):
            if "actions" not in ch.get("fields", []):
                continue
            full = tasks_after.get(ch.get("key")) or {}
            path = full.get("path") or ch.get("name") or ""
            old = {c.lower() for c in sd.exec_commands((ch.get("before") or {}).get("actions"))}
            self._ioc(report, "scheduled_task", path, sd.task_summary(full, "scheduled task actions modified"))
            for cmd in sd.exec_commands((ch.get("after") or {}).get("actions")):
                if cmd.lower() not in old:
                    self._command(report, "scheduled_task", cmd, ts, [f"task:{path}", "modified"])

        # named pipes -> pipe IOC (system-wide listing, unattributed)
        for item in part("named_pipes", "added"):
            if item.get("noise"):
                continue
            self._ioc(report, "pipe", sc.PIPE_ROOT + str(item.get("name") or ""),
                      "named pipe appeared during the analysis (system-wide pipe listing, not attributed to a "
                      f"process; first seen {item.get('first_seen') or '?'})", confidence="low")

        # WMI consumers -> wmi commands
        wmi_after = self._after.get("wmi_subscriptions") or {}
        consumers = [(i, []) for i in part("wmi_subscriptions", "added")]
        consumers += [(wmi_after.get(ch.get("key")) or {}, ["modified"]) for ch in part("wmi_subscriptions", "changed")]
        for item, extra in consumers:
            for cmd, interp in sd.wmi_consumer_commands(item):
                tags = [f"wmi_consumer:{item.get('name') or '?'}", f"class:{item.get('class') or '?'}"] + extra
                self._command(report, "wmi", cmd, ts, tags, interpreter=interp)

        # BITS jobs -> url IOCs + notify command
        for item in part("bits_jobs", "added"):
            job = item.get("name") or item.get("id") or "?"
            for remote, local in sd.bits_urls(item):
                self._ioc(report, "url", remote, f"BITS job '{job}' transfer -> {local or '?'}")
            if item.get("notify_cmd"):
                self._command(report, "other", item["notify_cmd"], ts, ["bits_notify", f"bits_job:{job}"])
