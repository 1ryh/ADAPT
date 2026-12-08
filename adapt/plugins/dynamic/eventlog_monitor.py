"""Event-log monitor - Sysmon, PowerShell, Security, System, Defender and other channels.

``start()`` notes the time; ``collect()`` (after the process tree has been
terminated and the pipeline's settle delay) reads every configured channel
with ``EvtQuery`` and an XPath ``TimeCreated`` filter covering the monitoring
window, parses the records and maps them to normalised report data with
:class:`adapt.plugins.dynamic._evtmap.EventMapper`:

* Sysmon 1 / Security 4688 -> processes (+ ``process`` commands),
  Sysmon 3 -> connections, 22 / DNS-Client -> DNS, 11/23/26 -> files,
  12/13/14 -> registry, 17/18 -> pipe IOCs, 8/10/25 -> findings
* PowerShell 4104 (multi-part blocks reassembled) / 4103 -> ``powershell_scriptblock``
  commands, Windows PowerShell 400/600 ``HostApplication`` -> commands
* services (7045 / 4697) and scheduled tasks (4698 / TaskScheduler 106) ->
  commands + IOCs; Defender detections, cleared logs, WMI subscriptions,
  account changes -> findings

Only records of the sample's process tree are attributed (``ctx.tracker``;
without a tracker the in-tree PIDs of ``report.processes``). Unreadable
channels (Security and Sysmon need administrator rights) are reported with
``readable: False`` and summarised in a single warning.

``report.dynamic["eventlogs"]``::

    {window{start, end}, channels{name: {readable, events, error, attributed, enabled?, truncated?}},
     sysmon{event_id: count}, sysmon_attributed{event_id: count},
     powershell{scriptblocks[], total, attributed, skipped{}}, extracts{channel: [{time, event_id, pid,
     attributed, fields{}}]}, counts{channel: {event_id: count}}, added{}, expanded_pids[],
     commands_dropped, notes[], errors[]}
"""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

from adapt.core.models import ts_to_iso
from adapt.core.plugin import DynamicMonitor, PluginOption
from adapt.plugins.dynamic import _evtmap, _evtquery
from adapt.plugins.dynamic._evtparse import parse_event_xml

#: ``(channel, event_ids, start, end, max_events, cancelled) -> _evtquery.ChannelResult``
QueryFunc = Callable[[str, list, float, float, int, Optional[Callable[[], bool]]], "_evtquery.ChannelResult"]


def _default_query(channel: str, ids: list, start: float, end: float, max_events: int,
                   cancelled: Optional[Callable[[], bool]]) -> "_evtquery.ChannelResult":
    return _evtquery.query_events(channel, ids, start, end, max_events=max_events, cancelled=cancelled)


class EventLogMonitor(DynamicMonitor):
    name = "eventlogs"
    title = "Windows event logs"
    description = ("Reads Sysmon, PowerShell, Security, System, Defender, Task Scheduler, WMI, BITS and DNS-Client "
                   "event logs of the analysis window and maps the sample's records to processes, network, file, "
                   "registry and command events, IOCs and findings.")
    order = 50
    options = [
        PluginOption("channels", "list", list(_evtmap.DEFAULT_CHANNELS), "Channels",
                     "Event-log channels to read. Known channels are filtered to the relevant event ids; other "
                     "channels are read completely and attributed by the writing process id"),
        PluginOption("max_events_per_channel", "int", 5000, "Maximum events per channel",
                     "Upper limit of records read from one channel", minimum=10, maximum=200000),
        PluginOption("include_image_loads", "bool", False, "Include Sysmon image loads",
                     "Also read Sysmon event 7 (image loaded); very noisy"),
        PluginOption("slack", "float", 2.0, "Time slack (s)",
                     "Seconds added before / after the monitoring window (clock skew, delayed log writes)",
                     minimum=0, maximum=120),
        PluginOption("include_unattributed", "bool", False, "Include unattributed events",
                     "Also add processes, connections, files, registry and DNS events of processes outside the "
                     "sample's process tree (marked attributed=False)"),
        PluginOption("skip_system_modules", "bool", True, "Skip system module script blocks",
                     "Ignore PowerShell script blocks loaded from the built-in module folders"),
        PluginOption("max_extract_per_channel", "int", 50, "Raw extracts per channel",
                     "Number of raw records (attributed first) kept per channel in the report", minimum=0,
                     maximum=5000),
        PluginOption("max_commands", "int", 500, "Maximum commands",
                     "Upper limit of commands added from the event logs", minimum=10, maximum=100000),
        PluginOption("max_script_chars", "int", 50000, "Maximum script block length",
                     "Longer reassembled script blocks are truncated", minimum=1000, maximum=10000000),
        PluginOption("max_scriptblocks", "int", 200, "Script blocks listed",
                     "Number of script blocks listed in report.dynamic.eventlogs.powershell", minimum=0,
                     maximum=10000),
        PluginOption("scriptblock_noise", "list", list(_evtmap.DEFAULT_SCRIPTBLOCK_NOISE), "Script block noise",
                     "Regular expressions for script blocks PowerShell logs by itself (prompt, formatting helpers)"),
        PluginOption("module_noise", "list", list(_evtmap.DEFAULT_MODULE_NOISE), "Module logging noise",
                     "Cmdlet names (full match) ignored in PowerShell module logging (4103)"),
        PluginOption("service_noise", "list", list(_evtmap.DEFAULT_SERVICE_NOISE), "Service noise",
                     "Regular expressions for service names installed by Windows itself (reported as whitelisted)"),
        PluginOption("task_noise", "list", list(_evtmap.DEFAULT_TASK_NOISE), "Scheduled task noise",
                     "Regular expressions for task paths of common updaters (reported as whitelisted)"),
        PluginOption("pipe_noise", "list", list(_evtmap.DEFAULT_PIPE_NOISE), "Named pipe noise",
                     "Regular expressions for pipe names used by Windows / runtimes (reported as whitelisted)"),
        PluginOption("wmi_noise", "list", list(_evtmap.DEFAULT_WMI_NOISE), "WMI subscription noise",
                     "Regular expressions for WMI subscriptions created by Windows itself"),
    ]

    def __init__(self, config):
        super().__init__(config)
        #: test hook / alternative backend with the signature of :data:`QueryFunc`
        self.query_func: Optional[QueryFunc] = None
        self._start: float = 0.0

    # ------------------------------------------------------------ plugin api
    def check_available(self, ctx=None) -> tuple[bool, str]:
        if self.query_func is None and not _evtquery.available():
            return False, "reading event logs requires Windows and pywin32 (win32evtlog)"
        return True, ""

    def start(self, ctx) -> None:
        self._start = time.time()

    def collect(self, ctx) -> None:
        slack = max(0.0, float(self.opt("slack") or 0.0))
        ex = ctx.execution
        begins = [t for t in (self._start, ex.monitor_start) if t]
        begin = min(begins) if begins else (ex.launch_time or ctx.started)
        window_start = begin - slack
        window_end = time.time() + max(slack, 1.0)
        not_before = (ex.launch_time - slack) if ex.launch_time else 0.0

        attribution = _evtmap.Attribution(ctx.tracker, self._static_pids(ctx), self._staged_paths(ctx),
                                          not_before=not_before, slack=slack)
        mapper = _evtmap.EventMapper(
            ctx.report, attribution,
            user_sid=getattr(ctx.environment, "user_sid", "") or "",
            whitelist=self._whitelist(ctx),
            include_unattributed=bool(self.opt("include_unattributed")),
            skip_system_modules=bool(self.opt("skip_system_modules")),
            scriptblock_noise=self._list("scriptblock_noise"), module_noise=self._list("module_noise"),
            service_noise=self._list("service_noise"), task_noise=self._list("task_noise"),
            pipe_noise=self._list("pipe_noise"), wmi_noise=self._list("wmi_noise"),
            max_commands=int(self.opt("max_commands") or 500),
            max_extract=int(self.opt("max_extract_per_channel") or 0),
            max_script_chars=int(self.opt("max_script_chars") or 50000),
            max_scriptblocks=int(self.opt("max_scriptblocks") or 0),
            process_name=self._process_namer(ctx))

        channels = self._channels()
        include_loads = bool(self.opt("include_image_loads"))
        max_events = int(self.opt("max_events_per_channel") or 5000)
        query = self.query_func or _default_query
        cancelled = (lambda: ctx.cancelled)

        status: dict[str, dict[str, Any]] = {}
        events: list[dict[str, Any]] = []
        unreadable: list[tuple[str, str, bool]] = []    # (channel, reason, access denied)
        notes: list[str] = []
        errors: list[str] = []
        for channel in channels:
            if ctx.cancelled:
                errors.append("cancelled before all channels were read")
                break
            ids = _evtmap.channel_event_ids(channel, include_loads)
            try:
                result = query(channel, ids, window_start, window_end, max_events, cancelled)
            except Exception as exc:  # a broken backend must not stop the other channels
                result = _evtquery.ChannelResult(channel, readable=False, error=f"{type(exc).__name__}: {exc}")
            info: dict[str, Any] = {"readable": bool(result.readable), "events": 0, "error": result.error or ""}
            if result.readable:
                kept, unparsed = self._parse(result.events, channel, ids, window_start, window_end)
                events.extend(kept)
                info["events"] = len(kept)
                if unparsed:
                    info["unparsed"] = unparsed
                if result.truncated:
                    info["truncated"] = True
                    notes.append(f"{channel}: only the first {max_events} records were read "
                                 f"(option max_events_per_channel)")
                if result.error:
                    errors.append(f"{channel}: {result.error}")
            else:
                reason = ("access denied" if result.access_denied else
                          "not installed" if result.not_found else (result.error or "unreadable"))
                unreadable.append((channel, reason, result.access_denied))
            if result.enabled is not None:
                info["enabled"] = bool(result.enabled)
                if result.readable and not result.enabled:
                    notes.append(f"{channel} is disabled, so nothing is logged there. Enable it with "
                                 f"'wevtutil sl \"{channel}\" /e:true' (administrator) or run ADAPT as "
                                 f"administrator with the enhanced_logging plugin.")
            status[channel] = info

        try:
            mapper.process(events)
        except Exception as exc:  # pragma: no cover - the mapper catches per-record errors itself
            errors.append(f"event mapping failed: {type(exc).__name__}: {exc}")
        summary = mapper.finish()
        for channel, info in status.items():
            info["attributed"] = int(summary["attributed"].get(channel, 0))
        errors.extend(summary.get("errors") or [])

        if unreadable:
            parts = ", ".join(f"{channel} ({reason})" for channel, reason, _denied in unreadable)
            message = f"Event logs: {len(unreadable)} of {len(channels)} channel(s) could not be read: {parts}."
            if any(denied for _c, _r, denied in unreadable) and not getattr(ctx, "is_admin", False):
                message += " Run ADAPT as administrator to read them."
            ctx.report.add_warning(message)
            self.log.info(message)

        ctx.report.dynamic[self.name] = {
            "window": {"start": ts_to_iso(window_start), "end": ts_to_iso(window_end)},
            "channels": status,
            "sysmon": summary["sysmon"],
            "sysmon_attributed": summary["sysmon_attributed"],
            "powershell": summary["powershell"],
            "extracts": summary["extracts"],
            "counts": summary["counts"],
            "added": summary["added"],
            "expanded_pids": summary["expanded_pids"],
            "commands_dropped": summary["commands_dropped"],
            "notes": notes[:20],
            "errors": errors[:50],
        }
        added = summary["added"]
        self.log.info("event logs: %d record(s) from %d readable channel(s); added %d process(es), %d command(s), "
                      "%d finding(s)", len(events), sum(1 for i in status.values() if i["readable"]),
                      added.get("processes", 0), added.get("commands", 0), added.get("findings", 0))

    # -------------------------------------------------------------- helpers
    def _list(self, key: str) -> list[str]:
        value = self.opt(key)
        if value is None:
            return []
        if isinstance(value, str):
            return [value] if value.strip() else []
        return [str(v) for v in value if str(v).strip()]

    def _channels(self) -> list[str]:
        out: list[str] = []
        for item in self._list("channels") or list(_evtmap.DEFAULT_CHANNELS):
            channel = _evtmap.canonical_channel(item)
            if channel and channel not in out:
                out.append(channel)
        return out

    @staticmethod
    def _parse(xml_events: list[str], channel: str, ids: list[int], start: float,
               end: float) -> tuple[list[dict[str, Any]], int]:
        wanted = set(ids)
        kept: list[dict[str, Any]] = []
        unparsed = 0
        for xml_text in xml_events:
            try:
                ev = parse_event_xml(xml_text)
            except Exception:
                ev = None
            if ev is None:
                unparsed += 1
                continue
            if wanted and ev["event_id"] not in wanted:
                continue
            if ev["epoch"] and not (start <= ev["epoch"] <= end):
                continue
            ev["channel"] = channel
            kept.append(ev)
        return kept, unparsed

    @staticmethod
    def _static_pids(ctx) -> set[int]:
        pids: set[int] = set()
        if ctx.execution.root_pid:
            pids.add(int(ctx.execution.root_pid))
        if ctx.tracker is None:
            pids.update(int(p.pid) for p in ctx.report.processes if p.in_tree and p.pid)
        return pids

    @staticmethod
    def _staged_paths(ctx) -> list[str]:
        sample = ctx.report.sample
        paths = [ctx.execution.staged_path, getattr(sample, "staged_path", ""), getattr(sample, "path", "")]
        return [p for p in paths if p]

    @staticmethod
    def _whitelist(ctx) -> Any:
        try:
            return ctx.whitelist
        except Exception:
            return None

    @staticmethod
    def _process_namer(ctx) -> Callable[[int], str]:
        tracker = ctx.tracker

        def name_of(pid: int) -> str:
            if tracker is not None:
                try:
                    image = tracker.image_of(pid)
                except Exception:
                    image = ""
                if image:
                    return image
            for proc in ctx.report.processes:
                if proc.pid == pid and (proc.image or proc.name):
                    return proc.image or proc.name
            return ""

        return name_of
