"""Timeline (order 40).

``report.timeline`` = time-sorted list of
``{timestamp, category, action, description, pid, process, attributed}`` with category
``process | command | registry | file | network | dns | http | tls`` built from the
normalised observations. Timestamps are normalised to local ISO-8601 (milliseconds).

Excluded unless option ``include_noise``: events flagged noise or whitelisted and
processes outside the sample's tree. Events without a usable timestamp are skipped
(counted in ``report.meta["timeline"]["untimed"]``). Command events of kind ``process``
are represented by the ``process/start`` entry. At most ``max_events`` (earliest) entries
are kept.
"""

from __future__ import annotations

from adapt.core.models import ts_to_iso
from adapt.core.plugin import PluginOption, PostProcessor
from adapt.core.utils import truncate

from adapt.plugins.post._common import basename, bool_opt, int_opt, parse_ts, tree_pids

_DESC = 300


class Timeline(PostProcessor):
    name = "timeline"
    title = "Timeline"
    description = "Builds a chronological timeline of the sample's process, command, registry, file and network activity."
    order = 40
    options = [
        PluginOption("include_noise", "bool", False, "Include noise",
                     "Include noise / whitelisted events and processes outside the sample's tree."),
        PluginOption("max_events", "int", 5000, "Maximum events", "Maximum timeline entries (the earliest are kept).",
                     minimum=10, maximum=1000000),
    ]

    def run(self, ctx) -> None:
        report = ctx.report
        include_noise = bool_opt(self, "include_noise", False)
        max_events = int_opt(self, "max_events", 5000, 10)
        pids = tree_pids(ctx)
        names = {p.pid: (p.name or basename(p.image)) for p in report.processes if p.pid}
        rows: list[tuple[float, int, dict]] = []
        untimed = 0

        def skip(ev) -> bool:
            return not include_noise and (getattr(ev, "noise", False) or getattr(ev, "whitelisted", False))

        def add(ts_value, category: str, action: str, description: str, pid: int, process: str,
                attributed: bool) -> None:
            nonlocal untimed
            ts = parse_ts(ts_value)
            if ts is None:
                untimed += 1
                return
            rows.append((ts, len(rows), {
                "timestamp": ts_to_iso(ts) or str(ts_value),
                "category": category,
                "action": action,
                "description": truncate(" ".join(str(description).split()), _DESC),
                "pid": int(pid or 0),
                "process": process or names.get(pid, ""),
                "attributed": bool(attributed),
            }))

        for proc in report.processes:
            in_tree = proc.in_tree or proc.pid in pids
            if not in_tree and not include_noise:
                continue
            name = proc.name or basename(proc.image)
            add(proc.start_time, "process", "start",
                f"{name} (PID {proc.pid}, parent {proc.ppid}) started: {proc.command_line or proc.image}",
                proc.pid, name, in_tree)
            if proc.end_time:
                code = f", exit code {proc.exit_code}" if proc.exit_code is not None else ""
                add(proc.end_time, "process", "exit", f"{name} (PID {proc.pid}) exited{code}", proc.pid, name, in_tree)

        for cmd in report.commands:
            if cmd.kind == "process":
                continue
            if cmd.pid and pids and cmd.pid not in pids and not include_noise:
                continue  # e.g. script block logging of an unrelated PowerShell instance
            text = cmd.decoded if cmd.kind == "powershell_decoded" and cmd.decoded else cmd.command
            tags = [t for t in cmd.tags if not t.startswith("also:")]
            add(cmd.timestamp, "command", cmd.kind, (f"[{', '.join(tags)}] " if tags else "") + text, cmd.pid,
                "", (not cmd.pid) or cmd.pid in pids)

        for ev in report.registry:
            if skip(ev):
                continue
            desc = ev.full_path
            if ev.action.startswith("value") and ev.data:
                desc += f" = {ev.data}"
            if ev.new_name:
                desc += f" -> {ev.new_name}"
            add(ev.timestamp, "registry", ev.action, desc, ev.pid, ev.process, ev.attributed)

        for ev in report.files:
            if skip(ev):
                continue
            desc = ev.path + (f" -> {ev.new_path}" if ev.new_path else "")
            if ev.is_executable:
                desc += " [executable]"
            add(ev.timestamp, "file", ev.action, desc, ev.pid, ev.process, ev.attributed)

        net = report.network
        for rec in net.dns:
            if skip(rec):
                continue
            answers = ", ".join(rec.answers[:5]) if rec.answers else (rec.rcode or "no answer")
            add(rec.timestamp, "dns", "query", f"{rec.query} ({rec.qtype or 'A'}) -> {answers}", rec.pid, rec.process,
                rec.attributed)
        for req in net.http:
            if skip(req):
                continue
            status = f" -> {req.response_status}" if req.response_status else ""
            add(req.timestamp, "http", (req.method or "GET").upper(),
                f"{req.url or (req.host + req.uri)}{status}", req.pid, req.process, req.attributed)
        for sess in net.tls:
            if skip(sess):
                continue
            add(sess.timestamp, "tls", "handshake",
                f"{sess.sni or sess.dst_ip}:{sess.dst_port}" + (f" JA3 {sess.ja3}" if sess.ja3 else ""),
                sess.pid, sess.process, sess.attributed)
        for conn in net.connections:
            if skip(conn):
                continue
            target = f"{conn.dst_ip}:{conn.dst_port}" + (f" ({conn.domain})" if conn.domain else "")
            add(conn.first_seen, "network", f"{(conn.protocol or 'tcp').lower()}_connect",
                f"{(conn.protocol or 'tcp').upper()} {target}" + (f" [{conn.app_protocol}]" if conn.app_protocol else ""),
                conn.pid, conn.process, conn.attributed)

        rows.sort(key=lambda r: (r[0], r[1]))
        truncated = len(rows) > max_events
        report.timeline = [r[2] for r in rows[:max_events]]
        report.meta["timeline"] = {"events": len(report.timeline), "available": len(rows), "truncated": truncated,
                                   "untimed": untimed, "include_noise": include_noise}
        if truncated:
            report.add_warning(f"timeline: truncated to the first {max_events} of {len(rows)} events")
        self.log.info("Timeline: %d event(s)%s", len(report.timeline), " (truncated)" if truncated else "")
