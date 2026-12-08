"""Correlation: attribute observations to the sample and flag background noise.

Runs first in the post phase (order 10) and works on a live analysis
(``ctx.tracker`` available) as well as on a report loaded from report.json
(``ctx.tracker`` is None -> the process tree is taken from ``report.processes``).

Flags are only ever *added*: monitor-set flags are kept and ``attributed`` is
never cleared.

Processes: every process outside the sample's tree gets ``noise=True`` (background
activity) and, when its image name is in ``whitelist.processes``, ``whitelisted=True``.
Processes of the sample's own tree are never flagged (a sample may run or masquerade as
``svchost.exe``). Events of out-of-tree processes are *not* flagged as noise just because of
their process (code injected into explorer.exe still matters) - only events of whitelisted
processes are.
"""

from __future__ import annotations

from adapt.core.plugin import PluginOption, PostProcessor
from adapt.core.utils import is_ip

from adapt.plugins.post._common import (SECURITY_RELEVANT_REG, basename, counts, parse_ts, same_path, staging_dirs,
                                        tree_pids, under, window)

_SECURITY_RELEVANT_REG = SECURITY_RELEVANT_REG


class Correlate(PostProcessor):
    name = "correlate"
    title = "Correlation & noise filter"
    description = ("Attributes events to the sample's process tree, flags whitelisted/background noise "
                   "and links DNS answers, HTTP hosts and TLS SNI to connections.")
    order = 10
    options = [
        PluginOption("time_slack", "float", 2.0, "Time tolerance (s)",
                     "Seconds of tolerance around the monitored window before events count as baseline noise.",
                     minimum=0, maximum=60),
        PluginOption("flag_other_staging", "bool", True, "Ignore other staging folders",
                     "Treat files inside other ADAPT staging folders (concurrent runs) as noise."),
    ]

    # ------------------------------------------------------------------ run
    def run(self, ctx) -> None:
        report = ctx.report
        wl = ctx.whitelist
        pids = tree_pids(ctx)
        try:
            slack = float(self.opt("time_slack", 2.0))
        except (TypeError, ValueError):
            slack = 2.0
        monitor_start, launch, monitor_end = window(ctx)

        # processes: tree membership, background noise and whitelisted names (outside the tree only)
        wl_pids: set[int] = set()
        wl_names: set[str] = set()
        for proc in report.processes:
            if proc.pid in pids:
                proc.in_tree = True
            if proc.in_tree:
                continue  # the sample's own processes are never whitelisted / noise
            proc.noise = True
            if not proc.whitelisted and (wl.process(proc.image) or wl.process(proc.name)):
                proc.whitelisted = True
            if proc.whitelisted:
                wl_pids.add(proc.pid)
                wl_names.add((proc.name or basename(proc.image)).lower())

        def is_wl_proc(ev) -> bool:
            if ev.pid and ev.pid in pids:
                return False
            if ev.pid and ev.pid in wl_pids:
                return True
            return bool(getattr(ev, "process", "")) and wl.process(ev.process)

        def attribute(ev) -> None:
            if ev.pid and ev.pid in pids:
                ev.attributed = True

        def outside_window(ts_value) -> bool:
            ts = parse_ts(ts_value)
            if ts is None or not (launch or monitor_start):
                return False
            if launch and ts < launch - slack:
                return True  # baseline activity recorded before the sample started
            start = launch or monitor_start
            end = monitor_end
            return ts < start - slack or (bool(end) and ts > end + slack)

        stats = {"registry_whitelisted": 0, "files_whitelisted": 0}

        # ------------------------------------------------------------ registry
        for ev in report.registry:
            if ctx.cancelled:
                return
            attribute(ev)
            if not ev.noise:
                path = ev.full_path
                if wl.registry_noise(path) or wl.registry_noise(ev.key):
                    if not (ev.attributed and _SECURITY_RELEVANT_REG.search(path)):
                        ev.noise = True
                elif not ev.attributed and is_wl_proc(ev):
                    ev.noise = True
                    stats["registry_whitelisted"] += 1
                elif not ev.attributed and outside_window(ev.timestamp):
                    ev.noise = True

        # --------------------------------------------------------------- files
        run_dir, staging_root = staging_dirs(ctx)
        own_dirs = [str(ctx.output_dir), str(ctx.artifacts_dir)]
        vm_info = report.dynamic.get("vm") if isinstance(report.dynamic.get("vm"), dict) else {}
        # folders ADAPT itself used inside a disposable VM (job, results, guest agent)
        own_dirs += [d for d in (vm_info.get("guest_dirs") or []) if isinstance(d, str) and len(d) > 3]
        staged = ctx.sample.staged_path or ctx.execution.staged_path
        other_staging = bool(self.opt("flag_other_staging", True))
        for ev in report.files:
            if ctx.cancelled:
                return
            attribute(ev)
            if ev.noise:
                continue
            paths = [p for p in (ev.path, ev.new_path) if p]
            if self._adapt_artefact(paths, own_dirs, staged, run_dir, staging_root, other_staging):
                ev.noise = True
            elif any(ctx.whitelist.file_noise(p) for p in paths):
                ev.noise = True
            elif not ev.attributed and is_wl_proc(ev):
                ev.noise = True
                stats["files_whitelisted"] += 1
            elif not ev.attributed and outside_window(ev.timestamp):
                ev.noise = True

        # ------------------------------------------------------------- network
        net = report.network
        ip_domain: dict[str, str] = {}
        attributed_ips: set[str] = set()
        for rec in net.dns:
            attribute(rec)
            if not rec.whitelisted and (wl.domain(rec.query) or is_wl_proc(rec)):
                rec.whitelisted = True
            if not rec.noise and not rec.attributed and outside_window(rec.timestamp):
                rec.noise = True
            for answer in rec.answers or []:
                ans = str(answer).strip()
                if is_ip(ans):
                    ip_domain.setdefault(ans, rec.query)
                    if rec.attributed:
                        attributed_ips.add(ans)
        for req in net.http:
            host = (req.host or "").split(":", 1)[0].strip("[]").lower()
            if req.dst_ip and host and not is_ip(host):
                ip_domain.setdefault(req.dst_ip, host)
        for sess in net.tls:
            if sess.dst_ip and sess.sni and not is_ip(sess.sni):
                ip_domain.setdefault(sess.dst_ip, sess.sni.lower())

        attributed_endpoints: set[tuple[str, int]] = set()
        for conn in net.connections:
            if ctx.cancelled:
                return
            attribute(conn)
            if not conn.domain and conn.dst_ip in ip_domain:
                conn.domain = ip_domain[conn.dst_ip]
            if not conn.attributed and not conn.pid and conn.dst_ip in attributed_ips:
                conn.attributed = True
            if not conn.whitelisted and (wl.ip(conn.dst_ip) or (conn.domain and wl.domain(conn.domain))
                                         or is_wl_proc(conn)):
                conn.whitelisted = True
            if not conn.noise and not conn.attributed and outside_window(conn.first_seen):
                conn.noise = True
            if conn.attributed:
                attributed_endpoints.add((conn.dst_ip, int(conn.dst_port or 0)))

        for req in net.http:
            attribute(req)
            if not req.attributed and not req.pid and (
                    req.dst_ip in attributed_ips or (req.dst_ip, int(req.dst_port or 0)) in attributed_endpoints):
                req.attributed = True
            if not req.whitelisted and (wl.url(req.url) or wl.domain(req.host.split(":", 1)[0] if req.host else "")
                                        or wl.ip(req.dst_ip) or is_wl_proc(req)):
                req.whitelisted = True
            if not req.noise and not req.attributed and outside_window(req.timestamp):
                req.noise = True
        for sess in net.tls:
            attribute(sess)
            if not sess.attributed and not sess.pid and (
                    sess.dst_ip in attributed_ips or (sess.dst_ip, int(sess.dst_port or 0)) in attributed_endpoints):
                sess.attributed = True
            if not sess.whitelisted and ((sess.sni and wl.domain(sess.sni)) or wl.ip(sess.dst_ip) or is_wl_proc(sess)):
                sess.whitelisted = True
            if not sess.noise and not sess.attributed and outside_window(sess.timestamp):
                sess.noise = True

        # no-PID connections carrying an attributed HTTP request / TLS session (same flow)
        flows = {(e.dst_ip, int(e.dst_port or 0)) for e in list(net.http) + list(net.tls) if e.attributed and e.dst_ip}
        for conn in net.connections:
            if (not conn.attributed and not conn.pid and not conn.noise
                    and (conn.dst_ip, int(conn.dst_port or 0)) in flows):
                conn.attributed = True

        # ------------------------------------------------------------- summary
        reg_counts = counts(report.registry)
        reg_counts["whitelisted"] = stats["registry_whitelisted"]
        file_counts = counts(report.files)
        file_counts["whitelisted"] = stats["files_whitelisted"]
        tree = [p for p in report.processes if p.in_tree]
        report.meta["correlation"] = {
            "tree_pids": sorted(pids)[:500],
            "processes": {"total": len(report.processes), "attributed": len(tree),
                          "noise": sum(1 for p in report.processes if p.noise),
                          "whitelisted": sum(1 for p in report.processes if p.whitelisted),
                          "whitelisted_names": sorted(wl_names)[:100]},
            "registry": reg_counts,
            "files": file_counts,
            "dns": counts(net.dns),
            "http": counts(net.http),
            "tls": counts(net.tls),
            "connections": counts(net.connections),
            "linked_domains": len(ip_domain),
            "tracker_available": ctx.tracker is not None,
        }
        self.log.info("Correlation: %d tree PIDs, processes %s, registry %s, files %s, connections %s", len(pids),
                      {k: v for k, v in report.meta["correlation"]["processes"].items() if k != "whitelisted_names"},
                      reg_counts, file_counts, report.meta["correlation"]["connections"])

    # -------------------------------------------------------------- helpers
    @staticmethod
    def _adapt_artefact(paths: list[str], own_dirs: list[str], staged: str, run_dir: str, staging_root: str,
                        other_staging: bool) -> bool:
        """ADAPT's own output / staging artefacts (but not files the sample dropped into its staging folder)."""
        for path in paths:
            if any(under(path, d) for d in own_dirs if d):
                return True
            if staged and same_path(path, staged):
                return True  # the staged copy of the sample itself
            if run_dir and same_path(path, run_dir):
                return True  # creation of the per-run staging folder
            if staging_root and (same_path(path, staging_root) or (
                    other_staging and under(path, staging_root) and not (run_dir and under(path, run_dir)))):
                return True  # staging root / other concurrent analyses
            low = path.lower()
            if "\\adapt_staging\\" in low and low.endswith(".pf"):
                return True
        return False
