"""IOC aggregation (order 30).

Derives IOCs (source ``post:ioc_aggregator``) from the normalised observations that are
neither noise nor whitelisted - confidence ``high`` when attributed to the sample's
process tree, else ``medium``:

* DNS query -> domain; HTTP -> url, domain (or public ip), user_agent; TLS -> domain (SNI),
  ja3; connection -> ip (public addresses only), domain
  (unattributed network events only with option ``include_unattributed_network``, and
  never when they carry the PID of another process - background traffic of the host;
  exception: DNS lookups of another process - normally the DNS client service, which
  resolves names for every process - count when the name was found by static analysis of
  the sample or links to one of its own / PID-less flows by host name or answer address);
* created / modified / renamed files -> file_path (``%APPDATA%\\x.exe`` form; the context
  carries the user-agnostic path); files with hashes (dropped files) -> sha256 / md5 / sha1
  (context = path; digests of empty files are never IOCs);
* registry value_set / value_modified / key_created -> registry_key (``key\\value``);
* tagged or decoded commands -> command (capped length / count);
* sample md5 / sha1 / sha256 (context ``sample``).

File and registry events with a known PID outside the tree are skipped. Processes the
sample injected code into (remote write / thread / APC / context calls of the API trace)
count as related: their events become ``medium`` IOCs marked "injected by the sample".
Afterwards the whitelist is applied to *all* IOCs of the report (domain / url / ip via the
domain / IP / URL whitelist, file_path via file noise, registry_key via registry noise) and
every IOC type is capped to ``max_per_type`` entries (whitelisted / low confidence ones are
dropped first).
"""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

from adapt.core.plugin import PluginOption, PostProcessor
from adapt.core.utils import env_path, is_ip, is_public_ip, truncate, user_agnostic_path

from adapt.plugins.post._common import SECURITY_RELEVANT_REG, bool_opt, injected_pids, int_opt, tree_pids

SOURCE = "post:ioc_aggregator"
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_SKIP_SUFFIXES = (".arpa", ".local", ".localdomain", ".lan", ".internal", ".home", ".localhost")
_FILE_ACTIONS = {"created", "modified", "renamed", "created+deleted", "overwritten", "written"}
_REG_ACTIONS = {"value_set", "value_modified", "key_created"}
_CONF_ORDER = {"low": 0, "medium": 1, "high": 2}


def clean_domain(value: str) -> str:
    d = (value or "").strip().strip(".").lower()
    if not d or is_ip(d) or d.endswith(_SKIP_SUFFIXES) or "." not in d:
        return ""
    return d if _DOMAIN_RE.match(d) else ""


def _hostname(url: str) -> str:
    try:
        return urlsplit(url or "").hostname or ""
    except ValueError:
        return ""


def _is_static(ioc) -> bool:
    """IOC found by static analysis of the sample (strings, PE, script, Ghidra, FLOSS, capa)."""
    for source in getattr(ioc, "sources", None) or []:
        s = str(source).lower()
        if s.startswith("static") or s in ("strings", "pe", "script", "ghidra", "floss", "capa"):
            return True
    return False


class IocAggregator(PostProcessor):
    name = "ioc_aggregator"
    title = "IOC aggregation"
    description = ("Collects network, file, registry, command and hash IOCs from the correlated observations "
                   "and applies the whitelist to every IOC of the report.")
    order = 30
    options = [
        PluginOption("include_unattributed_network", "bool", True, "Include unattributed network",
                     "Also extract IOCs from network events not attributed to the sample (non-noise only). Events "
                     "that carry the PID of a process outside the sample's tree are always skipped."),
        PluginOption("max_per_type", "int", 500, "Maximum IOCs per type",
                     "Maximum IOCs kept per IOC type (whitelisted / low confidence ones are dropped first).",
                     minimum=10, maximum=100000),
        PluginOption("max_commands", "int", 50, "Maximum command IOCs", "Maximum number of command IOCs.",
                     minimum=0, maximum=10000),
        PluginOption("max_command_length", "int", 1000, "Maximum command length",
                     "Maximum length of a command IOC (longer ones are truncated).", minimum=50, maximum=100000),
    ]

    def run(self, ctx) -> None:
        report = ctx.report
        self._pids = tree_pids(ctx)
        self._injected = injected_pids(report, self._pids)
        self._max = int_opt(self, "max_per_type", 500, 10)
        self._per_type: dict[str, int] = {}
        self._added = 0
        self._foreign_skipped = 0
        self._dns_linked = 0

        self._network(ctx, bool_opt(self, "include_unattributed_network", True))
        if not ctx.cancelled:
            self._files(report)
        if not ctx.cancelled:
            self._registry(report)
        if not ctx.cancelled:
            self._commands(report)
        s = report.sample
        for kind in ("md5", "sha1", "sha256"):
            value = getattr(s, kind, "")
            if value:
                self._add(report, kind, value, "sample", "high")

        whitelisted = self._apply_whitelist(ctx)
        trimmed = self._cap(report)
        report.meta["ioc_aggregator"] = {"added": self._added, "total": len(report.iocs),
                                         "whitelisted": whitelisted, "trimmed": trimmed,
                                         "by_type": self._type_counts(report),
                                         "foreign_network_skipped": self._foreign_skipped,
                                         "dns_linked": self._dns_linked,
                                         "injected_pids": sorted(self._injected)}
        self.log.info("IOCs: %d total (%d new), %d whitelisted%s", len(report.iocs), self._added,
                      whitelisted, f", trimmed {trimmed}" if trimmed else "")

    # ---------------------------------------------------------------- adding
    def _add(self, report, ioc_type: str, value: str, context: str, confidence: str) -> None:
        value = (value or "").strip()
        if not value or self._per_type.get(ioc_type, 0) >= self._max:
            return
        count = len(report.iocs)
        report.add_ioc(ioc_type, value, SOURCE, context=truncate(context, 300), confidence=confidence)
        if len(report.iocs) > count:  # a new IOC (not merged into an existing one)
            self._per_type[ioc_type] = self._per_type.get(ioc_type, 0) + 1
            self._added += 1

    def _who(self, ev) -> str:
        proc = getattr(ev, "process", "") or ""
        pid = getattr(ev, "pid", 0) or 0
        if proc and pid:
            who = f"{proc} (PID {pid})"
        else:
            who = proc or (f"PID {pid}" if pid else "")
        if pid and pid in self._injected:
            who += " [injected by the sample]"
        return who

    def _foreign(self, ev) -> bool:
        """True for events of a known process outside the sample's tree that it did not inject into."""
        pid = getattr(ev, "pid", 0) or 0
        return bool(pid and self._pids and pid not in self._pids and pid not in self._injected)

    def _conf(self, ev) -> str:
        return "high" if getattr(ev, "attributed", False) else "medium"

    def _host_ioc(self, report, host: str, context: str, conf: str) -> None:
        host = (host or "").strip().strip("[]")
        if host.count(":") == 1:  # host:port
            host = host.split(":", 1)[0]
        if is_ip(host):
            if is_public_ip(host):
                self._add(report, "ip", host, context, conf)
            return
        domain = clean_domain(host)
        if domain:
            self._add(report, "domain", domain, context, conf)

    # --------------------------------------------------------------- network
    def _network(self, ctx, include_unattributed: bool) -> None:
        report = ctx.report
        net = report.network

        def usable(ev) -> bool:
            if ev.noise or ev.whitelisted:
                return False
            if ev.attributed or (ev.pid and ev.pid in self._injected):
                return True
            if not include_unattributed:
                return False
            if self._foreign(ev):  # background traffic of another process on the host
                self._foreign_skipped += 1
                return False
            return True

        names, addrs = self._sample_endpoints(report, include_unattributed)
        for rec in net.dns:
            linked = (include_unattributed and not (rec.noise or rec.whitelisted) and self._foreign(rec)
                      and self._links_to(rec, names, addrs))
            if linked or usable(rec):
                who = self._who(rec)
                if linked:
                    self._dns_linked += 1
                    text = f"DNS {rec.qtype or 'A'} query" + (f" via {who}" if who else "")
                else:
                    text = f"DNS {rec.qtype or 'A'} query" + (f" by {who}" if who else "")
                self._host_ioc(report, rec.query, text, self._conf(rec))
        for req in net.http:
            if not usable(req):
                continue
            conf = self._conf(req)
            url = req.url or self._build_url(req)
            ctx_text = f"HTTP {req.method or 'GET'}" + (f" by {self._who(req)}" if self._who(req) else "")
            if url:
                self._add(report, "url", url, ctx_text, conf)
            self._host_ioc(report, req.host or _hostname(url), ctx_text, conf)
            if req.dst_ip and is_public_ip(req.dst_ip):
                self._add(report, "ip", req.dst_ip, f"{ctx_text} to {req.dst_ip}:{req.dst_port}", conf)
            if req.user_agent:
                self._add(report, "user_agent", req.user_agent, ctx_text, conf)
        for sess in net.tls:
            if not usable(sess):
                continue
            conf = self._conf(sess)
            ctx_text = f"TLS {sess.dst_ip}:{sess.dst_port}" + (f" by {self._who(sess)}" if self._who(sess) else "")
            if sess.sni:
                self._host_ioc(report, sess.sni, ctx_text + " (SNI)", conf)
            if sess.ja3:
                self._add(report, "ja3", sess.ja3, ctx_text + (f" SNI {sess.sni}" if sess.sni else ""), conf)
        for conn in net.connections:
            if not usable(conn):
                continue
            conf = self._conf(conn)
            ctx_text = (f"{(conn.protocol or 'tcp').upper()} connection to {conn.dst_ip}:{conn.dst_port}"
                        + (f" by {self._who(conn)}" if self._who(conn) else ""))
            if conn.dst_ip and is_public_ip(conn.dst_ip):
                self._add(report, "ip", conn.dst_ip, ctx_text + (f" ({conn.domain})" if conn.domain else ""), conf)
            if conn.domain:
                self._host_ioc(report, conn.domain, ctx_text, conf)

    @staticmethod
    def _build_url(req) -> str:
        host = (req.host or req.dst_ip or "").strip()
        if not host:
            return ""
        scheme = "https" if int(req.dst_port or 0) == 443 else "http"
        port = int(req.dst_port or 0)
        if ":" not in host and port and port not in (80, 443):
            host = f"{host}:{port}"
        uri = req.uri or "/"
        return f"{scheme}://{host}{uri if uri.startswith('/') else '/' + uri}"

    def _sample_endpoints(self, report, include_unattributed: bool) -> tuple[set[str], set[str]]:
        """Host names / addresses that tie a DNS lookup of another process to the sample: names found
        by static analysis and the endpoints of its own (attributed / injected) flows - plus, with
        ``include_unattributed``, those of PID-less flows."""
        names: set[str] = set()
        addrs: set[str] = set()
        for ioc in report.iocs:
            if ioc.whitelisted or ioc.type not in ("domain", "url") or not _is_static(ioc):
                continue
            name = clean_domain(_hostname(ioc.value) if ioc.type == "url" else ioc.value)
            if name:
                names.add(name)
        net = report.network
        for ev in list(net.http) + list(net.tls) + list(net.connections):
            if ev.noise or ev.whitelisted:
                continue
            if not (ev.attributed or (ev.pid and ev.pid in self._injected) or (include_unattributed and not ev.pid)):
                continue
            for value in (getattr(ev, "host", ""), getattr(ev, "sni", ""), getattr(ev, "domain", "")):
                name = clean_domain(str(value or "").split(":", 1)[0])
                if name:
                    names.add(name)
            if ev.dst_ip:
                addrs.add(str(ev.dst_ip))
        return names, addrs

    @staticmethod
    def _links_to(rec, names: set[str], addrs: set[str]) -> bool:
        if clean_domain(rec.query or "") in names:
            return True
        return any(str(a) in addrs for a in rec.answers or [])

    # ----------------------------------------------------------- files / reg
    def _relevant(self, ev) -> bool:
        """Non-noise and attributed, without PID information (e.g. snapshot diffs) or of an injected process."""
        if ev.noise:
            return False
        return bool(ev.attributed or not ev.pid or ev.pid in self._pids or ev.pid in self._injected)

    def _files(self, report) -> None:
        for ev in report.files:
            if not self._relevant(ev):
                continue
            conf = self._conf(ev)
            who = self._who(ev)
            action = (ev.action or "").lower()
            target = ev.new_path if action == "renamed" and ev.new_path else ev.path
            if action in _FILE_ACTIONS and target:
                agnostic = user_agnostic_path(target)
                context = f"file {action}" + (f" by {who}" if who else "") + (
                    f"; user-agnostic: {agnostic}" if agnostic != target else "")
                self._add(report, "file_path", env_path(target), context, conf)
            if ev.sha256 or ev.md5 or ev.sha1:
                path_ctx = env_path(target or ev.path)
                for kind in ("sha256", "md5", "sha1"):
                    value = getattr(ev, kind, "")
                    if value:
                        self._add(report, kind, value, path_ctx, conf)

    def _registry(self, report) -> None:
        for ev in report.registry:
            if not self._relevant(ev):
                continue
            action = (ev.action or "").lower()
            if action not in _REG_ACTIONS:
                continue
            value = ev.key if action == "key_created" or not ev.value_name else ev.full_path
            who = self._who(ev)
            context = action + (f" = {truncate(ev.data, 160)}" if ev.data else "") + (f" by {who}" if who else "")
            self._add(report, "registry_key", value, context, self._conf(ev))

    def _commands(self, report) -> None:
        limit = int_opt(self, "max_commands", 50)
        length = int_opt(self, "max_command_length", 1000, 50)
        if not limit:
            return
        candidates = []
        for idx, ev in enumerate(report.commands):
            tags = [t for t in ev.tags if not t.startswith("also:")]
            decoded = ev.kind == "powershell_decoded" or bool(ev.decoded)
            if not tags and not decoded:
                continue
            if ev.kind == "process" and ev.pid and self._pids and ev.pid not in self._pids:
                continue  # a command of an unrelated process
            candidates.append((-(len(tags) + (2 if decoded else 0)), idx, ev, tags))
        candidates.sort(key=lambda c: (c[0], c[1]))
        for _score, _idx, ev, tags in candidates[:limit]:
            text = ev.decoded if ev.kind == "powershell_decoded" and ev.decoded else ev.command
            text = " ".join(text.split())  # one line
            if len(text) > length:
                text = text[:length - 3] + "..."
            conf = "high" if (not ev.pid or ev.pid in self._pids) else "medium"
            context = f"{ev.kind}" + (f" [{', '.join(tags[:8])}]" if tags else "") + (
                f" PID {ev.pid}" if ev.pid else "")
            self._add(report, "command", text, context, conf)

    # ------------------------------------------------------------- whitelist
    @staticmethod
    def _apply_whitelist(ctx) -> int:
        wl = ctx.whitelist
        count = 0
        for ioc in ctx.report.iocs:
            if ioc.whitelisted:
                count += 1
                continue
            value = ioc.value
            try:
                if ioc.type == "domain":
                    hit = wl.domain(value)
                elif ioc.type == "url":
                    host = _hostname(value if "://" in value else "http://" + value)
                    hit = wl.url(value) or (bool(host) and (wl.ip(host) if is_ip(host) else wl.domain(host)))
                elif ioc.type == "ip":
                    hit = wl.ip(value)
                elif ioc.type == "file_path":
                    hit = wl.file_noise(value) or wl.file_noise(os.path.expandvars(value))
                elif ioc.type == "registry_key":
                    hit = wl.registry_noise(value) and not SECURITY_RELEVANT_REG.search(value)
                else:
                    hit = False
            except Exception:
                hit = False
            if hit:
                ioc.whitelisted = True
                count += 1
        return count

    @staticmethod
    def _type_counts(report) -> dict[str, int]:
        out: dict[str, int] = {}
        for ioc in report.iocs:
            out[ioc.type] = out.get(ioc.type, 0) + 1
        return dict(sorted(out.items()))

    def _cap(self, report) -> dict[str, int]:
        by_type: dict[str, list] = {}
        for ioc in report.iocs:
            by_type.setdefault(ioc.type, []).append(ioc)
        drop: set[int] = set()
        trimmed: dict[str, int] = {}
        for ioc_type, items in by_type.items():
            if len(items) <= self._max:
                continue
            ranked = sorted(enumerate(items), key=lambda p: (p[1].whitelisted,
                                                             -_CONF_ORDER.get(p[1].confidence, 1), p[0]))
            for _pos, ioc in ranked[self._max:]:
                drop.add(id(ioc))
            trimmed[ioc_type] = len(items) - self._max
        if drop:
            report.iocs[:] = [i for i in report.iocs if id(i) not in drop]
        return trimmed
