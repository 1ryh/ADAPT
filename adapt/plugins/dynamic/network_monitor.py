"""Network capture + parsing dynamic monitor (plugin ``network``).

start()    DNS client cache snapshot, psutil socket poller (baseline poll +
           background thread) and a packet capture verified to be running
           (dumpcap -> tshark -> pktmon (administrator only) -> none)
stop()     clean capture stop (dumpcap signal pipe / terminate - a truncated
           last record is tolerated by the parser), poller stop, second DNS
           cache snapshot
collect()  parse the capture with dpkt (``_netparse``), attribute flows to
           processes through the socket records, publish DNS / HTTP / TLS /
           connections (``source="pcap"``), socket-only connections
           (``source="psutil"``) and new DNS cache entries (``source="dnscache"``)

The plugin never adds IOCs (``post/ioc_aggregator`` derives them from the
published records).
"""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from typing import Any, Optional

from adapt.core.models import Connection, DnsRecord, HttpRequest, TlsSession, ts_to_iso
from adapt.core.plugin import DynamicMonitor, PluginOption
from adapt.plugins.dynamic import _netcapture as netcap
from adapt.plugins.dynamic import _netparse as netparse

BACKENDS = ["auto", "dumpcap", "tshark", "pktmon", "none"]
CAPTURE_ORDER = ["dumpcap", "tshark", "pktmon"]
BACKEND_CLASSES = {"dumpcap": netcap.DumpcapCapture, "tshark": netcap.TsharkCapture,
                   "pktmon": netcap.PktmonCapture}
MAX_ERRORS = 50
MAX_DNS_CACHE_NEW = 1000
INTERFACE_ATTEMPTS = 2        # capture interface candidates tried per back-end
STATUS_SKIP = {"LISTEN", "NONE", ""}


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


class NetworkMonitor(DynamicMonitor):
    name = "network"
    title = "Network capture"
    description = ("Captures network traffic during execution (dumpcap / tshark / pktmon), parses DNS, HTTP, "
                   "TLS (SNI, JA3/JA3S) and flows from the pcap, attributes them to processes through psutil "
                   "socket polling and diffs the DNS client cache.")
    order = 20
    version = "1.0"
    options = [
        PluginOption("backend", "choice", "auto", "Capture backend",
                     "auto = dumpcap, then tshark, then pktmon (administrator only); "
                     "none = socket polling and DNS cache only", choices=list(BACKENDS)),
        PluginOption("interface", "str", "auto", "Capture interface",
                     "auto = adapter holding the default route (most traffic); otherwise a dumpcap -D "
                     "device name, adapter GUID, friendly name or -D index"),
        PluginOption("capture_filter", "str", "", "Capture filter (BPF)",
                     "optional libpcap filter, e.g. 'not port 3389' (not supported by pktmon)"),
        PluginOption("max_pcap_mb", "int", 200, "Maximum pcap size (MB)",
                     "the capture stops when the file reaches this size", minimum=1, maximum=20000),
        PluginOption("snaplen", "int", 0, "Snapshot length (bytes)", "0 = capture complete packets",
                     minimum=0, maximum=262144),
        PluginOption("max_packets", "int", 200000, "Maximum packets parsed",
                     "packets beyond this number are not parsed (the pcap keeps them)",
                     minimum=100, maximum=100000000),
        PluginOption("poll_interval", "float", 0.25, "Socket poll interval (s)",
                     "psutil.net_connections polling interval used for process attribution",
                     minimum=0.05, maximum=5.0),
        PluginOption("max_connections_log", "int", 2000, "Maximum socket records listed",
                     "cap of report.dynamic.network.psutil_connections", minimum=10, maximum=1000000),
        PluginOption("max_flows", "int", 3000, "Maximum connections published",
                     "cap of the connections added to the report (sample traffic first)",
                     minimum=10, maximum=1000000),
        PluginOption("include_virtual", "bool", False, "Allow virtual adapters",
                     "let the automatic interface selection pick loopback / virtual adapters"),
        PluginOption("dns_cache", "bool", True, "Diff the DNS client cache",
                     "snapshot the DNS client cache before and after the run (needs administrator "
                     "rights on recent Windows versions)"),
    ]

    def __init__(self, config: Any):
        super().__init__(config)
        self._reset()

    # ------------------------------------------------------------------ state
    def _reset(self) -> None:
        self._capture: Optional[netcap.CaptureBackend] = None
        self._backend = "none"
        self._interface = ""
        self._selection_note = ""
        self._attempts: list[str] = []
        self._errors: list[str] = []
        self._poller: Optional[netcap.ConnectionPoller] = None
        self._dns_before: Optional[netcap.DnsCacheSnapshot] = None
        self._dns_after: Optional[netcap.DnsCacheSnapshot] = None
        self._dns_status = ""
        self._capture_died = False
        self._started = False
        self._stopped = False
        self._self_pids = {os.getpid()}

    def _error(self, message: str) -> None:
        if message and message not in self._errors and len(self._errors) < MAX_ERRORS:
            self._errors.append(message)
        self.log.debug("network: %s", message)

    # ---------------------------------------------------------------- options
    def _int(self, key: str, default: int, lo: Optional[int] = None, hi: Optional[int] = None) -> int:
        try:
            value = int(float(self.opt(key, default)))
        except (TypeError, ValueError):
            value = default
        if lo is not None:
            value = max(lo, value)
        if hi is not None:
            value = min(hi, value)
        return value

    def _float(self, key: str, default: float, lo: Optional[float] = None, hi: Optional[float] = None) -> float:
        try:
            value = float(self.opt(key, default))
        except (TypeError, ValueError):
            value = default
        if lo is not None:
            value = max(lo, value)
        if hi is not None:
            value = min(hi, value)
        return value

    def _bool(self, key: str, default: bool) -> bool:
        value = self.opt(key, default)
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)

    def _str(self, key: str, default: str) -> str:
        value = self.opt(key, default)
        return default if value is None else str(value).strip()

    # ----------------------------------------------------------- availability
    def check_available(self, ctx: Any = None) -> tuple[bool, str]:
        if not netparse.DPKT_AVAILABLE and not netcap.ConnectionPoller.available():
            return False, "neither dpkt nor psutil is installed"
        return True, ""

    # ------------------------------------------------------------- life-cycle
    def start(self, ctx: Any) -> None:
        self._reset()
        self._started = True
        try:
            self._start(ctx)
        except Exception as exc:  # never break the dynamic phase
            self.log.exception("network monitor start failed")
            self._error(f"start failed: {exc}")

    def _start(self, ctx: Any) -> None:
        dns_thread = None
        if self._bool("dns_cache", True):
            dns_thread = threading.Thread(target=self._first_dns_snapshot, name="adapt-network-dnscache",
                                          daemon=True)
            dns_thread.start()
        else:
            self._dns_status = "disabled"
        self._start_poller()
        self._start_capture(ctx)
        if dns_thread is not None:
            dns_thread.join(timeout=35)
            if dns_thread.is_alive():
                self._dns_status = "first snapshot timed out"

    def _first_dns_snapshot(self) -> None:
        try:
            self._dns_before = netcap.dns_cache_snapshot(timeout=30)
        except Exception as exc:  # pragma: no cover - defensive
            self._dns_status = f"first snapshot failed: {exc}"

    def _start_poller(self) -> None:
        if not netcap.ConnectionPoller.available():
            self._error("psutil is not available - no socket polling / process attribution")
            return
        interval = self._float("poll_interval", 0.25, 0.05, 5.0)
        max_log = self._int("max_connections_log", 2000, 10, 1000000)
        poller = netcap.ConnectionPoller(interval, max(20000, max_log * 10))
        try:
            poller.start()
        except Exception as exc:
            self._error(f"socket polling unavailable: {exc}")
            return
        self._poller = poller

    @staticmethod
    def _capture_duration(ctx: Any) -> int:
        """Autostop safety net for the capture process (the run normally stops it much earlier)."""
        opts = getattr(ctx, "options", None)
        total = 0
        for key, default in (("baseline_seconds", 0), ("timeout", 60), ("settle_seconds", 3),
                             ("exit_grace_seconds", 5)):
            try:
                total += max(0, int(getattr(opts, key, default) or 0))
            except (TypeError, ValueError):
                total += default
        return total + 900

    @staticmethod
    def _find_tool(ctx: Any, name: str) -> Optional[str]:
        tools = getattr(ctx, "tools", None)
        if tools is None:
            return None
        try:
            return tools.find(name)
        except Exception:
            return None

    def _start_capture(self, ctx: Any) -> None:
        choice = self._str("backend", "auto").lower() or "auto"
        if choice not in BACKENDS:
            self._error(f"unknown backend '{choice}' - using auto")
            choice = "auto"
        if choice == "none":
            self._backend = "none"
            self.log.info("network: packet capture disabled (backend=none)")
            ctx.report.add_warning("network: packet capture disabled (backend=none) - "
                                   "connections from socket polling / DNS cache only")
            return
        order = CAPTURE_ORDER if choice == "auto" else CAPTURE_ORDER[CAPTURE_ORDER.index(choice):]
        pcap_path = str(ctx.artifact_path("network", "capture.pcap"))
        common = dict(capture_filter=self._str("capture_filter", ""), snaplen=self._int("snaplen", 0, 0, 262144),
                      max_mb=self._int("max_pcap_mb", 200, 1, 20000), duration=self._capture_duration(ctx),
                      log=self.log)
        failures: list[str] = []
        iface_cache: dict[str, tuple[list, str]] = {}
        filter_error = False
        for name in order:
            if ctx.cancelled:
                failures.append("cancelled")
                break
            if name == "pktmon" and not ctx.is_admin:
                failures.append("pktmon: requires administrator rights")
                continue
            if name in ("dumpcap", "tshark") and filter_error:
                failures.append(f"{name}: skipped (invalid capture filter)")
                continue
            exe = self._find_tool(ctx, name)
            if not exe:
                failures.append(f"{name}: not found")
                continue
            if name == "pktmon":
                cap = netcap.PktmonCapture(exe, pcap_path, **common)
                try:
                    cap.start()
                except Exception as exc:
                    failures.append(f"pktmon: {exc}")
                    continue
                self._capture_started(ctx, cap, name, failures)
                return
            lister = self._find_tool(ctx, "dumpcap") or exe
            if lister not in iface_cache:
                try:
                    iface_cache[lister] = netcap.list_capture_interfaces(lister)
                except Exception as exc:
                    iface_cache[lister] = ([], str(exc))
            ifaces, list_error = iface_cache[lister]
            if not ifaces:
                failures.append(f"{name}: no capture interfaces ({list_error or 'none listed'})")
                continue
            candidates, note = netcap.choose_interfaces(self._str("interface", "auto"), ifaces,
                                                        include_virtual=self._bool("include_virtual", False))
            if "not found" in note:
                ctx.report.add_warning(f"network: {note.split(';')[0]}")
            if not candidates:
                failures.append(f"{name}: no usable capture interface")
                continue
            for iface in candidates[:INTERFACE_ATTEMPTS]:
                cap = BACKEND_CLASSES[name](exe, pcap_path, interface=iface, **common)
                cap.selection_note = note
                try:
                    cap.start()
                except Exception as exc:
                    text = str(exc)
                    failures.append(f"{name} on {iface.friendly or iface.device}: {text}")
                    if "capture filter" in text.lower():
                        filter_error = True
                        break
                    continue
                self._capture_started(ctx, cap, name, failures)
                return
        self._backend = "none"
        self._attempts = failures
        reasons = "; ".join(failures) or "no backend available"
        self._error(f"packet capture unavailable: {reasons}")
        ctx.report.add_warning(f"network: packet capture unavailable ({reasons[:400]}) - "
                               "socket polling/DNS cache only")

    def _capture_started(self, ctx: Any, cap: netcap.CaptureBackend, name: str, failures: list[str]) -> None:
        self._capture = cap
        self._backend = name
        self._interface = cap.interface_label
        self._selection_note = cap.selection_note
        self._attempts = list(failures)
        if failures:
            ctx.report.add_warning(f"network: fell back to {name} capture ({'; '.join(failures)[:400]})")
        self.log.info("network: capturing with %s on %s%s", name, self._interface or "?",
                      f" ({cap.selection_note})" if cap.selection_note else "")

    def tick(self, ctx: Any, elapsed: float) -> None:
        cap = self._capture
        if cap is None or self._capture_died or self._stopped:
            return
        try:
            alive = cap.alive()
        except Exception:
            return
        if not alive:
            self._capture_died = True
            proc = getattr(cap, "proc", None)
            code = proc.poll() if proc is not None else None
            msg = f"{cap.name} capture ended during the run (exit code {code}){self._size_limit_note(cap)}"
            self._error(msg)
            self.log.warning("network: %s", msg)

    def _size_limit_note(self, cap: netcap.CaptureBackend) -> str:
        try:
            size = os.path.getsize(cap.pcap_path)
        except OSError:
            return ""
        if size >= cap.max_kb * 1000 * 0.95:
            return " - pcap size limit (max_pcap_mb) reached"
        return ""

    def before_terminate(self, ctx: Any) -> None:
        poller = self._poller
        if poller is not None:
            try:
                poller.poll_once()  # last look at the sample's sockets before the tree is killed
            except Exception:
                pass

    def stop(self, ctx: Any) -> None:
        if not self._started or self._stopped:
            return
        self._stopped = True
        cap = self._capture
        if cap is not None:
            try:
                cap.stop()
            except Exception as exc:
                self._error(f"stopping {cap.name} failed: {exc}")
                try:
                    cap.kill_now()
                except Exception:
                    pass
            for msg in cap.errors[:10]:
                self._error(f"{cap.name}: {msg}")
            if self._size_limit_note(cap):
                ctx.report.add_warning("network: pcap size limit (max_pcap_mb) reached - capture incomplete")
        poller = self._poller
        if poller is not None:
            try:
                poller.stop()
            except Exception as exc:
                self._error(f"stopping the socket poller failed: {exc}")
        self._second_dns_snapshot(ctx)

    def _second_dns_snapshot(self, ctx: Any) -> None:
        before = self._dns_before
        if before is None:
            if not self._dns_status:
                self._dns_status = "no initial snapshot"
            return
        if before.entries or ctx.is_admin:
            try:
                self._dns_after = netcap.dns_cache_snapshot(timeout=30)
            except Exception as exc:  # pragma: no cover - defensive
                self._dns_status = f"second snapshot failed: {exc}"
        else:
            self._dns_status = "skipped: the DNS client cache is not readable without administrator rights"

    # ---------------------------------------------------------------- collect
    def collect(self, ctx: Any) -> None:
        data: dict[str, Any] = {
            "backend": self._backend, "interface": self._interface, "pcap": "", "packets": 0, "flows": 0,
            "errors": [], "psutil_connections": [], "dns_cache_new": [],
        }
        ctx.report.dynamic[self.name] = data
        ctx.report.network.capture_backend = self._backend
        try:
            self._collect(ctx, data)
        except Exception as exc:
            self.log.exception("network collect failed")
            self._error(f"collect failed: {exc}")
        finally:
            data["errors"] = list(self._errors[:MAX_ERRORS])

    @staticmethod
    def _tracked(tracker: Any, pid: int) -> bool:
        if tracker is None or not pid:
            return False
        try:
            return bool(tracker.is_tracked(pid))
        except Exception:
            return False

    @staticmethod
    def _tracker_name(tracker: Any, pid: int) -> str:
        if tracker is None or not pid:
            return ""
        try:
            info = tracker.get(pid)
        except Exception:
            return ""
        if info is None:
            return ""
        return info.name or os.path.basename(info.image or "")

    def _noise_process(self, ctx: Any, pid: int, process: str) -> bool:
        if not pid:
            return False
        if pid in self._self_pids:
            return True
        try:
            return bool(process and ctx.whitelist.process(process))
        except Exception:
            return False

    def _window(self, ctx: Any) -> Optional[tuple[float, float]]:
        execution = getattr(ctx, "execution", None)
        start = (getattr(execution, "launch_time", 0.0) or getattr(execution, "monitor_start", 0.0)) if execution else 0.0
        if not start:
            return None
        end = getattr(execution, "monitor_end", 0.0) or time.time()
        return start, end

    def _collect(self, ctx: Any, data: dict[str, Any]) -> None:
        cap = self._capture
        poller = self._poller
        records = poller.snapshot() if poller is not None else []
        local_ips, broadcasts = netcap.local_addresses()
        local_ips |= {r.lip for r in records if r.lip and r.lip not in ("0.0.0.0", "::")}
        max_flows = self._int("max_flows", 3000, 10, 1000000)

        if cap is not None:
            info = _jsonable(cap.info())
            info["backend"] = cap.name
            info["interface"] = self._interface
            info["attempts"] = list(self._attempts)
            data["capture"] = info
        elif self._attempts:
            data["capture"] = {"backend": "none", "attempts": list(self._attempts)}

        result = None
        pcap = cap.pcap_path if cap is not None else ""
        if pcap and os.path.isfile(pcap):
            data["pcap"] = pcap
            ctx.report.network.pcap_path = pcap
            label = self._backend + (f", {self._interface}" if self._interface else "")
            try:
                ctx.add_artifact("pcap", pcap, f"Network capture ({label})")
            except Exception as exc:
                self._error(f"cannot register the pcap artifact: {exc}")
            result = self._parse(ctx, pcap, data, max_flows)
        elif cap is not None:
            self._error(f"{cap.name} produced no capture file")
            ctx.report.add_warning("network: no packet capture file was produced - "
                                   "socket polling/DNS cache only")

        counts = {"flows_with_pid": 0, "flows_attributed": 0, "dns_attributed": 0, "dns_by_consumer": 0,
                  "http_attributed": 0, "tls_attributed": 0, "psutil_only": 0}
        published = {"connections": 0, "connections_pcap": 0, "connections_psutil": 0,
                     "connections_unpublished": 0, "dns": 0, "http": 0, "tls": 0, "dnscache": 0}
        candidates: list[tuple[int, int, float, Connection]] = []
        if result is not None:
            self._attribute(ctx, result, records, local_ips, counts)
            candidates += self._flow_connections(ctx, result, broadcasts)
            try:
                self._publish_dns(ctx, result, counts, published)
            except Exception as exc:
                self._error(f"DNS publishing failed: {exc}")
            try:
                self._publish_http_tls(ctx, result, counts, published)
            except Exception as exc:
                self._error(f"HTTP/TLS publishing failed: {exc}")
        psutil_conns = self._psutil_connections(ctx, records, result)
        counts["psutil_only"] = len(psutil_conns)
        candidates += psutil_conns
        candidates.sort(key=lambda item: (item[0], item[1], item[2]))
        for _prio, rank, _ts, conn in candidates[:max_flows]:
            try:
                ctx.report.add_connection(conn)
                published["connections"] += 1
                published["connections_pcap" if rank == 0 else "connections_psutil"] += 1
            except Exception as exc:
                self._error(f"connection {conn.dst_ip}:{conn.dst_port}: {exc}")
        published["connections_unpublished"] = max(0, len(candidates) - max_flows)

        data["psutil_connections"] = self._socket_log(ctx, records)
        try:
            self._dns_cache(ctx, data, published)
        except Exception as exc:
            self._error(f"DNS cache diff failed: {exc}")
        if poller is not None:
            data["poller"] = _jsonable(poller.info())
            for msg in poller.errors[:5]:
                self._error(f"poller: {msg}")
        data["attribution"] = counts
        data["published"] = published

    # ------------------------------------------------------------- parsing
    def _parse(self, ctx: Any, pcap: str, data: dict[str, Any], max_flows: int) -> Any:
        if not netparse.DPKT_AVAILABLE:
            self._error("dpkt is not installed - the capture was saved but not parsed")
            ctx.report.add_warning("network: dpkt is not installed - pcap saved but not parsed")
            return None
        max_packets = self._int("max_packets", 200000, 100, 100000000)
        try:
            result = netparse.parse_capture(pcap, in_window=ctx.in_window, max_packets=max_packets,
                                            max_flows=max(20000, 4 * max_flows),
                                            dedupe=self._backend == "pktmon",
                                            cancelled=lambda: bool(ctx.cancelled))
        except Exception as exc:
            self._error(f"pcap parsing failed: {exc}")
            return None
        stats = result.stats
        data["packets"] = int(stats.get("packets", 0) or 0)
        data["flows"] = len(result.flows)
        data["stats"] = _jsonable(stats)
        for err in result.errors[:20]:
            self._error(f"parse: {err}")
        if stats.get("capped"):
            self._error(f"parse cap reached (max_packets={max_packets}) - later packets were not parsed")
        if stats.get("flows_dropped"):
            self._error(f"{stats['flows_dropped']} packets of flows beyond the flow cap were not tracked")
        return result

    def _attribute(self, ctx: Any, result: Any, records: list, local_ips: set, counts: dict) -> None:
        tracker = ctx.tracker
        attributor = netparse.Attributor(records, local_ips)
        for flow in result.flows:
            try:
                rec = attributor.match(flow)
            except Exception as exc:
                self._error(f"attribution of {flow.key}: {exc}")
                continue
            if rec is None:
                continue
            rec.matched = True
            flow.record = rec
            flow.pid = rec.pid
            flow.process = rec.process or self._tracker_name(tracker, rec.pid)
            flow.attribution = "psutil-exact" if rec.rip else "psutil-port"
            counts["flows_with_pid"] += 1
            if self._tracked(tracker, rec.pid):
                counts["flows_attributed"] += 1

    def _flow_connections(self, ctx: Any, result: Any, broadcasts: set) -> list:
        wl = ctx.whitelist
        tracker = ctx.tracker
        http_hosts: dict[tuple, str] = {}
        for obs in result.http:
            if obs.flow_key is not None and obs.host and not _is_ip_literal(obs.host):
                http_hosts.setdefault(obs.flow_key, obs.host)
        out: list[tuple[int, int, float, Connection]] = []
        for index, flow in enumerate(result.flows):
            if index % 500 == 0 and ctx.cancelled:
                break
            try:
                domain = (result.domain_for(flow.server_ip, flow.first_ts) or flow.extra.get("sni", "")
                          or http_hosts.get(flow.key, ""))
                attributed = self._tracked(tracker, flow.pid)
                whitelisted = bool(wl.ip(flow.server_ip) or (domain and wl.domain(domain)))
                noise = bool(netparse.flow_noise_reason(flow, broadcasts)) or self._noise_process(
                    ctx, flow.pid, flow.process)
                conn = Connection(
                    protocol=flow.protocol, dst_ip=flow.server_ip, dst_port=flow.server_port,
                    src_ip=flow.client_ip, src_port=flow.client_port, state=flow.state,
                    app_protocol=flow.app, domain=domain, packets=flow.packets, bytes_out=flow.bytes_out,
                    bytes_in=flow.bytes_in, first_seen=ts_to_iso(flow.first_ts), last_seen=ts_to_iso(flow.last_ts),
                    payload_preview=flow.preview_hex(), pid=flow.pid, process=flow.process, source="pcap",
                    attributed=attributed, whitelisted=whitelisted, noise=noise)
                out.append((self._priority(attributed, whitelisted, noise), 0, flow.first_ts, conn))
            except Exception as exc:
                self._error(f"flow {flow.key}: {exc}")
        return out

    @staticmethod
    def _priority(attributed: bool, whitelisted: bool, noise: bool) -> int:
        if attributed:
            return 0
        if noise:
            return 3
        return 2 if whitelisted else 1

    def _publish_dns(self, ctx: Any, result: Any, counts: dict, published: dict) -> None:
        wl = ctx.whitelist
        tracker = ctx.tracker
        flows = result.flow_by_key()
        consumers_index = netparse.ConsumerIndex(result.flows, result.http, result.tls)
        prepared: list[tuple[bool, float, DnsRecord]] = []
        for obs in result.dns:
            try:
                sender = flows.get(obs.flow_key) if obs.flow_key is not None else None
                spid, sproc = (sender.pid, sender.process) if sender is not None else (0, "")
                consumers = consumers_index.consumers(obs)
                pid, proc, how = spid, sproc, ("sender" if spid else "")
                attributed = self._tracked(tracker, spid)
                if not attributed:
                    hit = next((c for c in consumers if self._tracked(tracker, c[0])), None)
                    if hit is not None:
                        pid, proc, how = hit[0], hit[1], f"consumer-{hit[2]}"
                        attributed = True
                    elif consumers:
                        pid, proc, how = consumers[0][0], consumers[0][1], f"consumer-{consumers[0][2]}"
                if attributed and how.startswith("consumer"):
                    counts["dns_by_consumer"] += 1
                obs.pid, obs.process, obs.attribution = pid, proc, how
                if consumers:
                    noise_proc = all(self._noise_process(ctx, c[0], c[1]) for c in consumers)
                else:
                    noise_proc = self._noise_process(ctx, spid, sproc)
                rec = DnsRecord(query=obs.query, qtype=obs.qtype or "A", answers=list(obs.answers),
                                rcode=obs.rcode, pid=pid, process=proc, timestamp=ts_to_iso(obs.ts),
                                source="pcap", attributed=attributed, whitelisted=wl.domain(obs.query),
                                noise=bool(obs.noise_reason) or noise_proc)
                prepared.append((attributed, obs.ts, rec))
            except Exception as exc:
                self._error(f"DNS {obs.query}: {exc}")
        # attributed observations first so that a merged record keeps the sample's pid
        prepared.sort(key=lambda item: (not item[0], item[1]))
        for attributed, _ts, rec in prepared:
            if not rec.query:
                continue
            ctx.report.add_dns(rec)
            published["dns"] += 1
            counts["dns_attributed"] += int(attributed)

    def _publish_http_tls(self, ctx: Any, result: Any, counts: dict, published: dict) -> None:
        wl = ctx.whitelist
        tracker = ctx.tracker
        flows = result.flow_by_key()
        http_items: list[tuple[bool, float, HttpRequest]] = []
        for obs in result.http:
            try:
                flow = flows.get(obs.flow_key) if obs.flow_key is not None else None
                pid, proc = (flow.pid, flow.process) if flow is not None else (0, "")
                attributed = self._tracked(tracker, pid)
                whitelisted = bool(wl.url(obs.url) or (obs.host and wl.domain(obs.host)) or wl.ip(obs.dst_ip))
                req = HttpRequest(method=obs.method, host=obs.host, uri=obs.uri, url=obs.url,
                                  user_agent=obs.user_agent, headers=dict(obs.headers),
                                  body_preview=obs.body_preview, dst_ip=obs.dst_ip, dst_port=obs.dst_port,
                                  response_status=obs.response_status,
                                  response_content_type=obs.response_content_type, pid=pid, process=proc,
                                  timestamp=ts_to_iso(obs.ts), source="pcap", attributed=attributed,
                                  whitelisted=whitelisted, noise=self._noise_process(ctx, pid, proc))
                http_items.append((attributed, obs.ts, req))
            except Exception as exc:
                self._error(f"HTTP {obs.url}: {exc}")
        http_items.sort(key=lambda item: (not item[0], item[1]))
        for attributed, _ts, req in http_items:
            ctx.report.add_http(req)
            published["http"] += 1
            counts["http_attributed"] += int(attributed)

        tls_items: list[tuple[bool, float, TlsSession]] = []
        for obs in result.tls:
            try:
                flow = flows.get(obs.flow_key) if obs.flow_key is not None else None
                pid, proc = (flow.pid, flow.process) if flow is not None else (0, "")
                attributed = self._tracked(tracker, pid)
                whitelisted = bool((obs.sni and wl.domain(obs.sni)) or wl.ip(obs.dst_ip))
                sess = TlsSession(sni=obs.sni, dst_ip=obs.dst_ip, dst_port=obs.dst_port,
                                  tls_version=obs.tls_version, ja3=obs.ja3, ja3_string=obs.ja3_string,
                                  ja3s=obs.ja3s, cert_subject=obs.cert_subject, cert_issuer=obs.cert_issuer,
                                  pid=pid, process=proc, timestamp=ts_to_iso(obs.ts), source="pcap",
                                  attributed=attributed, whitelisted=whitelisted,
                                  noise=self._noise_process(ctx, pid, proc))
                tls_items.append((attributed, obs.ts, sess))
            except Exception as exc:
                self._error(f"TLS {obs.sni or obs.dst_ip}: {exc}")
        tls_items.sort(key=lambda item: (not item[0], item[1]))
        for attributed, _ts, sess in tls_items:
            ctx.report.add_tls(sess)
            published["tls"] += 1
            counts["tls_attributed"] += int(attributed)

    # ------------------------------------------------------------ sockets
    def _psutil_connections(self, ctx: Any, records: list, result: Any) -> list:
        """Connections only seen by the socket poller (not joined to any captured flow)."""
        wl = ctx.whitelist
        tracker = ctx.tracker
        window = self._window(ctx)
        out: list[tuple[int, int, float, Connection]] = []
        for rec in records:
            try:
                if rec.matched or rec.pid <= 0 or not rec.rip or rec.rip in ("0.0.0.0", "::") or not rec.rport:
                    continue
                if (rec.status or "").upper() in STATUS_SKIP and rec.proto == "tcp":
                    continue
                tracked = self._tracked(tracker, rec.pid)
                if not tracked and (rec.baseline or _is_loopback(rec.rip)):
                    continue
                if window and not (rec.last_seen >= window[0] - 2.0 and rec.first_seen <= window[1] + 2.0):
                    continue
                process = rec.process or self._tracker_name(tracker, rec.pid)
                domain = result.domain_for(rec.rip, rec.first_seen) if result is not None else ""
                whitelisted = bool(wl.ip(rec.rip) or (domain and wl.domain(domain)))
                noise = self._noise_process(ctx, rec.pid, process)
                conn = Connection(
                    protocol=rec.proto, dst_ip=rec.rip, dst_port=rec.rport, src_ip=rec.lip, src_port=rec.lport,
                    state=rec.status, app_protocol=netparse.PORT_APPS.get((rec.proto, rec.rport), ""),
                    domain=domain, first_seen=ts_to_iso(rec.first_seen), last_seen=ts_to_iso(rec.last_seen),
                    pid=rec.pid, process=process, source="psutil", attributed=tracked, whitelisted=whitelisted,
                    noise=noise)
                out.append((self._priority(tracked, whitelisted, noise), 1, rec.first_seen, conn))
            except Exception as exc:
                self._error(f"socket record {rec.laddr} -> {rec.raddr}: {exc}")
        return out

    def _socket_log(self, ctx: Any, records: list) -> list[dict]:
        tracker = ctx.tracker
        cap = self._int("max_connections_log", 2000, 10, 1000000)
        rows = []
        for rec in records:
            tracked = self._tracked(tracker, rec.pid)
            rank = 0 if tracked else (1 if not rec.baseline else 2)
            rows.append((rank, rec.first_seen, tracked, rec))
        rows.sort(key=lambda item: (item[0], item[1]))
        out = []
        for _rank, _ts, tracked, rec in rows[:cap]:
            out.append({
                "pid": rec.pid, "process": rec.process, "type": rec.proto, "family": rec.family,
                "laddr": rec.laddr, "raddr": rec.raddr, "status": rec.status, "statuses": list(rec.statuses),
                "first_seen": ts_to_iso(rec.first_seen), "last_seen": ts_to_iso(rec.last_seen),
                "attributed": tracked, "baseline": rec.baseline, "matched": rec.matched,
            })
        return out

    # ------------------------------------------------------------ DNS cache
    def _dns_cache(self, ctx: Any, data: dict[str, Any], published: dict) -> None:
        before, after = self._dns_before, self._dns_after
        info: dict[str, Any] = {"method": "", "before_entries": 0, "after_entries": 0, "new": 0, "error": "",
                                "status": self._dns_status}
        data["dns_cache"] = info
        if before is not None:
            info.update(method=before.method, before_entries=len(before.entries), error=before.error)
        if before is None or after is None:
            if not info["status"]:
                info["status"] = "not available"
            return
        new = netcap.diff_dns_cache(before, after)
        info.update(after_entries=len(after.entries), new=len(new), method=after.method or before.method,
                    error=after.error or before.error, status=info["status"] or "ok")
        data["dns_cache_new"] = _jsonable(new[:MAX_DNS_CACHE_NEW])
        groups: dict[tuple[str, str], dict[str, Any]] = {}
        for item in new:
            key = (item.get("entry", ""), item.get("type", "") or "A")
            group = groups.setdefault(key, {"answers": [], "rcode": item.get("rcode", "")})
            value = item.get("data", "")
            if value and value not in group["answers"]:
                group["answers"].append(value)
        wl = ctx.whitelist
        for (entry, rtype), group in list(groups.items())[:MAX_DNS_CACHE_NEW]:
            if not entry:
                continue
            try:
                ctx.report.add_dns(DnsRecord(query=entry, qtype=rtype, answers=group["answers"],
                                             rcode=group["rcode"], source="dnscache", attributed=False,
                                             whitelisted=wl.domain(entry), noise=False))
                published["dnscache"] += 1
            except Exception as exc:
                self._error(f"DNS cache entry {entry}: {exc}")
