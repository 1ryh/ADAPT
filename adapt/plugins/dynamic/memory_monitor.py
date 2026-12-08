"""Memory monitor - injected PE images and strings in the memory of the sample's processes.

Right before the sample's process tree is terminated, up to ``max_processes``
live tracked processes are opened with ``PROCESS_QUERY_INFORMATION |
PROCESS_VM_READ`` and their address space is walked with ``VirtualQueryEx``:

* committed **private executable** regions (``MEM_PRIVATE`` + ``PAGE_EXECUTE*``)
  are read; a PE header at the start of such a region (or of its allocation) is
  the classic sign of reflective loading / process injection
  (``DYN-memory-injected-pe``). JIT code of PowerShell / .NET also lives in
  private executable memory but carries no PE header and is not flagged.
* printable strings are extracted from those regions and from private readable
  regions (heaps) within a byte budget. They are shared with later plugins as
  ``ctx.shared["memory_strings"]``; indicators found in them become
  low-confidence IOCs and a short list of *interesting* strings feeds the
  memory YARA rules. Strings are collected per process: in processes that
  hold ADAPT's own Frida agent (API tracer) the agent's source lines,
  literals and identifiers are dropped first, so they are never reported as
  sample behaviour.

The target processes are only ever read, never written.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Optional

from adapt.core.plugin import DynamicMonitor, PluginOption

try:  # Windows only
    from adapt.plugins.dynamic import _memscan, _ntapi
except Exception:  # pragma: no cover - non-Windows / broken ctypes
    _memscan = None  # type: ignore[assignment]
    _ntapi = None  # type: ignore[assignment]

MB = 1024 * 1024
_SHARED_STRINGS_CAP = 50000
_DEFAULT_NOISE_DOMAINS = list(_memscan.DEFAULT_NOISE_DOMAINS) if _memscan else []
_DEFAULT_STRING_NOISE = list(_memscan.DEFAULT_STRING_NOISE) if _memscan else []


class MemoryMonitor(DynamicMonitor):
    name = "memory"
    title = "Process memory"
    description = ("Scans the private executable memory of the sample's processes for injected PE images "
                   "(optionally dumping them) and extracts strings and indicators from process memory.")
    order = 70
    options = [
        PluginOption("max_processes", "int", 10, "Maximum processes",
                     "Upper limit of live processes of the sample that are scanned", minimum=1, maximum=100),
        PluginOption("max_region_mb", "int", 16, "Maximum region size (MB)",
                     "Bytes read from a single memory region at most", minimum=1, maximum=512),
        PluginOption("max_total_mb", "int", 256, "Executable memory budget (MB)",
                     "Total bytes of executable memory read per analysis", minimum=1, maximum=4096),
        PluginOption("dump", "choice", "mz_only", "Dump regions",
                     "mz_only = dump private executable regions holding a PE image; all_exec = dump every "
                     "private executable region; none = do not write dumps",
                     choices=["mz_only", "all_exec", "none"]),
        PluginOption("strings_max_mb", "int", 64, "String scan budget (MB)",
                     "Total bytes of process memory scanned for strings per analysis", minimum=0, maximum=2048),
        PluginOption("min_string_length", "int", 6, "Minimum string length",
                     "Shortest printable ASCII / UTF-16 string extracted from memory", minimum=4, maximum=64),
        PluginOption("max_strings", "int", _SHARED_STRINGS_CAP, "Maximum strings",
                     "Upper limit of distinct memory strings kept (shared with later plugins)",
                     minimum=100, maximum=_SHARED_STRINGS_CAP),
        PluginOption("max_interesting", "int", 200, "Maximum interesting strings",
                     "Upper limit of interesting strings reported (used for memory YARA rules)",
                     minimum=0, maximum=1000),
        PluginOption("max_iocs", "int", 50, "Maximum IOCs per type",
                     "Upper limit of domain / URL / IP indicators taken from memory strings", minimum=0,
                     maximum=1000),
        PluginOption("noise_domains", "list", _DEFAULT_NOISE_DOMAINS, "Noise domains",
                     "Domains (and sub-domains) found in the memory of nearly every process - XML schema "
                     "namespaces, certificate / CRL infrastructure; never reported from memory"),
        PluginOption("string_noise", "list", _DEFAULT_STRING_NOISE, "String noise patterns",
                     "Regular expressions for memory strings that are never interesting (CLR type names, "
                     "system paths, environment block entries)"),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._results: list[Any] = []
        self._dumps: list[dict[str, Any]] = []
        self._strings: list[str] = []
        self._regions_scanned = 0
        self._errors: list[str] = []
        self._scanned = False
        self._agent_dropped = 0
        self._agent_pids: list[int] = []

    # ------------------------------------------------------------ plugin api
    def check_available(self, ctx=None) -> tuple[bool, str]:
        if _ntapi is None or _memscan is None or not _ntapi.available():
            return False, "process memory scanning requires Windows (kernel32 / ntdll)"
        return True, ""

    def start(self, ctx) -> None:
        self._reset()

    def before_terminate(self, ctx) -> None:
        if self._scanned:
            return
        self._scanned = True
        if ctx.tracker is None:
            self._error("no process tracker - nothing to scan")
            return
        try:
            self._scan(ctx)
        except Exception as exc:  # pragma: no cover - defensive
            self._error(f"memory scan failed: {exc}")
            ctx.log.debug("memory scan failed", exc_info=True)

    def collect(self, ctx) -> None:
        strings = self._strings
        procs = ", ".join(sorted({f"{r.process or 'process'} (PID {r.pid})" for r in self._results}))
        self._findings(ctx)

        # share the raw strings with later plugins (YARA generation, correlation)
        shared = ctx.shared.get("memory_strings")
        merged = list(dict.fromkeys(list(shared or []) + strings)) if isinstance(shared, list) else list(strings)
        ctx.shared["memory_strings"] = merged[:_SHARED_STRINGS_CAP]

        flt = _memscan.MemoryNoiseFilter(
            ctx.whitelist, noise_domains=self.opt("noise_domains") or [],
            string_noise=self.opt("string_noise") or [])
        excludes = self._excludes(ctx)
        env_values = self._env_values()
        usable = [s for s in strings
                  if s.strip().lower().rstrip("\\/") not in env_values
                  and not any(e in s.lower() for e in excludes)]
        strings_iocs: dict[str, list[str]] = {}
        interesting: list[str] = []
        if usable:
            try:
                strings_iocs = flt.extract(usable, limit=200)
            except Exception as exc:  # pragma: no cover - defensive
                self._error(f"indicator extraction failed: {exc}")
            try:
                interesting = _memscan.interesting_strings(
                    usable, domain_ok=flt.domain_ok, ip_ok=flt.ip_ok, url_ok=flt.url_ok,
                    noise=flt.string_noise, exclude=[], limit=int(self.opt("max_interesting") or 0))
            except Exception as exc:  # pragma: no cover - defensive
                self._error(f"interesting string selection failed: {exc}")

        max_iocs = int(self.opt("max_iocs") or 0)
        wl = ctx.whitelist
        checks = {"domain": wl.domain, "url": wl.url, "ip": wl.ip}
        for ioc_type in ("url", "domain", "ip"):
            for value in (strings_iocs.get(ioc_type) or [])[:max_iocs]:
                ctx.report.add_ioc(ioc_type, value, "dynamic:memory",
                                   context=f"memory strings of {procs}" if procs else "process memory strings",
                                   confidence="low", whitelisted=bool(checks[ioc_type](value)))

        ctx.report.dynamic[self.name] = {
            "regions_scanned": self._regions_scanned,
            "dumps": self._dumps,
            "strings_iocs": strings_iocs,
            "interesting_strings": interesting,
            "processes": [r.summary() for r in self._results],
            "strings_total": len(strings),
            "agent_strings_dropped": self._agent_dropped,
            "agent_filtered_pids": self._agent_pids,
            "bytes_read": sum(r.bytes_read for r in self._results),
            "strings_bytes": sum(r.strings_bytes for r in self._results),
            "errors": self._errors[:50],
        }

    # -------------------------------------------------------------- scanning
    def _error(self, message: str) -> None:
        if message not in self._errors and len(self._errors) < 50:
            self._errors.append(message)

    def _targets(self, ctx) -> list[int]:
        try:
            alive = [int(p) for p in ctx.tracker.alive_tree_pids()]
        except Exception as exc:
            self._error(f"tracker error: {exc}")
            return []
        own = os.getpid()
        alive = [p for p in dict.fromkeys(alive) if p and p != own]
        root = getattr(ctx.execution, "root_pid", None)

        def rank(pid: int) -> tuple[int, int]:
            if pid == root:
                return (0, 0)
            image = ""
            try:
                image = ctx.tracker.image_of(pid) or ""
            except Exception:
                pass
            # benign helpers (conhost.exe, browsers, ...) last
            return (2 if image and ctx.whitelist.process(image) else 1, 0)

        alive.sort(key=rank)
        return alive[: int(self.opt("max_processes") or 10)]

    @staticmethod
    def _process_name(ctx, pid: int) -> str:
        try:
            image = ctx.tracker.image_of(pid) or ""
        except Exception:
            image = ""
        return image.replace("/", "\\").rsplit("\\", 1)[-1] if image else ""

    def _scan(self, ctx) -> None:
        pids = self._targets(ctx)
        if not pids:
            return
        min_length = int(self.opt("min_string_length") or 6)
        max_strings = int(self.opt("max_strings") or _SHARED_STRINGS_CAP)
        collector = _memscan.StringCollector(min_length, max_strings)
        strings_mb = float(self.opt("strings_max_mb") or 0)
        scanner = _memscan.MemoryScanner(
            max_region_mb=float(self.opt("max_region_mb") or 16), max_total_mb=float(self.opt("max_total_mb") or 256),
            strings_max_mb=strings_mb, collector=None, cancelled=lambda: bool(ctx.cancelled))
        # strings are collected per process so that ADAPT's own Frida agent can be filtered out of
        # the processes it was injected into (see AgentStringFilter)
        agent_filter = _memscan.AgentStringFilter.from_resource() if strings_mb > 0 else None
        share = max(4 * MB, int(strings_mb * MB) // len(pids)) if strings_mb > 0 else 0
        mode = str(self.opt("dump") or "mz_only")
        for pid in pids:
            if ctx.cancelled:
                self._error("memory scan cancelled")
                break
            per_pid = None
            if strings_mb > 0 and not collector.full:
                per_pid = _memscan.StringCollector(min_length, max_strings - len(collector))
            scanner.collector = per_pid
            result = scanner.scan(pid, self._process_name(ctx, pid), strings_share=share)
            if result.error:
                self._error(f"{result.process or 'process'} (PID {pid}): {result.error}")
            for region in result.private_exec:
                if mode == "all_exec" or (mode == "mz_only" and region.has_mz):
                    self._dump(ctx, scanner, result, region)
                region.data = b""                                   # free the buffer early
            self._results.append(result)
            if per_pid is not None:
                found = per_pid.strings()
                if agent_filter is not None and found and agent_filter.present(found):
                    kept = agent_filter.filter(found)
                    self._agent_dropped += len(found) - len(kept)
                    self._agent_pids.append(pid)
                    found = kept
                collector.extend(found)
        scanner.collector = None
        self._strings = collector.strings()
        self._regions_scanned = scanner.regions_scanned

    def _dump(self, ctx, scanner, result, region) -> None:
        base = region.allocation_base if region.header_at == "allocation" else region.base
        entry: dict[str, Any] = {
            "pid": result.pid, "process": result.process, "base": f"0x{base:x}", "size": region.size,
            "protect": _ntapi.protect_to_str(region.protect), "path": "", "has_mz": region.has_mz,
            "header_at": region.header_at, "sha256": "",
        }
        try:
            data = scanner.read_dump(result.pid, region)
            if data:
                path = ctx.artifact_path("memory", f"{result.pid}_0x{base:x}.bin")
                path.write_bytes(data)
                desc = (f"{'PE image' if region.has_mz else 'executable memory'} at 0x{base:x} in "
                        f"{result.process or 'process'} (PID {result.pid}, {entry['protect']})")
                artifact = ctx.add_artifact("memory_dump", path, desc, compute_hash=True)
                entry.update(path=str(path), size=len(data), sha256=getattr(artifact, "sha256", "") or "")
        except Exception as exc:
            self._error(f"dump of 0x{base:x} (PID {result.pid}) failed: {exc}")
        self._dumps.append(entry)

    # -------------------------------------------------------------- results
    def _findings(self, ctx) -> None:
        from adapt.core.models import Finding

        evidence = []
        for result in self._results:
            for region in result.private_exec:
                if not region.has_mz:
                    continue
                at = region.allocation_base if region.header_at == "allocation" else region.base
                pe = region.pe or {}
                kind = ("DLL" if pe.get("is_dll") else "EXE") + (" (.NET)" if pe.get("is_dotnet") else "")
                evidence.append(f"{result.process or 'process'} (PID {result.pid}): {kind} PE image at 0x{at:x} "
                                f"in private {_ntapi.protect_to_str(region.protect)} memory "
                                f"({region.size} bytes, header at {region.header_at or 'region'} start)")
        if evidence:
            ctx.report.add_finding(Finding(
                id="DYN-memory-injected-pe", name="PE image in private executable memory",
                description=("A process of the sample holds a PE image in private (not file-backed) executable "
                             "memory - typical of reflective DLL loading, process hollowing or code injection."),
                severity=8, category="defense_evasion", mitre=["T1055"], evidence=evidence[:20],
                source=f"dynamic:{self.name}"))

    @staticmethod
    def _env_values() -> set[str]:
        """Values of ADAPT's own environment (inherited by every child process) - host noise, not sample data.

        Matched exactly (case-insensitive), so e.g. the bare TEMP path is dropped while a file the sample
        created below it is kept.
        """
        out: set[str] = set()
        for value in os.environ.values():
            for part in (value or "").split(";"):
                part = part.strip().strip('"').strip().lower().rstrip("\\/")
                if len(part) >= 8:
                    out.add(part)
        return out

    @staticmethod
    def _excludes(ctx) -> list[str]:
        """Strings mentioning the analysis environment itself are never interesting."""
        out = {"adapt_staging"}
        try:
            project = str(Path(__file__).resolve().parents[3])
        except IndexError:  # pragma: no cover - unusual layout
            project = ""
        for value in (str(getattr(ctx, "output_dir", "") or ""), sys.prefix, sys.base_prefix, project,
                      os.environ.get("COMPUTERNAME", "")):
            value = (value or "").strip().lower().rstrip("\\/")
            if len(value) >= 4:
                out.add(value)
            parts = [p for p in value.replace("/", "\\").split("\\") if p]
            if len(parts) >= 3:                       # also catch truncated copies of the path
                out.add("\\".join(parts[-2:]))
        return sorted(out)
