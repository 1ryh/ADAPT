"""Handle monitor - named mutexes (and optionally other named objects) of the sample.

While the sample runs, the handle table of every tracked process is sampled
every ``interval`` seconds (and once more right before termination) using
``NtQuerySystemInformation(SystemExtendedHandleInformation)`` filtered by PID.
Handles of the configured *safe* object types (default: ``Mutant``) are
duplicated into ADAPT and their names read with ``NtQueryObject``. File and
pipe handles are never touched (``NtQueryObject`` may hang on them).

Named mutexes are classic malware infection markers ("only run once") and
end up as high-confidence ``mutex`` IOCs.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, Optional

from adapt.core.models import now_iso
from adapt.core.plugin import DynamicMonitor, PluginOption

try:  # Windows only
    from adapt.plugins.dynamic import _ntapi
except Exception:  # pragma: no cover - non-Windows / broken ctypes
    _ntapi = None  # type: ignore[assignment]

try:
    import psutil
except Exception:  # pragma: no cover - optional
    psutil = None  # type: ignore[assignment]


#: names of objects created by Windows components loaded into nearly every process
DEFAULT_MUTEX_NOISE = [
    r"^SM0:\d+:\d+:",                      # WIL telemetry (WilStaging_xx / WilError_xx)
    r"^ZonesCacheCounterMutex$",
    r"^ZonesLockedCacheCounterMutex$",
    r"^MSCTF\.",                           # text services framework
    r"^CicLoadWinStaWinSta",
    r"^DBWinMutex$",
    r"^Wininet(Startup|Connection|ProxyRegistry|Cache)Mutex$",
    r"^RasPbFile$",
    r"^_!?(SH)?MSFTHISTORY!?_",
    r"^[a-z]:!users!.*!(inetcache|inetcookies|history|temporary internet files|ietldcache)!",
    r"^!IETld!Mutex$",
    r"^!PrivacIE!SharedMem!Mutex$",
    r"^IESQMMUTEX_",
    r"^_SHuassist\.mtx$",
    r"^SessionImmersiveColorMutex$",
    r"^MidiMapper_",
    r"^CLR_CASOFF_MUTEX$",
    r"^\.net clr ",
    r"^netfxcustomperfcounters",
    r"^PSReadLineHistoryFile_",
    r"^ShimCacheMutex$",
]

_SESSION_RE = re.compile(r"^\\Sessions\\\d+\\BaseNamedObjects\\(.+)$", re.I)
_APPCONTAINER_RE = re.compile(r"^\\Sessions\\\d+\\AppContainerNamedObjects\\[^\\]+\\(.+)$", re.I)
_GLOBAL_RE = re.compile(r"^\\BaseNamedObjects\\(.+)$", re.I)
_PREFIX_RE = re.compile(r"^(?:Global|Local|Session\\\d+)\\", re.I)


def normalize_object_name(full_name: str) -> str:
    """Kernel object path -> name as used with ``CreateMutex``.

    ``\\Sessions\\1\\BaseNamedObjects\\X`` -> ``X``; ``\\BaseNamedObjects\\X`` -> ``Global\\X``.
    """
    for regex, prefix in ((_SESSION_RE, ""), (_APPCONTAINER_RE, ""), (_GLOBAL_RE, "Global\\")):
        m = regex.match(full_name or "")
        if m:
            return prefix + m.group(1)
    return full_name or ""


def compile_noise(patterns: Iterable[str]) -> list[re.Pattern]:
    out = []
    for pattern in patterns or []:
        try:
            out.append(re.compile(str(pattern), re.I))
        except re.error:
            continue
    return out


def is_noise(name: str, patterns: list[re.Pattern]) -> bool:
    bare = _PREFIX_RE.sub("", name or "")
    return any(p.search(name) or p.search(bare) for p in patterns)


def _process_name(pid: int, tracker: Any = None) -> str:
    image = ""
    if tracker is not None:
        try:
            image = tracker.image_of(pid) or ""
        except Exception:
            image = ""
    if image:
        return Path(image.replace("\\", "/")).name
    if psutil is not None:
        try:
            return psutil.Process(pid).name()
        except Exception:
            return ""
    return ""


class HandleSampler:
    """Enumerates named objects of the given PIDs (usable without an analysis context)."""

    def __init__(self, type_names: Iterable[str] = ("Mutant",), method: str = "system",
                 max_handles_per_process: int = 50000):
        if _ntapi is None:
            raise OSError("handle enumeration is only available on Windows")
        wanted = [t for t in type_names if t in _ntapi.SAFE_NAME_TYPES]
        self.type_index = _ntapi.resolve_type_indices(wanted)
        self.index_type = {idx: name for name, idx in self.type_index.items()}
        self.unresolved = [t for t in wanted if t not in self.type_index]
        self.method = method if method in ("system", "process") else "system"
        self.max_handles = max_handles_per_process
        self.skipped: dict[int, str] = {}
        self.errors: list[str] = []

    def _error(self, message: str) -> None:
        if message not in self.errors and len(self.errors) < 50:
            self.errors.append(message)

    def _open(self, pid: int) -> Optional[int]:
        handle, err = _ntapi.open_process(pid, _ntapi.PROCESS_DUP_HANDLE | _ntapi.PROCESS_QUERY_INFORMATION)
        if not handle and err == _ntapi.ERROR_ACCESS_DENIED:
            handle, err = _ntapi.open_process(pid, _ntapi.PROCESS_DUP_HANDLE)
        if not handle:
            if err == _ntapi.ERROR_ACCESS_DENIED:
                self.skipped[pid] = "access denied"
            return None
        return handle

    def sample(self, pids: Iterable[int]) -> list[dict[str, Any]]:
        """Return ``[{pid, type, full_name, handle}]`` for named objects of the safe types."""
        results: list[dict[str, Any]] = []
        targets = [int(p) for p in pids if p and int(p) not in self.skipped]
        if not targets or not self.index_type:
            return results
        opened: dict[int, int] = {}
        for pid in targets:
            handle = self._open(pid)
            if handle:
                opened[pid] = handle
        if not opened:
            return results
        try:
            per_pid: dict[int, list] = {pid: [] for pid in opened}
            entries: list = []
            err = ""
            if self.method == "system":
                entries, err = _ntapi.query_system_handles(opened.keys())
                if err:
                    self._error(err)
            if self.method == "process" or err:
                entries = []
                for pid, handle in opened.items():
                    part, perr = _ntapi.query_process_handles(handle, pid)
                    if perr:
                        self._error(f"PID {pid}: {perr}")
                    entries.extend(part)
            for entry in entries:
                if entry.pid in per_pid and entry.type_index in self.index_type:
                    per_pid[entry.pid].append(entry)
            for pid, items in per_pid.items():
                hproc = opened[pid]
                for entry in items[: self.max_handles]:
                    dup = _ntapi.duplicate_handle(hproc, entry.handle)
                    if not dup:
                        continue
                    try:
                        name = _ntapi.object_name(dup)
                    finally:
                        _ntapi.close_handle(dup)
                    if name:
                        results.append({"pid": pid, "type": self.index_type[entry.type_index],
                                        "full_name": name, "handle": entry.handle})
        finally:
            for handle in opened.values():
                _ntapi.close_handle(handle)
        return results


def enumerate_named_objects(pids: Iterable[int], type_names: Iterable[str] = ("Mutant",),
                            method: str = "system") -> list[dict[str, Any]]:
    """One-shot helper: named objects of ``pids`` with normalised names."""
    sampler = HandleSampler(type_names, method)
    out = []
    for rec in sampler.sample(pids):
        rec["name"] = normalize_object_name(rec["full_name"])
        out.append(rec)
    return out


class HandleMonitor(DynamicMonitor):
    name = "handles"
    title = "Handles / mutexes"
    description = ("Samples the handle tables of the sample's processes while it runs and records named "
                   "mutexes (optionally events, semaphores and sections) as IOCs.")
    order = 60
    options = [
        PluginOption("interval", "float", 2.0, "Sampling interval (s)",
                     "Seconds between two handle samples while the sample runs (plus one final sample "
                     "right before termination)", minimum=0.5, maximum=60),
        PluginOption("object_types", "list", ["Mutant"], "Object types",
                     "Kernel object types whose names are recorded. Only safe types are accepted "
                     "(Mutant, Event, Semaphore, Section, Timer); file and pipe handles are never queried."),
        PluginOption("mutex_noise", "list", list(DEFAULT_MUTEX_NOISE), "Mutex noise patterns",
                     "Case-insensitive regular expressions for object names created by Windows itself "
                     "(matched with and without a Global\\ / Local\\ prefix); matches are dropped"),
        PluginOption("method", "choice", "system", "Enumeration method",
                     "system = NtQuerySystemInformation (system wide handle table filtered by PID); "
                     "process = per-process handle snapshot (faster, needs PROCESS_QUERY_INFORMATION)",
                     choices=["system", "process"]),
        PluginOption("max_objects", "int", 1000, "Maximum objects",
                     "Upper limit of distinct named objects recorded per analysis", minimum=10, maximum=100000),
        PluginOption("max_processes", "int", 64, "Maximum processes per sample",
                     "Upper limit of processes examined per sampling round", minimum=1, maximum=1000),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._objects: dict[tuple, dict[str, Any]] = {}
        self._samples = 0
        self._last_sample: Optional[float] = None
        self._sampler: Optional[HandleSampler] = None
        self._errors: list[str] = []
        self._truncated = False

    # ------------------------------------------------------------ plugin api
    def check_available(self, ctx=None) -> tuple[bool, str]:
        if _ntapi is None or not _ntapi.available():
            return False, "handle enumeration requires Windows (ntdll)"
        return True, ""

    def start(self, ctx) -> None:
        self._reset()
        try:
            types = [str(t) for t in (self.opt("object_types") or ["Mutant"])]
            self._sampler = HandleSampler(types, str(self.opt("method") or "system"))
            if self._sampler.unresolved:
                self._error(f"object types not supported: {', '.join(self._sampler.unresolved)}")
        except Exception as exc:  # pragma: no cover - defensive
            self._sampler = None
            self._error(f"handle sampler unavailable: {exc}")

    def tick(self, ctx, elapsed: float) -> None:
        interval = float(self.opt("interval") or 2.0)
        if self._last_sample is not None and elapsed - self._last_sample < interval:
            return
        self._last_sample = elapsed
        self._sample(ctx)

    def before_terminate(self, ctx) -> None:
        self._sample(ctx)

    def collect(self, ctx) -> None:
        noise = compile_noise(self.opt("mutex_noise") or [])
        mutexes: list[dict[str, Any]] = []
        named: list[dict[str, Any]] = []
        filtered = 0
        for rec in self._objects.values():
            if is_noise(rec["name"], noise):
                filtered += 1
                continue
            item = {"pid": rec["pid"], "process": rec["process"], "name": rec["name"],
                    "full_name": rec["full_name"], "first_seen": rec["first_seen"]}
            if rec["type"] == "Mutant":
                mutexes.append(item)
                ctx.report.add_ioc("mutex", rec["name"], "dynamic:handles",
                                   context=f"held by {rec['process'] or 'process'} (PID {rec['pid']})",
                                   confidence="high")
            else:
                item["type"] = rec["type"]
                named.append(item)
        sampler = self._sampler
        skipped = [{"pid": pid, "reason": reason} for pid, reason in (sampler.skipped.items() if sampler else [])]
        errors = list(self._errors) + (list(sampler.errors) if sampler else [])
        ctx.report.dynamic[self.name] = {
            "mutexes": mutexes,
            "named_objects": named,
            "samples": self._samples,
            "noise_filtered": filtered,
            "truncated": self._truncated,
            "method": sampler.method if sampler else "",
            "object_types": sorted(sampler.type_index) if sampler else [],
            "processes_skipped": skipped,
            "errors": errors[:50],
        }

    # -------------------------------------------------------------- helpers
    def _error(self, message: str) -> None:
        if message not in self._errors and len(self._errors) < 50:
            self._errors.append(message)

    def _sample(self, ctx) -> None:
        if self._sampler is None or ctx.tracker is None or ctx.cancelled:
            return
        try:
            pids = list(ctx.tracker.alive_tree_pids())[: int(self.opt("max_processes") or 64)]
        except Exception as exc:
            self._error(f"tracker error: {exc}")
            return
        if not pids:
            return
        try:
            found = self._sampler.sample(pids)
        except Exception as exc:
            self._error(f"handle sampling failed: {exc}")
            return
        self._samples += 1
        limit = int(self.opt("max_objects") or 1000)
        stamp = now_iso()
        for rec in found:
            key = (rec["pid"], rec["type"], rec["full_name"].lower())
            if key in self._objects:
                continue
            if len(self._objects) >= limit:
                self._truncated = True
                break
            rec["name"] = normalize_object_name(rec["full_name"])
            rec["process"] = _process_name(rec["pid"], ctx.tracker)
            rec["first_seen"] = stamp
            self._objects[key] = rec
