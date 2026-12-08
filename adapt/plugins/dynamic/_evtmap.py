"""Event-log records -> normalised report data (helper module for the ``eventlogs`` monitor, not a plugin).

:class:`EventMapper` receives parsed events (:func:`_evtparse.parse_event_xml`
dicts whose ``channel`` key holds the canonical channel name) and publishes
them through the ``report.add_*`` helpers:

* Sysmon 1 / Security 4688 -> processes (+ ``process`` commands); children of
  tracked processes extend the attribution set (Sysmon GUID / PID expansion)
* Sysmon 3 / 22 and DNS-Client 3006/3008/3020 -> connections / DNS records
* Sysmon 11/23/26 -> files, 12/13/14 -> registry, 15 -> download URLs,
  17/18 -> pipe IOCs
* PowerShell 4104 (multi-part blocks reassembled) / 4103 and Windows
  PowerShell 400/600 -> commands
* services (7045 / 4697), scheduled tasks (4698 / 106 / 200 / 201), WMI
  subscriptions (Sysmon 19-21, WMI-Activity 5858/5860/5861) and BITS jobs ->
  commands + IOCs
* Defender detections / tampering, cleared logs, remote threads, lsass access,
  process tampering and account changes -> findings

Only events of the sample's process tree are added (``attributed=True``) unless
``include_unattributed`` is set. Events without a usable process id (services,
scheduled tasks, WMI subscriptions, Defender, log clearing, account changes)
are attributed by time window (after the sample was launched).
"""

from __future__ import annotations

import dataclasses
import html
import re
from collections import defaultdict
from typing import Any, Callable, Iterable, Optional

from adapt.core.iocs import find_base64_blobs
from adapt.core.models import (CommandEvent, Connection, DnsRecord, FileEvent, Finding, ProcessInfo,
                               RegistryEvent, ts_to_iso)
from adapt.core.utils import is_ip, normalize_registry_key
from adapt.plugins.dynamic._evtparse import (get_field, parse_hashes, parse_int, parse_kv_lines,
                                             parse_time)

IOC_SOURCE = "dynamic:eventlogs"
FINDING_SOURCE = "dynamic:eventlogs"

# ----------------------------------------------------------------------------- channels
SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
POWERSHELL_CORE = "PowerShellCore/Operational"
WINDOWS_POWERSHELL = "Windows PowerShell"
SECURITY = "Security"
SYSTEM = "System"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
TASK_SCHEDULER = "Microsoft-Windows-TaskScheduler/Operational"
WMI_ACTIVITY = "Microsoft-Windows-WMI-Activity/Operational"
BITS = "Microsoft-Windows-Bits-Client/Operational"
DNS_CLIENT = "Microsoft-Windows-DNS-Client/Operational"

#: event ids read per channel (Sysmon 7 = image loads, only with ``include_image_loads``)
CHANNEL_EVENT_IDS: dict[str, list[int]] = {
    SYSMON: [1, 3, 5, 7, 8, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 25, 26],
    POWERSHELL: [4103, 4104],
    POWERSHELL_CORE: [4103, 4104],
    WINDOWS_POWERSHELL: [400, 600],
    SECURITY: [1102, 4688, 4697, 4698, 4720, 4732],
    SYSTEM: [104, 7045],
    DEFENDER: [1116, 1117, 5001, 5007],
    TASK_SCHEDULER: [106, 200, 201],
    WMI_ACTIVITY: [5857, 5858, 5859, 5860, 5861],
    BITS: [3, 59, 60],
    DNS_CLIENT: [3006, 3008, 3020],
}

DEFAULT_CHANNELS = [SYSMON, POWERSHELL, WINDOWS_POWERSHELL, SECURITY, SYSTEM, DEFENDER, TASK_SCHEDULER,
                    WMI_ACTIVITY, BITS, DNS_CLIENT]

CHANNEL_SOURCES = {
    SYSMON: "sysmon",
    POWERSHELL: "eventlog:powershell",
    POWERSHELL_CORE: "eventlog:powershell_core",
    WINDOWS_POWERSHELL: "eventlog:windows_powershell",
    SECURITY: "eventlog:security",
    SYSTEM: "eventlog:system",
    DEFENDER: "eventlog:defender",
    TASK_SCHEDULER: "eventlog:taskscheduler",
    WMI_ACTIVITY: "eventlog:wmi",
    BITS: "eventlog:bits",
    DNS_CLIENT: "eventlog:dns_client",
}

_CHANNEL_ALIASES = {
    "sysmon": SYSMON, "powershell": POWERSHELL, "powershellcore": POWERSHELL_CORE, "pwsh": POWERSHELL_CORE,
    "windowspowershell": WINDOWS_POWERSHELL, "security": SECURITY, "system": SYSTEM, "defender": DEFENDER,
    "windowsdefender": DEFENDER, "taskscheduler": TASK_SCHEDULER, "wmi": WMI_ACTIVITY, "wmiactivity": WMI_ACTIVITY,
    "bits": BITS, "bitsclient": BITS, "dns": DNS_CLIENT, "dnsclient": DNS_CLIENT,
}

#: processing order of the second pass (process creations always come first)
CHANNEL_ORDER = {SYSMON: 0, SECURITY: 1, POWERSHELL: 2, POWERSHELL_CORE: 3, WINDOWS_POWERSHELL: 4, SYSTEM: 5,
                 TASK_SCHEDULER: 6, WMI_ACTIVITY: 7, BITS: 8, DNS_CLIENT: 9, DEFENDER: 10}

_CREATION_EVENTS = {(SYSMON, 1), (SECURITY, 4688)}


def canonical_channel(name: Any) -> str:
    """Option value -> canonical channel name (case-insensitive; short aliases such as ``sysmon``)."""
    text = str(name or "").strip()
    low = text.lower()
    for known in CHANNEL_EVENT_IDS:
        if known.lower() == low:
            return known
    return _CHANNEL_ALIASES.get(re.sub(r"[\s_\-/]+", "", low), text)


def channel_event_ids(channel: str, include_image_loads: bool = False) -> list[int]:
    """Event ids queried for ``channel`` (empty list = every event of an unknown channel)."""
    ids = list(CHANNEL_EVENT_IDS.get(channel, []))
    if channel == SYSMON and not include_image_loads:
        ids = [i for i in ids if i != 7]
    return ids


def source_of(channel: str) -> str:
    return CHANNEL_SOURCES.get(channel) or f"eventlog:{channel}"


# ----------------------------------------------------------------------------- noise defaults
DEFAULT_SCRIPTBLOCK_NOISE = [
    r"^prompt$",
    r"^\$global:\?$",
    r"^\{?\s*Set-StrictMode -Version 1;\s*\$_\.\w+\s*\}?$",
    r"^\{?\s*Set-StrictMode -Version 1;\s*\$this\.Exception\.InnerException\.PSMessageDetails\s*\}?$",
    r"^\{?\s*\$_\.(PSMessageDetails|ErrorCategory_Message|OriginInfo)\s*\}?$",
    r"^\{?\s*\$this\.Exception\.InnerException\.PSMessageDetails\s*\}?$",
    r"^# PowerShell test file to determine AppLocker lockdown mode",
]
DEFAULT_MODULE_NOISE = [r"Out-Default", r"Out-LineOutput", r"Format-Default", r"Set-StrictMode",
                        r"PSConsoleHostReadLine", r"TabExpansion2", r"prompt"]
DEFAULT_SERVICE_NOISE = [r"^MpKsl[0-9a-fA-F]+$"]
DEFAULT_TASK_NOISE = [
    r"^\\OneDrive ", r"^\\MicrosoftEdgeUpdateTask", r"^\\GoogleUpdate", r"^\\GoogleSystem\\", r"^\\Mozilla\\",
    r"^\\Adobe Acrobat Update Task", r"^\\CreateExplorerShellUnelevatedTask$", r"^\\npcapwatchdog$",
]
DEFAULT_PIPE_NOISE = [
    r"^\\?PSHost\.", r"^\\?mojo\.", r"^\\?chrome\.", r"^\\?crashpad_", r"^\\?LOCAL\\", r"^\\?Winsock2\\",
    r"^\\?(srvsvc|wkssvc|lsarpc|lsass|samr|ntsvcs|eventlog|InitShutdown|epmapper|atsvc|spoolss|netlogon|"
    r"protected_storage|winreg|browser|scerpc|tapsrv|trkwks|W32TIME_ALT)$",
    r"^\\?MsFteWds$", r"^\\?SearchTextHarvester$", r"^\\?gecko-crash-server-pipe\.", r"^\\?cubeb-pipe-",
    r"^\\?dotnet-diagnostic-", r"^\\?Ctx_WinStation_API_service$", r"^\\?PIPE_EVENTROOT\\",
    r"^\\?TSVCPIPE-", r"^\\?GoogleCrashServices\\", r"^\\?Sessions\\\d+\\AppContainerNamedObjects\\",
]
DEFAULT_WMI_NOISE = [r"SCM Event Log (Filter|Consumer)", r"BVTFilter", r"BVTConsumer", r"TSLogonEvents",
                     r"TSLogonFilter", r"RAevent", r"RmAssistEventFilter", r"KernCap\.vbs"]

_SYSTEM_MODULE_RE = re.compile(
    r"\\WindowsPowerShell\\v1\.0\\Modules\\|\\Program Files( \(x86\))?\\WindowsPowerShell\\Modules\\"
    r"|\\Program Files\\PowerShell\\(\d+[^\\]*\\)?Modules\\|__PSScriptPolicyTest_", re.I)
_DEFENDER_TAMPER_RE = re.compile(
    r"\\Exclusions\\(Paths|Extensions|Processes|IpAddresses|TemporaryPaths)\\"
    r"|\\(DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableScriptScanning"
    r"|DisableAntiSpyware|DisableOnAccessProtection|DisableBlockAtFirstSeen|DisableArchiveScanning)"
    r"\s*=\s*0x0*1\b", re.I)

_INTEGRITY = {"S-1-16-0": "Untrusted", "S-1-16-4096": "Low", "S-1-16-8192": "Medium",
              "S-1-16-8448": "MediumPlus", "S-1-16-12288": "High", "S-1-16-16384": "System",
              "S-1-16-20480": "Protected"}
_DNS_STATUS = {0: "NOERROR", 9002: "SERVFAIL", 9003: "NXDOMAIN", 9004: "NOTIMP", 9005: "REFUSED",
               9501: "NODATA", 1460: "TIMEOUT", 1214: "INVALID_NAME", 123: "INVALID_NAME", 9701: "NO_RECORD",
               9560: "NO_DNS_SERVERS", 87: "INVALID_PARAMETER"}
_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
           64: "SVCB", 65: "HTTPS", 255: "ANY"}

# PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_DUP_HANDLE
LSASS_SUSPICIOUS_ACCESS = 0x7A
PROCESS_VM_OPERATION = 0x8
PROCESS_VM_WRITE = 0x20

#: values of these fields are shortened more aggressively in the per-channel extracts
_BULKY_FIELDS = {"ScriptBlockText", "ContextInfo", "Payload", "UserData", "TaskContent", "Contents", "CallTrace",
                 "Query", "Destination", "Operation", "PossibleCause", "CONSUMER", "QueryResults"}
_MAX_EXTRACT_FIELDS = 24


# ----------------------------------------------------------------------------- small helpers
def _make(cls, **kwargs):
    """Instantiate a dataclass, silently dropping keyword arguments it does not know."""
    names = {f.name for f in dataclasses.fields(cls)}
    return cls(**{k: v for k, v in kwargs.items() if k in names})


def basename(path: Any) -> str:
    text = str(path or "").strip().strip('"')
    return re.split(r"[\\/]", text)[-1] if text else ""


def norm_path(path: Any) -> str:
    text = str(path or "").strip().strip('"').replace("/", "\\")
    for prefix in ("\\\\?\\", "\\??\\"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text.lower()


def norm_guid(value: Any) -> str:
    return str(value or "").strip().strip("{}").lower()


def compile_patterns(patterns: Optional[Iterable[Any]]) -> list[re.Pattern]:
    out: list[re.Pattern] = []
    for pattern in patterns or []:
        if not pattern:
            continue
        try:
            out.append(re.compile(str(pattern), re.I | re.S))
        except re.error:
            out.append(re.compile(re.escape(str(pattern)), re.I))
    return out


def matches(patterns: list[re.Pattern], text: str) -> bool:
    return bool(text) and any(p.search(text) for p in patterns)


def _clean_ip(value: Any) -> str:
    text = str(value or "").strip()
    if text.lower().startswith("::ffff:") and is_ip(text[7:]):
        return text[7:]
    return text


def parse_reg_details(details: str) -> tuple[str, str]:
    """Sysmon 13 ``Details`` -> ``(data, data_type)`` (DWORD/QWORD as decimal strings)."""
    text = (details or "").strip()
    m = re.fullmatch(r"DWORD \((0x[0-9a-fA-F]+)\)", text)
    if m:
        return str(int(m.group(1), 16)), "REG_DWORD"
    m = re.fullmatch(r"QWORD \((0x[0-9a-fA-F]+)-(0x[0-9a-fA-F]+)\)", text)
    if m:
        return str((int(m.group(1), 16) << 32) | int(m.group(2), 16)), "REG_QWORD"
    if text == "Binary Data":
        return "", "REG_BINARY"
    if text == "(Empty)":
        return "", ""
    return details or "", ""


def split_value(path: str) -> tuple[str, str]:
    """``HKCU\\Software\\X\\Value`` -> ``(HKCU\\Software\\X, Value)``; ``(Default)`` -> ``""``."""
    key, sep, value = (path or "").rpartition("\\")
    if not sep:
        return path or "", ""
    return key, "" if value == "(Default)" else value


def parse_dns_results(text: str) -> list[str]:
    """``"type:  5 cdn.example.net;::ffff:1.2.3.4;"`` -> ``["cdn.example.net", "1.2.3.4"]``."""
    out: list[str] = []
    for part in re.split(r"[;\s]*;[;\s]*", text or ""):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^type:\s*\d+\s+(\S+)$", part, re.I)
        value = m.group(1) if m else _clean_ip(part)
        if value and value not in out and (m or is_ip(value)):
            out.append(value.rstrip("."))
    return out


def dns_rcode(status: Any) -> str:
    text = str(status or "").strip()
    if text == "":
        return ""
    code = parse_int(text, -1)
    return _DNS_STATUS.get(code, str(code) if code >= 0 else text)


def qtype_name(value: Any) -> str:
    code = parse_int(value, 0)
    return _QTYPES.get(code, f"TYPE{code}" if code else "A")


def _quote_ps(value: str) -> str:
    if value and re.fullmatch(r"[\w.:\\/\-+=,]+", value):
        return value
    return "'" + value.replace("'", "''") + "'"


def rebuild_invocation(payload: str) -> str:
    """PowerShell 4103 ``Payload`` -> pseudo command line (``Cmdlet -Param 'value' | Next ...``)."""
    invocations: dict[str, list[list[str]]] = {}
    current: Optional[list[str]] = None
    for line in (payload or "").splitlines():
        m = re.match(r'^CommandInvocation\(([^)]*)\):', line)
        if m:
            invocations.setdefault(m.group(1).strip(), [])
            current = None
            continue
        m = re.match(r'^ParameterBinding\(([^)]*)\): name="([^"]*)"; value="(.*)$', line)
        if m:
            current = [m.group(2), m.group(3)]
            invocations.setdefault(m.group(1).strip(), []).append(current)
            continue
        if current is not None:
            current[1] += "\n" + line
    parts: list[str] = []
    for name, params in invocations.items():
        if not name:
            continue
        words = [name]
        for pname, value in params:
            value = value[:-1] if value.endswith('"') else value
            words.append(f"-{pname} {_quote_ps(value)}" if value != "" else f"-{pname}")
        parts.append(" ".join(words))
    return " | ".join(parts)


def task_command(task_content: str) -> str:
    """``<Exec><Command>x</Command><Arguments>y</Arguments>`` of a task XML -> ``x y``."""
    text = task_content or ""
    commands = re.findall(r"<Command>(.*?)</Command>", text, re.S | re.I)
    if not commands:
        handler = re.search(r"<ClassId>(.*?)</ClassId>", text, re.S | re.I)
        return f"COM handler {html.unescape(handler.group(1).strip())}" if handler else ""
    args = re.findall(r"<Arguments>(.*?)</Arguments>", text, re.S | re.I)
    first = html.unescape(commands[0].strip())
    if args:
        first = f"{first} {html.unescape(args[0].strip())}"
    return first.strip()


def _is_microsoft_task(name: str) -> bool:
    return name.replace("/", "\\").lstrip("\\").lower().startswith("microsoft\\")


def defender_paths(text: str) -> str:
    """Defender ``Path`` (``file:_C:\\x.exe; process:_pid:1,ProcessStart:2``) -> readable list."""
    items = []
    for part in (text or "").split(";"):
        part = part.strip()
        if not part:
            continue
        part = re.sub(r"^(file|containerfile|amsi|behavior|regkey|process|webfile):_", "", part, flags=re.I)
        if part and part not in items:
            items.append(part)
    return "; ".join(items[:5])


def _account(domain: str, user: str) -> str:
    user = (user or "").strip()
    domain = (domain or "").strip()
    if not user or user == "-":
        return ""
    return domain + "\\" + user if domain and domain != "-" else user


def _decode_blobs(text: str, limit: int = 4000) -> str:
    try:
        blobs = find_base64_blobs(text, max_results=5)
    except Exception:
        return ""
    parts = [b.get("decoded", "") for b in blobs if b.get("kind") in ("text", "utf16") and b.get("decoded")]
    return "\n---\n".join(parts)[:limit]


def subject_pid(ev: dict[str, Any]) -> int:
    """PID of the process the event is *about* (not the process that wrote it)."""
    channel = ev.get("channel")
    if channel == SYSMON:
        return parse_int(get_field(ev, "ProcessId", "SourceProcessId"))
    if channel == SECURITY:
        return parse_int(get_field(ev, "NewProcessId", "ClientProcessId", "ProcessId"))
    if channel == WMI_ACTIVITY:
        return parse_int(get_field(ev, "ClientProcessId", "processid", "ProcessID"))
    if channel == BITS:
        return parse_int(get_field(ev, "processId"))
    return int(ev.get("pid") or 0)


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(limit - 3, 0)] + "..."


# ----------------------------------------------------------------------------- attribution
class Attribution:
    """Decides whether an event belongs to the sample's process tree.

    ``tracker`` is the analysis :class:`ProcessTracker` (or None); ``pids`` are
    additional known tree PIDs (used when there is no tracker); events older
    than ``not_before`` (launch time - slack) never belong to the sample.
    """

    def __init__(self, tracker: Any = None, pids: Iterable[int] = (), staged_paths: Iterable[str] = (),
                 not_before: float = 0.0, slack: float = 2.0):
        self.tracker = tracker
        self.static_pids = {int(p) for p in (pids or []) if p}
        self.extra: dict[int, float] = {}       # pid -> start epoch (children found in the event logs)
        self.expanded: set[int] = set()         # extra PIDs the tracker did not know
        self.guids: set[str] = set()
        paths = [p for p in (staged_paths or []) if p]
        self.staged = sorted({norm_path(p) for p in paths if norm_path(p)})
        self.staged_names = sorted({basename(p).lower() for p in paths if len(basename(p)) >= 5})
        self.not_before = float(not_before or 0.0)
        self.slack = float(slack or 0.0)
        self._starts: dict[int, float] = {}

    def _tracked(self, pid: int) -> bool:
        if self.tracker is not None:
            try:
                if self.tracker.is_tracked(pid):
                    return True
            except Exception:
                pass
        return pid in self.static_pids

    def _start_of(self, pid: int) -> float:
        if pid not in self._starts:
            start = 0.0
            if self.tracker is not None:
                try:
                    info = self.tracker.get(pid)
                    start = parse_time(getattr(info, "start_time", "") or "") if info is not None else 0.0
                except Exception:
                    start = 0.0
            self._starts[pid] = start
        return self._starts[pid]

    def after_launch(self, epoch: float) -> bool:
        return not self.not_before or not epoch or epoch >= self.not_before

    def pid(self, pid: Any, epoch: float = 0.0) -> bool:
        """True if ``pid`` belonged to the sample's process tree at ``epoch``."""
        try:
            pid = int(pid or 0)
        except (TypeError, ValueError):
            return False
        if pid <= 4:
            return False
        if epoch and not self.after_launch(epoch):
            return False
        if pid in self.extra:
            start = self.extra[pid]
            return not (epoch and start and epoch < start - self.slack)
        if not self._tracked(pid):
            return False
        if epoch:  # PID reuse: the tracked process started after the event
            start = self._start_of(pid)
            if start and epoch < start - self.slack:
                return False
        return True

    def add(self, pid: Any, guid: str = "", epoch: float = 0.0) -> None:
        try:
            pid = int(pid or 0)
        except (TypeError, ValueError):
            pid = 0
        if pid > 4:
            if not self._tracked(pid):
                self.expanded.add(pid)
            self.extra[pid] = float(epoch or 0.0)
        g = norm_guid(guid)
        if g:
            self.guids.add(g)

    def is_guid(self, guid: Any) -> bool:
        g = norm_guid(guid)
        return bool(g) and g in self.guids

    def staged_path(self, path: Any) -> bool:
        p = norm_path(path)
        return bool(p) and p in self.staged

    def mentions_staged(self, text: Any, names: bool = False) -> bool:
        """True if ``text`` contains the staged path (or, with ``names``, the staged file name)."""
        low = str(text or "").replace("/", "\\").lower()
        if not low:
            return False
        if any(s in low for s in self.staged):
            return True
        return names and any(n in low for n in self.staged_names)


# ----------------------------------------------------------------------------- mapper
class EventMapper:
    """Publishes parsed event-log records through the report helpers (see module docstring)."""

    def __init__(self, report: Any, attribution: Attribution, *, user_sid: str = "", whitelist: Any = None,
                 include_unattributed: bool = False, skip_system_modules: bool = True,
                 scriptblock_noise: Optional[Iterable[str]] = None, module_noise: Optional[Iterable[str]] = None,
                 service_noise: Optional[Iterable[str]] = None, task_noise: Optional[Iterable[str]] = None,
                 pipe_noise: Optional[Iterable[str]] = None, wmi_noise: Optional[Iterable[str]] = None,
                 max_commands: int = 500, max_extract: int = 100, max_script_chars: int = 50000,
                 max_scriptblocks: int = 200, max_evidence: int = 20,
                 process_name: Optional[Callable[[int], str]] = None):
        self.report = report
        self.attr = attribution
        self.user_sid = user_sid or ""
        self.wl = whitelist
        self.include_unattributed = bool(include_unattributed)
        self.skip_system_modules = bool(skip_system_modules)
        self.sb_noise = compile_patterns(DEFAULT_SCRIPTBLOCK_NOISE if scriptblock_noise is None else scriptblock_noise)
        self.module_noise = compile_patterns(DEFAULT_MODULE_NOISE if module_noise is None else module_noise)
        self.service_noise = compile_patterns(DEFAULT_SERVICE_NOISE if service_noise is None else service_noise)
        self.task_noise = compile_patterns(DEFAULT_TASK_NOISE if task_noise is None else task_noise)
        self.pipe_noise = compile_patterns(DEFAULT_PIPE_NOISE if pipe_noise is None else pipe_noise)
        self.wmi_noise = compile_patterns(DEFAULT_WMI_NOISE if wmi_noise is None else wmi_noise)
        self.max_commands = max(0, int(max_commands))
        self.max_extract = max(0, int(max_extract))
        self.max_script_chars = max(100, int(max_script_chars))
        self.max_scriptblocks = max(0, int(max_scriptblocks))
        self.max_evidence = max(1, int(max_evidence))
        self.process_name = process_name

        self.counts: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        self.attributed_counts: dict[str, int] = defaultdict(int)
        self.sysmon: dict[int, int] = defaultdict(int)
        self.sysmon_attributed: dict[int, int] = defaultdict(int)
        self.added = {k: 0 for k in ("processes", "connections", "dns", "files", "registry", "commands", "iocs",
                                     "findings")}
        self.errors: list[str] = []
        self.commands_dropped = 0
        self._extract_attr: dict[str, list] = defaultdict(list)
        self._extract_rel: dict[str, list] = defaultdict(list)
        self._scriptblocks: dict[tuple, dict[str, Any]] = {}
        self._sb_seen: set[tuple] = set()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._bits_jobs: dict[str, str] = {}
        self._evidence: dict[str, int] = defaultdict(int)
        self._summary: Optional[dict[str, Any]] = None

        h: dict[tuple[str, int], Callable[[dict], tuple[bool, bool]]] = {
            (SYSMON, 1): self._sysmon_process, (SYSMON, 3): self._sysmon_network,
            (SYSMON, 5): self._sysmon_terminate, (SYSMON, 7): self._sysmon_image_load,
            (SYSMON, 8): self._sysmon_remote_thread, (SYSMON, 10): self._sysmon_process_access,
            (SYSMON, 15): self._sysmon_stream, (SYSMON, 22): self._sysmon_dns, (SYSMON, 25): self._sysmon_tamper,
            (SECURITY, 4688): self._security_process, (SECURITY, 4697): self._service,
            (SECURITY, 4698): self._task_registered, (SECURITY, 4720): self._user_created,
            (SECURITY, 4732): self._group_member_added, (SECURITY, 1102): self._log_cleared,
            (SYSTEM, 7045): self._service, (SYSTEM, 104): self._log_cleared,
            (WINDOWS_POWERSHELL, 400): self._ps_engine, (WINDOWS_POWERSHELL, 600): self._ps_engine,
            (DEFENDER, 1116): self._defender_detection, (DEFENDER, 1117): self._defender_detection,
            (DEFENDER, 5001): self._defender_tamper, (DEFENDER, 5007): self._defender_tamper,
            (TASK_SCHEDULER, 106): self._task_registered, (TASK_SCHEDULER, 200): self._task_action,
            (TASK_SCHEDULER, 201): self._task_action,
            (WMI_ACTIVITY, 5858): self._wmi_client_error, (WMI_ACTIVITY, 5860): self._wmi_temporary,
            (WMI_ACTIVITY, 5861): self._wmi_permanent,
            (BITS, 3): self._bits_job, (BITS, 59): self._bits_transfer, (BITS, 60): self._bits_transfer,
        }
        for eid in (11, 23, 26):
            h[(SYSMON, eid)] = self._sysmon_file
        for eid in (12, 13, 14):
            h[(SYSMON, eid)] = self._sysmon_registry
        for eid in (17, 18):
            h[(SYSMON, eid)] = self._sysmon_pipe
        for eid in (19, 20, 21):
            h[(SYSMON, eid)] = self._sysmon_wmi
        for channel in (POWERSHELL, POWERSHELL_CORE):
            h[(channel, 4104)] = self._ps_scriptblock
            h[(channel, 4103)] = self._ps_module
        for eid in (3006, 3008, 3020):
            h[(DNS_CLIENT, eid)] = self._dns_client
        self._handlers = h

    # ------------------------------------------------------------------ driver
    def process(self, events: Iterable[dict[str, Any]]) -> None:
        """Map all events of one analysis (call once: process creations are handled first)."""
        items = [e for e in events if e]
        creations = [e for e in items if (e.get("channel"), e.get("event_id")) in _CREATION_EVENTS]
        others = [e for e in items if (e.get("channel"), e.get("event_id")) not in _CREATION_EVENTS]
        creations.sort(key=lambda e: (e.get("epoch") or 0.0, e.get("record_id") or 0))
        others.sort(key=lambda e: (CHANNEL_ORDER.get(e.get("channel"), 99), e.get("channel") or "",
                                   e.get("epoch") or 0.0, e.get("record_id") or 0))
        for ev in creations + others:
            self._dispatch(ev)

    def _dispatch(self, ev: dict[str, Any]) -> None:
        channel = ev.get("channel") or ""
        eid = int(ev.get("event_id") or 0)
        self.counts[channel][eid] += 1
        if channel == SYSMON:
            self.sysmon[eid] += 1
        handler = self._handlers.get((channel, eid))
        attributed = relevant = False
        try:
            if handler is not None:
                attributed, relevant = handler(ev)
            elif channel not in CHANNEL_EVENT_IDS:  # user-configured extra channel: writer PID only
                attributed = self.attr.pid(ev.get("pid"), ev.get("epoch") or 0.0)
        except Exception as exc:  # one bad record must not stop the rest
            self._error(f"{channel} event {eid} (record {ev.get('record_id')}): {type(exc).__name__}: {exc}")
        if attributed:
            self.attributed_counts[channel] += 1
            if channel == SYSMON:
                self.sysmon_attributed[eid] += 1
        if attributed or relevant:
            bucket = (self._extract_attr if attributed else self._extract_rel)[channel]
            if len(bucket) < self.max_extract:
                bucket.append(self._extract_item(ev, attributed))

    def finish(self) -> dict[str, Any]:
        """Flush pending state (script blocks, tasks) and return the summary for the report."""
        if self._summary is not None:
            return self._summary
        powershell = self._finish_scriptblocks()
        self._finish_tasks()
        extracts: dict[str, list] = {}
        for channel in sorted(set(self._extract_attr) | set(self._extract_rel),
                              key=lambda c: (CHANNEL_ORDER.get(c, 99), c)):
            items = list(self._extract_attr.get(channel, []))
            room = self.max_extract - len(items)
            if room > 0:
                items.extend(self._extract_rel.get(channel, [])[:room])
            if items:
                extracts[channel] = items
        self._summary = {
            "sysmon": {str(k): v for k, v in sorted(self.sysmon.items())},
            "sysmon_attributed": {str(k): v for k, v in sorted(self.sysmon_attributed.items())},
            "powershell": powershell,
            "extracts": extracts,
            "counts": {ch: {str(k): v for k, v in sorted(ids.items())} for ch, ids in self.counts.items()},
            "attributed": dict(self.attributed_counts),
            "added": dict(self.added),
            "expanded_pids": sorted(self.attr.expanded),
            "commands_dropped": self.commands_dropped,
            "errors": list(self.errors),
        }
        return self._summary

    # ------------------------------------------------------------------ helpers
    def _error(self, message: str) -> None:
        if message not in self.errors and len(self.errors) < 20:
            self.errors.append(message)

    def _extract_item(self, ev: dict[str, Any], attributed: bool) -> dict[str, Any]:
        fields: dict[str, str] = {}
        pairs: list[tuple[str, Any]] = list((ev.get("_fields") or {}).items())
        pairs += list((ev.get("data") or {}).items()) + list((ev.get("userdata") or {}).items())
        if not ev.get("_fields"):
            pairs += [(f"Data{i}", v) for i, v in enumerate(ev.get("data_list") or [])]
        for key, value in pairs:
            if len(fields) >= _MAX_EXTRACT_FIELDS:
                break
            if value in (None, "") or key in fields:
                continue
            fields[key] = _truncate(str(value), 200 if key in _BULKY_FIELDS or key.startswith("Data") else 400)
        return {"time": ev.get("time", ""), "event_id": ev.get("event_id", 0), "pid": subject_pid(ev),
                "attributed": bool(attributed), "fields": fields}

    def _pname(self, pid: Any, image: str = "") -> str:
        if image:
            return basename(image)
        if self.process_name is not None and pid:
            try:
                return basename(self.process_name(int(pid)) or "")
            except Exception:
                return ""
        return ""

    @staticmethod
    def _epoch(ev: dict[str, Any], field_name: str = "UtcTime") -> float:
        value = get_field(ev, field_name) if field_name else ""
        epoch = parse_time(value) if value else 0.0
        return epoch or float(ev.get("epoch") or 0.0)

    def _command(self, kind: str, command: str, *, interpreter: str = "", pid: int = 0, epoch: float = 0.0,
                 source: str = "", tags: Iterable[str] = (), decoded: str = "") -> Optional[CommandEvent]:
        text = (command or "").strip()
        if not text:
            return None
        if self.added["commands"] >= self.max_commands:
            self.commands_dropped += 1
            return None
        tags = list(tags)
        if len(text) > self.max_script_chars:
            text = text[: self.max_script_chars]
            tags.append("truncated")
        return self._publish("commands", self.report.commands, self.report.add_command, _make(
            CommandEvent, kind=kind, command=text, interpreter=interpreter, decoded=decoded, pid=int(pid or 0),
            timestamp=ts_to_iso(epoch) if epoch else "", source=source, tags=tags))

    def _publish(self, key: str, collection: list, add: Callable[[Any], Any], record: Any) -> Any:
        """Call a ``report.add_*`` helper; count the record in ``added`` only if it was new (not merged)."""
        before = len(collection)
        result = add(record)
        if len(collection) > before:
            self.added[key] += 1
        return result

    def _ioc(self, ioc_type: str, value: str, context: str = "", confidence: str = "medium",
             whitelisted: bool = False) -> None:
        before = len(self.report.iocs)
        self.report.add_ioc(ioc_type, value, IOC_SOURCE, context=_truncate(context or "", 300),
                            confidence=confidence, whitelisted=whitelisted)
        if len(self.report.iocs) > before:
            self.added["iocs"] += 1

    def _finding(self, fid: str, name: str, description: str, severity: int, category: str,
                 mitre: Iterable[str], evidence: str) -> None:
        count = self._evidence[fid]
        if count >= self.max_evidence:
            return
        self._evidence[fid] = count + 1
        self.report.add_finding(Finding(id=fid, name=name, description=description, severity=severity,
                                        category=category, mitre=list(mitre), evidence=[_truncate(evidence, 500)],
                                        source=FINDING_SOURCE))
        if count == 0:
            self.added["findings"] += 1

    def _tracked(self, ev: dict[str, Any], pid_field: str = "ProcessId", guid_field: str = "ProcessGuid",
                 epoch: float = 0.0) -> tuple[int, bool]:
        pid = parse_int(get_field(ev, pid_field))
        guid = get_field(ev, guid_field) if guid_field else ""
        return pid, self.attr.pid(pid, epoch) or self.attr.is_guid(guid)

    # ------------------------------------------------------------------ Sysmon
    def _sysmon_process(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 1
        pid = parse_int(get_field(ev, "ProcessId"))
        ppid = parse_int(get_field(ev, "ParentProcessId"))
        guid = get_field(ev, "ProcessGuid").strip()
        pguid = get_field(ev, "ParentProcessGuid").strip()
        image = get_field(ev, "Image")
        cmdline = get_field(ev, "CommandLine")
        epoch = self._epoch(ev)
        attributed = (self.attr.pid(pid, epoch) or self.attr.is_guid(guid) or self.attr.is_guid(pguid)
                      or self.attr.pid(ppid, epoch) or self.attr.staged_path(image))
        if attributed:
            self.attr.add(pid, guid, epoch)
        elif not self.include_unattributed:
            return False, False
        hashes = parse_hashes(get_field(ev, "Hashes"))
        self._publish("processes", self.report.processes, self.report.add_process, _make(
            ProcessInfo, pid=pid, ppid=ppid, name=basename(image), image=image, command_line=cmdline,
            user=get_field(ev, "User"), start_time=ts_to_iso(epoch), parent_image=get_field(ev, "ParentImage"),
            integrity=get_field(ev, "IntegrityLevel"), sha256=hashes.get("sha256", ""), guid=guid, parent_guid=pguid,
            in_tree=attributed, sources=["sysmon"]))
        if attributed and cmdline:
            self._command("process", cmdline, interpreter=basename(image), pid=pid, epoch=epoch, source="sysmon",
                          tags=["sysmon"])
        return attributed, attributed

    def _sysmon_network(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 3
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed and not self.include_unattributed:
            return False, False
        dst_ip = _clean_ip(get_field(ev, "DestinationIp"))
        src_ip = _clean_ip(get_field(ev, "SourceIp"))
        if not dst_ip:
            return attributed, False
        initiated = get_field(ev, "Initiated").strip().lower() == "true"
        remote = dst_ip if initiated else src_ip
        stamp = ts_to_iso(epoch)
        self._publish("connections", self.report.network.connections, self.report.add_connection, _make(
            Connection, protocol=(get_field(ev, "Protocol") or "tcp").strip().lower(), dst_ip=dst_ip,
            dst_port=parse_int(get_field(ev, "DestinationPort")), src_ip=src_ip,
            src_port=parse_int(get_field(ev, "SourcePort")), state="outbound" if initiated else "inbound",
            first_seen=stamp, last_seen=stamp, pid=pid, process=self._pname(pid, get_field(ev, "Image")),
            source="sysmon", attributed=attributed, whitelisted=bool(self.wl is not None and self.wl.ip(remote))))
        return attributed, False

    def _sysmon_terminate(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 5
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed:
            return False, False
        guid = norm_guid(get_field(ev, "ProcessGuid"))
        image = basename(get_field(ev, "Image")).lower()
        for proc in list(self.report.processes):
            same = (guid and proc.guid and norm_guid(proc.guid) == guid) or (
                not proc.guid and proc.pid == pid and (not image or not proc.image or basename(proc.image).lower() == image))
            if same:
                if not proc.end_time:
                    proc.end_time = ts_to_iso(epoch)
                break
        return True, False

    def _sysmon_image_load(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 7
        _pid, attributed = self._tracked(ev, epoch=self._epoch(ev))
        return attributed, False

    def _sysmon_remote_thread(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 8
        epoch = self._epoch(ev)
        src_pid, attributed = self._tracked(ev, "SourceProcessId", "SourceProcessGuid", epoch)
        if not attributed:
            return False, False
        tgt_pid = parse_int(get_field(ev, "TargetProcessId"))
        tgt_guid = norm_guid(get_field(ev, "TargetProcessGuid"))
        if src_pid == tgt_pid or (tgt_guid and tgt_guid == norm_guid(get_field(ev, "SourceProcessGuid"))):
            return True, False
        function = get_field(ev, "StartFunction").strip()
        if function.lower() == "ctrlroutine":  # console Ctrl+C / Ctrl+Break delivery
            return True, False
        module = get_field(ev, "StartModule").strip()
        function = "" if function == "-" else function   # Sysmon writes "-" for unknown values
        module = "" if module == "-" else module
        where = f"{basename(module)}!{function}" if module and function else (basename(module) or "unbacked memory")
        evidence = (f"{basename(get_field(ev, 'SourceImage')) or 'process'} (PID {src_pid}) created a thread in "
                    f"{get_field(ev, 'TargetImage') or 'process'} (PID {tgt_pid}) at "
                    f"{get_field(ev, 'StartAddress') or '?'} ({where})")
        self._finding("DYN-eventlogs-remote-thread", "Remote thread created in another process",
                      "A process of the sample created a thread in another process (CreateRemoteThread), "
                      "a classic code-injection technique.", 8, "defense_evasion", ["T1055"], evidence)
        return True, True

    def _sysmon_process_access(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 10
        epoch = self._epoch(ev)
        src_pid, attributed = self._tracked(ev, "SourceProcessId", "SourceProcessGUID", epoch)
        if not attributed:
            return False, False
        tgt_pid = parse_int(get_field(ev, "TargetProcessId"))
        if tgt_pid == src_pid:
            return True, False
        access = parse_int(get_field(ev, "GrantedAccess"))
        target = get_field(ev, "TargetImage")
        source_name = basename(get_field(ev, "SourceImage")) or "process"
        if basename(target).lower() == "lsass.exe":
            if access & LSASS_SUSPICIOUS_ACCESS:
                self._finding("DYN-eventlogs-lsass-access", "LSASS process memory accessed",
                              "A process of the sample opened lsass.exe with memory/handle access rights, "
                              "typical for credential dumping.", 9, "credential_access", ["T1003.001"],
                              f"{source_name} (PID {src_pid}) opened lsass.exe (PID {tgt_pid}) with access "
                              f"0x{access:X}")
                return True, True
            return True, False
        wanted = PROCESS_VM_WRITE | PROCESS_VM_OPERATION
        tgt_tracked = self.attr.pid(tgt_pid, epoch) or self.attr.is_guid(
            get_field(ev, "TargetProcessGUID", "TargetProcessGuid"))
        if access & wanted == wanted and not tgt_tracked:
            self._finding("DYN-eventlogs-process-access", "Foreign process opened with write access",
                          "A process of the sample opened a process outside its own tree with memory write "
                          "rights (PROCESS_VM_WRITE | PROCESS_VM_OPERATION), a prerequisite for injection.",
                          6, "defense_evasion", ["T1055"],
                          f"{source_name} (PID {src_pid}) opened {target or 'process'} (PID {tgt_pid}) with "
                          f"access 0x{access:X}")
            return True, True
        return True, False

    def _sysmon_file(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 11, 23, 26
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed and not self.include_unattributed:
            return False, False
        path = get_field(ev, "TargetFilename").strip()
        if not path:
            return attributed, False
        hashes = parse_hashes(get_field(ev, "Hashes"))
        self._publish("files", self.report.files, self.report.add_file, _make(
            FileEvent, action="created" if ev.get("event_id") == 11 else "deleted", path=path,
            md5=hashes.get("md5", ""), sha1=hashes.get("sha1", ""), sha256=hashes.get("sha256", ""),
            is_executable=get_field(ev, "IsExecutable").strip().lower() == "true", pid=pid,
            process=self._pname(pid, get_field(ev, "Image")), timestamp=ts_to_iso(epoch), source="sysmon",
            attributed=attributed))
        return attributed, False

    def _sysmon_registry(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 12, 13, 14
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed and not self.include_unattributed:
            return False, False
        target = get_field(ev, "TargetObject").strip()
        if not target:
            return attributed, False
        full = normalize_registry_key(target, self.user_sid)
        etype = get_field(ev, "EventType").strip().lower()
        eid = ev.get("event_id")
        value_name = data = data_type = new_name = ""
        if eid == 13 or etype == "setvalue":
            action = "value_set"
            key, value_name = split_value(full)
            data, data_type = parse_reg_details(get_field(ev, "Details"))
        elif eid == 14 or etype == "renamekey":
            action, key = "renamed", full
            new_name = normalize_registry_key(get_field(ev, "NewName").strip(), self.user_sid)
        elif etype == "deletevalue":
            action = "value_deleted"
            key, value_name = split_value(full)
        elif etype == "deletekey":
            action, key = "key_deleted", full
        else:
            action, key = "key_created", full
        self._publish("registry", self.report.registry, self.report.add_registry, _make(
            RegistryEvent, action=action, key=key, value_name=value_name, data=data, data_type=data_type,
            new_name=new_name, pid=pid, process=self._pname(pid, get_field(ev, "Image")),
            timestamp=ts_to_iso(epoch), source="sysmon", attributed=attributed))
        return attributed, False

    def _sysmon_stream(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 15
        epoch = self._epoch(ev)
        _pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed:
            return False, False
        target = get_field(ev, "TargetFilename")
        for name, url in re.findall(r"(HostUrl|ReferrerUrl)=(\S+)", get_field(ev, "Contents"), re.I):
            if url.lower().startswith(("http://", "https://", "ftp://")):
                self._ioc("url", url, context=f"Zone.Identifier {name} of {target}", confidence="medium",
                          whitelisted=bool(self.wl is not None and self.wl.url(url)))
        return True, False

    def _sysmon_pipe(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 17, 18
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed:
            return False, False
        pipe = get_field(ev, "PipeName").strip()
        if not pipe or pipe.lower() == "<anonymous pipe>":
            return True, False
        created = ev.get("event_id") == 17
        who = self._pname(pid, get_field(ev, "Image")) or "process"
        self._ioc("pipe", pipe, context=f"{'created' if created else 'connected to'} by {who} (PID {pid})",
                  confidence="high" if created else "medium", whitelisted=matches(self.pipe_noise, pipe))
        return True, False

    def _sysmon_wmi(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 19, 20, 21 (no PID: window based)
        epoch = self._epoch(ev)
        if not self.attr.after_launch(epoch):
            return False, False
        operation = get_field(ev, "Operation").strip().lower()
        if operation and operation != "created":
            return False, True
        eid = ev.get("event_id")
        if eid == 19:
            name, text = get_field(ev, "Name"), get_field(ev, "Query")
            label = f"WMI event filter {name}: {text}"
        elif eid == 20:
            name, text = get_field(ev, "Name"), get_field(ev, "Destination")
            label = f"WMI event consumer {name} ({get_field(ev, 'Type')}): {text}"
        else:
            name, filt = get_field(ev, "Consumer"), get_field(ev, "Filter")
            text = f"{filt} -> {name}"
            label = f"WMI filter-to-consumer binding {text}"
        if matches(self.wmi_noise, label):
            return False, False
        self._command("wmi", text or name, interpreter="wmi", epoch=epoch, source="sysmon",
                      tags=["wmi_subscription", f"sysmon:{eid}"])
        self._finding("DYN-eventlogs-wmi-subscription", "Permanent WMI event subscription created",
                      "A WMI event filter / consumer / binding was created while the sample ran "
                      "(WMI event subscription persistence).", 8, "persistence", ["T1546.003"], label)
        return False, True

    def _sysmon_dns(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 22
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed and not self.include_unattributed:
            return False, False
        query = get_field(ev, "QueryName").strip().rstrip(".")
        if not query:
            return attributed, False
        answers = parse_dns_results(get_field(ev, "QueryResults"))
        ips = [a for a in answers if is_ip(a)]
        self._publish("dns", self.report.network.dns, self.report.add_dns, _make(
            DnsRecord, query=query, qtype="AAAA" if ips and all(":" in a for a in ips) else "A", answers=answers,
            rcode=dns_rcode(get_field(ev, "QueryStatus")), pid=pid, process=self._pname(pid, get_field(ev, "Image")),
            timestamp=ts_to_iso(epoch), source="sysmon", attributed=attributed,
            whitelisted=bool(self.wl is not None and self.wl.domain(query))))
        return attributed, False

    def _sysmon_tamper(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 25
        epoch = self._epoch(ev)
        pid, attributed = self._tracked(ev, epoch=epoch)
        if not attributed:
            return False, False
        kind = get_field(ev, "Type").strip()
        mitre = ["T1055", "T1055.012"] if "replaced" in kind.lower() else ["T1055"]
        self._finding("DYN-eventlogs-sysmon-tamper", "Process image tampering detected (Sysmon)",
                      "Sysmon reported that the executable image of a process of the sample was replaced or "
                      "modified (process hollowing / herpaderping / doppelganging).", 8, "defense_evasion", mitre,
                      f"{get_field(ev, 'Image') or 'process'} (PID {pid}): {kind or 'process tampering'}")
        return True, True

    # ------------------------------------------------------------------ Security
    def _security_process(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 4688
        new_pid = parse_int(get_field(ev, "NewProcessId"))
        creator = parse_int(get_field(ev, "ProcessId"))
        image = get_field(ev, "NewProcessName")
        cmdline = get_field(ev, "CommandLine")
        epoch = float(ev.get("epoch") or 0.0)
        attributed = self.attr.pid(new_pid, epoch) or self.attr.pid(creator, epoch) or self.attr.staged_path(image)
        if attributed:
            self.attr.add(new_pid, "", epoch)
        elif not self.include_unattributed:
            return False, False
        user = (_account(get_field(ev, "TargetDomainName"), get_field(ev, "TargetUserName"))
                or _account(get_field(ev, "SubjectDomainName"), get_field(ev, "SubjectUserName")))
        self._publish("processes", self.report.processes, self.report.add_process, _make(
            ProcessInfo, pid=new_pid, ppid=creator, name=basename(image), image=image, command_line=cmdline,
            user=user, start_time=ts_to_iso(epoch), parent_image=get_field(ev, "ParentProcessName"),
            integrity=_INTEGRITY.get(get_field(ev, "MandatoryLabel").strip().upper(), ""), in_tree=attributed,
            sources=[source_of(SECURITY)]))
        if attributed and cmdline:
            self._command("process", cmdline, interpreter=basename(image), pid=new_pid, epoch=epoch,
                          source=source_of(SECURITY), tags=["security_4688"])
        return attributed, attributed

    def _service(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # Security 4697, System 7045
        channel = ev.get("channel") or ""
        if channel == SYSTEM and "service control manager" not in (ev.get("provider") or "").lower():
            return False, False
        epoch = float(ev.get("epoch") or 0.0)
        if not self.attr.after_launch(epoch):
            return False, False
        name = get_field(ev, "ServiceName").strip()
        image = get_field(ev, "ImagePath", "ServiceFileName").strip()
        if not name and not image:
            return False, False
        client = parse_int(get_field(ev, "ClientProcessId"))
        attributed = bool(client) and self.attr.pid(client, epoch)
        context = (f"service installed (start: {get_field(ev, 'StartType', 'ServiceStartType') or '?'}, "
                   f"account: {get_field(ev, 'AccountName', 'ServiceAccount') or '?'}): {image}")
        if matches(self.service_noise, name):
            self._ioc("service", name, context=context, confidence="low", whitelisted=True)
            return attributed, False
        sample_related = attributed or self.attr.mentions_staged(image, names=True)
        self._ioc("service", name or image, context=context, confidence="high" if sample_related else "medium")
        self._command("service", image or name, interpreter="services.exe", pid=client if attributed else 0,
                      epoch=epoch, source=source_of(channel),
                      tags=["service_install"] + ([f"service:{name}"] if name else []))
        return attributed, True

    def _task_registered(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # Security 4698, TaskScheduler 106
        epoch = float(ev.get("epoch") or 0.0)
        name = get_field(ev, "TaskName").strip()
        if not name or _is_microsoft_task(name) or not self.attr.after_launch(epoch):
            return False, False
        client = parse_int(get_field(ev, "ClientProcessId"))
        attributed = bool(client) and self.attr.pid(client, epoch)
        entry = self._tasks.setdefault(name.lower(), {"name": name, "command": "", "action": "", "epoch": epoch,
                                                      "pid": 0, "user": "", "attributed": False,
                                                      "source": source_of(ev.get("channel") or "")})
        if ev.get("event_id") == 4698:
            command = task_command(get_field(ev, "TaskContent"))
            if command:
                entry["command"] = command
                entry["source"] = source_of(SECURITY)
        user = get_field(ev, "UserContext", "SubjectUserName").strip()
        if user and not entry["user"]:
            entry["user"] = user
        if attributed:
            entry["attributed"], entry["pid"] = True, client
        return attributed, True

    def _task_action(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # TaskScheduler 200, 201
        entry = self._tasks.get(get_field(ev, "TaskName").strip().lower())
        if entry is None:
            return False, False
        action = get_field(ev, "ActionName").strip()
        if action and not entry["action"]:
            entry["action"] = action
        return False, True

    def _user_created(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 4720
        if not self.attr.after_launch(float(ev.get("epoch") or 0.0)):
            return False, False
        target = _account(get_field(ev, "TargetDomainName"), get_field(ev, "TargetUserName")) or "?"
        subject = _account(get_field(ev, "SubjectDomainName"), get_field(ev, "SubjectUserName")) or "?"
        self._finding("DYN-eventlogs-user-created", "Local user account created",
                      "A user account was created while the sample ran.", 7, "persistence", ["T1136.001"],
                      f"user {target} created by {subject}")
        return False, True

    def _group_member_added(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 4732
        if not self.attr.after_launch(float(ev.get("epoch") or 0.0)):
            return False, False
        member = get_field(ev, "MemberName").strip()
        if not member or member == "-":
            member = get_field(ev, "MemberSid").strip() or "?"
        group = _account(get_field(ev, "TargetDomainName"), get_field(ev, "TargetUserName")) or "?"
        admins = get_field(ev, "TargetSid").strip().upper() == "S-1-5-32-544"
        self._finding("DYN-eventlogs-group-member-added", "Account added to a local group",
                      "An account was added to a security-enabled local group while the sample ran.",
                      8 if admins else 7, "persistence", ["T1098"],
                      f"{member} added to {group}" + (" (Administrators)" if admins else ""))
        return False, True

    def _log_cleared(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # Security 1102, System 104
        if "eventlog" not in (ev.get("provider") or "").lower():
            return False, False
        cleared = get_field(ev, "Channel").strip() or ("Security" if ev.get("channel") == SECURITY else "an event")
        who = _account(get_field(ev, "SubjectDomainName"), get_field(ev, "SubjectUserName"))
        evidence = f"{cleared} log cleared" + (f" by {who}" if who else "") + f" at {ev.get('time') or '?'}"
        self._finding("DYN-eventlogs-log-cleared", "Windows event log cleared",
                      "An event log was cleared during the analysis window (indicator removal).", 8,
                      "defense_evasion", ["T1070.001"], evidence)
        return False, True

    # ------------------------------------------------------------------ PowerShell
    def _ps_scriptblock(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 4104
        pid = int(ev.get("pid") or 0)
        epoch = float(ev.get("epoch") or 0.0)
        path = get_field(ev, "Path").strip()
        attributed = self.attr.pid(pid, epoch) or self.attr.staged_path(path)
        block_id = norm_guid(get_field(ev, "ScriptBlockId"))
        key = (pid, block_id or f"record-{ev.get('record_id')}")
        if len(self._sb_seen) < 100000:
            self._sb_seen.add(key)
        if not (attributed or self.include_unattributed):
            return False, False
        entry = self._scriptblocks.get(key)
        if entry is None:
            if len(self._scriptblocks) >= 5000:
                return attributed, False
            entry = {"pid": pid, "id": block_id, "path": path, "parts": {}, "total": 1, "level": 0, "epoch": epoch,
                     "attributed": False, "channel": ev.get("channel") or POWERSHELL}
            self._scriptblocks[key] = entry
        number = max(1, parse_int(get_field(ev, "MessageNumber"), 1))
        entry["parts"].setdefault(number, get_field(ev, "ScriptBlockText"))
        entry["total"] = max(entry["total"], parse_int(get_field(ev, "MessageTotal"), 1), number)
        entry["attributed"] = entry["attributed"] or attributed
        entry["path"] = entry["path"] or path
        if int(ev.get("level") or 0) == 3:  # Warning = automatically logged suspicious block
            entry["level"] = 3
        elif not entry["level"]:
            entry["level"] = int(ev.get("level") or 0)
        return attributed, False

    def _finish_scriptblocks(self) -> dict[str, Any]:
        listed: list[dict[str, Any]] = []
        skipped = {"system_module": 0, "noise": 0, "empty": 0}
        attributed_blocks = 0
        for entry in sorted(self._scriptblocks.values(), key=lambda e: (e["epoch"], e["pid"])):
            text = "".join(entry["parts"][n] for n in sorted(entry["parts"])).strip()
            path = entry["path"] or ""
            if self.skip_system_modules and _SYSTEM_MODULE_RE.search(path):
                skipped["system_module"] += 1
                continue
            if not text:
                skipped["empty"] += 1
                continue
            if matches(self.sb_noise, text):
                skipped["noise"] += 1
                continue
            if entry["attributed"]:
                attributed_blocks += 1
                tags = ["auto_logged" if entry["level"] == 3 else "scriptblock_logging"]
                if len(entry["parts"]) < entry["total"]:
                    tags.append("incomplete")
                default = "pwsh.exe" if entry["channel"] == POWERSHELL_CORE else "powershell.exe"
                self._command("powershell_scriptblock", text, interpreter=self._pname(entry["pid"]) or default,
                              pid=entry["pid"], epoch=entry["epoch"], source=source_of(entry["channel"]), tags=tags,
                              decoded=_decode_blobs(text))
            if len(listed) < self.max_scriptblocks:
                listed.append({"script_block_id": entry["id"], "pid": entry["pid"], "path": path,
                               "text": _truncate(text, 4000), "length": len(text), "parts": len(entry["parts"]),
                               "total_parts": entry["total"], "level": entry["level"],
                               "attributed": entry["attributed"], "timestamp": ts_to_iso(entry["epoch"])})
        return {"scriptblocks": listed, "total": len(self._sb_seen), "attributed": attributed_blocks,
                "skipped": skipped}

    def _ps_module(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 4103
        pid = int(ev.get("pid") or 0)
        epoch = float(ev.get("epoch") or 0.0)
        info = parse_kv_lines(get_field(ev, "ContextInfo"))
        attributed = self.attr.pid(pid, epoch) or self.attr.staged_path(info.get("ScriptName", ""))
        if not attributed:
            return False, False
        name = info.get("CommandName", "").strip()
        command = rebuild_invocation(get_field(ev, "Payload")) or name
        first = name or command.split(" ", 1)[0]
        if not command or any(p.fullmatch(first) for p in self.module_noise):
            return True, False
        default = "pwsh.exe" if ev.get("channel") == POWERSHELL_CORE else "powershell.exe"
        self._command("powershell_scriptblock", command, interpreter=self._pname(pid) or default, pid=pid,
                      epoch=epoch, source=source_of(ev.get("channel") or POWERSHELL), tags=["module_logging"])
        return True, False

    def _ps_engine(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # Windows PowerShell 400 / 600
        pid = int(ev.get("pid") or 0)
        epoch = float(ev.get("epoch") or 0.0)
        details = next((d for d in ev.get("data_list") or [] if "HostApplication=" in (d or "")), "")
        info = parse_kv_lines(details)
        ev["_fields"] = {k: info[k] for k in ("HostApplication", "HostName", "EngineVersion", "NewEngineState",
                                              "ProviderName", "ScriptName", "CommandLine") if info.get(k)}
        host_app = info.get("HostApplication", "").strip()
        by_pid = self.attr.pid(pid, epoch)
        by_path = not by_pid and self.attr.after_launch(epoch) and self.attr.mentions_staged(host_app)
        if not (by_pid or by_path):
            return False, False
        if host_app:
            self._command("process", host_app, interpreter="powershell.exe", pid=pid, epoch=epoch,
                          source=source_of(WINDOWS_POWERSHELL),
                          tags=["powershell_engine"] + ([] if by_pid else ["matched_staged_path"]))
        return True, False

    # ------------------------------------------------------------------ Defender
    def _defender_detection(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 1116, 1117
        threat = get_field(ev, "Threat Name").strip() or "threat"
        details = ", ".join(x for x in (get_field(ev, "Severity Name").strip(), get_field(ev, "Category Name").strip())
                            if x)
        action = get_field(ev, "Action Name").strip()
        process = get_field(ev, "Process Name").strip()
        verb = "remediation" if ev.get("event_id") == 1117 else "detected"
        evidence = f"{threat}" + (f" ({details})" if details else "") + f" {verb}: {defender_paths(get_field(ev, 'Path'))}"
        if action and action.lower() != "not applicable":
            evidence += f" [{action}]"
        if process and process.lower() != "unknown":
            evidence += f" process {process}"
        self._finding("DYN-eventlogs-defender-detection", "Microsoft Defender detected a threat",
                      "Microsoft Defender reported a detection during the analysis window.", 8, "detection", [],
                      evidence)
        return False, True

    def _defender_tamper(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 5001, 5007
        if not self.attr.after_launch(float(ev.get("epoch") or 0.0)):
            return False, False
        if ev.get("event_id") == 5001:
            evidence = "Real-time protection was disabled"
        else:
            new = get_field(ev, "New Value").strip()
            old = get_field(ev, "Old Value").strip()
            if not new or not _DEFENDER_TAMPER_RE.search(new) or new == old:
                return False, False
            evidence = f"Defender configuration changed: {new}"
        self._finding("DYN-eventlogs-defender-tamper", "Microsoft Defender protection weakened",
                      "Real-time protection was disabled or an exclusion / disabling policy was added while the "
                      "sample ran.", 8, "defense_evasion", ["T1562.001"], evidence)
        return False, True

    # ------------------------------------------------------------------ WMI
    def _wmi_client_error(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 5858
        epoch = float(ev.get("epoch") or 0.0)
        client = parse_int(get_field(ev, "ClientProcessId"))
        if not self.attr.pid(client, epoch):
            return False, False
        operation = get_field(ev, "Operation")
        query = operation.split(" : ", 1)[1].strip() if " : " in operation else operation.strip()
        self._command("wmi", query, interpreter="wmi", pid=client, epoch=epoch, source=source_of(WMI_ACTIVITY),
                      tags=["wmi_query", "wmi_error"])
        return True, False

    def _wmi_temporary(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 5860
        epoch = float(ev.get("epoch") or 0.0)
        pid = parse_int(get_field(ev, "processid", "ProcessID", "ClientProcessId"))
        if not self.attr.pid(pid, epoch):
            return False, False
        namespace = get_field(ev, "NamespaceName").strip()
        self._command("wmi", get_field(ev, "Query"), interpreter="wmi", pid=pid, epoch=epoch,
                      source=source_of(WMI_ACTIVITY),
                      tags=["wmi_temporary_subscription"] + ([f"namespace:{namespace}"] if namespace else []))
        return True, False

    def _wmi_permanent(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 5861 (no PID: window based)
        epoch = float(ev.get("epoch") or 0.0)
        if not self.attr.after_launch(epoch):
            return False, False
        namespace = get_field(ev, "Namespace").strip()
        filt = get_field(ev, "ESS").strip()
        consumer = get_field(ev, "CONSUMER").strip()
        cause = get_field(ev, "PossibleCause")
        label = f"{filt} -> {consumer}"
        if matches(self.wmi_noise, f"{label} {cause}"):
            return False, False
        m = re.search(r'(CommandLineTemplate|ScriptText)\s*=\s*"(.*?)";', cause or "", re.S)
        command = m.group(2).replace('\\"', '"').replace("\\\\", "\\") if m else (consumer or label)
        self._command("wmi", command, interpreter="wmi", epoch=epoch, source=source_of(WMI_ACTIVITY),
                      tags=["wmi_subscription", "permanent"])
        self._finding("DYN-eventlogs-wmi-subscription", "Permanent WMI event subscription created",
                      "A WMI event filter / consumer / binding was created while the sample ran "
                      "(WMI event subscription persistence).", 8, "persistence", ["T1546.003"],
                      f"binding in {namespace or '?'}: {label}")
        return False, True

    # ------------------------------------------------------------------ BITS / DNS client
    def _bits_job(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 3
        pid = parse_int(get_field(ev, "processId"))
        if not self.attr.pid(pid, float(ev.get("epoch") or 0.0)):
            return False, False
        job = norm_guid(get_field(ev, "jobId"))
        if job:
            self._bits_jobs[job] = get_field(ev, "jobTitle").strip()
        return True, False

    def _bits_transfer(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 59, 60
        job = norm_guid(get_field(ev, "Id"))
        if not job or job not in self._bits_jobs:
            return False, False
        url = get_field(ev, "url").strip()
        if url:
            self._ioc("url", url, context=f"BITS job '{self._bits_jobs[job] or job}'", confidence="medium",
                      whitelisted=bool(self.wl is not None and self.wl.url(url)))
        return True, False

    def _dns_client(self, ev: dict[str, Any]) -> tuple[bool, bool]:  # 3006, 3008, 3020
        pid = int(ev.get("pid") or 0)
        epoch = float(ev.get("epoch") or 0.0)
        attributed = self.attr.pid(pid, epoch)
        if not attributed and not self.include_unattributed:
            return False, False
        query = get_field(ev, "QueryName").strip().rstrip(".")
        if not query:
            return attributed, False
        status = get_field(ev, "QueryStatus", "Status")
        self._publish("dns", self.report.network.dns, self.report.add_dns, _make(
            DnsRecord, query=query, qtype=qtype_name(get_field(ev, "QueryType")),
            answers=parse_dns_results(get_field(ev, "QueryResults")),
            rcode=dns_rcode(status) if ev.get("event_id") != 3006 else "", pid=pid, process=self._pname(pid),
            timestamp=ts_to_iso(epoch), source=source_of(DNS_CLIENT), attributed=attributed,
            whitelisted=bool(self.wl is not None and self.wl.domain(query))))
        return attributed, False

    # ------------------------------------------------------------------ tasks (deferred)
    def _finish_tasks(self) -> None:
        for entry in sorted(self._tasks.values(), key=lambda e: e["epoch"]):
            name = entry["name"]
            command = entry["command"] or entry["action"]
            context = f"registered {ts_to_iso(entry['epoch'])}"
            if entry["user"]:
                context += f" for {entry['user']}"
            if command:
                context += f": {command}"
            if matches(self.task_noise, name):
                self._ioc("scheduled_task", name, context=context, confidence="low", whitelisted=True)
                continue
            related = entry["attributed"] or self.attr.mentions_staged(command, names=True)
            self._ioc("scheduled_task", name, context=context, confidence="high" if related else "medium")
            self._command("scheduled_task", command or name, interpreter="Task Scheduler", pid=entry["pid"],
                          epoch=entry["epoch"], source=entry["source"], tags=["scheduled_task", f"task:{name}"])
