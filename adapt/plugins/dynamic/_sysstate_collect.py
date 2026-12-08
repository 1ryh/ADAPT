"""Read-only collectors and diff helpers for the ``system_state`` monitor.

Every collector function takes an ``opts`` dict and returns ``(data, errors)``:

* ``data``   - ``{category: {key: item}}``; *key* is a stable lower-case id,
  *item* a small JSON-serialisable dict;
* ``errors`` - ``{category: message}`` for partial problems (e.g. access denied).

Collectors never modify the system (no Defender / WMI / task / service
changes) and never connect to named pipes - the pipe namespace is only listed.
Shortcut targets in the Startup folders are parsed from the raw ``.lnk`` bytes
(no shell / COM code paths are involved, the files are never opened by the
shell). The module is independent of the plugin so that the diff logic can be
unit-tested with synthetic snapshots.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

try:  # Windows only
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore[assignment]

from adapt.plugins.dynamic._reg_snapshot import format_value, type_name

#: all categories in report order (the first ten are the documented data contract)
ALL_CATEGORIES = ("services", "drivers", "scheduled_tasks", "wmi_subscriptions", "startup_items", "named_pipes",
                  "local_users", "listening_ports", "hosts_file", "defender_exclusions", "shares", "bits_jobs")

#: categories that are polled during the run (short-lived objects) instead of only diffed before/after
VOLATILE = frozenset({"named_pipes", "listening_ports"})

#: fields compared for the ``changed`` list (volatile fields such as service state / PID are not compared)
COMPARE_FIELDS: dict[str, tuple[str, ...]] = {
    "services": ("display_name", "binary_path", "start_type", "type", "account"),
    "drivers": ("display_name", "binary_path", "start_type", "type"),
    "scheduled_tasks": ("enabled", "hidden", "author", "run_as", "run_level", "actions", "triggers"),
    "wmi_subscriptions": ("properties",),
    "startup_items": ("value", "type", "size", "mtime"),
    "named_pipes": (),
    "local_users": ("disabled", "priv"),
    "listening_ports": (),
    "hosts_file": ("sha256", "size"),
    "defender_exclusions": (),
    "shares": ("type", "remark"),
    "bits_jobs": ("name", "files", "notify_cmd"),
}

#: default pipe-name noise (case-insensitive ``re.search``); matching new pipes get ``noise: true`` and no IOC
DEFAULT_PIPE_NOISE = [
    r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?(\.\d+)?$",  # bare GUID names
    r"^(LOCAL\\|Sessions\\\d+\\AppContainerNamedObjects\\)",  # session-local / AppContainer namespaces
    r"(^|\\)mojo\.",                       # Chromium / Electron IPC
    r"(^|\\)crashpad_",                    # Chromium / Electron crash handler
    r"^chrome\.",
    r"^GoogleCrashServices",
    r"^PSHost\.",                          # every PowerShell host creates one
    r"^Winsock2\\CatalogChangeListener-",
    r"^dotnet-diagnostic-",                # every .NET Core process creates one
    r"^(Win32Pipes|W32PosixPipe)\.",       # anonymous pipes (CreatePipe) of any process
    r"^uv\\",                              # libuv / node.js
    r"^vscode-",
    r"^pyc-",                              # Python multiprocessing
    r"^frida-",
    r"^wireshark\.",                       # ADAPT's own capture signal pipe
    r"^(gecko-crash-server-pipe|cubeb-pipe)",
    r"^(msys|cygwin)-",
    r"^TSVCPIPE-",
]

#: services / drivers that appear transiently on a normal system or are installed by ADAPT's own tools
#: (``re.search`` on the service name; matching new services get ``noise: true`` and no IOC)
DEFAULT_SERVICE_NOISE = [
    r"^MpKsl[0-9a-f]{8}$",   # Microsoft Defender kernel-mode scan helper (random suffix, created during scans)
    r"^PROCMON\d+$",         # Sysinternals Process Monitor driver
    r"^PROCEXP\d+$",         # Sysinternals Process Explorer driver
]

ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_ACCESS_DENIED = 5
KEY_READ = 0x20019
KEY_WOW64_64KEY = 0x0100
MAX_TEXT = 1024


class CollectorError(Exception):
    """Collector failed completely (message is safe to put into the report)."""


@dataclass(frozen=True)
class Collector:
    name: str
    categories: tuple[str, ...]
    func: Callable[[dict], tuple[dict, dict]]
    volatile: bool = False


# --------------------------------------------------------------------------- small helpers
def clean(text: Any, limit: int = MAX_TEXT) -> str:
    """JSON-safe, capped text."""
    if text is None:
        return ""
    s = str(text)
    if "\x00" in s:
        s = s.replace("\x00", "")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        s = s.encode("utf-8", "replace").decode("utf-8")
    if limit and len(s) > limit:
        s = s[:limit] + f"... ({len(s)} chars)"
    return s


def iso(epoch: Optional[float]) -> str:
    if not epoch:
        return ""
    try:
        from adapt.core.models import ts_to_iso
        return ts_to_iso(epoch)
    except Exception:  # pragma: no cover - fallback outside ADAPT
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(epoch))


def describe_error(exc: BaseException) -> str:
    """Short message for pywin32 / OS errors."""
    try:
        import pywintypes  # noqa: F401
        com_error = pywintypes.com_error  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover
        com_error = ()
    if com_error and isinstance(exc, com_error):
        args = list(getattr(exc, "args", ()) or [])
        hr = args[0] if args else 0
        text = args[1] if len(args) > 1 else ""
        detail = ""
        if len(args) > 2 and isinstance(args[2], tuple) and len(args[2]) > 2 and args[2][2]:
            detail = f": {args[2][2]}"
        try:
            code = f"0x{int(hr) & 0xFFFFFFFF:08X}"
        except (TypeError, ValueError):
            code = str(hr)
        return clean(f"{text or 'COM error'} ({code}){detail}", 300).strip()
    winerror = getattr(exc, "winerror", None)
    if winerror == ERROR_ACCESS_DENIED:
        return "access denied"
    msg = str(exc) or type(exc).__name__
    return clean(f"{type(exc).__name__}: {msg}", 300)


def is_access_denied(exc: BaseException) -> bool:
    if getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
        return True
    args = getattr(exc, "args", ()) or ()
    if args and isinstance(args[0], int) and (args[0] == ERROR_ACCESS_DENIED or
                                                (args[0] & 0xFFFFFFFF) == 0x80070005):
        return True
    return False


def com_call(fn: Callable[[], Any]) -> Any:
    """Run *fn* inside a COM apartment of the calling thread.

    COM objects must not escape *fn*: exceptions are converted into
    :class:`CollectorError` *before* ``CoUninitialize`` so that tracebacks do
    not keep COM objects alive past the apartment.
    """
    import pythoncom
    try:
        pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
        initialized = True
    except pythoncom.com_error:  # already initialised in another mode - use it as is
        initialized = False
    try:
        message = ""
        try:
            return fn()
        except CollectorError as exc:
            message = str(exc)
        except Exception as exc:  # noqa: BLE001 - converted on purpose
            message = describe_error(exc)
        raise CollectorError(message)
    finally:
        if initialized:
            pythoncom.CoUninitialize()


def display_name(item: dict, key: str) -> str:
    for field in ("path", "name", "line"):
        v = item.get(field)
        if v:
            loc = item.get("location")
            return f"{loc}\\{v}" if loc and field == "name" else str(v)
    return key


# --------------------------------------------------------------------------- diff logic
def diff_items(before: dict, after: dict, fields: Iterable[str] = ()) -> dict:
    """``{added[], removed[], changed[]}`` between two ``{key: item}`` snapshots.

    A field whose value is ``None`` on either side is "unknown" (e.g. access
    denied in one snapshot) and never reported as changed.
    """
    fields = tuple(fields)
    bkeys, akeys = set(before), set(after)
    added = [after[k] for k in sorted(akeys - bkeys)]
    removed = [before[k] for k in sorted(bkeys - akeys)]
    changed = []
    for k in sorted(bkeys & akeys):
        b, a = before[k], after[k]
        diff = [f for f in fields if b.get(f) is not None and a.get(f) is not None and b.get(f) != a.get(f)]
        if diff:
            changed.append({"key": k, "name": display_name(a, k), "fields": diff,
                            "before": {f: b.get(f) for f in diff}, "after": {f: a.get(f) for f in diff}})
    return {"added": added, "removed": removed, "changed": changed}


def diff_volatile(before: dict, observed: dict, final: dict, fields: Iterable[str] = ()) -> dict:
    """Diff for polled categories.

    ``added``   = everything observed during the run (polls + final snapshot)
    that was not present before - including short-lived objects that are
    already gone (``present_at_end: false``);
    ``removed`` / ``changed`` compare the before snapshot with the final one.
    """
    res = diff_items(before, final, fields)
    seen = dict(observed)
    for k, item in final.items():
        seen.setdefault(k, item)
    res["added"] = [dict(seen[k], present_at_end=k in final) for k in sorted(set(seen) - set(before))]
    return res


def cap_diff(diff: dict, limit: int) -> int:
    """Cap every list of a diff in place; returns the number of dropped entries."""
    dropped = 0
    for name in ("added", "removed", "changed", "state_changes"):
        items = diff.get(name)
        if isinstance(items, list) and len(items) > limit:
            dropped += len(items) - limit
            del items[limit:]
    return dropped


def state_changes(before: dict, after: dict, field: str = "state") -> list[dict]:
    out = []
    for k in sorted(set(before) & set(after)):
        b, a = before[k].get(field), after[k].get(field)
        if b and a and b != a:
            out.append({"key": k, "name": display_name(after[k], k), "before": b, "after": a})
    return out


def compile_noise(patterns: Iterable[str]) -> tuple[list[re.Pattern], list[str]]:
    compiled, invalid = [], []
    for p in patterns or []:
        p = str(p).strip()
        if not p:
            continue
        try:
            compiled.append(re.compile(p, re.IGNORECASE))
        except re.error:
            invalid.append(p)
    return compiled, invalid


def is_noise(name: str, compiled: Iterable[re.Pattern]) -> bool:
    return any(p.search(name or "") for p in compiled)


# --------------------------------------------------------------------------- services / drivers
SERVICE_START_TYPES = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}
SERVICE_STATES = {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running", 5: "continue_pending",
                  6: "pause_pending", 7: "paused"}


def service_type_name(stype: int) -> str:
    try:
        t = int(stype)
    except (TypeError, ValueError):
        return str(stype)
    parts = []
    for bit, name in ((0x1, "kernel_driver"), (0x2, "file_system_driver"), (0x4, "adapter"),
                      (0x8, "recognizer_driver"), (0x10, "own_process"), (0x20, "share_process"),
                      (0x40, "user_service"), (0x80, "user_service_instance"), (0x100, "interactive")):
        if t & bit:
            parts.append(name)
    return "|".join(parts) or f"0x{t:x}"


def is_driver_type(stype: int) -> bool:
    try:
        return bool(int(stype) & 0x0F)
    except (TypeError, ValueError):
        return False


def collect_services(opts: dict) -> tuple[dict, dict]:
    try:
        import win32service
    except ImportError:
        return _services_psutil()
    services: dict[str, dict] = {}
    drivers: dict[str, dict] = {}
    errors: dict[str, str] = {}
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT |
                                     win32service.SC_MANAGER_ENUMERATE_SERVICE)
    try:
        kinds = win32service.SERVICE_WIN32 | win32service.SERVICE_DRIVER
        entries = win32service.EnumServicesStatusEx(scm, kinds, win32service.SERVICE_STATE_ALL, None)
        denied = 0
        for e in entries:
            name = str(e.get("ServiceName") or "")
            if not name:
                continue
            stype = int(e.get("ServiceType") or 0)
            item: dict[str, Any] = {
                "name": name, "display_name": clean(e.get("DisplayName"), 300), "type": service_type_name(stype),
                "state": SERVICE_STATES.get(e.get("CurrentState"), str(e.get("CurrentState"))),
                "pid": int(e.get("ProcessId") or 0),
            }
            try:
                handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_CONFIG)
                try:
                    cfg = win32service.QueryServiceConfig(handle)
                finally:
                    win32service.CloseServiceHandle(handle)
                # configured type (EnumServicesStatusEx reports own_process|share_process for split svchost
                # services depending on the svchost layout, which would show up as spurious changes)
                item["type"] = service_type_name(cfg[0])
                item["binary_path"] = clean(cfg[3])
                item["start_type"] = SERVICE_START_TYPES.get(cfg[1], str(cfg[1]))
                item["account"] = clean(cfg[7], 200)
                if cfg[4]:
                    item["load_order_group"] = clean(cfg[4], 200)
                if cfg[8]:
                    item["display_name"] = clean(cfg[8], 300)
            except Exception:  # noqa: BLE001 - access denied for a few protected services
                denied += 1
                item.update(type=None, binary_path=None, start_type=None, account=None, config_error="access denied")
            (drivers if is_driver_type(stype) else services)[name.lower()] = item
        if denied:
            errors["services"] = f"configuration of {denied} service(s)/driver(s) not readable (access denied)"
    finally:
        win32service.CloseServiceHandle(scm)
    return {"services": services, "drivers": drivers}, errors


def _services_psutil() -> tuple[dict, dict]:
    import psutil
    services: dict[str, dict] = {}
    for svc in psutil.win_service_iter():
        try:
            d = svc.as_dict()
        except Exception:  # noqa: BLE001
            continue
        name = str(d.get("name") or "")
        if not name:
            continue
        services[name.lower()] = {
            "name": name, "display_name": clean(d.get("display_name"), 300), "binary_path": clean(d.get("binpath")),
            "start_type": d.get("start_type") or None, "type": None, "account": clean(d.get("username"), 200),
            "state": d.get("status") or "", "pid": int(d.get("pid") or 0),
        }
    return {"services": services}, {"drivers": "driver enumeration requires pywin32 (win32service)"}


# --------------------------------------------------------------------------- scheduled tasks
_XML_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.IGNORECASE)


def _txt(el: Optional[ET.Element], tag: str, default: str = "") -> str:
    if el is None:
        return default
    child = el.find(tag)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def parse_task_xml(xml_text: str) -> dict:
    """Task Scheduler XML -> compact dict (actions, triggers, principal, settings)."""
    root = ET.fromstring(_XML_DECL.sub("", xml_text or "", count=1).strip())
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.rsplit("}", 1)[1]
    reg = root.find("RegistrationInfo")
    settings = root.find("Settings")
    principal = root.find("Principals/Principal")
    actions = []
    acts = root.find("Actions")
    for a in (list(acts) if acts is not None else []):
        if a.tag == "Exec":
            actions.append({"type": "exec", "path": clean(_txt(a, "Command")), "arguments": clean(_txt(a, "Arguments")),
                            "working_dir": clean(_txt(a, "WorkingDirectory"), 300)})
        elif a.tag == "ComHandler":
            actions.append({"type": "com_handler", "class_id": _txt(a, "ClassId"), "data": clean(_txt(a, "Data"), 300)})
        elif a.tag == "SendEmail":
            actions.append({"type": "send_email", "to": clean(_txt(a, "To"), 200), "server": clean(_txt(a, "Server"), 200)})
        elif a.tag == "ShowMessage":
            actions.append({"type": "show_message", "title": clean(_txt(a, "Title"), 200)})
        else:
            actions.append({"type": str(a.tag)})
    triggers = []
    trig_root = root.find("Triggers")
    for t in (list(trig_root) if trig_root is not None else []):
        trig: dict[str, Any] = {"type": str(t.tag)}
        for field, tag in (("start", "StartBoundary"), ("end", "EndBoundary"), ("user", "UserId"),
                           ("delay", "Delay")):
            v = _txt(t, tag)
            if v:
                trig[field] = clean(v, 200)
        if _txt(t, "Enabled").lower() == "false":
            trig["enabled"] = False
        sub = _txt(t, "Subscription")
        if sub:
            trig["subscription"] = clean(sub, 300)
        rep = t.find("Repetition")
        if rep is not None and _txt(rep, "Interval"):
            trig["repetition"] = _txt(rep, "Interval")
        triggers.append(trig)
    return {
        "enabled": _txt(settings, "Enabled", "true").lower() != "false",
        "hidden": _txt(settings, "Hidden", "false").lower() == "true",
        "author": clean(_txt(reg, "Author"), 200),
        "description": clean(_txt(reg, "Description"), 200),
        "date": _txt(reg, "Date"),
        "run_as": clean(_txt(principal, "UserId") or _txt(principal, "GroupId"), 200),
        "run_level": _txt(principal, "RunLevel"),
        "logon_type": _txt(principal, "LogonType"),
        "actions": actions,
        "triggers": triggers,
    }


def _task_item(path: str, xml_text: str) -> dict:
    name = path.rsplit("\\", 1)[-1] or path
    try:
        item = parse_task_xml(xml_text)
    except Exception as exc:  # noqa: BLE001 - malformed XML: keep the task with what we know
        item = {"enabled": None, "hidden": None, "author": None, "run_as": None, "run_level": None,
                "actions": None, "triggers": None, "parse_error": describe_error(exc)}
    return {"path": clean(path, 500), "name": clean(name, 300), **item}


def collect_scheduled_tasks(opts: dict) -> tuple[dict, dict]:
    try:
        return _tasks_com(opts)
    except (ImportError, CollectorError) as exc:
        com_error = describe_error(exc) if not isinstance(exc, CollectorError) else str(exc)
    data, errors = _tasks_schtasks(opts)
    errors.setdefault("scheduled_tasks", f"Task Scheduler COM failed ({com_error}); used schtasks.exe")
    return data, errors


def _tasks_com(opts: dict) -> tuple[dict, dict]:
    import win32com.client  # noqa: F401 - ImportError -> schtasks fallback
    limit = int(opts.get("max_tasks") or 5000)

    def work():
        import win32com.client as wc
        svc = wc.Dispatch("Schedule.Service")
        svc.Connect()
        tasks: dict[str, dict] = {}
        failed = 0
        stack = [svc.GetFolder("\\")]
        while stack and len(tasks) < limit:
            folder = stack.pop()
            try:
                for task in folder.GetTasks(1):  # TASK_ENUM_HIDDEN
                    try:
                        path = str(task.Path)
                        tasks[path.lower()] = _task_item(path, str(task.Xml))
                    except Exception:  # noqa: BLE001
                        failed += 1
            except Exception:  # noqa: BLE001
                failed += 1
            try:
                stack.extend(list(folder.GetFolders(0)))
            except Exception:  # noqa: BLE001
                failed += 1
        return tasks, failed

    tasks, failed = com_call(work)
    errors = {"scheduled_tasks": f"{failed} task(s)/folder(s) not readable"} if failed else {}
    return {"scheduled_tasks": tasks}, errors


_SCHTASKS_ITEM = re.compile(r"<!--\s*(\\.*?)\s*-->\s*(<Task\b.*?</Task>)", re.DOTALL)


def parse_schtasks_xml(text: str) -> dict:
    tasks = {}
    for m in _SCHTASKS_ITEM.finditer(text or ""):
        path = m.group(1).strip()
        tasks[path.lower()] = _task_item(path, m.group(2))
    return tasks


def _tasks_schtasks(opts: dict) -> tuple[dict, dict]:
    from adapt.core import utils
    res = utils.run_command(["schtasks.exe", "/query", "/xml"], timeout=float(opts.get("timeout") or 20),
                            encoding="oem" if os.name == "nt" else "utf-8")
    if res.timed_out:
        raise CollectorError("schtasks.exe timed out")
    tasks = parse_schtasks_xml(res.stdout or "")
    if not tasks and res.returncode:
        raise CollectorError(clean(f"schtasks.exe failed: {(res.stderr or res.stdout or '').strip()}", 300))
    return {"scheduled_tasks": tasks}, {}


# --------------------------------------------------------------------------- WMI subscriptions
_WMI_SKIP_PROPS = {"CreatorSID"}
_WMI_CLASSES = (("__EventFilter", "filter"), ("__EventConsumer", "consumer"), ("__FilterToConsumerBinding", "binding"))
_WMI_HOST_PREFIX = re.compile(r"^\\\\[^\\]+\\[^:]+:", re.IGNORECASE)


def _wmi_value(v: Any) -> Any:
    if v is None:
        return None
    if isinstance(v, (list, tuple)):
        return [clean(x, 300) for x in v][:50]
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v
    return clean(_WMI_HOST_PREFIX.sub("", str(v)), 4000)


def collect_wmi(opts: dict) -> tuple[dict, dict]:
    namespaces = [str(n).strip() for n in (opts.get("wmi_namespaces") or [r"root\subscription"]) if str(n).strip()]

    def work():
        import win32com.client as wc
        items: dict[str, dict] = {}
        errs: list[str] = []
        ok = 0
        for ns in namespaces:
            try:
                svc = wc.GetObject("winmgmts:{impersonationLevel=impersonate}!\\\\.\\" + ns)
            except Exception as exc:  # noqa: BLE001
                errs.append(f"{ns}: {describe_error(exc)}")
                continue
            for cls, kind in _WMI_CLASSES:
                try:
                    for obj in svc.ExecQuery(f"SELECT * FROM {cls}", "WQL", 0x30):
                        props = {}
                        for p in obj.Properties_:
                            pname = str(p.Name)
                            if pname.startswith("__") or pname in _WMI_SKIP_PROPS:
                                continue
                            val = _wmi_value(p.Value)
                            if val not in (None, "", []):
                                props[pname] = val
                        relpath = _WMI_HOST_PREFIX.sub("", str(obj.Path_.RelPath))
                        wclass = str(obj.Path_.Class)
                        name = str(props.get("Name") or relpath)
                        if kind == "binding":
                            name = f"{props.get('Filter', '?')} -> {props.get('Consumer', '?')}"
                        items[f"{ns}|{relpath}".lower()] = {"namespace": ns, "kind": kind, "class": wclass,
                                                            "name": clean(name, 500), "properties": props}
                    ok += 1
                except Exception as exc:  # noqa: BLE001
                    errs.append(f"{ns} {cls}: {describe_error(exc)}")
        if not ok and errs:
            raise CollectorError("; ".join(errs))
        return items, errs

    items, errs = com_call(work)
    return {"wmi_subscriptions": items}, ({"wmi_subscriptions": "; ".join(errs)[:600]} if errs else {})


# --------------------------------------------------------------------------- startup items
#: (hive, path, mode, value names); modes: values | named | subkeys (names per direct sub-key) | tree (values of
#: the key and of its direct sub-keys)
STARTUP_LOCATIONS: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "values", ()),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "values", ()),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx", "tree", ()),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunServices", "values", ()),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce", "values", ()),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "values", ()),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "named", ("Load", "Run")),
    ("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "named", ("Shell", "Userinit")),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "named", ("Startup",)),
    ("HKCU", r"Software\Microsoft\Command Processor", "named", ("AutoRun",)),
    ("HKCU", r"Environment", "named", ("UserInitMprLogonScript",)),
    ("HKCU", r"Control Panel\Desktop", "named", ("SCRNSAVE.EXE",)),
    ("HKCU", r"Software\Microsoft\Office test\Special\Perf", "values", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "values", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "values", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", "tree", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices", "values", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce", "values", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "values", ()),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "values", ()),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "values", ()),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx", "tree", ()),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "values", ()),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "named",
     ("Shell", "Userinit", "Taskman", "VMApplet", "AppSetup", "GinaDLL")),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon", "named", ("Shell", "Userinit")),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "named",
     ("AppInit_DLLs", "LoadAppInit_DLLs", "RequireSignedAppInit_DLLs")),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "named",
     ("AppInit_DLLs", "LoadAppInit_DLLs", "RequireSignedAppInit_DLLs")),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "subkeys", ("Debugger",)),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "subkeys",
     ("Debugger",)),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "subkeys", ("MonitorProcess",)),
    ("HKLM", r"SOFTWARE\Microsoft\Active Setup\Installed Components", "subkeys", ("StubPath",)),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components", "subkeys", ("StubPath",)),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "named", ("Common Startup",)),
    ("HKLM", r"SOFTWARE\Microsoft\Command Processor", "named", ("AutoRun",)),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager", "named",
     ("BootExecute", "SetupExecute", "Execute", "S0InitialCommand")),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "named",
     ("Authentication Packages", "Notification Packages", "Security Packages")),
    ("HKLM", r"SYSTEM\CurrentControlSet\Control\Print\Monitors", "subkeys", ("Driver",)),
    ("HKLM", r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders", "subkeys", ("DllName",)),
    ("HKLM", r"SOFTWARE\Microsoft\NetSh", "values", ()),
]

MAX_REG_ENUM = 5000


def _hive(name: str):
    return {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}[name]


def _open_key(hive, path: str):
    return winreg.OpenKey(hive, path, 0, KEY_READ | KEY_WOW64_64KEY)


def _enum_values(key) -> list[tuple[str, Any, int]]:
    out = []
    for i in range(MAX_REG_ENUM):
        try:
            out.append(winreg.EnumValue(key, i))
        except OSError:
            break
    return out


def _enum_subkeys(key) -> list[str]:
    out = []
    for i in range(MAX_REG_ENUM):
        try:
            out.append(winreg.EnumKey(key, i))
        except OSError:
            break
    return out


def _reg_item(location: str, name: str, data: Any, vtype: int) -> tuple[str, dict]:
    shown = name or "(Default)"
    value = format_value(vtype, data, max_text=MAX_TEXT)
    item = {"location": location, "name": clean(shown, 300), "value": clean(value) if isinstance(value, str) else value,
            "type": type_name(vtype)}
    return f"{location}\\{shown}".lower(), item


def collect_startup(opts: dict) -> tuple[dict, dict]:
    items: dict[str, dict] = {}
    denied: list[str] = []
    if winreg is not None:
        for hive_name, path, mode, names in STARTUP_LOCATIONS:
            location = f"{hive_name}\\{path}"
            try:
                key = _open_key(_hive(hive_name), path)
            except OSError as exc:
                if getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                    denied.append(location)
                continue
            try:
                if mode in ("values", "tree"):
                    for vname, data, vtype in _enum_values(key):
                        k, item = _reg_item(location, vname, data, vtype)
                        items[k] = item
                elif mode == "named":
                    for vname in names:
                        try:
                            data, vtype = winreg.QueryValueEx(key, vname)
                        except OSError:
                            continue
                        k, item = _reg_item(location, vname, data, vtype)
                        items[k] = item
                if mode in ("subkeys", "tree"):
                    for sub in _enum_subkeys(key):
                        try:
                            sk = winreg.OpenKey(key, sub, 0, KEY_READ | KEY_WOW64_64KEY)
                        except OSError as exc:
                            if getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                                denied.append(f"{location}\\{sub}")
                            continue
                        try:
                            if mode == "tree":
                                pairs = [(v[0], v[1], v[2]) for v in _enum_values(sk)]
                            else:
                                pairs = []
                                for vname in names:
                                    try:
                                        data, vtype = winreg.QueryValueEx(sk, vname)
                                    except OSError:
                                        continue
                                    pairs.append((vname, data, vtype))
                            for vname, data, vtype in pairs:
                                k, item = _reg_item(f"{location}\\{sub}", vname, data, vtype)
                                items[k] = item
                        finally:
                            winreg.CloseKey(sk)
            finally:
                winreg.CloseKey(key)
    for folder in startup_folders():
        try:
            entries = list(os.scandir(folder))
        except FileNotFoundError:
            continue
        except OSError as exc:
            if getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                denied.append(folder)
            continue
        for entry in entries[:MAX_REG_ENUM]:
            try:
                st = entry.stat()
                is_dir = entry.is_dir()
            except OSError:
                continue
            target = ""
            if not is_dir and entry.name.lower().endswith(".lnk"):
                try:
                    target = lnk_target(entry.path)
                except Exception:  # noqa: BLE001 - malformed shortcut
                    target = ""
            items[f"{folder}\\{entry.name}".lower()] = {
                "location": folder, "name": clean(entry.name, 300), "value": clean(target),
                "type": "directory" if is_dir else "file", "size": 0 if is_dir else int(st.st_size),
                "mtime": iso(st.st_mtime)}
    errors = {}
    if denied:
        errors["startup_items"] = f"access denied: {', '.join(denied[:5])}" + (" ..." if len(denied) > 5 else "")
    return {"startup_items": items}, errors


def startup_folders() -> list[str]:
    out = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        out.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    progdata = os.environ.get("PROGRAMDATA") or os.environ.get("ALLUSERSPROFILE")
    if progdata:
        out.append(os.path.join(progdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))
    return out


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 4], "little") if 0 <= off and off + 4 <= len(data) else 0


def _u16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 2], "little") if 0 <= off and off + 2 <= len(data) else 0


def _cstr(data: bytes, off: int) -> str:
    if off <= 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    raw = data[off:end if end >= 0 else len(data)]
    return raw.decode("cp1252", "replace")


def _wstr(data: bytes, off: int) -> str:
    if off <= 0 or off >= len(data):
        return ""
    end = off
    while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
        end += 2
    return data[off:end].decode("utf-16-le", "replace")


def lnk_target(path: str, max_bytes: int = 262144) -> str:
    """Target (+ arguments) of a Shell Link (.lnk) parsed from the raw bytes (MS-SHLLINK)."""
    with open(path, "rb") as fh:
        data = fh.read(max_bytes)
    if len(data) < 0x4C or data[:4] != b"\x4c\x00\x00\x00":
        return ""
    flags = _u32(data, 0x14)
    pos = 0x4C
    if flags & 0x01:  # HasLinkTargetIDList
        pos += 2 + _u16(data, pos)
    target = ""
    if flags & 0x02:  # HasLinkInfo
        start = pos
        size = _u32(data, start)
        header = _u32(data, start + 4)
        li_flags = _u32(data, start + 8)
        if li_flags & 0x1:  # VolumeIDAndLocalBasePath
            if header >= 0x24:
                target = _wstr(data, start + _u32(data, start + 0x1C))
            if not target:
                target = _cstr(data, start + _u32(data, start + 0x10))
            suffix = ""
            if header >= 0x24 and _u32(data, start + 0x20):
                suffix = _wstr(data, start + _u32(data, start + 0x20))
            elif _u32(data, start + 0x18):
                suffix = _cstr(data, start + _u32(data, start + 0x18))
            if suffix:
                target = target.rstrip("\\") + "\\" + suffix
        elif li_flags & 0x2:  # CommonNetworkRelativeLinkAndPathSuffix
            cnrl = start + _u32(data, start + 0x14)
            target = _cstr(data, cnrl + _u32(data, cnrl + 8))
            suffix = _cstr(data, start + _u32(data, start + 0x18))
            if suffix:
                target = target.rstrip("\\") + "\\" + suffix
        pos = start + max(size, 4)
    unicode = bool(flags & 0x80)
    strings: dict[str, str] = {}
    for bit, name in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"),
                      (0x40, "icon")):
        if not flags & bit:
            continue
        if pos + 2 > len(data):
            break
        count = _u16(data, pos)
        pos += 2
        nbytes = count * 2 if unicode else count
        raw = data[pos:pos + nbytes]
        pos += nbytes
        strings[name] = raw.decode("utf-16-le" if unicode else "cp1252", "replace")
    env_target = ""
    for _ in range(64):  # ExtraData blocks
        size = _u32(data, pos)
        if size < 8 or pos + size > len(data):
            break
        if _u32(data, pos + 4) == 0xA0000001 and size >= 0x314:  # EnvironmentVariableDataBlock
            env_target = _wstr(data, pos + 268) or _cstr(data, pos + 8)
        pos += size
    if flags & 0x200 and env_target:  # HasExpString
        target = env_target
    target = target or env_target or strings.get("relative_path", "")
    args = strings.get("arguments", "")
    return clean(f"{target} {args}".strip() if args else target)


# --------------------------------------------------------------------------- named pipes / ports
PIPE_ROOT = "\\\\.\\pipe\\"


def collect_pipes(opts: dict) -> tuple[dict, dict]:
    names = os.listdir(PIPE_ROOT)
    return {"named_pipes": {n.lower(): {"name": clean(n, 500)} for n in names}}, {}


_PROC_NAMES: dict[int, str] = {}


def reset_caches() -> None:
    """Forget cached PID -> process names (call once per analysis run)."""
    _PROC_NAMES.clear()


def _proc_name(pid: int) -> str:
    if not pid:
        return ""
    name = _PROC_NAMES.get(pid)
    if name is None:
        try:
            import psutil
            name = psutil.Process(pid).name()
        except Exception:  # noqa: BLE001 - exited / access denied
            name = ""
        if len(_PROC_NAMES) > 4096:
            _PROC_NAMES.clear()
        _PROC_NAMES[pid] = name
    return name


def collect_ports(opts: dict) -> tuple[dict, dict]:
    import socket

    import psutil
    include_udp = bool(opts.get("include_udp", True))
    items: dict[str, dict] = {}
    for c in psutil.net_connections(kind="inet"):
        if c.type == socket.SOCK_STREAM:
            if c.status != psutil.CONN_LISTEN:
                continue
            proto = "tcp"
        elif c.type == socket.SOCK_DGRAM and include_udp:
            proto = "udp"
        else:
            continue
        if c.family == socket.AF_INET6:
            proto += "6"
        if not c.laddr:
            continue
        ip, port = c.laddr[0], int(c.laddr[1])
        pid = int(c.pid or 0)
        items[f"{proto}:{ip}:{port}:{pid}"] = {"proto": proto, "ip": ip, "port": port, "pid": pid,
                                               "process": _proc_name(pid)}
    return {"listening_ports": items}, {}


# --------------------------------------------------------------------------- users / shares
USER_PRIV = {0: "guest", 1: "user", 2: "admin"}
UF_ACCOUNTDISABLE = 0x2
#: well-known local groups whose membership is tracked (SID -> kind)
TRACKED_GROUPS = (("S-1-5-32-544", "administrators_member"), ("S-1-5-32-555", "remote_desktop_member"))


def collect_users(opts: dict) -> tuple[dict, dict]:
    import win32net
    import win32security
    items: dict[str, dict] = {}
    errors: list[str] = []
    resume = 0
    for _ in range(1000):
        users, _total, resume = win32net.NetUserEnum(None, 1, 0, resume)
        for u in users:
            name = str(u.get("name") or "")
            items["user:" + name.lower()] = {"kind": "user", "name": name,
                                             "disabled": bool(int(u.get("flags") or 0) & UF_ACCOUNTDISABLE),
                                             "priv": USER_PRIV.get(u.get("priv"), str(u.get("priv"))),
                                             "comment": clean(u.get("comment"), 200)}
        if not resume:
            break
    for sid_text, kind in TRACKED_GROUPS:
        try:
            group, _dom, _typ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid_text))
            resume = 0
            for _ in range(1000):
                members, _total, resume = win32net.NetLocalGroupGetMembers(None, group, 3, resume)
                for m in members:
                    name = str(m.get("domainandname") or "")
                    items[f"{kind}:{name.lower()}"] = {"kind": kind, "name": name, "group": group}
                if not resume:
                    break
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{sid_text}: {describe_error(exc)}")
    return {"local_users": items}, ({"local_users": "; ".join(errors)} if errors else {})


SHARE_TYPES = {0: "disk", 1: "print_queue", 2: "device", 3: "ipc"}


def share_type_name(t: int) -> str:
    t = int(t or 0) & 0xFFFFFFFF
    name = SHARE_TYPES.get(t & 0xFF, f"type_{t & 0xFF}")
    if t & 0x80000000:
        name += "|special"
    if t & 0x40000000:
        name += "|temporary"
    return name


def collect_shares(opts: dict) -> tuple[dict, dict]:
    import win32net
    items: dict[str, dict] = {}
    resume = 0
    for _ in range(1000):
        shares, _total, resume = win32net.NetShareEnum(None, 1, resume)
        for s in shares:
            name = str(s.get("netname") or "")
            items[name.lower()] = {"name": name, "type": share_type_name(s.get("type")),
                                   "remark": clean(s.get("remark"), 300)}
        if not resume:
            break
    return {"shares": items}, {}


# --------------------------------------------------------------------------- hosts file
HOSTS_FILE_KEY = "#file"


def hosts_path() -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, r"System32\drivers\etc\hosts")


def parse_hosts(text: str) -> dict:
    entries: dict[str, dict] = {}
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        norm = " ".join(parts)
        entries[norm.lower()] = {"line": clean(norm, 500), "ip": parts[0], "names": parts[1:51]}
    return entries


def collect_hosts(opts: dict) -> tuple[dict, dict]:
    path = opts.get("hosts_path") or hosts_path()
    try:
        with open(path, "rb") as fh:
            raw = fh.read(4 * 1024 * 1024)
    except FileNotFoundError:
        return {"hosts_file": {}}, {"hosts_file": "hosts file not found"}
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16", "replace")
    else:
        text = raw.decode("utf-8-sig", "replace")
    entries = parse_hosts(text)
    # pseudo item for the whole file (host lines never start with '#'): hash / size changes show up in `changed`
    entries[HOSTS_FILE_KEY] = {"path": path, "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
    return {"hosts_file": entries}, {}


# --------------------------------------------------------------------------- Defender exclusions (read-only)
DEFENDER_KEYS = (
    (r"SOFTWARE\Microsoft\Windows Defender\Exclusions", ("Paths", "Extensions", "Processes", "IpAddresses",
                                                         "TemporaryPaths")),
    (r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions", ("Paths", "Extensions", "Processes",
                                                                  "IpAddresses")),
)


def collect_defender(opts: dict) -> tuple[dict, dict]:
    """READ-ONLY registry read of Defender exclusions (access denied is normal without admin rights)."""
    if winreg is None:
        raise CollectorError("winreg not available")
    items: dict[str, dict] = {}
    denied: list[str] = []
    for base, kinds in DEFENDER_KEYS:
        policy = "Policies" in base
        for kind in kinds:
            location = f"HKLM\\{base}\\{kind}"
            try:
                key = _open_key(winreg.HKEY_LOCAL_MACHINE, f"{base}\\{kind}")
            except OSError as exc:
                if getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                    denied.append(location)
                continue
            try:
                for vname, _data, _vtype in _enum_values(key):
                    items[f"{'policy:' if policy else ''}{kind}:{vname}".lower()] = {
                        "kind": kind, "name": clean(vname, 500), "policy": policy, "location": location}
            finally:
                winreg.CloseKey(key)
    errors = {}
    if denied:
        errors["defender_exclusions"] = (f"access denied to {len(denied)} exclusion key(s) "
                                         "(normal without administrator rights)")
    return {"defender_exclusions": items}, errors


# --------------------------------------------------------------------------- BITS jobs
BITS_STATES = {0: "queued", 1: "connecting", 2: "transferring", 3: "suspended", 4: "error", 5: "transient_error",
               6: "transferred", 7: "acknowledged", 8: "cancelled"}
BITS_TYPES = {0: "download", 1: "upload", 2: "upload_reply"}


def _time_epoch(value: Any) -> float:
    """pywintypes / datetime time -> epoch seconds (naive values are UTC FILETIMEs); 0.0 if unknown."""
    if value is None:
        return 0.0
    try:
        import datetime as _dt
        if isinstance(value, _dt.datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=_dt.timezone.utc)
            epoch = value.timestamp()
        else:
            epoch = float(value)
    except (TypeError, ValueError, OverflowError, OSError):
        return 0.0
    return epoch if epoch > 0 else 0.0


def service_running(name: str) -> Optional[bool]:
    """``True`` if the service is not stopped (running / pending), ``False`` if stopped, ``None`` if unknown."""
    try:
        import win32service
    except ImportError:
        return None
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        try:
            handle = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_STATUS)
            try:
                state = win32service.QueryServiceStatus(handle)[1]
            finally:
                win32service.CloseServiceHandle(handle)
        finally:
            win32service.CloseServiceHandle(scm)
    except Exception:  # noqa: BLE001 - not installed / access denied
        return None
    return state != win32service.SERVICE_STOPPED


def collect_bits(opts: dict) -> tuple[dict, dict]:
    """BITS jobs via the BITS COM API (activates - i.e. starts - the BITS service if it is stopped)."""
    try:
        from win32com.bits import bits  # noqa: F401
    except ImportError:
        return _bits_powershell(opts)
    all_users = bool(opts.get("bits_all_users")) and bool(opts.get("is_admin"))

    def work():
        import pythoncom
        from win32com.bits import bits as b
        bcm = pythoncom.CoCreateInstance(b.CLSID_BackgroundCopyManager, None, pythoncom.CLSCTX_LOCAL_SERVER,
                                         b.IID_IBackgroundCopyManager)
        note = ""
        try:
            jobs = bcm.EnumJobs(b.BG_JOB_ENUM_ALL_USERS if all_users else 0)
        except Exception as exc:  # noqa: BLE001 - all-users enumeration needs admin rights
            if not all_users:
                raise
            note = f"all-users enumeration failed ({describe_error(exc)}); current user only"
            jobs = bcm.EnumJobs(0)
        items: dict[str, dict] = {}
        for job in jobs:
            try:
                jid = str(job.GetId())
                item: dict[str, Any] = {"id": jid, "name": clean(job.GetDisplayName(), 300),
                                        "state": BITS_STATES.get(job.GetState(), str(job.GetState())),
                                        "type": BITS_TYPES.get(job.GetType(), str(job.GetType())),
                                        "owner": clean(job.GetOwner(), 200), "created": ""}
                try:
                    item["created"] = iso(_time_epoch(job.GetTimes()[0]))
                except Exception:  # noqa: BLE001
                    pass
                files = []
                try:
                    for f in job.EnumFiles():
                        files.append({"remote": clean(f.GetRemoteName(), 1000), "local": clean(f.GetLocalName(), 500)})
                        if len(files) >= 50:
                            break
                except Exception:  # noqa: BLE001
                    pass
                item["files"] = files
                try:
                    job2 = job.QueryInterface(b.IID_IBackgroundCopyJob2)
                    prog, params = job2.GetNotifyCmdLine()
                    item["notify_cmd"] = clean(f"{prog or ''} {params or ''}".strip())
                except Exception:  # noqa: BLE001
                    item["notify_cmd"] = ""
                items[jid.lower()] = item
            except Exception:  # noqa: BLE001
                continue
        return items, note

    items, note = com_call(work)
    return {"bits_jobs": items}, ({"bits_jobs": note} if note else {})


def _bits_powershell(opts: dict) -> tuple[dict, dict]:
    import json

    from adapt.core import utils
    script = ("Get-BitsTransfer -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ id = [string]$_.JobId; "
              "name = $_.DisplayName; state = [string]$_.JobState; type = [string]$_.TransferType; "
              "owner = $_.OwnerAccount; created = $_.CreationTime.ToUniversalTime().ToString('o'); "
              "files = @($_.FileList | ForEach-Object { [pscustomobject]@{ "
              "remote = $_.RemoteName; local = $_.LocalName } }) } } | ConvertTo-Json -Depth 4 -Compress")
    res = utils.run_powershell(script, timeout=float(opts.get("timeout") or 20))
    if res.timed_out:
        raise CollectorError("Get-BitsTransfer timed out")
    text = (res.stdout or "").strip()
    items: dict[str, dict] = {}
    if text:
        data = json.loads(text)
        for j in data if isinstance(data, list) else [data]:
            jid = str(j.get("id") or "")
            if jid:
                created = ""
                try:
                    import datetime as _dt
                    created = iso(_time_epoch(_dt.datetime.fromisoformat(str(j.get("created") or ""))))
                except (TypeError, ValueError):
                    pass
                items[jid.lower()] = {"id": jid, "name": clean(j.get("name"), 300), "state": str(j.get("state")),
                                      "type": str(j.get("type")), "owner": clean(j.get("owner"), 200),
                                      "created": created, "files": j.get("files") or [], "notify_cmd": ""}
    elif res.returncode:
        raise CollectorError(clean(res.stderr or "Get-BitsTransfer failed", 300))
    return {"bits_jobs": items}, {}


# --------------------------------------------------------------------------- registry of collectors
COLLECTORS: tuple[Collector, ...] = (
    Collector("services", ("services", "drivers"), collect_services),
    Collector("scheduled_tasks", ("scheduled_tasks",), collect_scheduled_tasks),
    Collector("wmi_subscriptions", ("wmi_subscriptions",), collect_wmi),
    Collector("startup_items", ("startup_items",), collect_startup),
    Collector("named_pipes", ("named_pipes",), collect_pipes, volatile=True),
    Collector("local_users", ("local_users",), collect_users),
    Collector("listening_ports", ("listening_ports",), collect_ports, volatile=True),
    Collector("shares", ("shares",), collect_shares),
    Collector("hosts_file", ("hosts_file",), collect_hosts),
    Collector("defender_exclusions", ("defender_exclusions",), collect_defender),
    Collector("bits_jobs", ("bits_jobs",), collect_bits),
)


def collectors_for(categories: Iterable[str]) -> list[Collector]:
    wanted = set(categories)
    return [c for c in COLLECTORS if wanted & set(c.categories)]


def run_collector(collector: Collector, opts: dict) -> tuple[dict, dict, float]:
    """Run one collector; returns ``(data, errors, seconds)``; raises :class:`CollectorError` on failure."""
    t0 = time.perf_counter()
    try:
        data, errors = collector.func(opts)
    except CollectorError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise CollectorError(describe_error(exc)) from None
    return data, errors, time.perf_counter() - t0
