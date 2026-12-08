"""Enhanced logging - temporarily switches on the Windows logging ADAPT relies on.

Before the sample starts (order 1, administrator only) the plugin enables

* PowerShell script block logging (4104) and module logging (4103) through the
  machine policy keys,
* the command line in process creation events (4688,
  ``ProcessCreationIncludeCmdLine_Enabled``),
* *success* auditing of a few advanced audit subcategories through ``auditpol``
  using locale-independent subcategory GUIDs: Process Creation (4688), Other
  Object Access Events (4698 scheduled tasks), Security System Extension (4697
  services), User Account Management (4720) and Security Group Management
  (4732); the failure flag is kept as it is,
* event channels that are disabled by default (``wevtutil sl <channel>
  /e:true``): DNS client and task scheduler operational logs.

Crash safety: every original value is written to a JSON backup file (default
``<user data dir>/enhanced_logging_backup.json``) *before* the first change.
``stop()`` restores the exact original state and deletes the backup. If ADAPT
dies in between, an ``atexit`` handler restores on interpreter exit, and the
next elevated run finds the stale backup and restores it before changing
anything. Settings whose original state cannot be read are never changed.

All system access goes through a backend object (:class:`SystemBackend`) so the
logic is testable with a fake backend. Defender, AMSI, the firewall and UAC are
never touched.
"""

from __future__ import annotations

import atexit
import csv
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Optional

from adapt.core import paths
from adapt.core.models import now_iso
from adapt.core.plugin import DynamicMonitor, PluginOption, PluginSkipped, PluginUnavailable
from adapt.core.utils import run_command

try:  # Windows only
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore[assignment]

try:
    from adapt.plugins.dynamic import _evtquery
except Exception:  # pragma: no cover - pywin32 missing
    _evtquery = None  # type: ignore[assignment]

try:
    import psutil
except Exception:  # pragma: no cover - optional
    psutil = None  # type: ignore[assignment]


# registry value types (winreg constants, defined locally so the module imports everywhere)
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11

PS_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell"
AUDIT_POLICY_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"

#: (option, key below HKLM, value name, type, data, label)
REGISTRY_TARGETS: list[tuple[str, str, str, int, Any, str]] = [
    ("scriptblock_logging", PS_POLICY_KEY + r"\ScriptBlockLogging", "EnableScriptBlockLogging", REG_DWORD, 1,
     "PowerShell script block logging (4104)"),
    ("module_logging", PS_POLICY_KEY + r"\ModuleLogging", "EnableModuleLogging", REG_DWORD, 1,
     "PowerShell module logging (4103)"),
    ("module_logging", PS_POLICY_KEY + r"\ModuleLogging\ModuleNames", "*", REG_SZ, "*",
     "PowerShell module logging for all modules"),
    ("process_cmdline", AUDIT_POLICY_KEY, "ProcessCreationIncludeCmdLine_Enabled", REG_DWORD, 1,
     "command line in process creation events (4688)"),
]

_GUID_TAIL = "-69AE-11D9-BED3-505054503030}"
#: (subcategory GUID, English name) - GUIDs are identical on every Windows language
AUDIT_SUBCATEGORIES: list[tuple[str, str]] = [
    ("{0CCE922B" + _GUID_TAIL, "Process Creation"),
    ("{0CCE9227" + _GUID_TAIL, "Other Object Access Events"),
    ("{0CCE9211" + _GUID_TAIL, "Security System Extension"),
    ("{0CCE9235" + _GUID_TAIL, "User Account Management"),
    ("{0CCE9237" + _GUID_TAIL, "Security Group Management"),
]

DEFAULT_CHANNELS = [
    "Microsoft-Windows-DNS-Client/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
]

BACKUP_TOOL = "ADAPT enhanced_logging"
BACKUP_VERSION = 1
BACKUP_FILE_NAME = "enhanced_logging_backup.json"

_GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
_ENABLED_RE = re.compile(r"^\s*enabled\s*:\s*(true|false)\s*$", re.I | re.M)

_LOCK = threading.RLock()
#: backup files currently owned by a running plugin instance of *this* process
_ACTIVE: dict[str, str] = {}


class BackendError(Exception):
    """A system call of the backend failed."""


# ---------------------------------------------------------------------------
# parsers (pure functions, unit tested)
# ---------------------------------------------------------------------------


def decode_text(raw: bytes) -> str:
    """Decode a tool output / file of unknown encoding (UTF-16 with or without BOM, UTF-8, ANSI)."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("mbcs" if os.name == "nt" else "latin-1", "replace")


def parse_auditpol_backup(text: str) -> dict[str, tuple[bool, bool]]:
    """``auditpol /backup`` CSV -> {GUID (upper): (success, failure)}.

    Uses the numeric *Setting Value* column (0 none, 1 success, 2 failure,
    3 both) which, unlike the inclusion text, is not localised.
    """
    out: dict[str, tuple[bool, bool]] = {}
    for row in csv.reader(io.StringIO(text)):
        cells = [c.strip() for c in row]
        guid = next((c for c in cells if _GUID_RE.match(c)), "")
        if not guid or not cells:
            continue
        value = cells[-1]
        if not value.isdigit() or int(value) > 3:
            continue
        number = int(value)
        out[guid.upper()] = (bool(number & 1), bool(number & 2))
    return out


def parse_auditpol_report(text: str) -> dict[str, tuple[bool, bool]]:
    """``auditpol /get /subcategory:{GUID} /r`` CSV -> {GUID: (success, failure)} (English text only)."""
    out: dict[str, tuple[bool, bool]] = {}
    for row in csv.reader(io.StringIO(text)):
        cells = [c.strip() for c in row]
        for i, cell in enumerate(cells):
            if not _GUID_RE.match(cell) or i + 1 >= len(cells):
                continue
            setting = cells[i + 1].lower()
            if setting == "no auditing":
                out[cell.upper()] = (False, False)
            elif setting == "success and failure":
                out[cell.upper()] = (True, True)
            elif setting == "success":
                out[cell.upper()] = (True, False)
            elif setting == "failure":
                out[cell.upper()] = (False, True)
            break
    return out


def parse_wevtutil_enabled(text: str) -> Optional[bool]:
    """``wevtutil gl <channel>`` output -> enabled flag (None if not found)."""
    match = _ENABLED_RE.search(text or "")
    if not match:
        return None
    return match.group(1).lower() == "true"


def audit_text(success: bool, failure: bool) -> str:
    if success and failure:
        return "Success and Failure"
    if success:
        return "Success"
    if failure:
        return "Failure"
    return "No Auditing"


def show_value(vtype: Optional[int], data: Any) -> str:
    if isinstance(data, dict) and "hex" in data:
        data = bytes.fromhex(str(data["hex"]))
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data[:16]).hex()
        return f"hex:{text}{'...' if len(data) > 16 else ''}"
    if isinstance(data, (list, tuple)):
        return "[" + ", ".join(repr(str(x)) for x in data) + "]"
    if vtype in (REG_SZ, REG_EXPAND_SZ) or isinstance(data, str):
        return repr(str(data))
    return str(data)


def encode_data(data: Any) -> Any:
    """Registry data -> JSON serialisable value."""
    if isinstance(data, (bytes, bytearray)):
        return {"hex": bytes(data).hex()}
    if isinstance(data, tuple):
        return list(data)
    return data


def decode_data(data: Any) -> Any:
    if isinstance(data, dict) and "hex" in data:
        return bytes.fromhex(str(data["hex"]))
    return data


def same_value(current: Optional[tuple[int, Any]], vtype: int, data: Any) -> bool:
    if current is None:
        return False
    ctype, cdata = current
    if ctype != vtype:
        return False
    if vtype in (REG_DWORD, REG_QWORD):
        try:
            return int(cdata) == int(data)
        except (TypeError, ValueError):
            return False
    return cdata == data


# ---------------------------------------------------------------------------
# backup file
# ---------------------------------------------------------------------------


def write_backup(path: Path, data: dict) -> None:
    """Atomically write the backup JSON (temp file + ``os.replace``)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:  # pragma: no cover - exotic file systems
            pass
    os.replace(tmp, path)


def read_backup(path: Path) -> dict:
    """Load a backup file; ``ValueError`` if it is not a valid ADAPT backup."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("tool") != BACKUP_TOOL:
        raise ValueError("not an ADAPT enhanced logging backup")
    for key in ("registry", "created_keys", "audit", "channels"):
        if not isinstance(data.get(key, []), list):
            raise ValueError(f"invalid '{key}' section")
    return data


def backup_is_empty(data: dict) -> bool:
    return not any(data.get(key) for key in ("registry", "created_keys", "audit", "channels"))


def restore_backup(backend: Any, data: dict) -> tuple[list[str], list[str], Optional[dict]]:
    """Restore everything recorded in ``data``.

    Returns ``(restored, errors, remaining)``; ``remaining`` is a backup dict
    holding only the items that could not be restored (None when everything
    was restored). Restoring is idempotent - items that were never applied are
    simply set to their (unchanged) original value again.
    """
    restored: list[str] = []
    errors: list[str] = []
    remaining = {key: value for key, value in data.items()
                 if key not in ("registry", "created_keys", "audit", "channels")}
    remaining.update({"registry": [], "created_keys": [], "audit": [], "channels": []})

    for item in data.get("channels") or []:
        channel = str(item.get("channel", ""))
        enabled = bool(item.get("enabled"))
        try:
            backend.channel_set(channel, enabled)
            restored.append(f"channel: {channel} {'enabled' if enabled else 'disabled'} again")
        except Exception as exc:
            errors.append(f"channel: cannot restore {channel}: {exc}")
            remaining["channels"].append(item)

    for item in data.get("audit") or []:
        guid, label = str(item.get("guid", "")), str(item.get("name") or item.get("guid", ""))
        success, failure = bool(item.get("success")), bool(item.get("failure"))
        try:
            backend.audit_set(guid, success, failure)
            restored.append(f"audit: {label} restored to {audit_text(success, failure)}")
        except Exception as exc:
            errors.append(f"audit: cannot restore {label}: {exc}")
            remaining["audit"].append(item)

    for item in data.get("registry") or []:
        key, name = str(item.get("key", "")), str(item.get("name", ""))
        where = f"HKLM\\{key}\\{name}"
        try:
            if item.get("existed"):
                backend.reg_set(key, name, int(item.get("type") or REG_SZ), decode_data(item.get("data")))
                restored.append(f"registry: {where} restored to {show_value(item.get('type'), item.get('data'))}")
            else:
                backend.reg_delete_value(key, name)
                restored.append(f"registry: {where} removed (was not set)")
        except Exception as exc:
            errors.append(f"registry: cannot restore {where}: {exc}")
            remaining["registry"].append(item)

    for key in reversed([str(k) for k in data.get("created_keys") or []]):
        try:
            if backend.reg_delete_key_if_empty(key):
                restored.append(f"registry: removed key HKLM\\{key}")
            else:
                restored.append(f"registry: kept key HKLM\\{key} (not empty)")
                if remaining["registry"]:  # a value below it could not be removed - retry later
                    remaining["created_keys"].insert(0, key)
        except Exception as exc:
            errors.append(f"registry: cannot remove key HKLM\\{key}: {exc}")
            remaining["created_keys"].insert(0, key)

    return restored, errors, (None if backup_is_empty(remaining) else remaining)


def _process_create_time(pid: int) -> Optional[float]:
    if psutil is None:
        return None
    try:
        return float(psutil.Process(pid).create_time())
    except Exception:
        return None


def owner_alive(pid: int, create_time: Any) -> bool:
    """True if the process that wrote a backup is still running (PID + creation time match)."""
    if not pid or psutil is None:
        return False
    try:
        proc = psutil.Process(int(pid))
        if not proc.is_running():
            return False
        if create_time in (None, ""):
            return True  # cannot verify - be conservative and assume it is the owner
        return abs(proc.create_time() - float(create_time)) < 2.0
    except Exception:
        return False


def _path_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


# ---------------------------------------------------------------------------
# real backend
# ---------------------------------------------------------------------------


def _cmd_error(name: str, result: Any) -> str:
    if getattr(result, "timed_out", False):
        return f"{name} timed out"
    text = (result.stderr or result.stdout or "").strip().replace("\r", " ").replace("\n", " ")
    return f"{name} failed (exit code {result.returncode}){': ' + text[:200] if text else ''}"


class SystemBackend:
    """Real system access (HKLM registry, auditpol, wevtutil). Never used by the unit tests."""

    timeout = 30.0

    def __init__(self) -> None:
        if winreg is None or os.name != "nt":
            raise BackendError("enhanced logging requires Windows")
        system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        self.auditpol = shutil.which("auditpol.exe") or str(system32 / "auditpol.exe")
        self.wevtutil = shutil.which("wevtutil.exe") or str(system32 / "wevtutil.exe")

    # ------------------------------------------------------------ registry
    @staticmethod
    def _open(key: str, write: bool = False):
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        if write:
            access |= winreg.KEY_SET_VALUE
        return winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0, access)

    def reg_key_exists(self, key: str) -> bool:
        try:
            with self._open(key):
                return True
        except FileNotFoundError:
            return False

    def reg_get(self, key: str, name: str) -> Optional[tuple[int, Any]]:
        try:
            with self._open(key) as handle:
                data, vtype = winreg.QueryValueEx(handle, name)
                return int(vtype), data
        except FileNotFoundError:
            return None

    def reg_set(self, key: str, name: str, vtype: int, data: Any) -> None:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as handle:
            winreg.SetValueEx(handle, name, 0, int(vtype), data)

    def reg_delete_value(self, key: str, name: str) -> None:
        try:
            with self._open(key, write=True) as handle:
                winreg.DeleteValue(handle, name)
        except FileNotFoundError:
            pass

    def reg_create_key(self, key: str) -> None:
        winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0,
                           winreg.KEY_READ | winreg.KEY_WOW64_64KEY).Close()

    def reg_delete_key_if_empty(self, key: str) -> bool:
        """Delete ``key`` if it has neither values nor subkeys; True if gone afterwards."""
        try:
            with self._open(key) as handle:
                subkeys, values, _modified = winreg.QueryInfoKey(handle)
        except FileNotFoundError:
            return True
        if subkeys or values:
            return False
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, key, winreg.KEY_WOW64_64KEY, 0)
        return True

    # --------------------------------------------------------------- audit
    def _audit_backup(self) -> dict[str, tuple[bool, bool]]:
        folder = tempfile.mkdtemp(prefix="adapt_auditpol_")
        try:
            target = os.path.join(folder, "audit.csv")
            result = run_command([self.auditpol, "/backup", "/file:" + target], timeout=self.timeout)
            if not result.ok or not os.path.isfile(target):
                raise BackendError(_cmd_error("auditpol /backup", result))
            with open(target, "rb") as fh:
                return parse_auditpol_backup(decode_text(fh.read()))
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def audit_get(self, guids: Iterable[str]) -> dict[str, tuple[bool, bool]]:
        """Current (success, failure) flags of the given subcategories (unknown ones are omitted)."""
        wanted = [g.upper() for g in guids]
        states: dict[str, tuple[bool, bool]] = {}
        errors: list[str] = []
        try:
            states.update(self._audit_backup())
        except BackendError as exc:
            errors.append(str(exc))
        for guid in wanted:
            if guid in states:
                continue
            result = run_command([self.auditpol, "/get", "/subcategory:" + guid, "/r"], timeout=self.timeout)
            if not result.ok:
                errors.append(_cmd_error("auditpol /get", result))
                break
            states.update(parse_auditpol_report(result.stdout))
        found = {guid: states[guid] for guid in wanted if guid in states}
        if not found and errors:
            raise BackendError("; ".join(errors))
        return found

    def audit_set(self, guid: str, success: bool, failure: bool) -> None:
        result = run_command([self.auditpol, "/set", "/subcategory:" + guid,
                              "/success:" + ("enable" if success else "disable"),
                              "/failure:" + ("enable" if failure else "disable")], timeout=self.timeout)
        if not result.ok:
            raise BackendError(_cmd_error("auditpol /set", result))

    # ------------------------------------------------------------ channels
    def channel_get(self, channel: str) -> Optional[bool]:
        if _evtquery is not None:
            try:
                state = _evtquery.channel_enabled(channel)
            except Exception:
                state = None
            if state is not None:
                return state
        result = run_command([self.wevtutil, "gl", channel], timeout=self.timeout)
        if not result.ok:
            raise BackendError(_cmd_error("wevtutil gl", result))
        return parse_wevtutil_enabled(result.stdout)

    def channel_set(self, channel: str, enabled: bool) -> None:
        result = run_command([self.wevtutil, "sl", channel, "/e:" + ("true" if enabled else "false"), "/q:true"],
                             timeout=self.timeout)
        if not result.ok:
            raise BackendError(_cmd_error("wevtutil sl", result))


# ---------------------------------------------------------------------------
# plugin
# ---------------------------------------------------------------------------


def _new_state() -> dict[str, Any]:
    return {"changed": [], "restored": [], "errors": [], "already_enabled": [], "backup_file": "",
            "stale_backup_restored": False}


class EnhancedLogging(DynamicMonitor):
    name = "enhanced_logging"
    title = "Enhanced logging"
    description = ("Temporarily enables PowerShell script block/module logging, command lines in process creation "
                   "events, a few audit policies and disabled event channels while the sample runs; everything is "
                   "backed up first and restored exactly afterwards (also after a crash). Requires administrator "
                   "rights.")
    order = 1
    requires_admin = True
    enabled_by_default = True
    options = [
        PluginOption("scriptblock_logging", "bool", True, "PowerShell script block logging",
                     "Enable the EnableScriptBlockLogging machine policy (event 4104)"),
        PluginOption("module_logging", "bool", True, "PowerShell module logging",
                     "Enable the EnableModuleLogging machine policy for all modules (event 4103)"),
        PluginOption("process_cmdline", "bool", True, "Command lines in process creation events",
                     "Set ProcessCreationIncludeCmdLine_Enabled so Security 4688 events contain the command line"),
        PluginOption("audit_policies", "bool", True, "Audit policies",
                     "Enable success auditing for Process Creation, Other Object Access Events, Security System "
                     "Extension, User Account Management and Security Group Management (auditpol, by GUID)"),
        PluginOption("channels", "list", list(DEFAULT_CHANNELS), "Event channels to enable",
                     "Event log channels switched on for the analysis (wevtutil sl <channel> /e:true)"),
        PluginOption("backup_path", "path", "", "Backup file",
                     "JSON file holding the original settings until they are restored "
                     "(empty = enhanced_logging_backup.json in the ADAPT user data folder)"),
    ]

    def __init__(self, config):
        super().__init__(config)
        #: system access object; tests inject a fake backend here (None -> SystemBackend)
        self.backend: Any = None
        self._backend: Any = None
        self._backup: Optional[dict] = None
        self._backup_file: Optional[Path] = None
        self._active = False
        self._instance = uuid.uuid4().hex
        self._state = _new_state()

    # ------------------------------------------------------------ plugin api
    def check_available(self, ctx=None) -> tuple[bool, str]:
        if self.backend is None and (winreg is None or os.name != "nt"):
            return False, "enhanced logging requires Windows"
        return True, ""

    def backup_path(self) -> Path:
        configured = str(self.opt("backup_path") or "").strip()
        if configured:
            return Path(os.path.expandvars(os.path.expanduser(configured)))
        return paths.user_data_dir() / BACKUP_FILE_NAME

    def start(self, ctx) -> None:
        self._state = _new_state()
        path = self.backup_path()
        self._state["backup_file"] = str(path)
        ctx.report.dynamic[self.name] = self._state
        backend = self.backend
        if backend is None:
            if not getattr(ctx, "is_admin", False):
                raise PluginUnavailable("requires administrator privileges")
            try:
                backend = SystemBackend()
            except BackendError as exc:
                raise PluginUnavailable(str(exc))
        self._backend = backend
        key = _path_key(path)
        with _LOCK:
            if key in _ACTIVE:
                raise PluginSkipped("enhanced logging is already active for another analysis in this ADAPT process")
            if path.exists() and not self._recover_stale(ctx, path):
                raise PluginUnavailable("logging settings left over by a previous run could not be restored "
                                        "(see report errors) - no new changes were made")
            plan = self._plan()
            if backup_is_empty(plan):
                self.log.info("All requested logging settings are already enabled - nothing to change")
                return
            backup = {"tool": BACKUP_TOOL, "version": BACKUP_VERSION, "created": now_iso(), "pid": os.getpid(),
                      "process_create_time": _process_create_time(os.getpid()), "instance": self._instance}
            backup.update(plan)
            try:
                write_backup(path, backup)
            except OSError as exc:
                self._error(f"cannot write backup file {path}: {exc}")
                raise PluginUnavailable(f"cannot write the settings backup ({exc}) - nothing was changed")
            _ACTIVE[key] = self._instance
            self._backup, self._backup_file, self._active = backup, path, True
        atexit.register(self._atexit_restore)
        try:
            self._apply(plan)
        except Exception as exc:  # pragma: no cover - _apply guards every single item
            self._error(f"applying settings failed: {exc}")
            self._restore_active(ctx)
            raise PluginUnavailable(f"applying settings failed: {exc}")
        self.log.info("Enhanced logging: %d setting(s) changed, %d already enabled, %d error(s)",
                      len(self._state["changed"]), len(self._state["already_enabled"]), len(self._state["errors"]))

    def stop(self, ctx) -> None:
        self._restore_active(ctx)

    def collect(self, ctx) -> None:
        ctx.report.dynamic[self.name] = self._state

    # -------------------------------------------------------------- helpers
    def _error(self, message: str) -> None:
        if message not in self._state["errors"] and len(self._state["errors"]) < 100:
            self._state["errors"].append(message)
        self.log.warning("%s", message)

    def _recover_stale(self, ctx, path: Path) -> bool:
        """Restore a backup left behind by an interrupted run. False if it could not be fully restored."""
        try:
            data = read_backup(path)
        except (OSError, ValueError) as exc:
            target = path.with_name(f"{path.name}.corrupt-{time.strftime('%Y%m%d-%H%M%S')}")
            try:
                os.replace(path, target)
                where = f"renamed to {target.name}"
            except OSError as move_exc:
                self._error(f"stale backup {path} is unreadable ({exc}) and cannot be moved ({move_exc})")
                return False
            self._error(f"stale backup {path} is unreadable ({exc}); {where} - its settings were not restored")
            return True
        owner = int(data.get("pid") or 0)
        if owner and owner != os.getpid() and owner_alive(owner, data.get("process_create_time")):
            raise PluginSkipped(f"enhanced logging is managed by another running ADAPT instance (PID {owner})")
        self.log.warning("Found the logging-settings backup of an interrupted ADAPT run (%s, created %s) - "
                         "restoring it first", path, data.get("created", "?"))
        restored, errors, remaining = restore_backup(self._backend, data)
        self._state["restored"].extend("previous run: " + text for text in restored)
        for message in errors:
            self._error("previous run: " + message)
        if remaining is None:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                self._error(f"cannot delete restored backup {path}: {exc}")
                return False
            self._state["stale_backup_restored"] = True
            ctx.report.add_warning("enhanced_logging: restored Windows logging settings left over by an "
                                   "interrupted previous ADAPT run")
            return True
        try:
            write_backup(path, remaining)
        except OSError as exc:
            self._error(f"cannot update backup file {path}: {exc}")
        return False

    def _missing_keys(self, key: str) -> list[str]:
        """Keys (parent first) that do not exist yet on the way to ``key``."""
        parts = key.split("\\")
        for depth in range(1, len(parts) + 1):
            if not self._backend.reg_key_exists("\\".join(parts[:depth])):
                return ["\\".join(parts[:d]) for d in range(depth, len(parts) + 1)]
        return []

    def _plan(self) -> dict[str, list]:
        backend, already = self._backend, self._state["already_enabled"]
        plan: dict[str, list] = {"registry": [], "created_keys": [], "audit": [], "channels": []}

        for option, key, name, vtype, data, label in REGISTRY_TARGETS:
            if not self.opt(option):
                continue
            where = f"HKLM\\{key}\\{name}"
            try:
                current = backend.reg_get(key, name)
                if same_value(current, vtype, data):
                    already.append(f"registry: {where} = {show_value(vtype, data)}")
                    continue
                missing = self._missing_keys(key)
            except Exception as exc:
                self._error(f"registry: cannot read {where} ({exc}) - not changed")
                continue
            for item in missing:
                if item not in plan["created_keys"]:
                    plan["created_keys"].append(item)
            plan["registry"].append({
                "hive": "HKLM", "key": key, "name": name, "existed": current is not None,
                "type": current[0] if current is not None else None,
                "data": encode_data(current[1]) if current is not None else None,
                "new_type": vtype, "new_data": data, "label": label,
            })

        if self.opt("audit_policies"):
            try:
                states = backend.audit_get([guid for guid, _ in AUDIT_SUBCATEGORIES]) or {}
                states = {str(k).upper(): v for k, v in states.items()}
            except Exception as exc:
                self._error(f"audit: cannot read the audit policy ({exc}) - audit settings not changed")
                states = None
            for guid, label in AUDIT_SUBCATEGORIES if states is not None else []:
                state = states.get(guid.upper())
                if state is None:
                    self._error(f"audit: state of '{label}' {guid} unknown - not changed")
                    continue
                success, failure = bool(state[0]), bool(state[1])
                if success:
                    already.append(f"audit: {label} ({audit_text(success, failure)})")
                    continue
                plan["audit"].append({"guid": guid, "name": label, "success": success, "failure": failure})

        for channel in [str(c).strip() for c in (self.opt("channels") or []) if str(c).strip()]:
            try:
                enabled = backend.channel_get(channel)
            except Exception as exc:
                self._error(f"channel: cannot read {channel} ({exc}) - not changed")
                continue
            if enabled is None:
                self._error(f"channel: state of {channel} unknown - not changed")
            elif enabled:
                already.append(f"channel: {channel}")
            elif not any(item["channel"].lower() == channel.lower() for item in plan["channels"]):
                plan["channels"].append({"channel": channel, "enabled": False})
        return plan

    def _apply(self, plan: dict[str, list]) -> None:
        backend, changed = self._backend, self._state["changed"]
        for key in plan["created_keys"]:
            try:
                backend.reg_create_key(key)
                changed.append(f"registry: created key HKLM\\{key}")
            except Exception as exc:
                self._error(f"registry: cannot create key HKLM\\{key}: {exc}")
        for item in plan["registry"]:
            where = f"HKLM\\{item['key']}\\{item['name']}"
            try:
                backend.reg_set(item["key"], item["name"], item["new_type"], item["new_data"])
                was = show_value(item["type"], item["data"]) if item["existed"] else "not set"
                changed.append(f"registry: {where} = {show_value(item['new_type'], item['new_data'])} (was: {was})")
            except Exception as exc:
                self._error(f"registry: cannot set {where}: {exc}")
        for item in plan["audit"]:
            try:
                backend.audit_set(item["guid"], True, item["failure"])
                changed.append(f"audit: {item['name']} success auditing enabled "
                               f"(was: {audit_text(item['success'], item['failure'])})")
            except Exception as exc:
                self._error(f"audit: cannot enable {item['name']}: {exc}")
        for item in plan["channels"]:
            try:
                backend.channel_set(item["channel"], True)
                changed.append(f"channel: {item['channel']} enabled (was: disabled)")
            except Exception as exc:
                self._error(f"channel: cannot enable {item['channel']}: {exc}")

    def _owns_backup_file(self, path: Path) -> bool:
        try:
            return read_backup(path).get("instance") == self._instance
        except FileNotFoundError:
            return False
        except (OSError, ValueError):
            return True  # unreadable copy of our own file - replace/delete it

    def _restore_active(self, ctx=None) -> None:
        """Restore the settings changed by this instance (idempotent)."""
        with _LOCK:
            if not self._active:
                return
            self._active = False
            path = self._backup_file
            restored, errors, remaining = restore_backup(self._backend, self._backup or {})
            self._state["restored"].extend(restored)
            for message in errors:
                self._error(message)
            if path is not None:
                try:
                    if remaining is not None:
                        write_backup(path, remaining)
                    elif self._owns_backup_file(path):
                        path.unlink()
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    self._error(f"cannot update backup file {path}: {exc}")
                _ACTIVE.pop(_path_key(path), None)
        try:
            atexit.unregister(self._atexit_restore)
        except Exception:  # pragma: no cover
            pass
        if errors:
            message = (f"enhanced_logging: {len(errors)} logging setting(s) could not be restored - the backup is "
                       f"kept in {path} and restored by the next elevated run")
            self.log.warning(message)
            if ctx is not None:
                ctx.report.add_warning(message)
        else:
            self.log.info("Enhanced logging: restored %d setting(s)", len(restored))

    def _atexit_restore(self) -> None:
        """Interpreter exit without ``stop()`` (crash / interrupt): put the settings back."""
        try:
            self._restore_active(None)
        except Exception:  # pragma: no cover - never raise at exit
            pass
