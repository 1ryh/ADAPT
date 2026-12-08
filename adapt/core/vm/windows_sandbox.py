"""Windows Sandbox provider: a fresh, disposable Windows VM for every sample.

Windows Sandbox is part of Windows 10/11 Pro, Enterprise and Education. It has
to be switched on once by an administrator, followed by a restart::

    Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All

For every sample ADAPT writes a ``.wsb`` configuration file:

* networking off unless ``vm.networking`` is on,
* no clipboard, printer, audio or video redirection and no GPU sharing,
* ``<exchange>\\in``  mapped read-only to ``C:\\ADAPT_In``  (job, sample, adapt-cli.exe, Sysmon),
* ``<exchange>\\out`` mapped writable  to ``C:\\ADAPT_Out`` (status, results),
* ADAPT's runtime folder ``_internal`` mapped read-only to ``C:\\ADAPT\\_internal``,
* a logon command that starts ``bootstrap.cmd``, which copies ``adapt-cli.exe`` next
  to the runtime and starts the guest agent.

Opening the ``.wsb`` file starts the sandbox and signs in automatically. The
guest agent powers the sandbox off when it is done and Windows discards the
whole VM. ADAPT only ever closes a sandbox window it started itself.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional
from xml.sax.saxutils import escape as _xml_escape

from adapt.core.vm import register_provider
from adapt.core.vm.base import VMAvailability, VMError, VMJob, VMProvider
from adapt.core.vm.exchange import (ADAPT_SUBDIR, BOOTSTRAP_LOG, CONSOLE_LOG, DONE_FILE, JOB_FILE, MAX_DONE_BYTES,
                                    ExchangeError, read_json_limited)

log = logging.getLogger("adapt.vm.sandbox")

FEATURE_NAME = "Containers-DisposableClientVM"
ENABLE_COMMAND = f"Enable-WindowsOptionalFeature -Online -FeatureName {FEATURE_NAME} -All"
ENABLE_HINT = ("Run this once in an elevated PowerShell (Run as administrator) and restart Windows: " + ENABLE_COMMAND)
WSB_FILE = "adapt.wsb"
BOOTSTRAP_FILE = "bootstrap.cmd"
#: the account Windows Sandbox signs in with (also used by environment.detect_environment)
SANDBOX_USER = "WDAGUtilityAccount"
CACHE_SECONDS = 60.0

#: processes that exist while a sandbox is open: the launcher / window (client) and the VM's memory process
CLIENT_PROCESS_NAMES = frozenset({"windowssandbox.exe", "windowssandboxclient.exe",
                                  "windowssandboxremotesession.exe"})
VM_PROCESS_PREFIXES = ("vmmemwindowssandbox",)

_GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
#: states in ``wsb list`` output of a sandbox that is no longer running
_STOPPED_RE = re.compile(r"\b(?:stopped|stopping|terminated|exited|shut ?down|powered ?off)\b", re.IGNORECASE)
_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, VMAvailability]] = {}


# ============================================================ discovery helpers
def _system32() -> Path:
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    return Path(root) / "System32"


def _first_existing(candidates: list[Path]) -> Optional[str]:
    for candidate in candidates:
        try:
            # App execution aliases in WindowsApps are reparse points: lexists() sees them, exists() may not
            if os.path.lexists(candidate):
                return str(candidate)
        except (OSError, ValueError):
            continue
    return None


def find_launcher() -> Optional[str]:
    """``WindowsSandbox.exe`` (opens a ``.wsb`` file and connects to the new sandbox)."""
    if sys.platform != "win32":
        return None
    candidates = [_system32() / "WindowsSandbox.exe"]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Microsoft" / "WindowsApps" / "WindowsSandbox.exe")
    return _first_existing(candidates) or shutil.which("WindowsSandbox.exe")


def find_wsb_cli() -> Optional[str]:
    """``wsb.exe`` - the command line of the Windows Sandbox app (Windows 11 24H2 and later)."""
    if sys.platform != "win32":
        return None
    candidates = []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Microsoft" / "WindowsApps" / "wsb.exe")
    candidates.append(_system32() / "wsb.exe")
    return _first_existing(candidates) or shutil.which("wsb.exe")


def wsb_association() -> str:
    """The file type registered for ``.wsb`` (empty when none)."""
    if sys.platform != "win32":
        return ""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, ".wsb") as key:
            value, _kind = winreg.QueryValueEx(key, "")
            return str(value or "registered")
    except OSError:
        return ""


def feature_state(timeout: float = 30.0) -> str:
    """State of the optional feature: ``enabled``, ``disabled``, ``absent`` or ``unknown`` (no admin needed)."""
    if sys.platform != "win32":
        return "absent"
    from adapt.core.utils import run_powershell

    script = (f"$f = Get-CimInstance -ClassName Win32_OptionalFeature -Filter \"Name='{FEATURE_NAME}'\" "
              "-ErrorAction SilentlyContinue; if ($f) { [int]$f.InstallState } else { 'none' }")
    res = run_powershell(script, timeout=timeout)
    text = (res.stdout or "").strip().splitlines()
    value = text[-1].strip() if text else ""
    return {"1": "enabled", "2": "disabled", "3": "absent", "none": "absent"}.get(value, "unknown")


def sandbox_processes() -> list[dict[str, Any]]:
    """Processes that belong to an open Windows Sandbox (client windows and the VM memory process)."""
    try:
        import psutil
    except ImportError:  # pragma: no cover - psutil is a hard dependency of ADAPT
        return []
    found = []
    for proc in psutil.process_iter(["pid", "name", "create_time"]):
        try:
            name = str(proc.info.get("name") or "").lower()
        except Exception:
            continue
        if name in CLIENT_PROCESS_NAMES or name.startswith(VM_PROCESS_PREFIXES):
            found.append({"pid": proc.info.get("pid"), "name": name,
                          "create_time": float(proc.info.get("create_time") or 0.0),
                          "client": name in CLIENT_PROCESS_NAMES})
    return found


def _wsb_ids(wsb: Optional[str]) -> list[str]:
    """Ids of running sandboxes reported by ``wsb list`` (24H2+). Empty when the CLI is missing."""
    if not wsb:
        return []
    from adapt.core.utils import run_command

    for args in ([wsb, "list", "--raw"], [wsb, "list"]):
        res = run_command(args, timeout=20)
        if res.timed_out:
            break
        out = res.stdout or ""
        if res.returncode == 0 or _GUID_RE.search(out):
            return _listed_ids(out)
    return []


def _listed_ids(text: str) -> list[str]:
    """Sandbox ids in ``wsb list`` output (JSON with ``--raw``, a table without), minus stopped sandboxes."""
    found: list[str] = []
    structured = False

    def walk(node: Any, depth: int = 0) -> None:
        nonlocal structured
        if depth > 8:
            return
        if isinstance(node, dict):
            fields = {str(key).lower(): value for key, value in node.items()}
            ident = fields.get("id")
            match = _GUID_RE.search(ident) if isinstance(ident, str) else None
            if match:
                structured = True
                status = fields.get("status", fields.get("state"))
                if not (isinstance(status, str) and _STOPPED_RE.search(status)):
                    found.append(match.group(0))
                return
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth + 1)

    try:
        walk(json.loads(text))
    except (ValueError, RecursionError):
        pass
    if not structured:
        # plain listing: the status follows the id on the same row or in the same block
        matches = list(_GUID_RE.finditer(text))
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            if not _STOPPED_RE.search(text[match.end():end]):
                found.append(match.group(0))
    return list(dict.fromkeys(found))


def _xml(value: Any) -> str:
    return _xml_escape(str(value), {'"': "&quot;"})


# ==================================================================== provider
@register_provider
class WindowsSandboxProvider(VMProvider):
    name = "windows_sandbox"
    title = "Windows Sandbox"
    guest_in = r"C:\ADAPT_In"
    guest_out = r"C:\ADAPT_Out"
    guest_adapt = r"C:\ADAPT"
    #: fallback location when C:\ADAPT cannot be written next to the mapped runtime folder
    guest_run_fallback = r"C:\ADAPT_Run"

    # -------------------------------------------------------------- queries
    @classmethod
    def invalidate_cache(cls) -> None:
        with _CACHE_LOCK:
            _CACHE.clear()

    def availability(self) -> VMAvailability:
        now = time.monotonic()
        with _CACHE_LOCK:
            cached = _CACHE.get(self.name)
            if cached and now - cached[0] < CACHE_SECONDS:
                return cached[1]
        try:
            result = self._check_availability()
        except Exception as exc:  # pragma: no cover - must never raise
            result = VMAvailability(False, reason=f"could not check Windows Sandbox: {exc}", hint=ENABLE_HINT,
                                    details={"enable_command": ENABLE_COMMAND})
        with _CACHE_LOCK:
            _CACHE[self.name] = (time.monotonic(), result)
        return result

    def _check_availability(self) -> VMAvailability:
        details: dict[str, Any] = {"enable_command": ENABLE_COMMAND}
        if sys.platform != "win32":
            return VMAvailability(False, reason="Windows Sandbox only exists on Windows", details=details)
        launcher, wsb, assoc = find_launcher(), find_wsb_cli(), wsb_association()
        details.update(launcher=launcher or "", wsb_cli=wsb or "", wsb_association=assoc)
        if launcher or wsb:
            details["feature_state"] = "enabled"
            return VMAvailability(True, details=details)
        state = feature_state()
        details["feature_state"] = state
        if state == "enabled":
            if assoc:
                return VMAvailability(True, details=details)
            return VMAvailability(False, reason="Windows Sandbox is enabled but Windows has not been restarted yet",
                                  hint="Restart Windows to finish enabling Windows Sandbox.", details=details)
        if state == "disabled":
            return VMAvailability(False, reason="Windows Sandbox is not enabled on this computer", hint=ENABLE_HINT,
                                  details=details)
        if state == "absent":
            return VMAvailability(False, reason="this edition of Windows has no Windows Sandbox (it needs Windows "
                                                "10/11 Pro, Enterprise or Education with virtualization enabled)",
                                  details=details)
        return VMAvailability(False, reason="Windows Sandbox was not found on this computer", hint=ENABLE_HINT,
                              details=details)

    def info(self) -> dict[str, Any]:
        return {"provider": self.name, "title": self.title, "launcher": find_launcher() or "",
                "wsb_cli": find_wsb_cli() or ""}

    def guest_paths(self, job: Optional[VMJob] = None) -> dict[str, str]:
        paths = super().guest_paths(job)
        paths["run"] = self.guest_run_fallback
        return paths

    # ------------------------------------------------------------ files
    def bootstrap_script(self, job: Optional[VMJob] = None) -> str:
        """``bootstrap.cmd``: runs at logon inside the sandbox (and does nothing anywhere else)."""
        gin, gout, gadapt, fallback = self.guest_in, self.guest_out, self.guest_adapt, self.guest_run_fallback
        log_file = f"{gout}\\{BOOTSTRAP_LOG}"
        done = f"{gout}\\{DONE_FILE}"
        lines = [
            "@echo off",
            "setlocal EnableExtensions",
            "title ADAPT - analysing a sample in this disposable sandbox",
            f'if /I not "%USERNAME%"=="{SANDBOX_USER}" goto notsandbox',
            "echo ADAPT is analysing a sample inside this disposable Windows Sandbox.",
            "echo The sandbox closes by itself when the analysis has finished - please do not close it.",
            f"echo [%DATE% %TIME%] bootstrap started as %USERNAME% on %COMPUTERNAME% >> {log_file}",
            f"set RUN={gadapt}",
            f"xcopy {gin}\\{ADAPT_SUBDIR} %RUN%\\ /E /I /Q /Y /R >> {log_file} 2>&1",
            "if exist %RUN%\\adapt-cli.exe goto run",
            f"echo [%DATE% %TIME%] could not copy ADAPT to %RUN% - using {fallback} >> {log_file}",
            f"set RUN={fallback}",
            f"mkdir %RUN% >> {log_file} 2>&1",
            f"mklink /J %RUN%\\_internal {gadapt}\\_internal >> {log_file} 2>&1",
            f"xcopy {gin}\\{ADAPT_SUBDIR} %RUN%\\ /E /I /Q /Y /R >> {log_file} 2>&1",
            ":run",
            f"echo [%DATE% %TIME%] starting the guest agent from %RUN% >> {log_file}",
            f"%RUN%\\adapt-cli.exe guest {gin}\\{JOB_FILE} --out {gout} > {gout}\\{CONSOLE_LOG} 2>&1",
            "set RC=%ERRORLEVEL%",
            f"echo [%DATE% %TIME%] guest agent exited with code %RC% >> {log_file}",
            f"if exist {done} goto end",
            # the agent could not even start (missing runtime file, blocked by antivirus, ...): tell the host
            f'echo {{"state": "error", "ok": false, "shutdown": true, "message": "the guest agent exited with code '
            f'%RC% before it finished - see vm_guest_console.log and vm_bootstrap.log"}}> {done}',
            "shutdown /s /t 5 /f",
            "goto end",
            ":notsandbox",
            "echo This script only runs inside Windows Sandbox. Nothing was done.",
            ":end",
            "endlocal",
        ]
        return "\r\n".join(lines) + "\r\n"

    def wsb_config(self, job: VMJob) -> str:
        """The ``.wsb`` file for one run."""
        def flag(value: bool) -> str:
            return "Enable" if value else "Disable"

        internal = Path(job.adapt_dir) / "_internal"
        mapped = [(job.in_dir, self.guest_in, True), (job.out_dir, self.guest_out, False),
                  (internal, f"{self.guest_adapt}\\_internal", True)]
        folders = []
        for host, guest, read_only in mapped:
            host_path = str(Path(host).resolve())
            folders.append("    <MappedFolder>\n"
                           f"      <HostFolder>{_xml(host_path)}</HostFolder>\n"
                           f"      <SandboxFolder>{_xml(guest)}</SandboxFolder>\n"
                           f"      <ReadOnly>{'true' if read_only else 'false'}</ReadOnly>\n"
                           "    </MappedFolder>")
        command = f"cmd.exe /c {self.guest_in}\\{BOOTSTRAP_FILE}"
        return ("<Configuration>\n"
                "  <VGpu>Disable</VGpu>\n"
                f"  <Networking>{flag(job.networking)}</Networking>\n"
                "  <MappedFolders>\n" + "\n".join(folders) + "\n  </MappedFolders>\n"
                "  <LogonCommand>\n"
                f"    <Command>{_xml(command)}</Command>\n"
                "  </LogonCommand>\n"
                f"  <MemoryInMB>{int(job.memory_mb)}</MemoryInMB>\n"
                "  <AudioInput>Disable</AudioInput>\n"
                "  <VideoInput>Disable</VideoInput>\n"
                f"  <ProtectedClient>{flag(job.protected_client)}</ProtectedClient>\n"
                "  <PrinterRedirection>Disable</PrinterRedirection>\n"
                "  <ClipboardRedirection>Disable</ClipboardRedirection>\n"
                "</Configuration>\n")

    # ------------------------------------------------------------ lifecycle
    def prepare(self, job: VMJob) -> None:
        internal = Path(job.adapt_dir) / "_internal"
        if not internal.is_dir():
            raise VMError(f"ADAPT's runtime folder is missing: {internal}")
        (job.in_dir / BOOTSTRAP_FILE).write_bytes(self.bootstrap_script(job).encode("ascii", "replace"))
        wsb_file = job.exchange_dir / WSB_FILE
        wsb_file.write_bytes(self.wsb_config(job).encode("utf-8"))
        job.state["wsb_file"] = str(wsb_file)

    def _wait_for_previous(self, timeout: float = 45.0) -> None:
        """Refuse to start while another sandbox is open (only one can run at a time).

        The memory process of a sandbox that was just closed (previous sample of a batch) may need a few seconds
        to disappear - wait for it instead of failing.
        """
        deadline = time.monotonic() + timeout
        while True:
            procs = sandbox_processes()
            clients = [p for p in procs if p["client"]]
            if not procs:
                break
            if clients or time.monotonic() > deadline:
                names = ", ".join(sorted({p["name"] for p in (clients or procs)}))
                raise VMError(f"{self.title} is already running ({names}). Only one sandbox can run at a time - "
                              "close it and try again.")
            time.sleep(1.0)
        if _wsb_ids(find_wsb_cli()):
            raise VMError(f"{self.title} is already running (see 'wsb list'). Only one sandbox can run at a time - "
                          "close it and try again.")

    def start(self, job: VMJob) -> None:
        wsb_file = job.state.get("wsb_file") or str(job.exchange_dir / WSB_FILE)
        if not Path(wsb_file).is_file():
            raise VMError("the sandbox configuration was not prepared")
        self._wait_for_previous()
        launcher = find_launcher()
        job.started_at = time.time()
        try:
            if launcher:
                proc = subprocess.Popen([launcher, wsb_file], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, close_fds=True)
                job.state.update(launch_method="launcher", launcher=launcher, launcher_pid=proc.pid)
                job.state["_launcher_proc"] = proc
            elif hasattr(os, "startfile"):
                os.startfile(wsb_file)  # type: ignore[attr-defined]  # .wsb file association
                job.state.update(launch_method="file association")
            else:  # pragma: no cover - not Windows
                raise VMError("Windows Sandbox cannot be started on this platform")
        except OSError as exc:
            raise VMError(f"could not start {self.title}: {exc}") from exc
        log.info("Windows Sandbox started via %s (%s)", job.state.get("launch_method"), wsb_file)

    def is_running(self, job: VMJob) -> Optional[bool]:
        procs = sandbox_processes()
        if procs:
            return True
        proc = job.state.get("_launcher_proc")
        if proc is not None and proc.poll() is None:
            return True
        return False

    def _guest_powering_off(self, job: VMJob) -> bool:
        try:
            done = read_json_limited(job.out_dir / DONE_FILE, MAX_DONE_BYTES)
        except ExchangeError:
            return False
        return bool(done and done.get("shutdown"))

    @staticmethod
    def _wait_gone(deadline: float, clients_only: bool = False) -> bool:
        while True:
            procs = sandbox_processes()
            if clients_only:
                procs = [p for p in procs if p["client"]]
            if not procs:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.5)

    def _close_clients(self, job: VMJob) -> int:
        """Close the sandbox windows started by this run (never the Hyper-V worker processes)."""
        try:
            import psutil
        except ImportError:  # pragma: no cover
            return 0
        since = (job.started_at or time.time()) - 5.0
        targets = []
        for entry in sandbox_processes():
            if not entry["client"] or entry["create_time"] < since:
                continue
            try:
                targets.append(psutil.Process(int(entry["pid"])))
            except (psutil.Error, TypeError, ValueError):
                continue
        for proc in targets:
            try:
                proc.terminate()
            except psutil.Error:
                continue
        _gone, alive = psutil.wait_procs(targets, timeout=10)
        for proc in alive:
            try:
                proc.kill()
            except psutil.Error:
                pass
        if targets:
            log.info("Closed %d Windows Sandbox window process(es)", len(targets))
        return len(targets)

    def stop(self, job: VMJob, timeout: float = 60.0) -> bool:
        if not job.started_at:
            return True
        timeout = max(5.0, float(timeout))
        deadline = time.monotonic() + timeout
        # 1. normally the guest agent powers the sandbox off itself - give it time to do so
        grace = timeout * 0.7 if self._guest_powering_off(job) else 3.0
        if self._wait_gone(min(deadline, time.monotonic() + grace)):
            return True
        # 2. ask Windows Sandbox to stop the sandbox (wsb CLI, Windows 11 24H2+)
        wsb = find_wsb_cli()
        if wsb:
            from adapt.core.utils import run_command

            for sandbox_id in _wsb_ids(wsb):
                res = run_command([wsb, "stop", "--id", sandbox_id], timeout=30)
                log.info("wsb stop --id %s -> exit code %s", sandbox_id, res.returncode)
            if self._wait_gone(min(deadline, time.monotonic() + 15)):
                return True
        # 3. close the sandbox window this run opened - that ends the sandbox and discards it
        self._close_clients(job)
        if self._wait_gone(max(deadline, time.monotonic() + 10)):
            return True
        # the window is gone but the VM memory process is still shutting down: that is not a failure
        return self._wait_gone(time.monotonic() + 1, clients_only=True)

    def cleanup(self, job: VMJob) -> None:
        job.state.pop("_launcher_proc", None)
