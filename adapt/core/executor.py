"""Launching samples for dynamic analysis.

``build_launch_plan`` decides *how* a sample is executed based on its type
(executables directly, DLLs through rundll32/regsvr32, scripts through their
interpreter, documents through their registered handler). ``launch`` starts
the process and returns the root PID that the process tracker follows.

With ``on_created`` the process is created suspended, the callback runs
(the pipeline uses it to put the sample into the tracker's job object) and
only then does the sample's first instruction execute.
"""

from __future__ import annotations

import ctypes
import logging
import os
import shlex
import shutil
import subprocess
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import psutil

from adapt.core import _jobobject
from adapt.core.utils import CREATE_NEW_CONSOLE

log = logging.getLogger("adapt.executor")

CREATE_SUSPENDED = 0x00000004

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _sys(exe: str) -> str:
    path = os.path.join(SYSTEM32, exe)
    return path if os.path.exists(path) else exe


POWERSHELL = os.path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe")
if not os.path.exists(POWERSHELL):
    POWERSHELL = "powershell.exe"


@dataclass
class LaunchPlan:
    method: str
    argv: list[str] = field(default_factory=list)
    use_shell_execute: bool = False   # documents / unknown types -> ShellExecuteEx
    shell_target: str = ""
    shell_params: str = ""
    cwd: str = ""
    new_console: bool = False

    @property
    def command_line(self) -> str:
        if self.use_shell_execute:
            return f'ShellExecute("{self.shell_target}"{", " + self.shell_params if self.shell_params else ""})'
        return subprocess.list2cmdline(self.argv)


def _split_args(arguments: str) -> list[str]:
    if not arguments:
        return []
    try:
        return shlex.split(arguments, posix=False)
    except ValueError:
        return arguments.split()


def build_launch_plan(staged_path: str, category: str, method: str = "auto", arguments: str = "",
                      dll_export: str = "", exports: Optional[list[str]] = None, subsystem: str = "") -> LaunchPlan:
    path = str(staged_path)
    cwd = str(Path(path).parent)
    args = _split_args(arguments)
    ext = Path(path).suffix.lower()
    exports = exports or []

    if method == "auto":
        if category in ("pe_exe",):
            method = "direct"
        elif category == "pe_dll":
            if dll_export:
                method = "rundll32"
            elif any(e.lower() == "dllregisterserver" for e in exports):
                method = "regsvr32"
            else:
                method = "rundll32"
        elif category == "script_ps1":
            method = "powershell"
        elif category in ("script_vbs", "script_js", "script_wsf"):
            method = "wscript"
        elif category == "script_bat":
            method = "cmd"
        elif category == "script_hta":
            method = "mshta"
        elif category == "msi":
            method = "msiexec"
        elif category == "script_py":
            method = "python"
        elif category == "jar":
            method = "java"
        else:
            method = "shell"

    if method == "direct":
        return LaunchPlan("direct", [path] + args, cwd=cwd, new_console=(subsystem == "console"))
    if method == "rundll32":
        export = dll_export or next((e for e in exports if e and not e.startswith("#")), "") or "#1"
        return LaunchPlan("rundll32", [_sys("rundll32.exe"), f"{path},{export}"] + args, cwd=cwd)
    if method == "regsvr32":
        return LaunchPlan("regsvr32", [_sys("regsvr32.exe"), "/s", path], cwd=cwd)
    if method == "powershell":
        return LaunchPlan("powershell", [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path] + args,
                          cwd=cwd, new_console=True)
    if method == "wscript":
        engine = []
        if ext not in (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh"):
            engine = ["//E:jscript"] if category == "script_js" else ["//E:vbscript"]
        return LaunchPlan("wscript", [_sys("wscript.exe")] + engine + [path] + args, cwd=cwd)
    if method == "cscript":
        return LaunchPlan("cscript", [_sys("cscript.exe"), "//nologo", path] + args, cwd=cwd, new_console=True)
    if method == "cmd":
        return LaunchPlan("cmd", [_sys("cmd.exe"), "/c", path] + args, cwd=cwd, new_console=True)
    if method == "mshta":
        return LaunchPlan("mshta", [_sys("mshta.exe"), path], cwd=cwd)
    if method == "msiexec":
        return LaunchPlan("msiexec", [_sys("msiexec.exe"), "/i", path, "/qn"] + args, cwd=cwd)
    if method == "python":
        py = shutil.which("python") or "python.exe"
        return LaunchPlan("python", [py, path] + args, cwd=cwd, new_console=True)
    if method == "java":
        java = shutil.which("java") or "java.exe"
        return LaunchPlan("java", [java, "-jar", path] + args, cwd=cwd, new_console=True)
    # documents, shortcuts and everything else -> registered handler
    return LaunchPlan("shell", use_shell_execute=True, shell_target=path,
                      shell_params=subprocess.list2cmdline(args) if args else "", cwd=cwd)


# --------------------------------------------------------------------------
# ShellExecuteEx (returns the handler process so it can be tracked)
# --------------------------------------------------------------------------

SEE_MASK_NOCLOSEPROCESS = 0x00000040
SEE_MASK_FLAG_NO_UI = 0x00000400
SW_SHOWNORMAL = 1


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def shell_execute(target: str, params: str = "", cwd: str = "", verb: str = "open") -> int:
    """ShellExecuteExW wrapper. Returns the PID of the handler process (0 if unknown)."""
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI
    info.lpVerb = verb
    info.lpFile = target
    info.lpParameters = params or None
    info.lpDirectory = cwd or None
    info.nShow = SW_SHOWNORMAL
    shell32 = ctypes.windll.shell32
    kernel32 = ctypes.windll.kernel32
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        raise OSError(ctypes.get_last_error() or kernel32.GetLastError(), f"ShellExecuteEx failed for {target}")
    pid = 0
    if info.hProcess:
        kernel32.GetProcessId.argtypes = [wintypes.HANDLE]
        kernel32.GetProcessId.restype = wintypes.DWORD
        pid = int(kernel32.GetProcessId(info.hProcess))
        kernel32.CloseHandle(info.hProcess)
    return pid


def _popen(plan: LaunchPlan, flags: int) -> subprocess.Popen:
    if plan.new_console:
        # The sample gets its own console window and that console's standard handles, like a
        # program started from Explorer. Redirecting any of them would make Python pass the
        # others on from ADAPT, and the windowed ADAPT.exe has none: Python then substitutes a
        # pipe whose reading end is already closed, and cmd.exe aborts a batch file at its first
        # echo into it. A real console also lets `timeout`, `choice` and `pause` behave normally.
        std: dict = {}
    else:
        std = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.Popen(plan.argv, cwd=plan.cwd or None, creationflags=flags, close_fds=True, **std)


def _resume(proc: subprocess.Popen) -> bool:
    """Resume a process created with CREATE_SUSPENDED (Popen already closed its thread handle)."""
    try:
        psutil.Process(proc.pid).resume()  # NtResumeProcess
        return True
    except Exception as exc:
        log.debug("psutil could not resume PID %d (%s) - trying the process handle", proc.pid, exc)
    try:
        return _jobobject.resume_process(int(proc._handle))  # type: ignore[attr-defined]
    except Exception as exc:
        log.debug("NtResumeProcess failed for PID %d (%s)", proc.pid, exc)
        return False


def launch(plan: LaunchPlan, on_created: Optional[Callable[[int], object]] = None) -> int:
    """Start the sample according to ``plan``; returns the root PID (0 if unknown).

    ``on_created(pid)`` is called while the new process is still suspended, before
    it executes anything (e.g. ``ProcessTracker.attach``). Its exceptions are logged
    and ignored. ShellExecute launches never call it: the handler process is
    already running when its PID becomes known.
    """
    if plan.use_shell_execute:
        return shell_execute(plan.shell_target, plan.shell_params, plan.cwd)
    flags = CREATE_NEW_CONSOLE if plan.new_console else 0
    if on_created is None:
        return _popen(plan, flags).pid
    proc = _popen(plan, flags | CREATE_SUSPENDED)
    try:
        on_created(proc.pid)
    except Exception as exc:
        log.warning("Pre-start callback failed for PID %d: %s", proc.pid, exc)
    if _resume(proc):
        return proc.pid
    # should never happen (we own the process); do not leave a suspended sample behind
    log.warning("Could not resume the suspended sample (PID %d) - starting it again without suspension", proc.pid)
    try:
        proc.kill()
    except OSError:
        pass
    return _popen(plan, flags).pid
