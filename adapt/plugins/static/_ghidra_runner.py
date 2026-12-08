"""Private helpers for the Ghidra headless plugin (``ghidra_analysis.py``).

This module is not a plugin (its name starts with ``_``). It contains:

* discovery/validation of the Ghidra installation and of a Java runtime that
  satisfies Ghidra's requirements (``Ghidra/application.properties``,
  ``support/launch.properties``),
* helpers that keep every path passed to ``analyzeHeadless.bat`` free of
  characters that break batch-file argument handling,
* :func:`run_headless` - starts ``analyzeHeadless.bat`` hidden with stdin
  closed, polls for timeout / cancellation / launcher errors and *always* kills
  the complete process tree afterwards (``cmd.exe -> java.exe -> decompile.exe``)
  using a Windows job object plus psutil tracking, so no ``java.exe`` is left
  behind.
"""

from __future__ import annotations

import glob
import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from adapt.core import utils

try:  # optional: process tree tracking / sweeping
    import psutil
except ImportError:  # pragma: no cover - psutil is a core dependency
    psutil = None  # type: ignore[assignment]

try:  # optional: job object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    import win32api
    import win32con
    import win32job
except ImportError:  # pragma: no cover - pywin32 missing
    win32api = win32con = win32job = None  # type: ignore[assignment]

log = logging.getLogger("adapt.plugin.ghidra")

# Paths matching this survive cmd.exe + analyzeHeadless.bat argument parsing unquoted
# (no spaces, no ; , = delimiters, no % ! ^ & ( ) < > | " characters).
_SAFE_PATH_RE = re.compile(r"^[A-Za-z]:\\[A-Za-z0-9_\-.\\~]*$")
# characters that break the launcher even when the path is quoted
_LAUNCHER_BAD_CHARS = set('()!%^&<>|"@;,=')

#: console output markers of fatal launcher problems -> short explanation
LAUNCHER_ERRORS: tuple[tuple[str, str], ...] = (
    ("Failed to find a supported JDK", "Ghidra's launcher could not find a supported JDK"),
    ("could not be found in your PATH or with JAVA_HOME", "Ghidra's launcher could not find the 'java' command"),
    ("Enter path to JDK home directory", "Ghidra's launcher asked for a JDK path (no supported JDK found)"),
    ("Ghidra path cannot contain", "the Ghidra installation path contains an unsupported character"),
    ("Incorrect launch usage", "Ghidra launcher usage error"),
    ("Unable to access jarfile", "Ghidra launcher files are missing (broken installation?)"),
    ("Could not find or load main class", "Java could not start Ghidra (broken installation?)"),
    ("Error occurred during initialization of VM", "the Java VM failed to start (heap size / max_memory?)"),
    ("Invalid maximum heap size", "invalid Java heap size (max_memory option)"),
)

# harmless console noise that must not be reported as "the" error
_ERROR_NOISE = ("WEVTResourceDataType", "Invalid or missing function", "Unable to create function",
                "DEBUG", "Failed to parse resource", "Exception while creating data type",
                "sun.misc.Unsafe", "WARNING: ")


# ======================================================================= paths
def is_batch_safe(path: str | Path) -> bool:
    """True if ``path`` can be passed unquoted to ``analyzeHeadless.bat``."""
    return bool(_SAFE_PATH_RE.match(str(path)))


def short_path(path: str | Path) -> str:
    """8.3 short form of an existing path (``''`` if unavailable / disabled)."""
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        func = kernel32.GetShortPathNameW
        func.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        func.restype = wintypes.DWORD
        size = 1024
        buf = ctypes.create_unicode_buffer(size)
        count = func(str(path), buf, size)
        if 0 < count < size:
            return buf.value
    except Exception:  # non-Windows / ctypes problems
        pass
    return ""


def batch_safe_path(path: str | Path) -> str:
    """``path`` (or its short 8.3 form) if usable unquoted by the launcher, else ``''``."""
    text = str(path)
    if is_batch_safe(text):
        return text
    short = short_path(text)
    if short and is_batch_safe(short):
        return short
    return ""


def launcher_safe_path(path: str | Path) -> str:
    """Path usable as the executable / JAVA_HOME (spaces are fine, special characters are not)."""
    text = str(path)
    if is_batch_safe(text):
        return text
    short = short_path(text)
    if short and is_batch_safe(short):
        return short
    if not any(ch in _LAUNCHER_BAD_CHARS for ch in text):
        return text
    return ""


def read_properties(path: str | Path) -> dict[str, str]:
    """Minimal Java ``.properties`` / JDK ``release`` file reader (last value wins)."""
    props: dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return props
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped[0] in "#!":
            continue
        match = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", stripped)
        if match:
            props[match.group(1)] = match.group(2).strip()
    return props


def _int_prefix(value: Optional[str]) -> int:
    match = re.match(r"\s*(\d+)", value or "")
    return int(match.group(1)) if match else 0


# ====================================================================== ghidra
@dataclass
class GhidraInstall:
    home: str
    headless: str
    version: str = ""
    release: str = ""
    java_min: int = 0
    java_max: int = 0
    java_home_override: str = ""

    @property
    def label(self) -> str:
        return " ".join(part for part in ("Ghidra", self.version, self.release) if part)


def resolve_ghidra_home(value: str) -> Optional[Path]:
    """Accept the install folder, its ``support`` folder or ``analyzeHeadless.bat`` itself."""
    if not value:
        return None
    path = Path(os.path.expandvars(value.strip().strip('"')))
    if path.is_file() and path.name.lower().startswith("analyzeheadless"):
        path = path.parent.parent
    elif path.is_dir() and path.name.lower() == "support" and (path / "analyzeHeadless.bat").is_file():
        path = path.parent
    return path if (path / "support" / "analyzeHeadless.bat").is_file() else None


def inspect_ghidra(home: str | Path) -> Optional[GhidraInstall]:
    root = Path(home)
    bat = root / "support" / "analyzeHeadless.bat"
    if not bat.is_file():
        return None
    app = read_properties(root / "Ghidra" / "application.properties")
    launch = read_properties(root / "support" / "launch.properties")
    override = launch.get("JAVA_HOME_OVERRIDE", "").strip().strip('"')
    if override:
        override = os.path.normpath(os.path.expandvars(override))
    return GhidraInstall(
        home=str(root),
        headless=str(bat),
        version=app.get("application.version", ""),
        release=app.get("application.release.name", ""),
        java_min=_int_prefix(app.get("application.java.min")),
        java_max=_int_prefix(app.get("application.java.max")),
        java_home_override=override,
    )


# ======================================================================== java
@dataclass
class JavaInfo:
    exe: str
    home: str
    version: str = ""
    major: int = 0
    is_jdk: bool = False
    vendor: str = ""

    @property
    def label(self) -> str:
        return f"Java {self.version or '?'}" + (f" ({self.vendor})" if self.vendor else "")


_java_cache: dict[str, Optional[JavaInfo]] = {}
_java_lock = threading.Lock()

_JAVA_DIR_GLOBS = (
    r"%ProgramFiles%\Java\*",
    r"%ProgramFiles%\Eclipse Adoptium\*",
    r"%ProgramFiles%\Microsoft\jdk-*",
    r"%ProgramFiles%\Zulu\*",
    r"%ProgramFiles%\BellSoft\*",
    r"%ProgramFiles%\Amazon Corretto\*",
    r"%ProgramFiles%\OpenJDK\*",
    r"%ProgramFiles%\RedHat\*",
    r"%LOCALAPPDATA%\Programs\Eclipse Adoptium\*",
    r"%USERPROFILE%\.jdks\*",
)


def parse_java_major(version: str) -> int:
    """``"26.0.2.1"`` -> 26, ``"1.8.0_402"`` -> 8."""
    text = (version or "").strip().strip('"')
    match = re.match(r"1\.(\d+)", text)
    if match:
        return int(match.group(1))
    match = re.match(r"(\d+)", text)
    return int(match.group(1)) if match else 0


def _probe_java(exe: Path) -> Optional[JavaInfo]:
    if not exe.is_file():
        return None
    home = exe.parent.parent
    version = vendor = ""
    release = home / "release"
    if release.is_file():
        props = read_properties(release)
        version = props.get("JAVA_VERSION", "").strip().strip('"')
        vendor = props.get("IMPLEMENTOR", "").strip().strip('"')
    if not version:
        res = utils.run_command([str(exe), "-version"], timeout=30)
        match = re.search(r'version\s+"([^"]+)"', (res.stderr or "") + "\n" + (res.stdout or ""))
        if match:
            version = match.group(1)
    if not version:
        return None
    is_jdk = (home / "bin" / "javac.exe").is_file() or (home / "bin" / "javac").is_file()
    return JavaInfo(str(exe), str(home), version, parse_java_major(version), is_jdk, vendor)


def java_info(exe: str | Path | None) -> Optional[JavaInfo]:
    """Version information of a ``java.exe`` (symlinks such as Oracle's javapath resolved; cached)."""
    if not exe:
        return None
    path = Path(str(exe))
    try:
        real = path.resolve()
    except OSError:
        real = path
    key = os.path.normcase(str(real))
    with _java_lock:
        if key in _java_cache:
            return _java_cache[key]
    try:
        info = _probe_java(real)
    except OSError:
        info = None
    with _java_lock:
        _java_cache[key] = info
    return info


def java_problem(info: Optional[JavaInfo], install: GhidraInstall) -> str:
    """Why ``info`` cannot run ``install`` (``''`` = usable)."""
    if info is None:
        return "not a working Java runtime"
    if not info.is_jdk:
        return f"Java {info.version} is a JRE (Ghidra needs a full JDK)"
    if install.java_min and info.major < install.java_min:
        return f"Java {info.version} is older than required (JDK {install.java_min}+)"
    if install.java_max and info.major > install.java_max:
        return f"Java {info.version} is newer than supported (JDK <= {install.java_max})"
    if not launcher_safe_path(info.home):
        return f"JDK path {info.home} contains characters the Ghidra launcher cannot handle"
    return ""


def _dir_version_key(path: str) -> tuple:
    nums = re.findall(r"\d+", Path(path).name)
    return tuple(int(n) for n in nums[:4]) if nums else (0,)


def candidate_javas(tools: Any, install: GhidraInstall) -> list[str]:
    """Candidate ``java.exe`` paths in priority order (de-duplicated)."""
    raw: list[str] = []
    try:
        found = tools.find("java") if tools is not None else None
    except Exception:
        found = None
    if found:
        raw.append(str(found))
    if install.java_home_override:
        raw.append(str(Path(install.java_home_override) / "bin" / "java.exe"))
    env_home = (os.environ.get("JAVA_HOME") or "").strip().strip('"')
    if env_home:
        raw.append(str(Path(env_home) / "bin" / "java.exe"))
    dirs: list[str] = []
    for pattern in _JAVA_DIR_GLOBS:
        expanded = os.path.expandvars(pattern)
        if "%" in expanded:
            continue
        dirs.extend(glob.glob(expanded))
    for directory in sorted(set(dirs), key=_dir_version_key, reverse=True):
        exe = Path(directory) / "bin" / "java.exe"
        if exe.is_file():
            raw.append(str(exe))
    result: list[str] = []
    seen: set[str] = set()
    for item in raw:
        try:
            key = os.path.normcase(str(Path(item).resolve()))
        except OSError:
            key = os.path.normcase(item)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def select_java(tools: Any, install: GhidraInstall) -> tuple[Optional[JavaInfo], list[str]]:
    """First JDK that satisfies Ghidra's requirements, plus notes about rejected candidates."""
    if install.java_home_override:
        info = java_info(Path(install.java_home_override) / "bin" / "java.exe")
        problem = java_problem(info, install)
        if problem:
            return None, [f"JAVA_HOME_OVERRIDE in support\\launch.properties ({install.java_home_override}): {problem}"]
    notes: list[str] = []
    for exe in candidate_javas(tools, install):
        info = java_info(exe)
        problem = java_problem(info, install)
        if not problem:
            return info, notes
        notes.append(f"{exe}: {problem}")
    if not notes:
        notes.append("no Java installation found")
    return None, notes


# ================================================================ process tree
class _ProcessTree:
    """Tracks and kills every process started for one headless run."""

    _SWEEP_NAMES = {"java.exe", "javaw.exe", "cmd.exe", "decompile.exe"}

    def __init__(self, token: str = ""):
        self.token = (token or "").lower()
        self.pid = 0
        self.job = None
        self.root = None
        self.tracked: dict[tuple, Any] = {}

    # ------------------------------------------------------------ set-up
    def attach(self, pid: int) -> None:
        self.pid = pid
        self._create_job(pid)
        if psutil is not None:
            try:
                self.root = psutil.Process(pid)
                self._track(self.root)
            except psutil.Error:
                self.root = None
        self.refresh()

    def _create_job(self, pid: int) -> None:
        if win32job is None:
            return
        job = None
        try:
            job = win32job.CreateJobObject(None, "")
            info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
            info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
            handle = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, pid)
            try:
                win32job.AssignProcessToJobObject(job, handle)
            finally:
                win32api.CloseHandle(handle)
            self.job = job
        except Exception as exc:
            log.debug("Ghidra: job object not available (%s) - relying on process tracking", exc)
            if job is not None:
                try:
                    job.Close()
                except Exception:
                    pass

    def _track(self, proc: Any) -> None:
        try:
            key = (proc.pid, proc.create_time())
        except psutil.Error:
            return
        self.tracked.setdefault(key, proc)

    def refresh(self) -> None:
        """Remember all current descendants (so orphans can still be killed later)."""
        if psutil is None:
            return
        for proc in list(self.tracked.values()):
            try:
                if not proc.is_running():
                    continue
                for child in proc.children(recursive=True):
                    self._track(child)
            except psutil.Error:
                continue

    def _sweep(self) -> list:
        """Processes whose command line contains the unique work-folder token."""
        found = []
        if psutil is None or not self.token:
            return found
        for proc in psutil.process_iter(["name", "cmdline"]):
            try:
                name = (proc.info.get("name") or "").lower()
                if name not in self._SWEEP_NAMES:
                    continue
                cmdline = " ".join(proc.info.get("cmdline") or []).lower()
                if self.token in cmdline:
                    found.append(proc)
            except psutil.Error:
                continue
        return found

    # -------------------------------------------------------------- kill
    def kill(self, wait: float = 10.0) -> tuple[list[str], list[str]]:
        """Kill everything; return (descriptions of killed processes, survivors)."""
        killed: list[str] = []
        survivors: list[str] = []
        alive: dict[tuple, Any] = {}
        if psutil is not None:
            self.refresh()
            for proc in self._sweep():
                self._track(proc)
                try:
                    for child in proc.children(recursive=True):
                        self._track(child)
                except psutil.Error:
                    pass
            for key, proc in self.tracked.items():
                try:
                    if proc.is_running():
                        alive[key] = proc
                except psutil.Error:
                    continue
            for proc in alive.values():
                try:
                    killed.append(f"{proc.name()} ({proc.pid})")
                except psutil.Error:
                    killed.append(f"pid {proc.pid}")
        if self.job is not None:
            try:
                win32job.TerminateJobObject(self.job, 1)
            except Exception as exc:
                log.debug("Ghidra: TerminateJobObject failed: %s", exc)
        if psutil is not None and alive:
            for proc in alive.values():
                try:
                    if proc.is_running():
                        proc.kill()
                except psutil.Error:
                    pass
            _gone, still = psutil.wait_procs(list(alive.values()), timeout=wait)
            for proc in still:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except psutil.NoSuchProcess:
                    continue
                except Exception:
                    pass
                try:
                    if proc.is_running():
                        survivors.append(f"{proc.name()} ({proc.pid})")
                except psutil.Error:
                    pass
        elif psutil is None and self.pid and self.job is None:
            utils.run_command(["taskkill", "/T", "/F", "/PID", str(self.pid)], timeout=30)
        self.close()
        return killed, survivors

    def close(self) -> None:
        if self.job is not None:
            try:
                self.job.Close()  # KILL_ON_JOB_CLOSE: anything left in the job dies here
            except Exception:
                pass
            self.job = None


# ============================================================ console watcher
class _ConsoleWatcher:
    """Incrementally reads the redirected console output (markers + tail)."""

    def __init__(self, path: Path, tail_bytes: int = 64 * 1024):
        self.path = Path(path)
        self.tail_bytes = tail_bytes
        self.pos = 0
        self.buf = b""
        self.carry = b""
        self.found: list[str] = []

    def update(self) -> None:
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self.pos)
                chunk = fh.read(8 * 1024 * 1024)
        except OSError:
            return
        if not chunk:
            return
        self.pos += len(chunk)
        text = (self.carry + chunk).decode("utf-8", "replace")
        for marker, message in LAUNCHER_ERRORS:
            if marker in text and message not in self.found:
                self.found.append(message)
        self.carry = chunk[-512:]
        self.buf = (self.buf + chunk)[-self.tail_bytes:]

    @property
    def launcher_error(self) -> str:
        return self.found[0] if self.found else ""

    def lines(self) -> list[str]:
        return self.buf.decode("utf-8", "replace").splitlines()

    def tail(self, count: int = 40) -> str:
        return "\n".join(self.lines()[-count:])

    def error_lines(self, limit: int = 5) -> list[str]:
        errors = []
        for line in self.lines():
            text = line.strip()
            if not text or any(noise in text for noise in _ERROR_NOISE):
                continue
            if re.search(r"\b(ERROR|SEVERE|FATAL)\b", text) or re.search(r"\w+(Exception|Error):", text):
                errors.append(utils.truncate(text, 400))
        return errors[-limit:]


# ===================================================================== running
@dataclass
class RunResult:
    returncode: Optional[int] = None
    duration: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    launcher_error: str = ""
    aborted: bool = False            # stopped by ADAPT (timeout / cancel / launcher error)
    killed: list[str] = field(default_factory=list)
    survivors: list[str] = field(default_factory=list)
    console_tail: str = ""
    error_lines: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.aborted


def run_headless(args: list[str], *, cwd: str, env: dict, console_log: str | Path, timeout: float,
                 cancelled: Optional[Callable[[], bool]] = None, token: str = "", poll: float = 0.5,
                 on_tick: Optional[Callable[[float], None]] = None, launcher_grace: float = 15.0) -> RunResult:
    """Run ``analyzeHeadless.bat`` and always clean up its complete process tree.

    ``timeout`` is the hard limit in seconds (0 = none). Output (stdout + stderr) goes to
    ``console_log``. Raises ``OSError`` if the launcher cannot be started at all.
    """
    result = RunResult()
    console_log = Path(console_log)
    start = time.monotonic()
    with open(console_log, "wb") as out:
        proc = subprocess.Popen(list(args), cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT, creationflags=utils.CREATE_NO_WINDOW)
    tree = _ProcessTree(token)
    watcher = _ConsoleWatcher(console_log)
    launcher_deadline: Optional[float] = None
    try:
        tree.attach(proc.pid)
        next_refresh = 0.0
        while True:
            rc = proc.poll()
            watcher.update()
            elapsed = time.monotonic() - start
            if rc is not None:
                result.returncode = rc
                break
            if cancelled is not None and cancelled():
                result.cancelled = result.aborted = True
                break
            if timeout and elapsed >= timeout:
                result.timed_out = result.aborted = True
                break
            if watcher.launcher_error:
                if launcher_deadline is None:
                    launcher_deadline = elapsed + launcher_grace
                elif elapsed >= launcher_deadline:
                    result.aborted = True
                    break
            if elapsed >= next_refresh:
                tree.refresh()
                next_refresh = elapsed + (0.5 if elapsed < 15 else 2.0)
            if on_tick is not None:
                try:
                    on_tick(elapsed)
                except Exception:
                    pass
            time.sleep(poll)
    finally:
        killed, survivors = tree.kill()
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            survivors.append(f"analyzeHeadless launcher ({proc.pid})")
        if result.returncode is None:
            result.returncode = proc.returncode
        watcher.update()
        result.duration = time.monotonic() - start
        result.killed = killed
        result.survivors = survivors
        result.launcher_error = watcher.launcher_error
        result.console_tail = watcher.tail()
        result.error_lines = watcher.error_lines()
    return result
