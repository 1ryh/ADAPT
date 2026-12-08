"""Windows job object used to follow the sample's process tree without polling.

The pipeline creates the sample suspended and puts it into a private job object
before its first instruction runs. Windows then adds every descendant to the same
job and posts ``JOB_OBJECT_MSG_NEW_PROCESS`` / ``JOB_OBJECT_MSG_EXIT_PROCESS``
notifications to an I/O completion port. Even processes that live for a few
milliseconds (``whoami.exe`` or ``curl.exe`` started by a script) are reported,
which a polling loop cannot guarantee.

The job is only used for observation:

* no resource limits are set, and ``JOB_OBJECT_LIMIT_BREAKAWAY_OK`` is granted, so
  a sample that creates processes with ``CREATE_BREAKAWAY_FROM_JOB`` (or asks for
  UAC elevation) behaves as usual. Those processes just leave the job, and the
  tracker falls back to polling for them;
* ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` is *not* set. Closing the job never kills
  anything; :meth:`ProcessJob.terminate` is only called when the caller asks for it.

Everything here is best effort. Callers treat any ``OSError`` as "job tracking not
available" and keep polling. This module uses private ``WinDLL`` instances, so the
``argtypes`` set here never clash with other modules.
"""

from __future__ import annotations

import ctypes
import logging
import string
import sys
import threading
from ctypes import wintypes
from typing import Callable, Optional

log = logging.getLogger("adapt.tracker.job")

AVAILABLE = sys.platform == "win32"

# job information classes
JobObjectBasicProcessIdList = 3
JobObjectAssociateCompletionPortInformation = 7
JobObjectExtendedLimitInformation = 9

JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800

# completion port messages (the PID is delivered in lpOverlapped)
JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4
JOB_OBJECT_MSG_NEW_PROCESS = 6
JOB_OBJECT_MSG_EXIT_PROCESS = 7
JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS = 8

PROCESS_TERMINATE = 0x0001
PROCESS_SET_QUOTA = 0x0100
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000

WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
ERROR_MORE_DATA = 234
STILL_ACTIVE = 259

_EPOCH_AS_FILETIME = 116444736000000000  # 1970-01-01 in 100 ns ticks since 1601-01-01
_MAX_IDS = 1024


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    # JOB_OBJECT_LIMIT_BREAKAWAY_OK is only accepted through the *extended* structure
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JOBOBJECT_ASSOCIATE_COMPLETION_PORT(ctypes.Structure):
    _fields_ = [("CompletionKey", ctypes.c_void_p), ("CompletionPort", wintypes.HANDLE)]


class JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
    _fields_ = [
        ("NumberOfAssignedProcesses", wintypes.DWORD),
        ("NumberOfProcessIdsInList", wintypes.DWORD),
        ("ProcessIdList", ctypes.c_size_t * _MAX_IDS),
    ]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_size_t),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_size_t),
        ("InheritedFromUniqueProcessId", ctypes.c_size_t),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class OVERLAPPED_ENTRY(ctypes.Structure):
    # for job notifications: message in dwNumberOfBytesTransferred, PID in lpOverlapped
    _fields_ = [("lpCompletionKey", ctypes.c_size_t), ("lpOverlapped", ctypes.c_void_p),
                ("Internal", ctypes.c_size_t), ("dwNumberOfBytesTransferred", wintypes.DWORD)]


ProcessBasicInformation = 0
ProcessImageFileName = 27  # NT path; unlike QueryFullProcessImageNameW it still works after the exit
ProcessCommandLineInformation = 60  # Windows 8.1+; PROCESS_QUERY_LIMITED_INFORMATION is enough

TOKEN_QUERY = 0x0008
TokenUser = 1

THREAD_PRIORITY_HIGHEST = 2
_BATCH = 64  # completion port entries fetched per wake-up of the reader thread

# the longest command line Windows accepts (32767 characters) plus the UNICODE_STRING header in front of it
_CMDLINE_BUFFER = 65536 + 64


if AVAILABLE:
    class _GilDLL(ctypes.CDLL):
        """``WinDLL`` whose functions keep the GIL during the call (``ctypes.PyDLL`` semantics).

        Only for calls that return within microseconds. Releasing the GIL is free, but
        getting it back takes several milliseconds when other threads are busy, and the
        reader thread cannot afford that while it captures a command line.
        """
        _func_flags_ = ctypes._FUNCFLAG_STDCALL | ctypes._FUNCFLAG_PYTHONAPI

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")
    _k32_gil = _GilDLL("kernel32", use_last_error=True)
    _ntdll_gil = _GilDLL("ntdll")

    def _proto(dll, name: str, restype, *argtypes):
        fn = getattr(dll, name)
        fn.restype = restype
        fn.argtypes = list(argtypes)
        return fn

    _LPDWORD = ctypes.POINTER(wintypes.DWORD)
    _PFILETIME = ctypes.POINTER(wintypes.FILETIME)
    _CreateJobObjectW = _proto(_k32, "CreateJobObjectW", wintypes.HANDLE, ctypes.c_void_p, wintypes.LPCWSTR)
    _SetInformationJobObject = _proto(_k32, "SetInformationJobObject", wintypes.BOOL,
                                      wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    _QueryInformationJobObject = _proto(_k32, "QueryInformationJobObject", wintypes.BOOL,
                                        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, _LPDWORD)
    _AssignProcessToJobObject = _proto(_k32, "AssignProcessToJobObject", wintypes.BOOL,
                                       wintypes.HANDLE, wintypes.HANDLE)
    _TerminateJobObject = _proto(_k32, "TerminateJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.UINT)
    _IsProcessInJob = _proto(_k32, "IsProcessInJob", wintypes.BOOL,
                             wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL))
    _CreateIoCompletionPort = _proto(_k32, "CreateIoCompletionPort", wintypes.HANDLE,
                                     wintypes.HANDLE, wintypes.HANDLE, ctypes.c_size_t, wintypes.DWORD)
    _QueryDosDeviceW = _proto(_k32, "QueryDosDeviceW", wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
                              wintypes.DWORD)
    _GetQueuedCompletionStatusEx = _proto(_k32, "GetQueuedCompletionStatusEx", wintypes.BOOL,
                                          wintypes.HANDLE, ctypes.POINTER(OVERLAPPED_ENTRY), wintypes.ULONG,
                                          ctypes.POINTER(wintypes.ULONG), wintypes.DWORD, wintypes.BOOL)
    _GetCurrentThread = _proto(_k32, "GetCurrentThread", wintypes.HANDLE)
    _SetThreadPriority = _proto(_k32, "SetThreadPriority", wintypes.BOOL, wintypes.HANDLE, ctypes.c_int)
    _PostQueuedCompletionStatus = _proto(_k32, "PostQueuedCompletionStatus", wintypes.BOOL,
                                         wintypes.HANDLE, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p)
    _OpenProcess = _proto(_k32_gil, "OpenProcess", wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _CloseHandle = _proto(_k32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
    _WaitForSingleObject = _proto(_k32, "WaitForSingleObject", wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
    _GetProcessTimes = _proto(_k32, "GetProcessTimes", wintypes.BOOL,
                              wintypes.HANDLE, _PFILETIME, _PFILETIME, _PFILETIME, _PFILETIME)
    _GetExitCodeProcess = _proto(_k32, "GetExitCodeProcess", wintypes.BOOL, wintypes.HANDLE, _LPDWORD)
    _QueryFullProcessImageNameW = _proto(_k32, "QueryFullProcessImageNameW", wintypes.BOOL,
                                         wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, _LPDWORD)
    _NtQueryInformationProcess = _proto(_ntdll, "NtQueryInformationProcess", ctypes.c_long,
                                        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                        ctypes.POINTER(wintypes.ULONG))
    _NtQueryInformationProcessGil = _proto(_ntdll_gil, "NtQueryInformationProcess", ctypes.c_long,
                                           wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                           ctypes.POINTER(wintypes.ULONG))
    _NtResumeProcess = _proto(_ntdll, "NtResumeProcess", ctypes.c_long, wintypes.HANDLE)
    _LocalFree = _proto(_k32, "LocalFree", ctypes.c_void_p, ctypes.c_void_p)
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1)

    _shell32 = ctypes.WinDLL("shell32")
    _CommandLineToArgvW = _proto(_shell32, "CommandLineToArgvW", ctypes.POINTER(ctypes.c_wchar_p),
                                 wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int))

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _OpenProcessToken = _proto(_advapi32, "OpenProcessToken", wintypes.BOOL,
                               wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    _GetTokenInformation = _proto(_advapi32, "GetTokenInformation", wintypes.BOOL,
                                  wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, _LPDWORD)
    _GetLengthSid = _proto(_advapi32, "GetLengthSid", wintypes.DWORD, ctypes.c_void_p)
    _LookupAccountSidW = _proto(_advapi32, "LookupAccountSidW", wintypes.BOOL,
                                wintypes.LPCWSTR, ctypes.c_void_p, wintypes.LPWSTR, _LPDWORD,
                                wintypes.LPWSTR, _LPDWORD, _LPDWORD)


def _win_error(what: str) -> OSError:
    code = ctypes.get_last_error() if AVAILABLE else 0
    err = ctypes.WinError(code) if AVAILABLE else OSError(what)
    return OSError(err.errno, f"{what} failed: {err.strerror}", None, getattr(err, "winerror", code))


# ---------------------------------------------------------------- process handles
def open_process(pid: int, access: int = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE) -> int:
    """``OpenProcess`` wrapper; returns 0 instead of raising. Keeps the GIL (see :class:`_GilDLL`)."""
    if not AVAILABLE or not pid:
        return 0
    return int(_OpenProcess(access, False, int(pid)) or 0)


def close_handle(handle: int) -> None:
    if AVAILABLE and handle:
        _CloseHandle(handle)


def has_exited(handle: int) -> bool:
    """True when the process behind ``handle`` (opened with SYNCHRONIZE) has terminated."""
    return bool(AVAILABLE and handle) and _WaitForSingleObject(handle, 0) == WAIT_OBJECT_0


def _filetime_to_epoch(ft: "wintypes.FILETIME") -> float:
    ticks = (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
    return (ticks - _EPOCH_AS_FILETIME) / 1e7 if ticks else 0.0


_device_map: Optional[list[tuple[str, str]]] = None


def nt_to_dos_path(path: str) -> str:
    """``\\Device\\HarddiskVolume3\\Windows\\x.exe`` -> ``C:\\Windows\\x.exe`` (unchanged if unknown)."""
    global _device_map
    if not AVAILABLE or not path.startswith("\\Device\\"):
        return path
    if _device_map is None:
        mapping: list[tuple[str, str]] = []
        buf = ctypes.create_unicode_buffer(1024)
        for letter in string.ascii_uppercase:
            if _QueryDosDeviceW(f"{letter}:", buf, len(buf)) and buf.value:
                mapping.append((buf.value.rstrip("\\").lower() + "\\", f"{letter}:\\"))
        _device_map = mapping
    low = path.lower()
    for device, drive in _device_map:
        if low.startswith(device):
            return drive + path[len(device):]
    return path


def _image_name(handle: int) -> str:
    buf = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buf))
    if _QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return buf.value
    # fails once the process is exiting; the NT path kept in the process object does not
    raw = ctypes.create_string_buffer(4096)
    if _NtQueryInformationProcess(handle, ProcessImageFileName, raw, len(raw), None) < 0:
        return ""
    name = UNICODE_STRING.from_buffer(raw)
    if not name.Buffer or not name.Length:
        return ""
    return nt_to_dos_path(ctypes.wstring_at(name.Buffer, name.Length // 2))


def process_basics(handle: int) -> dict:
    """Image, PPID, creation/exit time and exit code read through a process handle.

    Unlike psutil this also works for a process that has already exited, as long as
    the handle is still open. It also works while the exit notification is being
    delivered: the exit code is already set even though the process is not signaled
    yet. Missing values stay empty; ``exit_time`` is 0.0 and ``exit_code`` is None
    while the process is running.
    """
    out: dict = {"image": "", "ppid": 0, "create_time": 0.0, "exit_time": 0.0, "exit_code": None}
    if not AVAILABLE or not handle:
        return out
    exited, code = _exit_code(handle)
    out["exit_code"] = code
    creation, exit_ = _times(handle)
    out["create_time"] = creation
    if exited:
        out["exit_time"] = exit_
    out["image"] = _image_name(handle)
    pbi = PROCESS_BASIC_INFORMATION()
    if _NtQueryInformationProcess(handle, ProcessBasicInformation, ctypes.byref(pbi), ctypes.sizeof(pbi), None) >= 0:
        out["ppid"] = int(pbi.InheritedFromUniqueProcessId)
    return out


def command_line(handle: int) -> Optional[str]:
    """Raw command line of a *running* process; None when it cannot be read.

    It lives in the process's own memory, so unlike everything else here it is
    gone once the process has exited. A single quick system call that keeps the
    GIL (see :class:`_GilDLL`), which is why the tracker reads it right away.
    """
    if not AVAILABLE or not handle:
        return None
    buf = ctypes.create_string_buffer(_CMDLINE_BUFFER)
    if _NtQueryInformationProcessGil(handle, ProcessCommandLineInformation, buf, len(buf), None) < 0:
        return None
    text = UNICODE_STRING.from_buffer(buf)
    if not text.Buffer or not text.Length:
        return ""
    return ctypes.wstring_at(text.Buffer, text.Length // 2)


def split_command_line(command: str) -> list[str]:
    """``argv`` as the program sees it (``CommandLineToArgvW``, the same split psutil uses)."""
    if not command or not command.strip():
        return []  # CommandLineToArgvW("") would return the path of *this* executable
    if not AVAILABLE:
        return command.split()
    argc = ctypes.c_int()
    argv = _CommandLineToArgvW(command, ctypes.byref(argc))
    if not argv:
        return [command]
    try:
        return [argv[i] or "" for i in range(argc.value)]
    finally:
        _LocalFree(ctypes.cast(argv, ctypes.c_void_p))


_user_names: dict[bytes, str] = {}  # SID -> account name (the lookup can take a while)


def process_user(handle: int) -> str:
    """``DOMAIN\\user`` that owns the process (psutil's format); "" if unknown.

    The token belongs to the process object, so this keeps working after the
    exit as long as the handle is open.
    """
    if not AVAILABLE or not handle:
        return ""
    token = wintypes.HANDLE()
    if not _OpenProcessToken(handle, TOKEN_QUERY, ctypes.byref(token)):
        return ""
    try:
        buf = ctypes.create_string_buffer(256)
        size = wintypes.DWORD()
        if not _GetTokenInformation(token, TokenUser, buf, len(buf), ctypes.byref(size)):
            if size.value <= len(buf):
                return ""
            buf = ctypes.create_string_buffer(size.value)
            if not _GetTokenInformation(token, TokenUser, buf, len(buf), ctypes.byref(size)):
                return ""
        sid = SID_AND_ATTRIBUTES.from_buffer(buf).Sid
        if not sid:
            return ""
        key = ctypes.string_at(sid, _GetLengthSid(sid))
    finally:
        _CloseHandle(token)
    cached = _user_names.get(key)
    if cached is not None:
        return cached
    sid_buf = ctypes.create_string_buffer(key, len(key))
    name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
    name_len, domain_len, use = wintypes.DWORD(len(name)), wintypes.DWORD(len(domain)), wintypes.DWORD()
    if not _LookupAccountSidW(None, sid_buf, name, ctypes.byref(name_len), domain, ctypes.byref(domain_len),
                              ctypes.byref(use)):
        return ""  # not cached: the lookup may work next time
    user = f"{domain.value}\\{name.value}" if domain.value else name.value
    _user_names[key] = user
    return user


def exit_status(handle: int) -> tuple[Optional[int], float]:
    """``(exit code, exit time)`` of an exited process; ``(None, 0.0)`` while it runs.

    The cheap subset of :func:`process_basics` (no image or parent lookup).
    """
    if not AVAILABLE or not handle:
        return None, 0.0
    exited, code = _exit_code(handle)
    if not exited:
        return None, 0.0
    return code, _times(handle)[1]


def _exit_code(handle: int) -> tuple[bool, Optional[int]]:
    """``(exited, exit code)``. Exited means signaled, or an exit code other than STILL_ACTIVE is set."""
    code = wintypes.DWORD()
    have_code = bool(_GetExitCodeProcess(handle, ctypes.byref(code)))
    exited = has_exited(handle) or (have_code and code.value != STILL_ACTIVE)
    return exited, (int(code.value) if exited and have_code else None)


def _times(handle: int) -> tuple[float, float]:
    """``(creation time, exit time)`` as epoch seconds (0.0 when unknown; the exit time is 0.0 while running)."""
    creation, exit_, kernel, user = (wintypes.FILETIME() for _ in range(4))
    if not _GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_), ctypes.byref(kernel),
                            ctypes.byref(user)):
        return 0.0, 0.0
    return _filetime_to_epoch(creation), _filetime_to_epoch(exit_)


def resume_process(handle: int) -> bool:
    """Resume every thread of a suspended process (``NtResumeProcess``)."""
    if not AVAILABLE or not handle:
        return False
    return _NtResumeProcess(handle) >= 0


# ---------------------------------------------------------------- job object
class ProcessJob:
    """A job object plus a thread that reads its completion port.

    ``on_new(pid)``, ``on_exit(pid, abnormal)`` and ``on_empty()`` run on the reader
    thread, in the order Windows posted the notifications. Exceptions they raise are
    logged and swallowed. Callbacks must not call :meth:`close`, because it joins
    the reader thread.

    The reader runs at a raised priority and takes everything queued on the port
    in one call, so a burst of notifications costs a single wake-up (and a single
    wait for the GIL). Callbacks should return quickly: the next notification waits.
    """

    _JOB_KEY = 0x10B
    _STOP_KEY = 0x570B

    def __init__(self, on_new: Optional[Callable[[int], None]] = None,
                 on_exit: Optional[Callable[[int, bool], None]] = None,
                 on_empty: Optional[Callable[[], None]] = None, name: str = "adapt-job-monitor"):
        if not AVAILABLE:
            raise OSError("job objects are only available on Windows")
        self.on_new, self.on_exit, self.on_empty = on_new, on_exit, on_empty
        self.counts = {"new": 0, "exit": 0, "abnormal_exit": 0, "empty": 0}
        self._job = 0
        self._port = 0
        self._closed = False
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        try:
            self._job = int(_CreateJobObjectW(None, None) or 0)
            if not self._job:
                raise _win_error("CreateJobObjectW")
            limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK
            if not _SetInformationJobObject(self._job, JobObjectExtendedLimitInformation,
                                            ctypes.byref(limits), ctypes.sizeof(limits)):
                raise _win_error("SetInformationJobObject(limits)")
            self._port = int(_CreateIoCompletionPort(_INVALID_HANDLE_VALUE, None, 0, 1) or 0)
            if not self._port:
                raise _win_error("CreateIoCompletionPort")
            assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT(self._JOB_KEY, self._port)
            if not _SetInformationJobObject(self._job, JobObjectAssociateCompletionPortInformation,
                                            ctypes.byref(assoc), ctypes.sizeof(assoc)):
                raise _win_error("SetInformationJobObject(completion port)")
        except BaseException:
            self._close_handles()
            raise
        self._thread = threading.Thread(target=self._reader, name=name, daemon=True)
        self._thread.start()

    # ------------------------------------------------------------ operations
    @property
    def closed(self) -> bool:
        return self._closed

    def assign(self, pid: int) -> None:
        """Put ``pid`` into the job. Raises OSError on failure."""
        if self._closed:
            raise OSError("job object is closed")
        handle = open_process(pid, PROCESS_SET_QUOTA | PROCESS_TERMINATE)
        if not handle:
            raise _win_error(f"OpenProcess({pid})")
        try:
            if not _AssignProcessToJobObject(self._job, handle):
                raise _win_error(f"AssignProcessToJobObject({pid})")
        finally:
            _CloseHandle(handle)

    def contains(self, handle: int) -> Optional[bool]:
        """Whether the process behind ``handle`` belongs to the job (None if unknown)."""
        if self._closed or not handle:
            return None
        result = wintypes.BOOL()
        if not _IsProcessInJob(handle, self._job, ctypes.byref(result)):
            return None
        return bool(result.value)

    def pids(self) -> list[int]:
        """PIDs of the *running* processes in the job."""
        if self._closed:
            return []
        info = JOBOBJECT_BASIC_PROCESS_ID_LIST()
        if not _QueryInformationJobObject(self._job, JobObjectBasicProcessIdList,
                                          ctypes.byref(info), ctypes.sizeof(info), None):
            if ctypes.get_last_error() != ERROR_MORE_DATA:  # more than _MAX_IDS: the first ones are filled in
                return []
        count = min(int(info.NumberOfProcessIdsInList), _MAX_IDS)
        return [int(info.ProcessIdList[i]) for i in range(count)]

    def terminate(self, exit_code: int = 1) -> bool:
        """Kill every process in the job (``TerminateJobObject``)."""
        if self._closed:
            return False
        return bool(_TerminateJobObject(self._job, exit_code))

    def close(self, timeout: float = 5.0) -> None:
        """Stop the reader thread and close the job.

        Notifications queued before this call are delivered first. The processes
        are not touched.
        """
        with self._lock:
            if self._closed:
                return
            self._closed = True
        thread = self._thread
        if thread is not None and thread.is_alive():
            _PostQueuedCompletionStatus(self._port, 0, self._STOP_KEY, None)
            if thread is not threading.current_thread():
                thread.join(timeout)
        self._close_handles()

    # ------------------------------------------------------------ internals
    def _close_handles(self) -> None:
        port, job = self._port, self._job
        self._port = self._job = 0
        close_handle(port)
        close_handle(job)

    def _reader(self) -> None:
        port = self._port
        # it sleeps almost all the time; when a process is created it must get to it before the process is gone,
        # even while the sample keeps every CPU busy
        _SetThreadPriority(_GetCurrentThread(), THREAD_PRIORITY_HIGHEST)
        entries = (OVERLAPPED_ENTRY * _BATCH)()
        removed = wintypes.ULONG()
        while True:
            if not _GetQueuedCompletionStatusEx(port, entries, _BATCH, ctypes.byref(removed), 500, False):
                err = ctypes.get_last_error()
                if err == WAIT_TIMEOUT and not self._closed:
                    continue
                if err != WAIT_TIMEOUT:
                    log.debug("job completion port closed (error %s)", err)
                return
            for i in range(removed.value):
                entry = entries[i]
                if entry.lpCompletionKey == self._STOP_KEY:
                    return
                if entry.lpCompletionKey == self._JOB_KEY:
                    self._dispatch(int(entry.dwNumberOfBytesTransferred), int(entry.lpOverlapped or 0))

    def _dispatch(self, message: int, pid: int) -> None:
        try:
            if message == JOB_OBJECT_MSG_NEW_PROCESS:
                self.counts["new"] += 1
                if self.on_new:
                    self.on_new(pid)
            elif message in (JOB_OBJECT_MSG_EXIT_PROCESS, JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS):
                abnormal = message == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS
                self.counts["abnormal_exit" if abnormal else "exit"] += 1
                if self.on_exit:
                    self.on_exit(pid, abnormal)
            elif message == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO:
                self.counts["empty"] += 1
                if self.on_empty:
                    self.on_empty()
        except Exception:
            log.debug("job notification handler failed (message %d, pid %d)", message, pid, exc_info=True)
