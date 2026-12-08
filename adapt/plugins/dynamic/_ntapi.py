"""ctypes wrappers for the NT / Win32 APIs used by the handle and memory monitors.

Helper module (the leading underscore keeps it out of plugin discovery).

APIs used:

* ``NtQuerySystemInformation(SystemExtendedHandleInformation)`` - system wide
  handle table, filtered by PID here
* ``NtQueryInformationProcess(ProcessHandleInformation)`` - per-process handle
  snapshot (fallback / alternative, Windows 8+)
* ``NtQueryObject(ObjectNameInformation / ObjectTypeInformation)``
* ``OpenProcess`` / ``DuplicateHandle`` / ``CloseHandle``
* ``VirtualQueryEx`` / ``ReadProcessMemory``

Every function fails soft: it returns ``None`` / empty results (plus an error
text where useful) so a missing permission never breaks an analysis. Private
``WinDLL`` instances are used so the ``argtypes`` declared here never leak into
other modules that use ``ctypes.windll``.

``NtQueryObject(ObjectNameInformation)`` can block forever on synchronous
file / pipe handles. Callers must therefore only query names of object types
known to be safe (see :data:`SAFE_NAME_TYPES`); :func:`resolve_type_indices`
learns the type index of those types from objects created in our own process,
so handles of unknown types are never even duplicated.
"""

from __future__ import annotations

import ctypes
import struct
import sys
import threading
from ctypes import wintypes
from typing import Iterable, Iterator, NamedTuple, Optional

IS_WINDOWS = sys.platform == "win32"
POINTER_SIZE = ctypes.sizeof(ctypes.c_void_p)

# ------------------------------------------------------------------ constants
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_DUP_HANDLE = 0x0040
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
DUPLICATE_SAME_ACCESS = 0x00000002

ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87
ERROR_PARTIAL_COPY = 299

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
PAGE_NOCACHE = 0x200
PAGE_WRITECOMBINE = 0x400
PAGE_EXECUTE_ANY = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
PAGE_READABLE_ANY = (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ
                     | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

STATUS_SUCCESS = 0
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
STATUS_BUFFER_OVERFLOW = 0x80000005
STATUS_BUFFER_TOO_SMALL = 0xC0000023
STATUS_ACCESS_DENIED = 0xC0000022
_RETRY_STATUSES = (STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL)

SYSTEM_EXTENDED_HANDLE_INFORMATION = 64
PROCESS_HANDLE_INFORMATION = 51
OBJECT_NAME_INFORMATION = 1
OBJECT_TYPE_INFORMATION = 2

#: object types whose names can be queried without risking a hang
SAFE_NAME_TYPES = ("Mutant", "Event", "Semaphore", "Section", "Timer", "SymbolicLink", "Job",
                   "ALPC Port", "Directory", "Key")
#: types for which :func:`resolve_type_indices` can create a probe object itself
_PROBE_TYPES = ("Mutant", "Event", "Semaphore", "Section", "Timer")

_MAX_HANDLE_BUFFER = 512 * 1024 * 1024

_PROTECT_NAMES = {
    PAGE_NOACCESS: "PAGE_NOACCESS", PAGE_READONLY: "PAGE_READONLY", PAGE_READWRITE: "PAGE_READWRITE",
    PAGE_WRITECOPY: "PAGE_WRITECOPY", PAGE_EXECUTE: "PAGE_EXECUTE", PAGE_EXECUTE_READ: "PAGE_EXECUTE_READ",
    PAGE_EXECUTE_READWRITE: "PAGE_EXECUTE_READWRITE", PAGE_EXECUTE_WRITECOPY: "PAGE_EXECUTE_WRITECOPY",
}


def protect_to_str(protect: int) -> str:
    """``0x40`` -> ``PAGE_EXECUTE_READWRITE`` (modifiers appended with ``|``)."""
    base = _PROTECT_NAMES.get(protect & 0xFF, f"0x{protect & 0xFF:02x}" if protect & 0xFF else "")
    mods = [n for bit, n in ((PAGE_GUARD, "PAGE_GUARD"), (PAGE_NOCACHE, "PAGE_NOCACHE"),
                             (PAGE_WRITECOMBINE, "PAGE_WRITECOMBINE")) if protect & bit]
    return "|".join([base] + mods if base else mods) or "0"


def ntstatus(value: int) -> int:
    return value & 0xFFFFFFFF


# ---------------------------------------------------------------- structures
class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    if POINTER_SIZE == 8:
        _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD), ("PartitionId", wintypes.WORD),
                    ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]
    else:  # pragma: no cover - 32-bit Python
        _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD), ("RegionSize", ctypes.c_size_t),
                    ("State", wintypes.DWORD), ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]


class HandleEntry(NamedTuple):
    pid: int
    handle: int
    type_index: int
    access: int
    attributes: int


class MemoryRegion(NamedTuple):
    base: int
    allocation_base: int
    allocation_protect: int
    size: int
    state: int
    protect: int
    type: int

    @property
    def committed(self) -> bool:
        return self.state == MEM_COMMIT

    @property
    def private(self) -> bool:
        return self.type == MEM_PRIVATE

    @property
    def executable(self) -> bool:
        return bool(self.protect & PAGE_EXECUTE_ANY) and not self.protect & PAGE_GUARD

    @property
    def readable(self) -> bool:
        return bool(self.protect & PAGE_READABLE_ANY) and not self.protect & (PAGE_GUARD | PAGE_NOACCESS)

    @property
    def type_name(self) -> str:
        return {MEM_PRIVATE: "private", MEM_MAPPED: "mapped", MEM_IMAGE: "image"}.get(self.type, "")


# ------------------------------------------------------------ API prototypes
_k32 = None
_ntdll = None
_init_lock = threading.Lock()


def _api():
    """Lazily load kernel32/ntdll with private prototypes. Returns ``(k32, ntdll)``."""
    global _k32, _ntdll
    if _k32 is not None:
        return _k32, _ntdll
    if not IS_WINDOWS:
        raise OSError("Windows only")
    with _init_lock:
        if _k32 is not None:
            return _k32, _ntdll
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        nt = ctypes.WinDLL("ntdll")
        H = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = H
        k32.CloseHandle.argtypes = [H]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = H
        k32.GetCurrentProcessId.argtypes = []
        k32.GetCurrentProcessId.restype = wintypes.DWORD
        k32.DuplicateHandle.argtypes = [H, H, H, ctypes.POINTER(H), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.DuplicateHandle.restype = wintypes.BOOL
        k32.VirtualQueryEx.argtypes = [H, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
        k32.VirtualQueryEx.restype = ctypes.c_size_t
        k32.ReadProcessMemory.argtypes = [H, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                          ctypes.POINTER(ctypes.c_size_t)]
        k32.ReadProcessMemory.restype = wintypes.BOOL
        k32.IsWow64Process.argtypes = [H, ctypes.POINTER(wintypes.BOOL)]
        k32.IsWow64Process.restype = wintypes.BOOL
        k32.QueryFullProcessImageNameW.argtypes = [H, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = H
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateEventW.restype = H
        k32.CreateSemaphoreW.argtypes = [ctypes.c_void_p, wintypes.LONG, wintypes.LONG, wintypes.LPCWSTR]
        k32.CreateSemaphoreW.restype = H
        k32.CreateFileMappingW.argtypes = [H, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                           wintypes.LPCWSTR]
        k32.CreateFileMappingW.restype = H
        k32.CreateWaitableTimerW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateWaitableTimerW.restype = H
        nt.NtQuerySystemInformation.argtypes = [wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                                                ctypes.POINTER(wintypes.ULONG)]
        nt.NtQuerySystemInformation.restype = ctypes.c_ulong
        nt.NtQueryObject.argtypes = [H, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
        nt.NtQueryObject.restype = ctypes.c_ulong
        nt.NtQueryInformationProcess.argtypes = [H, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                                                 ctypes.POINTER(wintypes.ULONG)]
        nt.NtQueryInformationProcess.restype = ctypes.c_ulong
        _ntdll = nt
        _k32 = k32
    return _k32, _ntdll


def available() -> bool:
    try:
        _api()
        return True
    except (OSError, AttributeError):
        return False


# ------------------------------------------------------------------ process
def open_process(pid: int, access: int) -> tuple[Optional[int], int]:
    """Return ``(handle, 0)`` or ``(None, win32_error)``."""
    k32, _ = _api()
    handle = k32.OpenProcess(access, False, int(pid))
    if not handle:
        return None, ctypes.get_last_error()
    return handle, 0


def close_handle(handle: Optional[int]) -> None:
    if handle:
        try:
            _api()[0].CloseHandle(handle)
        except Exception:  # pragma: no cover - defensive
            pass


def current_pid() -> int:
    return int(_api()[0].GetCurrentProcessId())


def process_image_path(hproc: int) -> str:
    k32, _ = _api()
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(size.value)
    if k32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
        return buf.value
    return ""


def is_wow64(hproc: int) -> bool:
    k32, _ = _api()
    flag = wintypes.BOOL(False)
    if k32.IsWow64Process(hproc, ctypes.byref(flag)):
        return bool(flag.value)
    return False


def error_text(code: int) -> str:
    if code == ERROR_ACCESS_DENIED:
        return "access denied"
    if code == ERROR_INVALID_PARAMETER:
        return "process not found"
    try:
        return f"{ctypes.FormatError(code).strip()} ({code})"
    except Exception:  # pragma: no cover
        return f"error {code}"


# ------------------------------------------------------------------ handles
_handle_buffer_size = 4 * 1024 * 1024


def query_system_handles(pids: Optional[Iterable[int]] = None) -> tuple[list[HandleEntry], str]:
    """System wide handle table filtered to ``pids`` (all when ``None``).

    Returns ``(entries, error)``; ``error`` is empty on success.
    """
    global _handle_buffer_size
    _, nt = _api()
    wanted = None if pids is None else {int(p) for p in pids}
    size = _handle_buffer_size
    buf = None
    status = STATUS_INFO_LENGTH_MISMATCH
    for _attempt in range(10):
        buf = ctypes.create_string_buffer(size)
        ret = wintypes.ULONG(0)
        status = ntstatus(nt.NtQuerySystemInformation(SYSTEM_EXTENDED_HANDLE_INFORMATION, buf, size, ctypes.byref(ret)))
        if status in _RETRY_STATUSES:
            size = max(size * 2, int(ret.value) + 1024 * 1024)
            if size > _MAX_HANDLE_BUFFER:
                return [], "system handle table too large"
            continue
        break
    if status != STATUS_SUCCESS or buf is None:
        return [], f"NtQuerySystemInformation(SystemExtendedHandleInformation) failed: 0x{status:08X}"
    _handle_buffer_size = size
    mv = memoryview(buf).cast("B")
    count = int.from_bytes(mv[:POINTER_SIZE], "little")
    if POINTER_SIZE == 8:
        fmt, esize = "<QQQIHHII", 40
    else:  # pragma: no cover - 32-bit Python
        fmt, esize = "<IIIIHHII", 28
    start = 2 * POINTER_SIZE
    count = min(count, (len(mv) - start) // esize)
    out: list[HandleEntry] = []
    for _obj, pid, handle, access, _bt, type_index, attrs, _res in struct.iter_unpack(
            fmt, mv[start:start + count * esize]):
        if wanted is None or pid in wanted:
            out.append(HandleEntry(int(pid), int(handle), int(type_index), int(access), int(attrs)))
    return out, ""


def query_process_handles(hproc: int, pid: int) -> tuple[list[HandleEntry], str]:
    """Per-process handle snapshot (``ProcessHandleInformation``, needs PROCESS_QUERY_INFORMATION)."""
    _, nt = _api()
    size = 64 * 1024
    buf = None
    status = STATUS_INFO_LENGTH_MISMATCH
    for _attempt in range(8):
        buf = ctypes.create_string_buffer(size)
        ret = wintypes.ULONG(0)
        status = ntstatus(nt.NtQueryInformationProcess(hproc, PROCESS_HANDLE_INFORMATION, buf, size, ctypes.byref(ret)))
        if status in _RETRY_STATUSES:
            size = max(size * 2, int(ret.value) + 4096)
            if size > 64 * 1024 * 1024:
                return [], "process handle table too large"
            continue
        break
    if status != STATUS_SUCCESS or buf is None:
        return [], f"NtQueryInformationProcess(ProcessHandleInformation) failed: 0x{status:08X}"
    mv = memoryview(buf).cast("B")
    count = int.from_bytes(mv[:POINTER_SIZE], "little")
    if POINTER_SIZE == 8:
        fmt, esize = "<QQQIIII", 40
    else:  # pragma: no cover - 32-bit Python
        fmt, esize = "<IIIIIII", 28
    start = 2 * POINTER_SIZE
    count = min(count, (len(mv) - start) // esize)
    out = [HandleEntry(int(pid), int(h), int(ti), int(acc), int(attrs))
           for h, _hc, _pc, acc, ti, attrs, _res in struct.iter_unpack(fmt, mv[start:start + count * esize])]
    return out, ""


def duplicate_handle(hproc: int, handle_value: int) -> Optional[int]:
    """Duplicate ``handle_value`` of the process ``hproc`` into ADAPT (caller closes it)."""
    k32, _ = _api()
    out = wintypes.HANDLE()
    ok = k32.DuplicateHandle(hproc, wintypes.HANDLE(handle_value), k32.GetCurrentProcess(), ctypes.byref(out),
                             0, False, DUPLICATE_SAME_ACCESS)
    if not ok or not out.value:
        return None
    return out.value


def _unicode_string(buf, offset: int = 0) -> str:
    raw = memoryview(buf).cast("B")
    length = int.from_bytes(raw[offset:offset + 2], "little")
    ptr = int.from_bytes(raw[offset + POINTER_SIZE:offset + 2 * POINTER_SIZE], "little")
    if not length or not ptr:
        return ""
    return ctypes.wstring_at(ptr, length // 2)


def _query_object(handle: int, info_class: int, initial: int = 1024) -> str:
    _, nt = _api()
    size = initial
    for _attempt in range(4):
        buf = ctypes.create_string_buffer(size)
        ret = wintypes.ULONG(0)
        status = ntstatus(nt.NtQueryObject(handle, info_class, buf, size, ctypes.byref(ret)))
        if status in _RETRY_STATUSES:
            size = max(size * 2, int(ret.value) + 64)
            if size > 1024 * 1024:
                return ""
            continue
        if status != STATUS_SUCCESS:
            return ""
        return _unicode_string(buf)
    return ""


def object_type_name(handle: int) -> str:
    """Type name of a handle owned by ADAPT (``Mutant``, ``Event``, ...). Safe for every type."""
    return _query_object(handle, OBJECT_TYPE_INFORMATION)


def object_name(handle: int) -> str:
    """Kernel name of a handle owned by ADAPT.

    Only call this for :data:`SAFE_NAME_TYPES` - it can hang on file / pipe handles.
    """
    return _query_object(handle, OBJECT_NAME_INFORMATION, 512)


_type_index_cache: dict[str, int] = {}


def _create_probe(type_name: str) -> Optional[int]:
    k32, _ = _api()
    if type_name == "Mutant":
        return k32.CreateMutexW(None, False, None) or None
    if type_name == "Event":
        return k32.CreateEventW(None, True, False, None) or None
    if type_name == "Semaphore":
        return k32.CreateSemaphoreW(None, 0, 1, None) or None
    if type_name == "Section":
        return k32.CreateFileMappingW(wintypes.HANDLE(-1), None, PAGE_READWRITE, 0, 4096, None) or None
    if type_name == "Timer":
        return k32.CreateWaitableTimerW(None, True, None) or None
    return None


def resolve_type_indices(type_names: Iterable[str]) -> dict[str, int]:
    """Map object type names to the kernel's object type index.

    The index is learned from probe objects created in ADAPT's own process and
    cached for the lifetime of the process (type indices are fixed per boot).
    Types without a probe (or not in :data:`SAFE_NAME_TYPES`) are omitted.
    """
    names = [n for n in type_names if n in _PROBE_TYPES]
    missing = [n for n in names if n not in _type_index_cache]
    if missing:
        k32, _ = _api()
        probes: dict[str, int] = {}
        try:
            for name in missing:
                handle = _create_probe(name)
                if handle and object_type_name(handle) == name:
                    probes[name] = int(handle)
                elif handle:
                    close_handle(handle)
            if probes:
                me = current_pid()
                entries, err = query_process_handles(k32.GetCurrentProcess(), me)
                if err or not entries:
                    entries, err = query_system_handles([me])
                by_handle = {e.handle: e.type_index for e in entries}
                for name, handle in probes.items():
                    if handle in by_handle:
                        _type_index_cache[name] = by_handle[handle]
        finally:
            for handle in probes.values():
                close_handle(handle)
    return {n: _type_index_cache[n] for n in names if n in _type_index_cache}


# ------------------------------------------------------------------- memory
def iter_memory_regions(hproc: int, max_regions: int = 400000) -> Iterator[MemoryRegion]:
    """Walk the address space of ``hproc`` with ``VirtualQueryEx``."""
    k32, _ = _api()
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)
    limit = 0x7FFFFFFFFFFF if POINTER_SIZE == 8 else 0x7FFFFFFF
    addr = 0
    count = 0
    while addr < limit and count < max_regions:
        if not k32.VirtualQueryEx(hproc, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size):
            break
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize or 0)
        yield MemoryRegion(base, int(mbi.AllocationBase or 0), int(mbi.AllocationProtect), size,
                           int(mbi.State), int(mbi.Protect), int(mbi.Type))
        nxt = base + size
        if size <= 0 or nxt <= addr:
            break
        addr = nxt
        count += 1


def read_memory(hproc: int, address: int, size: int, page_fallback: bool = True) -> bytes:
    """Read ``size`` bytes; unreadable pages are zero-filled when the bulk read fails.

    Returns ``b""`` when nothing could be read at all.
    """
    if size <= 0:
        return b""
    k32, _ = _api()
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(hproc, ctypes.c_void_p(address), buf, size, ctypes.byref(got)) and got.value:
        return buf.raw[:got.value]
    if not page_fallback:
        return buf.raw[:got.value] if got.value else b""
    page = 0x1000
    out = bytearray(size)
    page_buf = ctypes.create_string_buffer(page)
    any_ok = False
    offset = 0
    while offset < size:
        chunk = min(page, size - offset)
        got.value = 0
        if k32.ReadProcessMemory(hproc, ctypes.c_void_p(address + offset), page_buf, chunk, ctypes.byref(got)) \
                and got.value:
            out[offset:offset + got.value] = page_buf.raw[:got.value]
            any_ok = True
        offset += chunk
    return bytes(out) if any_ok else b""


def pe_header_info(data: bytes) -> dict:
    """Parse the minimal PE header at the start of ``data``.

    Returns ``{}`` if there is no ``MZ`` + ``PE\\0\\0`` header, otherwise
    ``{"machine", "is_dll", "is_dotnet", "sections", "size_of_image"}``.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return {}
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data) or e_lfanew > 0x1000:
        return {}
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return {}
    machine, nsections, _ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    info = {"machine": machine, "is_dll": bool(chars & 0x2000), "sections": nsections,
            "is_dotnet": False, "size_of_image": 0}
    opt = e_lfanew + 24
    if opt + 2 <= len(data):
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic in (0x10B, 0x20B):
            if opt + 60 <= len(data):
                info["size_of_image"] = struct.unpack_from("<I", data, opt + 56)[0]
            dd_off = opt + (96 if magic == 0x10B else 112)
            com_entry = dd_off + 14 * 8  # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
            if opt_size >= (com_entry - opt) + 8 and com_entry + 8 <= len(data):
                rva, size = struct.unpack_from("<II", data, com_entry)
                info["is_dotnet"] = bool(rva and size)
    return info


def has_pe_header(data: bytes) -> bool:
    return bool(pe_header_info(data))
