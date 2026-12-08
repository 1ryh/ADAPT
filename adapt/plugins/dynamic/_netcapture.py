"""Live helpers of the ``network`` dynamic monitor.

* capture interface listing (``dumpcap -D``) and automatic selection of the
  adapter that carries the default route
* capture back-ends with start verification and guaranteed cleanup:
  dumpcap (child mode: stopped through its signal pipe so the file is closed
  cleanly), tshark and pktmon (administrator only)
* psutil socket poller (pid <-> local/remote endpoint records)
* DNS client cache snapshots (``Get-DnsClientCache`` / ``ipconfig /displaydns``)
"""

from __future__ import annotations

import atexit
import ipaddress
import json
import math
import os
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover - psutil is a hard dependency of ADAPT
    psutil = None  # type: ignore

from adapt.core.utils import CREATE_NO_WINDOW, run_command, run_powershell
from adapt.plugins.dynamic._netparse import ConnRecord, norm_ip


class CaptureError(Exception):
    """A capture back-end could not be started."""


# --------------------------------------------------------------------------
# capture interfaces
# --------------------------------------------------------------------------

_IFACE_RE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")
_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
#: adapters that are skipped by the automatic selection (unless they carry the default route)
VIRTUAL_RE = re.compile(
    r"loopback|vethernet|vmware|virtualbox|vbox|hyper-v|\bwsl\b|docker|bluetooth|local area connection\*|"
    r"teredo|isatap|6to4|tap-windows|openvpn|wireguard|tailscale|zerotier|wintun|pseudo|wan miniport|"
    r"kernel debug|npcap loopback",
    re.IGNORECASE)
#: extcap / non-network capture sources listed by tshark -D (never selected automatically)
NON_NETWORK_RE = re.compile(
    r"etwdump|sshdump|ciscodump|randpkt|udpdump|wifidump|usbpcap|androiddump|dpauxmon|sdjournal|"
    r"event tracing|random packet|remote capture|cisco remote|ssh remote|udp listener",
    re.IGNORECASE)


@dataclass
class CaptureInterface:
    index: int
    device: str
    friendly: str = ""
    psutil_name: str = ""      # matching psutil interface name (if known)

    @property
    def guid(self) -> str:
        m = _GUID_RE.search(self.device)
        return m.group(0).upper() if m else ""

    @property
    def label(self) -> str:
        return f"{self.device} ({self.friendly})" if self.friendly else self.device

    @property
    def is_loopback(self) -> bool:
        return "loopback" in f"{self.device} {self.friendly}".lower()

    @property
    def is_virtual(self) -> bool:
        return bool(VIRTUAL_RE.search(f"{self.device} {self.friendly} {self.psutil_name}"))

    @property
    def is_non_network(self) -> bool:
        return bool(NON_NETWORK_RE.search(f"{self.device} {self.friendly}"))


def parse_interface_list(text: str) -> list[CaptureInterface]:
    """Parse the output of ``dumpcap -D`` / ``tshark -D``."""
    out: list[CaptureInterface] = []
    for line in (text or "").splitlines():
        m = _IFACE_RE.match(line)
        if m:
            out.append(CaptureInterface(int(m.group(1)), m.group(2), (m.group(3) or "").strip()))
    return out


def list_capture_interfaces(exe: str, timeout: float = 30.0) -> tuple[list[CaptureInterface], str]:
    """Run ``<exe> -D``; returns ``(interfaces, error)``."""
    res = run_command([exe, "-D"], timeout=timeout)
    ifaces = parse_interface_list(res.stdout)
    if ifaces:
        return ifaces, ""
    if res.timed_out:
        return [], f"'{os.path.basename(exe)} -D' timed out"
    text = " ".join((res.stderr or res.stdout or "").split())
    return [], text[:300] or f"'{os.path.basename(exe)} -D' listed no interfaces (exit code {res.returncode})"


def _registry_connection_names() -> dict[str, str]:
    """Adapter GUID (upper case, with braces) -> connection name (readable without admin)."""
    names: dict[str, str] = {}
    try:
        import winreg  # type: ignore
    except ImportError:
        return names
    base = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            index = 0
            while index < 1000:
                try:
                    sub = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                if not _GUID_RE.fullmatch(sub):
                    continue
                try:
                    with winreg.OpenKey(root, sub + r"\Connection") as conn:
                        value, _kind = winreg.QueryValueEx(conn, "Name")
                        names[sub.upper()] = str(value)
                except OSError:
                    continue
    except OSError:
        pass
    return names


def default_route_ips() -> list[str]:
    """Local addresses the OS would use for Internet traffic (no packet is sent)."""
    ips: list[str] = []
    targets = ((socket.AF_INET, ("8.8.8.8", 53)), (socket.AF_INET6, ("2001:4860:4860::8888", 53, 0, 0)))
    for family, target in targets:
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.connect(target)
            ip = norm_ip(sock.getsockname()[0])
            if ip and ip not in ("0.0.0.0", "::"):
                ips.append(ip)
        except OSError:
            pass
        finally:
            if sock is not None:
                sock.close()
    return ips


@dataclass
class NicInfo:
    name: str
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    up: bool = False
    traffic: int = 0


def nic_inventory() -> dict[str, NicInfo]:
    """psutil view of the network adapters (name -> addresses, state, traffic)."""
    if psutil is None:
        return {}
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception:
        return {}
    try:
        io = psutil.net_io_counters(pernic=True)
    except Exception:
        io = {}
    out: dict[str, NicInfo] = {}
    for name, entries in addrs.items():
        nic = NicInfo(name)
        for a in entries:
            if a.family == socket.AF_INET:
                nic.ipv4.append(a.address)
            elif a.family == socket.AF_INET6:
                nic.ipv6.append(norm_ip(a.address))
        st = stats.get(name)
        nic.up = bool(st and st.isup)
        counters = io.get(name)
        if counters is not None:
            nic.traffic = int(counters.bytes_sent + counters.bytes_recv)
        out[name] = nic
    return out


def _explicit_interface(option: str, ifaces: list[CaptureInterface]) -> Optional[CaptureInterface]:
    opt = option.strip()
    low = opt.lower()
    if opt.isdigit():
        for iface in ifaces:
            if iface.index == int(opt):
                return iface
    guid = _GUID_RE.search(opt)
    for iface in ifaces:
        if low in (iface.device.lower(), iface.label.lower()):
            return iface
        if guid and iface.guid == guid.group(0).upper():
            return iface
    for iface in ifaces:
        if low and low in (iface.friendly.lower(), iface.psutil_name.lower()):
            return iface
    return None


def choose_interfaces(option: str, ifaces: list[CaptureInterface], include_virtual: bool = False,
                      nics: Optional[dict[str, NicInfo]] = None,
                      route_ips: Optional[list[str]] = None) -> tuple[list[CaptureInterface], str]:
    """Return capture interface candidates (best first) and a note explaining the choice.

    ``option`` is ``auto`` or a device name / GUID / friendly name / ``-D`` index.
    The automatic choice prefers the adapter holding the default route, then up
    adapters with a routable IPv4 address and the most traffic; loopback and
    virtual adapters are skipped unless ``include_virtual`` is set.
    """
    nics = nic_inventory() if nics is None else nics
    lower = {name.lower(): name for name in nics}
    registry: Optional[dict[str, str]] = None
    for iface in ifaces:
        name = lower.get(iface.friendly.lower()) if iface.friendly else None
        if name is None and iface.guid:
            if registry is None:
                registry = _registry_connection_names()
            reg_name = registry.get(iface.guid, "")
            if reg_name:
                name = lower.get(reg_name.lower())
                if not iface.friendly:
                    iface.friendly = reg_name
        iface.psutil_name = name or ""

    note = ""
    option = (option or "auto").strip()
    if option.lower() not in ("", "auto"):
        match = _explicit_interface(option, ifaces)
        if match is not None:
            return [match], f"configured interface '{option}'"
        guid = _GUID_RE.search(option)
        if option.lower().startswith("\\device\\") or guid:
            device = option if option.lower().startswith("\\device\\") else f"\\Device\\NPF_{guid.group(0).upper()}"
            return [CaptureInterface(0, device)], f"configured interface '{option}' (not listed by -D)"
        note = f"configured interface '{option}' not found - automatic selection used"

    route_ips = default_route_ips() if route_ips is None else route_ips
    route4 = {n for n, info in nics.items() if any(ip in route_ips for ip in info.ipv4)}
    route6 = {n for n, info in nics.items() if any(ip in route_ips for ip in info.ipv6)}
    scored: list[tuple[float, int, CaptureInterface]] = []
    for iface in ifaces:
        if iface.is_non_network:
            continue
        nic = nics.get(iface.psutil_name) if iface.psutil_name else None
        is_route = iface.psutil_name in route4 or iface.psutil_name in route6
        if (iface.is_loopback or iface.is_virtual) and not is_route and not include_virtual:
            continue
        score = 0.0
        if iface.psutil_name in route4:
            score += 1000
        elif iface.psutil_name in route6:
            score += 600
        if nic is not None:
            if nic.up:
                score += 100
            if any(not ip.startswith("169.254.") for ip in nic.ipv4):
                score += 50
            score += min(40.0, math.log10(nic.traffic + 1) * 4)
        else:
            score -= 20
        if iface.is_loopback:
            score -= 300
        scored.append((score, -iface.index, iface))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    candidates = [item[2] for item in scored]
    if not candidates:  # everything filtered: fall back to any real interface
        candidates = [i for i in ifaces if not i.is_non_network and not i.is_loopback]
    if candidates:
        best = candidates[0]
        if best.psutil_name in route4 or best.psutil_name in route6:
            why = "default route"
            ips = [ip for ip in route_ips if best.psutil_name and ip in (nics[best.psutil_name].ipv4 + nics[best.psutil_name].ipv6)]
            if ips:
                why += f" via {ips[0]}"
        else:
            why = "most active adapter"
        note = (note + "; " if note else "") + f"auto-selected {best.friendly or best.device} ({why})"
    return candidates, note


# --------------------------------------------------------------------------
# capture back-ends
# --------------------------------------------------------------------------

_ACTIVE: set = set()
_ACTIVE_LOCK = threading.Lock()


def _register(cap: "CaptureBackend") -> None:
    with _ACTIVE_LOCK:
        _ACTIVE.add(cap)


def _unregister(cap: "CaptureBackend") -> None:
    with _ACTIVE_LOCK:
        _ACTIVE.discard(cap)


def active_captures() -> list["CaptureBackend"]:
    with _ACTIVE_LOCK:
        return list(_ACTIVE)


def stop_all_captures() -> int:
    """Hard-stop every capture still running (registered with :mod:`atexit`)."""
    caps = active_captures()
    for cap in caps:
        try:
            cap.kill_now()
        except Exception:
            pass
    return len(caps)


atexit.register(stop_all_captures)


def _remove_quiet(path: str) -> None:
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def _wait(proc: subprocess.Popen, timeout: float) -> bool:
    try:
        proc.wait(timeout=timeout)
        return True
    except subprocess.TimeoutExpired:
        return False


def parse_sync_messages(data: bytes) -> list[tuple[str, str]]:
    """Decode dumpcap child-mode sync-pipe frames: ``[(indicator, text)]``.

    Each frame is ``indicator (1 byte) + length (3 bytes, big endian) + payload``;
    error frames (``E``) carry two nested frames (primary / secondary message).
    Returns an empty list when ``data`` is not in that format.
    """
    out: list[tuple[str, str]] = []
    pos = 0
    size = len(data)
    while pos + 4 <= size:
        indicator = data[pos]
        length = int.from_bytes(data[pos + 1:pos + 4], "big")
        if not (0x41 <= indicator <= 0x5A or 0x61 <= indicator <= 0x7A) or pos + 4 + length > size:
            break
        payload = data[pos + 4:pos + 4 + length]
        pos += 4 + length
        parts: list[bytes] = []
        if indicator == ord("E"):
            sub = 0
            while sub + 4 <= len(payload):
                sub_len = int.from_bytes(payload[sub + 1:sub + 4], "big")
                if sub + 4 + sub_len > len(payload):
                    break
                parts.append(payload[sub + 4:sub + 4 + sub_len])
                sub += 4 + sub_len
        if not parts:
            parts = [payload]
        text = " - ".join(p.replace(b"\0", b" ").decode("utf-8", "replace").strip() for p in parts
                          if p.strip(b"\0 \r\n"))
        out.append((chr(indicator), " ".join(text.split())))
    return out


class _SignalPipe:
    r"""Server end of dumpcap's ``\\.\pipe\wireshark.<id>.signal`` control pipe."""

    def __init__(self) -> None:
        self.handle = None
        self.cid = ""
        self.error = ""
        self._k32 = None

    def create(self) -> bool:
        if sys.platform != "win32":
            self.error = "signal pipes are Windows only"
            return False
        try:
            import ctypes
            from ctypes import wintypes

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateNamedPipeW.restype = wintypes.HANDLE
            k32.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                             wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
            k32.WriteFile.restype = wintypes.BOOL
            k32.WriteFile.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
            k32.CloseHandle.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            cid = f"adapt{os.getpid()}x{uuid.uuid4().hex[:10]}"
            name = "\\\\.\\pipe\\wireshark.%s.signal" % cid
            # PIPE_ACCESS_OUTBOUND, PIPE_TYPE_BYTE, 1 instance; not inheritable (no security attributes)
            handle = k32.CreateNamedPipeW(name, 0x00000002, 0, 1, 65535, 65535, 0, None)
            invalid = wintypes.HANDLE(-1).value
            if not handle or handle == invalid:
                self.error = f"CreateNamedPipe failed (error {ctypes.get_last_error()})"
                return False
            self.handle, self.cid, self._k32 = handle, cid, k32
            return True
        except Exception as exc:  # pragma: no cover - ctypes problems
            self.error = str(exc)
            return False

    def send_quit(self) -> bool:
        if not self.handle or self._k32 is None:
            return False
        try:
            import ctypes
            from ctypes import wintypes

            written = wintypes.DWORD(0)
            ok = self._k32.WriteFile(self.handle, b"QUIT", 4, ctypes.byref(written), None)
            return bool(ok) and written.value == 4
        except Exception:  # pragma: no cover
            return False

    def close(self) -> None:
        if self.handle and self._k32 is not None:
            try:
                self._k32.CloseHandle(self.handle)
            except Exception:  # pragma: no cover
                pass
        self.handle = None


class CaptureBackend:
    """Base class: one running capture writing to ``out_path``."""

    name = "base"

    def __init__(self, exe: str, out_path: str, *, interface: Optional[CaptureInterface] = None,
                 capture_filter: str = "", snaplen: int = 0, max_mb: int = 200, duration: int = 3600,
                 log: Any = None):
        self.exe = exe
        self.out_path = out_path
        self.interface = interface
        self.capture_filter = (capture_filter or "").strip()
        self.snaplen = max(0, int(snaplen or 0))
        self.max_mb = max(1, int(max_mb or 1))
        self.duration = max(60, int(duration or 60))
        self.log = log
        self.proc: Optional[subprocess.Popen] = None
        self.args: list[str] = []
        self.mode = ""
        self.messages: list[str] = []
        self.errors: list[str] = []
        self.started_at = 0.0
        self.stopped_at = 0.0
        self.exit_code: Optional[int] = None
        self.stop_method = ""
        self.packets_reported: Optional[int] = None
        self.drops: Optional[int] = None
        self.selection_note = ""
        self._stderr_path = ""
        self._stderr = None
        self._lock = threading.Lock()

    # ---------------------------------------------------------- properties
    @property
    def pcap_path(self) -> str:
        return self.out_path

    @property
    def interface_label(self) -> str:
        return self.interface.label if self.interface is not None else ""

    @property
    def max_kb(self) -> int:
        return self.max_mb * 1000

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def info(self) -> dict:
        return {
            "exe": self.exe, "mode": self.mode, "pid": self.proc.pid if self.proc is not None else 0,
            "args": self.args, "started": self.started_at, "stopped": self.stopped_at,
            "exit_code": self.exit_code, "stop_method": self.stop_method,
            "packets_reported": self.packets_reported, "drops": self.drops,
            "messages": self.messages[:20], "selection": self.selection_note,
        }

    # ---------------------------------------------------------- lifecycle
    def start(self, verify_timeout: float = 10.0) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def stop(self, flush_wait: float = 0.75) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def kill_now(self) -> None:
        proc = self.proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                if not _wait(proc, 3):
                    proc.kill()
                    _wait(proc, 3)
            except OSError:
                pass
        self._close_handles()
        _unregister(self)

    # ---------------------------------------------------------- helpers
    def _capture_args(self) -> list[str]:
        args = ["-a", f"duration:{self.duration}", "-a", f"filesize:{self.max_kb}"]
        if self.snaplen:
            args += ["-s", str(self.snaplen)]
        if self.capture_filter:
            args += ["-f", self.capture_filter]
        return args

    def _launch(self, args: list[str]) -> None:
        _remove_quiet(self.out_path)
        self._stderr_path = self.out_path + ".stderr"
        self._stderr = open(self._stderr_path, "wb")
        try:
            self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=self._stderr, creationflags=CREATE_NO_WINDOW, close_fds=True)
        except Exception:
            self._close_handles()
            raise
        self.args = list(args)
        self.started_at = time.time()
        _register(self)

    def _read_stderr(self) -> tuple[list[tuple[str, str]], str]:
        try:
            if self._stderr is not None:
                self._stderr.flush()
            with open(self._stderr_path, "rb") as fh:
                data = fh.read(1024 * 1024)
        except OSError:
            return [], ""
        frames = parse_sync_messages(data) if self.mode == "child" else []
        text = "" if frames else " ".join(data.decode("utf-8", "replace").split())
        return frames, text

    def _error_text(self) -> str:
        frames, text = self._read_stderr()
        if frames:
            errors = [t for ind, t in frames if ind in ("E", "B") and t]
            return "; ".join(errors)[:500]
        return text[-500:]

    def _verify(self, timeout: float) -> tuple[bool, str]:
        assert self.proc is not None
        deadline = time.time() + max(1.0, timeout)
        while time.time() < deadline:
            code = self.proc.poll()
            if code is not None:
                self.exit_code = code
                detail = self._error_text() or "no error output"
                return False, f"{self.name} exited immediately (code {code}): {detail}"
            if os.path.exists(self.out_path):
                time.sleep(0.25)  # give it a moment to fail late (e.g. on a capture filter)
                code = self.proc.poll()
                if code is None:
                    return True, ""
                continue
            time.sleep(0.05)
        return False, f"{self.name} did not create the capture file within {timeout:.0f}s"

    def _terminate(self) -> None:
        proc = self.proc
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.terminate()
            self.stop_method = self.stop_method or "terminate"
            if not _wait(proc, 5):
                proc.kill()
                self.stop_method = "kill"
                _wait(proc, 5)
        except OSError as exc:
            self.errors.append(f"cannot stop {self.name}: {exc}")

    def _close_handles(self) -> None:
        stderr = self._stderr
        self._stderr = None
        if stderr is not None:
            try:
                stderr.close()
            except OSError:
                pass

    def _finish_messages(self) -> None:
        frames, text = self._read_stderr()
        for ind, msg in frames:
            if ind == "P":
                try:
                    self.packets_reported = (self.packets_reported or 0) + int(msg.split()[0])
                except (ValueError, IndexError):
                    pass
            elif ind == "D":
                try:
                    self.drops = int(msg.split(":", 1)[0])
                except ValueError:
                    pass
            elif ind in ("E", "B") and msg:
                self.errors.append(msg)
            elif ind not in ("F", "S", "I") and msg and len(self.messages) < 20:
                self.messages.append(f"{ind}: {msg}")
        if text and len(self.messages) < 20:
            self.messages.append(text[:500])
        _remove_quiet(self._stderr_path)


class DumpcapCapture(CaptureBackend):
    """dumpcap writing a pcap; child mode (``-Z``) allows a clean stop through the signal pipe."""

    name = "dumpcap"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.pipe: Optional[_SignalPipe] = None

    def build_args(self, child_id: str = "") -> list[str]:
        if self.interface is None:
            raise CaptureError("no capture interface")
        args = [self.exe, "-i", self.interface.device, "-P", "-q", "-w", self.out_path] + self._capture_args()
        if child_id:
            args += ["-Z", child_id]
        return args

    def start(self, verify_timeout: float = 10.0) -> None:
        pipe = _SignalPipe()
        child = pipe.create()
        if not child:
            self.messages.append(f"child mode unavailable ({pipe.error}) - stopping by termination")
        try:
            self._launch(self.build_args(pipe.cid if child else ""))
        except OSError as exc:
            pipe.close()
            raise CaptureError(f"cannot launch dumpcap: {exc}") from exc
        self.pipe = pipe if child else None
        self.mode = "child" if child else "standalone"
        ok, why = self._verify(verify_timeout)
        if not ok:
            self.kill_now()
            self._finish_messages()
            raise CaptureError(why)

    def stop(self, flush_wait: float = 0.75) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.poll() is None:
                # let in-flight packets reach the file (Npcap delivers them in batches)
                time.sleep(max(flush_wait, 1.0) if self.pipe is None else flush_wait)
                if self.pipe is not None and self.pipe.send_quit():
                    self.stop_method = "signal"
                    if not _wait(proc, 6):
                        self._terminate()
                else:
                    self._terminate()
            else:
                self.stop_method = "exited"
        finally:
            self.exit_code = proc.poll()
            self.stopped_at = time.time()
            self.kill_now()
            self._finish_messages()

    def kill_now(self) -> None:
        proc = self.proc
        if proc is not None and proc.poll() is None and self.pipe is not None and self.pipe.send_quit():
            _wait(proc, 3)
        super().kill_now()
        if self.pipe is not None:
            self.pipe.close()


class TsharkCapture(CaptureBackend):
    """tshark (which itself runs dumpcap) writing a pcap; stopped by terminating tshark."""

    name = "tshark"

    def build_args(self) -> list[str]:
        if self.interface is None:
            raise CaptureError("no capture interface")
        return [self.exe, "-i", self.interface.device, "-q", "-w", self.out_path, "-F", "pcap"] + self._capture_args()

    def start(self, verify_timeout: float = 15.0) -> None:
        try:
            self._launch(self.build_args())
        except OSError as exc:
            raise CaptureError(f"cannot launch tshark: {exc}") from exc
        self.mode = "standalone"
        ok, why = self._verify(verify_timeout)
        if not ok:
            self.kill_now()
            self._finish_messages()
            raise CaptureError(why)

    def _children(self) -> list:
        if psutil is None or self.proc is None:
            return []
        try:
            return psutil.Process(self.proc.pid).children(recursive=True)
        except Exception:
            return []

    def _stop_children(self, children: list, timeout: float) -> None:
        if not children or psutil is None:
            return
        try:
            _gone, alive = psutil.wait_procs(children, timeout=timeout)
            for child in alive:  # dumpcap normally exits by itself once its parent is gone
                try:
                    child.kill()
                except Exception:
                    pass
            if alive:
                psutil.wait_procs(alive, timeout=3)
        except Exception:
            pass

    def stop(self, flush_wait: float = 0.75) -> None:
        proc = self.proc
        if proc is None:
            return
        children = self._children()
        try:
            if proc.poll() is None:
                time.sleep(max(flush_wait, 1.0))
                self._terminate()
            else:
                self.stop_method = "exited"
            self._stop_children(children, 5)
        finally:
            self.exit_code = proc.poll()
            self.stopped_at = time.time()
            self.kill_now()
            self._finish_messages()

    def kill_now(self) -> None:
        children = self._children()
        super().kill_now()
        self._stop_children(children, 3)


class PktmonCapture(CaptureBackend):
    """Windows Packet Monitor (administrator only): ETL capture converted to pcapng at stop."""

    name = "pktmon"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        base = os.path.splitext(self.out_path)[0]
        self.etl_path = base + ".etl"
        self.out_path = base + ".pcapng"
        self.running = False

    @property
    def interface_label(self) -> str:
        return "all NICs (pktmon)"

    def alive(self) -> bool:
        return self.running

    def info(self) -> dict:
        data = super().info()
        data["etl"] = self.etl_path
        return data

    def start(self, verify_timeout: float = 30.0) -> None:
        _remove_quiet(self.etl_path)
        _remove_quiet(self.out_path)
        args = [self.exe, "start", "--capture", "--comp", "nics", "--pkt-size", str(self.snaplen or 0),
                "--file-name", self.etl_path, "--file-size", str(self.max_mb)]
        res = run_command(args, timeout=max(10.0, verify_timeout))
        self.args = args
        self.mode = "etw"
        if not res.ok:
            text = " ".join((res.stdout + " " + res.stderr).split())[:300]
            raise CaptureError(f"pktmon start failed (code {res.returncode}): {text or 'no output'}")
        self.running = True
        self.started_at = time.time()
        _register(self)
        if self.capture_filter:
            self.messages.append("capture_filter is not supported by pktmon (use 'pktmon filter add' manually)")

    def stop(self, flush_wait: float = 0.75) -> None:
        if not self.running:
            return
        time.sleep(flush_wait)
        res = run_command([self.exe, "stop"], timeout=120)
        self.running = False
        self.stop_method = "pktmon stop"
        self.stopped_at = time.time()
        self.exit_code = res.returncode
        _unregister(self)
        if not res.ok:
            self.errors.append("pktmon stop failed: " + " ".join((res.stdout + " " + res.stderr).split())[:300])
        if os.path.exists(self.etl_path):
            conv = run_command([self.exe, "etl2pcap", self.etl_path, "--out", self.out_path], timeout=600)
            if not conv.ok or not os.path.exists(self.out_path):
                self.errors.append("pktmon etl2pcap failed: "
                                   + " ".join((conv.stdout + " " + conv.stderr).split())[:300])
        else:
            self.errors.append("pktmon produced no ETL file")

    def kill_now(self) -> None:
        if self.running:
            run_command([self.exe, "stop"], timeout=60)
            self.running = False
        _unregister(self)


# --------------------------------------------------------------------------
# psutil socket poller
# --------------------------------------------------------------------------


class ConnectionPoller:
    """Polls ``psutil.net_connections(kind="inet")`` and keeps one record per socket.

    The first poll runs synchronously in :meth:`start` - its records are flagged
    ``baseline`` (they existed before the sample was launched).
    """

    def __init__(self, interval: float = 0.25, max_records: int = 50000):
        self.interval = max(0.05, float(interval or 0.25))
        self.max_records = max(100, int(max_records or 100))
        self.records: dict[tuple, ConnRecord] = {}
        self.polls = 0
        self.dropped = 0
        self.errors: list[str] = []
        self.started_at = 0.0
        self.stopped_at = 0.0
        self.max_poll_seconds = 0.0
        self._names: dict[int, str] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def available() -> bool:
        return psutil is not None

    def start(self) -> None:
        if psutil is None:
            raise RuntimeError("psutil is not installed")
        self.started_at = time.time()
        self.poll_once(baseline=True)
        self._thread = threading.Thread(target=self._run, name="adapt-network-poller", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception as exc:  # pragma: no cover - keep polling
                if len(self.errors) < 5:
                    self.errors.append(f"poll failed: {exc}")

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=max(3.0, self.interval * 4))
        self.stopped_at = time.time()

    def _name(self, pid: int) -> str:
        name = self._names.get(pid)
        if name is None:
            try:
                name = psutil.Process(pid).name()
            except Exception:
                name = ""
            if name or len(self._names) < 100000:
                self._names[pid] = name
        return name

    def poll_once(self, baseline: bool = False) -> int:
        """Run one poll; returns the number of sockets seen."""
        if psutil is None:
            return 0
        t0 = time.time()
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as exc:
            if len(self.errors) < 5:
                self.errors.append(f"net_connections failed: {exc}")
            return 0
        now = time.time()
        with self._lock:
            for c in conns:
                pid = int(c.pid or 0)
                if pid <= 0:
                    continue  # TIME_WAIT / closed sockets carry no owner
                proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
                lip, lport = (norm_ip(c.laddr.ip), int(c.laddr.port)) if c.laddr else ("", 0)
                rip, rport = (norm_ip(c.raddr.ip), int(c.raddr.port)) if c.raddr else ("", 0)
                status = c.status if c.status and c.status != "NONE" else ""
                key = (pid, proto, lip, lport, rip, rport)
                rec = self.records.get(key)
                if rec is None:
                    if len(self.records) >= self.max_records:
                        self.dropped += 1
                        continue
                    family = 6 if c.family == socket.AF_INET6 else 4
                    rec = ConnRecord(pid=pid, process=self._name(pid), proto=proto, family=family, lip=lip,
                                     lport=lport, rip=rip, rport=rport, status=status, first_seen=now,
                                     last_seen=now, baseline=baseline, statuses=[status] if status else [])
                    self.records[key] = rec
                else:
                    rec.last_seen = now
                    if status and status != rec.status:
                        rec.status = status
                        if len(rec.statuses) < 8:
                            rec.statuses.append(status)
            self.polls += 1
        self.max_poll_seconds = max(self.max_poll_seconds, time.time() - t0)
        return len(conns)

    def snapshot(self) -> list[ConnRecord]:
        with self._lock:
            return list(self.records.values())

    def info(self) -> dict:
        return {"interval": self.interval, "polls": self.polls, "records": len(self.records),
                "dropped": self.dropped, "max_poll_seconds": round(self.max_poll_seconds, 3),
                "errors": self.errors[:5]}


def local_addresses() -> tuple[set[str], set[str]]:
    """Return ``(local IPs, broadcast addresses)`` of this host."""
    ips: set[str] = set()
    broadcasts: set[str] = {"255.255.255.255"}
    if psutil is None:
        return ips, broadcasts
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        return ips, broadcasts
    for entries in addrs.values():
        for a in entries:
            if a.family == socket.AF_INET:
                ips.add(a.address)
                if getattr(a, "broadcast", None):
                    broadcasts.add(a.broadcast)
                if a.netmask:
                    try:
                        net = ipaddress.IPv4Network(f"{a.address}/{a.netmask}", strict=False)
                        if net.prefixlen < 31:
                            broadcasts.add(str(net.broadcast_address))
                    except ValueError:
                        pass
            elif a.family == socket.AF_INET6:
                ips.add(norm_ip(a.address))
    return ips, broadcasts


# --------------------------------------------------------------------------
# DNS client cache
# --------------------------------------------------------------------------

DNS_CACHE_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "$r=@(Get-DnsClientCache | Select-Object Entry,Name,Type,Status,Section,TimeToLive,Data);"
    "ConvertTo-Json -InputObject $r -Compress -Depth 2"
)
DNS_TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
                  33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_CACHE_STATUS = {0: "NOERROR", 9003: "NXDOMAIN", 9501: "NOERROR", 9701: "NOERROR"}
_IPCONFIG_LINE = re.compile(r"^\s*(.+?)\s*(?:\.\s)*\.?\s*:\s*(.*)$")


@dataclass
class DnsCacheSnapshot:
    entries: dict[tuple, dict] = field(default_factory=dict)
    method: str = ""
    error: str = ""
    taken_at: float = 0.0


def _dns_type_name(value: Any) -> str:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return str(value or "")
    return DNS_TYPE_NAMES.get(num, f"TYPE{num}")


def _cache_entry(entry: str, name: str, rtype: Any, data: str, ttl: Any, status: Any, section: Any) -> tuple:
    entry = (entry or name or "").strip().rstrip(".").lower()
    name = (name or entry).strip().rstrip(".").lower()
    tname = _dns_type_name(rtype)
    data = str(data or "").strip()
    try:
        ttl_num = int(ttl or 0)
    except (TypeError, ValueError):
        ttl_num = 0
    try:
        status_num = int(status or 0)
    except (TypeError, ValueError):
        status_num = 0
    key = (entry, name, tname, data.lower())
    return key, {"entry": entry, "name": name, "type": tname, "data": data, "ttl": ttl_num,
                 "status": status_num, "rcode": DNS_CACHE_STATUS.get(status_num, f"STATUS{status_num}"),
                 "section": section if isinstance(section, (int, str)) else ""}


def parse_dns_cache_json(text: str) -> dict[tuple, dict]:
    data = json.loads((text or "").strip() or "[]")
    if isinstance(data, dict):
        data = [data]
    out: dict[tuple, dict] = {}
    for item in data or []:
        if not isinstance(item, dict):
            continue
        key, entry = _cache_entry(item.get("Entry", ""), item.get("Name", ""), item.get("Type"),
                                  item.get("Data", ""), item.get("TimeToLive"), item.get("Status"),
                                  item.get("Section"))
        if key[0]:
            out[key] = entry
    return out


def parse_ipconfig_displaydns(text: str) -> dict[tuple, dict]:
    """Parse the (English) output of ``ipconfig /displaydns``."""
    out: dict[tuple, dict] = {}
    lines = (text or "").splitlines()
    entry = ""
    current: dict[str, str] = {}

    def flush() -> None:
        if current.get("name") or current.get("data"):
            key, item = _cache_entry(entry, current.get("name", ""), current.get("type", ""),
                                     current.get("data", ""), current.get("ttl", 0), 0, current.get("section", ""))
            if key[0]:
                out[key] = item

    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        if set(stripped) == {"-"}:
            continue
        nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
        if nxt and set(nxt) == {"-"}:
            flush()
            current = {}
            entry = stripped
            continue
        m = _IPCONFIG_LINE.match(line)
        if not m:
            continue
        label, value = m.group(1).strip().lower(), m.group(2).strip()
        if label.startswith("record name"):
            flush()
            current = {"name": value}
        elif label.startswith("record type"):
            current["type"] = value
        elif label.startswith("time to live"):
            current["ttl"] = value
        elif label.startswith("section"):
            current["section"] = value
        elif label.endswith("record"):
            current["data"] = value
    flush()
    return out


def dns_cache_snapshot(timeout: float = 30.0) -> DnsCacheSnapshot:
    """Snapshot of the DNS client cache (empty without administrator rights on recent Windows)."""
    snap = DnsCacheSnapshot(taken_at=time.time())
    errors: list[str] = []
    res = run_powershell(DNS_CACHE_SCRIPT, timeout=timeout)
    if res.ok:
        try:
            snap.entries = parse_dns_cache_json(res.stdout)
            snap.method = "Get-DnsClientCache"
        except ValueError as exc:
            errors.append(f"Get-DnsClientCache output not understood: {exc}")
    else:
        msg = " ".join((res.stderr or res.stdout or "").split())[:200]
        errors.append("Get-DnsClientCache failed" + (f": {msg}" if msg else "") + (" (timeout)" if res.timed_out else ""))
    if not snap.entries:
        res2 = run_command(["ipconfig", "/displaydns"], timeout=timeout, encoding="mbcs" if sys.platform == "win32" else "utf-8")
        entries = parse_ipconfig_displaydns(res2.stdout) if res2.returncode == 0 else {}
        if entries:
            snap.entries = entries
            snap.method = "ipconfig"
            errors = []
        else:
            msg = " ".join((res2.stdout or res2.stderr or "").split())[:200]
            readable = res2.returncode == 0 and "elevation" not in msg.lower() and (
                not msg or msg.startswith("Windows IP Configuration"))
            if not readable:  # e.g. "The requested operation requires elevation."
                errors.append("ipconfig /displaydns: " + (msg or f"exit code {res2.returncode}"))
    snap.error = "; ".join(errors)
    return snap


def diff_dns_cache(before: DnsCacheSnapshot, after: DnsCacheSnapshot) -> list[dict]:
    """Entries that appeared (or were re-resolved: TTL went up) between two snapshots."""
    elapsed = max(0.0, after.taken_at - before.taken_at)
    out: list[dict] = []
    for key, entry in after.entries.items():
        old = before.entries.get(key)
        if old is None:
            out.append(dict(entry, refreshed=False))
        elif entry.get("ttl", 0) > old.get("ttl", 0) - elapsed + 2:
            out.append(dict(entry, refreshed=True))
    out.sort(key=lambda e: (e["entry"], e["type"], e["data"]))
    return out
