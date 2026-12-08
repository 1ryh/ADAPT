"""Host environment detection (privileges, virtualisation, logging capabilities)."""

from __future__ import annotations

import ctypes
import getpass
import logging
import os
import platform
import socket
import sys
import uuid
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from typing import Optional

from adapt.core.utils import run_command

log = logging.getLogger("adapt.environment")

VM_VENDOR_MARKERS = {
    "vmware": "VMware",
    "virtualbox": "VirtualBox",
    "vbox": "VirtualBox",
    "innotek": "VirtualBox",
    "qemu": "QEMU",
    "kvm": "KVM",
    "xen": "Xen",
    "parallels": "Parallels",
    "bochs": "Bochs",
    "virtual machine": "Hyper-V",
    "hyper-v": "Hyper-V",
    "amazon ec2": "AWS",
    "google compute engine": "GCE",
}

VM_MAC_PREFIXES = {
    "00:05:69": "VMware", "00:0c:29": "VMware", "00:1c:14": "VMware", "00:50:56": "VMware",
    "08:00:27": "VirtualBox", "0a:00:27": "VirtualBox",
    "00:15:5d": "Hyper-V",
    "52:54:00": "QEMU/KVM",
    "00:16:3e": "Xen",
    "00:1c:42": "Parallels",
}

VM_REGISTRY_KEYS = [
    (r"SOFTWARE\VMware, Inc.\VMware Tools", "VMware Tools"),
    (r"SOFTWARE\Oracle\VirtualBox Guest Additions", "VirtualBox Guest Additions"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxGuest", "VirtualBox guest driver"),
    (r"SYSTEM\CurrentControlSet\Services\vmci", "VMware VMCI driver"),
    (r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", "Hyper-V guest"),
    (r"SYSTEM\CurrentControlSet\Services\QEMU-GA", "QEMU guest agent"),
]


@dataclass
class EnvironmentInfo:
    hostname: str = ""
    username: str = ""
    user_sid: str = ""
    os_name: str = ""
    os_version: str = ""
    architecture: str = ""
    python: str = ""
    is_admin: bool = False
    is_vm: bool = False
    vm_type: str = ""
    vm_indicators: list[str] = field(default_factory=list)
    is_windows_sandbox: bool = False
    sysmon_installed: bool = False
    sysmon_service: str = ""
    sysmon_running: bool = False
    frozen: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def isolation_summary(self) -> str:
        if self.is_windows_sandbox:
            return "Windows Sandbox"
        if self.is_vm:
            return f"Virtual machine ({self.vm_type or 'unknown'})"
        return "Physical host"


def is_admin() -> bool:
    if sys.platform != "win32":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def current_user_sid() -> str:
    try:
        import win32api  # type: ignore
        import win32con  # type: ignore  # noqa: F401
        import win32security  # type: ignore

        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        return win32security.ConvertSidToStringSid(sid)
    except Exception:
        pass
    res = run_command(["whoami", "/user", "/fo", "csv", "/nh"], timeout=15)
    if res.ok and "," in res.stdout:
        return res.stdout.strip().split(",")[-1].strip().strip('"')
    return ""


def _read_reg(root, path: str, value: str) -> Optional[str]:
    try:
        import winreg

        with winreg.OpenKey(root, path) as key:
            data, _ = winreg.QueryValueEx(key, value)
            return str(data)
    except OSError:
        return None


def _reg_key_exists(root, path: str) -> bool:
    try:
        import winreg

        with winreg.OpenKey(root, path):
            return True
    except OSError:
        return False


def detect_vm() -> tuple[bool, str, list[str]]:
    """Best-effort virtualisation detection. Returns (is_vm, vm_type, indicators)."""
    if sys.platform != "win32":
        return False, "", []
    import winreg

    indicators: list[str] = []
    vm_type = ""
    bios_values = {}
    for name in ("SystemManufacturer", "SystemProductName", "BIOSVendor", "BIOSVersion", "BaseBoardManufacturer"):
        val = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS", name)
        if val:
            bios_values[name] = val
    for name, val in bios_values.items():
        low = val.lower()
        for marker, vendor in VM_VENDOR_MARKERS.items():
            if marker in low:
                indicators.append(f"BIOS {name} = {val}")
                vm_type = vm_type or vendor
    for path, label in VM_REGISTRY_KEYS:
        if _reg_key_exists(winreg.HKEY_LOCAL_MACHINE, path):
            indicators.append(f"Registry: {label}")
            if not vm_type:
                vm_type = label.split()[0]
    try:
        import psutil

        for nic, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if getattr(addr, "family", None) == psutil.AF_LINK and addr.address:
                    mac = addr.address.replace("-", ":").lower()
                    vendor = VM_MAC_PREFIXES.get(mac[:8])
                    # Hyper-V virtual switches exist on many physical hosts -> only count
                    # them if the BIOS also looks virtual.
                    if vendor and not nic.lower().startswith("vethernet"):
                        indicators.append(f"NIC {nic} MAC {mac} ({vendor})")
                        if not vm_type and vendor != "Hyper-V":
                            vm_type = vendor
    except Exception:
        pass
    strong = [i for i in indicators if not i.startswith("NIC") or "Hyper-V" not in i]
    return bool(strong), vm_type, indicators


def sysmon_status() -> tuple[bool, str, bool]:
    """Return (installed, service_name, running)."""
    try:
        import psutil

        for name in ("Sysmon64", "Sysmon"):
            try:
                svc = psutil.win_service_get(name)
                info = svc.as_dict()
                return True, name, info.get("status") == "running"
            except Exception:
                continue
    except Exception:
        pass
    return False, "", False


@lru_cache(maxsize=1)
def detect_environment() -> EnvironmentInfo:
    info = EnvironmentInfo()
    info.hostname = socket.gethostname()
    try:
        info.username = getpass.getuser()
    except Exception:
        info.username = os.environ.get("USERNAME", "")
    info.os_name = platform.system()
    info.os_version = platform.version()
    try:
        info.os_name = f"{platform.system()} {platform.release()}"
        import winreg

        product = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
        build = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild")
        display = _read_reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion")
        if product:
            if build and build.isdigit() and int(build) >= 22000:
                product = product.replace("Windows 10", "Windows 11")
            info.os_name = product
        if build:
            info.os_version = f"{display or ''} build {build}".strip()
    except Exception:
        pass
    info.architecture = platform.machine()
    info.python = sys.version.split()[0]
    info.is_admin = is_admin()
    info.user_sid = current_user_sid()
    info.is_vm, info.vm_type, info.vm_indicators = detect_vm()
    info.is_windows_sandbox = info.username.upper() == "WDAGUTILITYACCOUNT"
    if info.is_windows_sandbox:
        info.is_vm = True
        info.vm_type = "Windows Sandbox"
    info.sysmon_installed, info.sysmon_service, info.sysmon_running = sysmon_status()
    info.frozen = bool(getattr(sys, "frozen", False))
    return info


def relaunch_as_admin(extra_args: Optional[list[str]] = None) -> bool:
    """Restart the current program elevated (UAC prompt). Returns True if launched."""
    if sys.platform != "win32":
        return False
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = extra_args or sys.argv[1:]
    else:
        exe = sys.executable
        params = ["-m", "adapt"] + (extra_args or sys.argv[1:])
    param_str = " ".join(f'"{p}"' if " " in p else p for p in params)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, param_str, os.getcwd(), 1)
        return rc > 32
    except Exception as exc:
        log.error("Elevation failed: %s", exc)
        return False


def new_run_id() -> str:
    return uuid.uuid4().hex[:8]
