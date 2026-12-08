"""Locating external analysis tools (Ghidra, Wireshark, Sysinternals, capa, FLOSS...).

Each tool can be configured explicitly in the settings (``tools.<name>``).
When not configured ADAPT searches typical install locations (including
FLARE-VM / Chocolatey layouts) and the ``PATH``.

A configured value that does not point to a valid tool is *not* used: ADAPT
logs a warning, records it in :attr:`ToolLocator.invalid` (shown by
``adapt-cli tools`` and the GUI) and falls back to auto-detection.
"""

from __future__ import annotations

import glob
import logging
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from adapt.core.config import Config

log = logging.getLogger("adapt.tools")


@dataclass
class ToolSpec:
    name: str
    title: str
    description: str
    executables: tuple[str, ...]          # file names to look for
    search_globs: tuple[str, ...] = ()    # glob patterns (env vars expanded)
    is_dir: bool = False                  # tool is identified by a directory (Ghidra)
    validator: Optional[Callable[[Path], bool]] = None


def _env(pattern: str) -> str:
    return os.path.expandvars(pattern)


def _ghidra_valid(path: Path) -> bool:
    return (path / "support" / "analyzeHeadless.bat").exists() or (path / "support" / "analyzeHeadless").exists()


TOOLS: dict[str, ToolSpec] = {
    "ghidra": ToolSpec(
        "ghidra", "Ghidra", "Ghidra installation folder (contains support\\analyzeHeadless.bat)",
        (), (
            r"%GHIDRA_INSTALL_DIR%",
            r"%LOCALAPPDATA%\Programs\Ghidra\ghidra_*",
            r"%LOCALAPPDATA%\Programs\ghidra_*",
            r"C:\Tools\ghidra\ghidra_*", r"C:\Tools\ghidra_*", r"C:\Tools\Ghidra*",
            r"C:\ghidra*", r"C:\Program Files\ghidra*", r"C:\Program Files\Ghidra\ghidra_*",
            r"%USERPROFILE%\ghidra*", r"%USERPROFILE%\Downloads\ghidra_*", r"%USERPROFILE%\Desktop\ghidra_*",
            r"C:\ProgramData\chocolatey\lib\ghidra\tools\ghidra_*",
        ), is_dir=True, validator=_ghidra_valid),
    "java": ToolSpec("java", "Java", "Java runtime used by Ghidra", ("java.exe",),
                     (r"%JAVA_HOME%\bin\java.exe", r"C:\Program Files\Java\*\bin\java.exe",
                      r"C:\Program Files\Eclipse Adoptium\*\bin\java.exe", r"C:\Program Files\Microsoft\jdk-*\bin\java.exe")),
    "tshark": ToolSpec("tshark", "TShark", "Wireshark command line (packet capture / dissection)", ("tshark.exe",),
                       (r"C:\Program Files\Wireshark\tshark.exe", r"C:\Program Files (x86)\Wireshark\tshark.exe")),
    "dumpcap": ToolSpec("dumpcap", "Dumpcap", "Wireshark capture engine (preferred for capture)", ("dumpcap.exe",),
                        (r"C:\Program Files\Wireshark\dumpcap.exe", r"C:\Program Files (x86)\Wireshark\dumpcap.exe")),
    "pktmon": ToolSpec("pktmon", "PktMon", "Built-in Windows packet monitor (admin)", ("pktmon.exe",),
                       (r"%SystemRoot%\System32\PktMon.exe",)),
    "sysmon": ToolSpec("sysmon", "Sysmon", "Sysinternals System Monitor binary", ("Sysmon64.exe", "Sysmon.exe"),
                       (r"%SystemRoot%\Sysmon64.exe", r"%SystemRoot%\Sysmon.exe", r"C:\Tools\sysinternals\Sysmon64.exe",
                        r"C:\Tools\SysinternalsSuite\Sysmon64.exe", r"C:\ProgramData\chocolatey\lib\sysinternals\tools\Sysmon64.exe")),
    "procmon": ToolSpec("procmon", "Process Monitor", "Sysinternals Process Monitor", ("Procmon64.exe", "Procmon.exe"),
                        (r"C:\Tools\sysinternals\Procmon64.exe", r"C:\Tools\SysinternalsSuite\Procmon64.exe",
                         r"C:\ProgramData\chocolatey\lib\sysinternals\tools\Procmon64.exe",
                         r"C:\ProgramData\chocolatey\lib\procmon\tools\Procmon64.exe")),
    "capa": ToolSpec("capa", "capa", "Mandiant capa capability detection", ("capa.exe",),
                     (r"C:\Tools\capa\capa.exe", r"C:\Tools\capa*\capa.exe", r"C:\ProgramData\chocolatey\lib\capa\tools\capa.exe",
                      r"%USERPROFILE%\Downloads\capa*\capa.exe")),
    "floss": ToolSpec("floss", "FLOSS", "Mandiant FLARE obfuscated string solver", ("floss.exe",),
                      (r"C:\Tools\floss\floss.exe", r"C:\Tools\floss*\floss.exe", r"C:\ProgramData\chocolatey\lib\floss\tools\floss.exe",
                       r"%USERPROFILE%\Downloads\floss*\floss.exe")),
    "die": ToolSpec("die", "Detect It Easy", "Packer/compiler detection (diec.exe)", ("diec.exe",),
                    (r"C:\Tools\die\diec.exe", r"C:\Tools\die*\diec.exe", r"C:\Program Files\Detect It Easy\diec.exe",
                     r"C:\ProgramData\chocolatey\lib\die\tools\diec.exe")),
    "snort": ToolSpec("snort", "Snort", "Snort IDS (optional: 'snort -T' test of the generated Snort rules)",
                      ("snort.exe",),
                      (r"C:\Snort\bin\snort.exe", r"C:\Program Files\Snort\bin\snort.exe",
                       r"C:\Tools\snort\bin\snort.exe", r"C:\Tools\Snort*\bin\snort.exe")),
}


def _version_key(path: str) -> tuple:
    nums = re.findall(r"\d+", path)
    return tuple(int(n) for n in nums[-4:]) if nums else (0,)


class ToolLocator:
    def __init__(self, config: Config):
        self.config = config
        self._cache: dict[str, Optional[str]] = {}
        #: ``tool name -> configured value`` for ``tools.<name>`` settings that do not
        #: point to a valid tool. They are ignored (auto-detection is used instead).
        self.invalid: dict[str, str] = {}

    def clear_cache(self) -> None:
        self._cache.clear()
        self.invalid.clear()

    def specs(self) -> list[ToolSpec]:
        return list(TOOLS.values())

    def configured(self, name: str) -> str:
        """The ``tools.<name>`` setting with environment variables expanded ('' if unset)."""
        value = str(self.config.get(f"tools.{name}") or "").strip()
        return _env(value) if value else ""

    def find(self, name: str) -> Optional[str]:
        if name in self._cache:
            return self._cache[name]
        result = self._find_uncached(name)
        self._cache[name] = result
        return result

    def _valid(self, spec: ToolSpec, candidate: str) -> bool:
        p = Path(candidate)
        if spec.is_dir:
            return p.is_dir() and (spec.validator(p) if spec.validator else True)
        return p.is_file() and (spec.validator(p) if spec.validator else True)

    def _find_uncached(self, name: str) -> Optional[str]:
        spec = TOOLS.get(name)
        configured = self.configured(name)
        if configured:
            ok = os.path.exists(configured) if spec is None else self._valid(spec, configured)
            if ok:
                self.invalid.pop(name, None)
                return configured
            self.invalid[name] = configured
            log.warning("Setting tools.%s = %s is not a valid %s - ignoring it and auto-detecting instead",
                        name, configured, spec.title if spec else "path")
        else:
            self.invalid.pop(name, None)
        if spec is None:
            found = shutil.which(name)
            return found
        candidates: list[str] = []
        for pattern in spec.search_globs:
            expanded = _env(pattern)
            if "%" in expanded:  # unresolved env var
                continue
            candidates.extend(glob.glob(expanded))
        candidates = sorted(set(candidates), key=_version_key, reverse=True)
        for cand in candidates:
            if self._valid(spec, cand):
                return cand
        if not spec.is_dir:
            for exe in spec.executables:
                found = shutil.which(exe)
                if found:
                    return found
        return None

    def detect_all(self) -> dict[str, Optional[str]]:
        return {name: self.find(name) for name in TOOLS}

    # ------------------------------------------------------------ helpers
    def ghidra_headless(self) -> Optional[str]:
        home = self.find("ghidra")
        if not home:
            return None
        bat = Path(home) / "support" / "analyzeHeadless.bat"
        return str(bat) if bat.exists() else None
