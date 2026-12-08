"""Human readable summary of a disposable-VM run for the HTML report, the GUI and the CLI.

Only plain report data is used (``report.dynamic['vm']`` and ``report.meta``), so the
summary can always be rebuilt from ``report.json``. Everything that came from the
VM is untrusted: values are converted to short strings and never interpreted.
"""

from __future__ import annotations

import math
from typing import Any

MODE_TEXT = {"auto": "auto (disposable VM when available)", "always": "always (disposable VM only)",
             "never": "never (this machine)"}

#: rows whose value means "look at this" (failed run, network access, VM not discarded)
ATTENTION_PREFIXES = ("failed", "not used", "ON ", "NO ")

#: GuestImporter.run() keeps at most 200 skipped entries and then appends one entry with this reason
SKIPPED_MARKER_REASON = "more skipped"


def _num(value: Any) -> float:
    """A finite float, 0.0 for anything else (report.json may contain Infinity / NaN / 1e999)."""
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return number if math.isfinite(number) else 0.0


def _seconds(value: Any) -> str:
    sec = _num(value)
    if sec <= 0:
        return ""
    if sec < 60:
        return f"{sec:.1f} s"
    minutes, rest = divmod(int(round(sec)), 60)
    return f"{minutes} min {rest} s"


def _size(value: Any) -> str:
    n = _num(value)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _text(value: Any, limit: int = 500) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def vm_rows(info: Any) -> list[tuple[str, str]]:
    """Key/value rows for ``report.dynamic['vm']``; empty when no disposable VM was involved."""
    if not isinstance(info, dict) or not info:
        return []
    title = _text(info.get("title") or info.get("provider") or "disposable VM", 80)
    state = _text(info.get("state"), 40)
    message = _text(info.get("message"))
    unavailable = state == "unavailable"
    if unavailable:
        result = f"not used: {message}" if message else "not used (not available)"
    elif info.get("ok"):
        result = "completed" + (f" - {message}" if message and state not in ("", "done") else "")
    else:
        result = f"failed ({state or 'error'})" + (f": {message}" if message else "")
    mode = str(info.get("mode") or "")
    rows: list[tuple[str, Any]] = [("Provider", title), ("Mode", MODE_TEXT.get(mode, mode)), ("Result", result)]
    if not unavailable:
        rows.append(("Networking", "ON - the sample had internet access" if info.get("networking")
                     else "off (no network access)"))
        if _num(info.get("memory_mb")):
            rows.append(("Memory", f"{int(_num(info.get('memory_mb')))} MB"))
        rows.append(("Start-up time", _seconds(info.get("boot_seconds"))))
        rows.append(("Time in the VM", _seconds(info.get("run_seconds"))))
    sysmon = info.get("sysmon") if isinstance(info.get("sysmon"), dict) else {}
    if sysmon:
        rows.append(("Sysmon in the VM", _text(sysmon.get("message"), 200)
                     or ("installed" if sysmon.get("installed") else "")))
    defender = info.get("defender") if isinstance(info.get("defender"), dict) else {}
    if defender:
        rows.append(("Defender in the VM", _text(defender.get("message"), 200) if defender.get("requested")
                     else "left on (vm.disable_guest_defender is off)"))
    imported = info.get("imported")
    if isinstance(imported, dict):
        parts = [f"{int(_num(imported.get('files_copied')))} file(s), {_size(imported.get('bytes_copied'))}"]
        if _num(imported.get("files_neutralised")):
            parts.append(f"{int(_num(imported.get('files_neutralised')))} saved with an .infected extension")
        skipped = imported.get("skipped")
        if isinstance(skipped, list) and skipped:
            listed = [s for s in skipped if not (isinstance(s, dict) and s.get("reason") == SKIPPED_MARKER_REASON)]
            parts.append(f"{len(listed)}{'+' if len(listed) < len(skipped) else ''} skipped")
        if _num(imported.get("paths_cleared")):
            parts.append(f"{int(_num(imported.get('paths_cleared')))} unsafe path(s) removed")
        rows.append(("Results imported", "; ".join(parts)))
    elif "imported" in info and not unavailable:
        rows.append(("Results imported", "none"))
    if "stopped" in info and not unavailable:
        rows.append(("VM discarded", "yes" if info.get("stopped")
                     else "NO - make sure the Windows Sandbox window was closed"))
    if info.get("hint"):
        rows.append(("How to fix", _text(info.get("hint"))))
    return [(k, str(v)) for k, v in rows if v not in ("", None)]


def needs_attention(key: str, value: str) -> bool:
    """True for rows that should be highlighted (failure, networking on, VM not discarded)."""
    return key in ("Result", "Networking", "VM discarded") and str(value).startswith(ATTENTION_PREFIXES)


def analysis_host_text(meta: Any) -> str:
    """'DESKTOP-1 (physical host)' for ``meta['analysis_host']`` - the computer that started the VM."""
    host = meta.get("analysis_host") if isinstance(meta, dict) else None
    if not isinstance(host, dict) or not host:
        return ""
    if host.get("is_vm"):
        where = f"virtual machine ({_text(host.get('vm_type'), 40) or 'unknown'})"
    else:
        where = "physical host"
    name = _text(host.get("hostname"), 80)
    return f"{name} ({where})" if name else where


__all__ = ["vm_rows", "needs_attention", "analysis_host_text", "MODE_TEXT"]
