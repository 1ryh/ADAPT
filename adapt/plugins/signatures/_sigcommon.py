"""Shared helpers for ADAPT's behaviour signatures (YAML engine + built-in signatures).

Modules starting with ``_`` are importable helpers and are skipped by plugin discovery.
Everything here works on the normalised :class:`adapt.core.models.AnalysisReport`
alone (``ctx.shared`` is only an optional accelerator), so signatures can be
re-evaluated from a saved ``report.json``.
"""

from __future__ import annotations

import math
import ntpath
import os
import re
from collections import Counter
from typing import Any, Iterable, Iterator, Optional

MAX_EVIDENCE = 10
EVIDENCE_CHARS = 200
MAX_CALLS = 200000  # api_trace calls looked at

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WS_RE = re.compile(r"\s+")


# --------------------------------------------------------------------------- text
def text(value: Any) -> str:
    """Any value as ``str`` (``None`` -> ``""``, bytes decoded leniently)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def clean(value: Any) -> str:
    """Single-line text: control characters (CR/LF/TAB/NUL ...) become spaces."""
    return _WS_RE.sub(" ", _CTRL_RE.sub(" ", text(value))).strip()


def truncate(value: Any, length: int = EVIDENCE_CHARS) -> str:
    s = clean(value)
    return s if len(s) <= length else s[: max(0, length - 3)] + "..."


def snippet(value: Any, pos: int = 0, length: int = EVIDENCE_CHARS) -> str:
    """A ``length`` character window of ``value`` around position ``pos`` (match start)."""
    raw = text(value)
    if len(clean(raw)) <= length:
        return truncate(raw, length)
    pos = max(0, min(int(pos or 0), len(raw)))
    width = max(10, length - 6)
    start = max(0, pos - 40)
    end = min(len(raw), start + width)
    start = max(0, end - width)
    piece = clean(raw[start:end])
    return truncate(("..." if start > 0 else "") + piece + ("..." if end < len(raw) else ""), length)


def evidence_list(items: Iterable[Any], limit: int = MAX_EVIDENCE, length: int = EVIDENCE_CHARS) -> list[str]:
    """JSON-safe evidence: distinct (case-insensitive) strings, at most ``limit``, each <= ``length`` chars."""
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = truncate(item, length)
        if not s:
            continue
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
        if len(out) >= limit:
            break
    return out


def norm_cmd(value: Any) -> str:
    """Command line normalised for comparisons (lower case, no quotes, single spaces)."""
    return _WS_RE.sub(" ", text(value).replace('"', " ").replace("'", " ")).strip().lower()


def str_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


def parse_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else None
    s = text(value).strip().lower()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def parse_float(value: Any, default: Optional[float] = 0.0) -> Optional[float]:
    """``float(value)`` or ``default`` for anything that is not a finite number."""
    if isinstance(value, bool) or value is None:
        return default
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    return out if math.isfinite(out) else default


def as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


# --------------------------------------------------------------------------- paths
def basename(path: Any) -> str:
    return text(path).replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def norm_path(path: Any) -> str:
    """Lower-case, normalised Windows path (``\\\\?\\``, ``\\??\\`` and quotes removed, %VARS% expanded)."""
    s = text(path).strip().strip('"').strip()
    if not s:
        return ""
    s = s.replace("/", "\\")
    low = s.lower()
    if low.startswith("\\\\?\\unc\\"):
        s = "\\\\" + s[8:]
    elif low.startswith(("\\\\?\\", "\\??\\", "\\\\.\\")):
        s = s[4:]
    if "%" in s:
        s = os.path.expandvars(s)
    try:
        s = ntpath.normpath(s)
    except Exception:  # pragma: no cover - defensive
        pass
    return s.lower()


def _windir_rel() -> str:
    windir = norm_path(os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows")
    return re.sub(r"^[a-z]:", "", windir) or "\\windows"


WINDIR_REL = _windir_rel()  # e.g. "\windows"


def rel_to_root(path: Any) -> str:
    """Path without drive / device prefix, lower case: ``windows\\system32\\cmd.exe``."""
    p = norm_path(path)
    if p.startswith("\\systemroot\\"):
        p = WINDIR_REL + p[len("\\systemroot"):]
    p = re.sub(r"^\\device\\harddiskvolume\d+", "", p)
    p = re.sub(r"^[a-z]:", "", p)
    return p.lstrip("\\")


def same_path(a: Any, b: Any) -> bool:
    na, nb = norm_path(a), norm_path(b)
    return bool(na) and na == nb


# --------------------------------------------------------------------------- report views
def tree_pids(report) -> set[int]:
    return {p.pid for p in report.processes if (p.in_tree or p.is_root) and p.pid}


def other_pids(report) -> set[int]:
    tree = tree_pids(report)
    return {p.pid for p in report.processes if p.pid and not (p.in_tree or p.is_root) and p.pid not in tree}


def tree_processes(report) -> list:
    return [p for p in report.processes if p.in_tree or p.is_root]


def execution_info(report, ctx=None) -> dict:
    raw = report.dynamic.get("execution") if isinstance(report.dynamic, dict) else None
    info = dict(raw) if isinstance(raw, dict) else {}
    ex = getattr(ctx, "execution", None) if ctx is not None else None
    if ex is not None:
        for key in ("command_line", "staged_path", "root_pid", "method"):
            val = getattr(ex, key, None)
            if val and not info.get(key):
                info[key] = val
    if not info.get("staged_path") and getattr(report.sample, "staged_path", ""):
        info["staged_path"] = report.sample.staged_path
    return info


def harness_command(report, ctx=None) -> str:
    """Normalised command line ADAPT used to launch the sample (``""`` if unknown)."""
    return norm_cmd(execution_info(report, ctx).get("command_line", ""))


def staged_path(report, ctx=None) -> str:
    return text(execution_info(report, ctx).get("staged_path", ""))


# --------------------------------------------------------------------------- APIs
_AW_RE = re.compile(r"(?<=[a-z0-9])[AW]$")


def strip_module(name: Any) -> str:
    s = text(name).strip()
    if "!" in s:
        s = s.rsplit("!", 1)[-1]
    s = s.lstrip("_")
    s = re.sub(r"@\d+$", "", s)
    return s


def canonical_api(name: Any) -> str:
    """``kernel32.dll!CreateProcessW`` -> ``createprocess``."""
    s = strip_module(name)
    return _AW_RE.sub("", s).lower()


def _call_api(call: dict) -> str:
    return text(call.get("api") or call.get("name") or call.get("function") or "")


def api_info(report) -> tuple[dict[str, int], dict[str, str], list[dict]]:
    """Return ``(counts, display, calls)`` from ``report.dynamic["api_trace"]``.

    ``counts`` maps canonical API names to call counts (summary, completed from calls),
    ``display`` maps them to a readable name, ``calls`` is the (capped) call list.
    """
    trace = report.dynamic.get("api_trace") if isinstance(report.dynamic, dict) else None
    counts: dict[str, int] = {}
    display: dict[str, str] = {}
    calls: list[dict] = []
    if not isinstance(trace, dict):
        return counts, display, calls
    summary = trace.get("summary") or {}
    if isinstance(summary, dict):
        for name, n in summary.items():
            c = canonical_api(name)
            if not c:
                continue
            counts[c] = counts.get(c, 0) + max(parse_int(n) or 1, 1)
            display.setdefault(c, strip_module(name))
    raw_calls = trace.get("calls") or []
    if isinstance(raw_calls, list):
        calls = [c for c in raw_calls[:MAX_CALLS] if isinstance(c, dict)]
        extra: dict[str, int] = {}
        for call in calls:
            c = canonical_api(_call_api(call))
            if c and c not in counts:
                extra[c] = extra.get(c, 0) + 1
                display.setdefault(c, strip_module(_call_api(call)))
        counts.update(extra)
    return counts, display, calls


def calls_of(calls: list[dict], names: Iterable[str]) -> list[dict]:
    wanted = set(names)
    return [c for c in calls if canonical_api(_call_api(c)) in wanted]


_SELF_PROCESS = {"-1", "0xffffffff", "0xffffffffffffffff", "4294967295", "18446744073709551615"}
_SELF_THREAD = {"-2", "0xfffffffe", "0xfffffffffffffffe", "4294967294", "18446744073709551614"}

#: index of the process (or thread) handle argument in positional ``args``
PROCESS_HANDLE_INDEX = {
    "virtualallocex": 0, "virtualallocexnuma": 0, "writeprocessmemory": 0, "createremotethread": 0,
    "createremotethreadex": 0, "rtlcreateuserthread": 0, "setthreadcontext": 0,
    "ntallocatevirtualmemory": 0, "zwallocatevirtualmemory": 0, "ntallocatevirtualmemoryex": 0,
    "zwallocatevirtualmemoryex": 0, "ntwritevirtualmemory": 0, "zwwritevirtualmemory": 0,
    "ntmapviewofsection": 1, "zwmapviewofsection": 1, "ntmapviewofsectionex": 1, "zwmapviewofsectionex": 1,
    "ntunmapviewofsection": 0, "zwunmapviewofsection": 0, "ntunmapviewofsectionex": 0,
    "zwunmapviewofsectionex": 0, "ntcreatethreadex": 3, "zwcreatethreadex": 3,
}
THREAD_HANDLE_INDEX = {"queueuserapc": 1, "queueuserapc2": 1, "ntqueueapcthread": 0, "ntqueueapcthreadex": 0,
                       "zwqueueapcthread": 0, "zwqueueapcthreadex": 0}


def _handle_value(call: dict, canonical: str, thread: bool = False) -> Any:
    args = call.get("args")
    if isinstance(args, dict):
        for key, val in args.items():
            k = text(key).lower()
            if ("thread" in k if thread else "process" in k) and "id" not in k.replace("handle", ""):
                return val
            if k in ("hprocess", "processhandle", "hthread", "threadhandle"):
                return val
        return None
    if isinstance(args, (list, tuple)):
        idx = (THREAD_HANDLE_INDEX if thread else PROCESS_HANDLE_INDEX).get(canonical)
        if idx is not None and idx < len(args):
            val = args[idx]
            if isinstance(val, dict):
                val = val.get("value", val.get("handle"))
            return val
    return None


def handle_target(call: dict, canonical: str, thread: bool = False) -> Optional[bool]:
    """True = provably another process/thread, False = the caller itself, None = unknown."""
    val = _handle_value(call, canonical, thread)
    s = text(val).strip().lower()
    if not s or s in ("0", "0x0", "none", "null"):
        return None
    if s in (_SELF_THREAD if thread else _SELF_PROCESS):
        return False
    if not thread and s in _SELF_THREAD:  # pseudo handles are never other processes
        return False
    return True


def creation_suspended(call: dict, canonical: str) -> bool:
    """True if a process-creation call carries CREATE_SUSPENDED (or THREAD_CREATE_FLAGS_CREATE_SUSPENDED)."""
    args = call.get("args")
    nt = canonical in ("ntcreateuserprocess", "zwcreateuserprocess")
    if isinstance(args, dict):
        for key, val in args.items():
            k = text(key).lower()
            if "create_suspended" in text(val).lower():
                return True
            if "flag" in k:
                n = parse_int(val)
                if n is None:
                    continue
                if k.startswith("thread") or nt:
                    if k.startswith("thread") and n & 0x1:
                        return True
                elif "creation" in k or k in ("dwflags", "flags", "dwcreationflags"):
                    if n & 0x4:
                        return True
        return False
    if isinstance(args, (list, tuple)):
        if any("create_suspended" in text(a).lower() for a in args):
            return True
        index = {"createprocess": (5, 0x4), "createprocessasuser": (6, 0x4), "createprocessinternal": (6, 0x4),
                 "createprocesswithtoken": (4, 0x4), "createprocesswithlogon": (6, 0x4),
                 "ntcreateuserprocess": (7, 0x1), "zwcreateuserprocess": (7, 0x1)}.get(canonical)
        if index and index[0] < len(args):
            n = parse_int(args[index[0]])
            return bool(n is not None and n & index[1])
    return False


# --------------------------------------------------------------------------- strings
def _flatten_strings(node: Any, depth: int = 0) -> Iterator[str]:
    if depth > 6 or node is None:
        return
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key in ("string", "value", "decoded", "encoded"):
            if isinstance(node.get(key), str):
                yield node[key]
        for key, val in node.items():
            if key in ("string", "value", "decoded", "encoded", "metadata", "meta", "analysis"):
                continue
            if isinstance(val, (list, dict)):
                yield from _flatten_strings(val, depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _flatten_strings(item, depth + 1)


def collect_strings(report, shared: Optional[dict] = None, limit: int = 100000) -> list[str]:
    """Static + memory strings (see the ``string`` field of the YAML engine)."""
    shared = shared or {}
    out: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> bool:
        s = text(value)
        if not s.strip():
            return True
        k = s.lower()
        if k not in seen:
            seen.add(k)
            out.append(s)
        return len(out) < limit

    static = report.static if isinstance(report.static, dict) else {}
    strings = static.get("strings") if isinstance(static.get("strings"), dict) else {}
    for value in _flatten_strings(strings.get("interesting") or {}):
        if not add(value):
            return out
    for cand in strings.get("rule_candidates") or []:
        if isinstance(cand, dict) and not add(cand.get("value")):
            return out
        if isinstance(cand, str) and not add(cand):
            return out
    for item in shared.get("strings") or []:
        value = item[1] if isinstance(item, (tuple, list)) and len(item) > 1 else item
        if isinstance(value, (str, bytes)) and not add(value):
            return out
    floss = static.get("floss")
    for value in _flatten_strings(floss if isinstance(floss, (dict, list)) else None):
        if not add(value):
            return out
    memory = report.dynamic.get("memory") if isinstance(report.dynamic, dict) else None
    memory = memory if isinstance(memory, dict) else {}
    mem_strings = shared.get("memory_strings")
    if not mem_strings:
        mem_strings = memory.get("interesting_strings") or []
    for item in mem_strings if isinstance(mem_strings, (list, tuple)) else []:
        value = item[1] if isinstance(item, (tuple, list)) and len(item) > 1 else item
        if isinstance(value, dict):
            value = value.get("string") or value.get("value")
        if isinstance(value, (str, bytes)) and not add(value):
            return out
    for value in _flatten_strings(memory.get("strings_iocs") or {}):
        if not add(value):
            return out
    return out


def pe_imports(report) -> list[tuple[str, str]]:
    """``[(dll, func)]`` from ``report.static["pe"]["imports"]``."""
    pe = report.static.get("pe") if isinstance(report.static, dict) else None
    imports = pe.get("imports") if isinstance(pe, dict) else None
    out: list[tuple[str, str]] = []
    if isinstance(imports, dict):
        for dll, funcs in imports.items():
            for func in as_list(funcs):
                if isinstance(func, dict):
                    func = func.get("name") or func.get("function") or (
                        f"ord{func.get('ordinal')}" if func.get("ordinal") is not None else "")
                if text(func).strip():
                    out.append((text(dll), text(func)))
    elif isinstance(imports, list):
        for entry in imports:
            if not isinstance(entry, dict):
                continue
            dll = entry.get("dll") or entry.get("name") or ""
            for func in as_list(entry.get("functions") or entry.get("imports")):
                if isinstance(func, dict):
                    func = func.get("name") or ""
                if text(func).strip():
                    out.append((text(dll), text(func)))
    return out
