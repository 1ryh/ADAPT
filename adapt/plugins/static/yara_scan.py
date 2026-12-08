"""YARA scan of the sample with the bundled starter pack and the user rule folders.

Every rule file is compile-checked on its own (one broken file never disables
the others); the good files are compiled together (one namespace per file) and
cached at module level until a file changes.  ``scan_file`` / ``scan_data`` are
public helpers (used e.g. by ``post/dropped_files``) and never raise.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Optional

from adapt.core import paths
from adapt.core.models import Finding
from adapt.core.plugin import PluginOption, PluginUnavailable, StaticAnalyzer
from adapt.plugins.static._static_common import as_bool, as_int, as_list, printable_or_hex

try:  # optional dependency (listed in requirements)
    import yara  # type: ignore
except Exception:  # pragma: no cover - depends on the environment
    yara = None

RULE_EXTENSIONS = (".yar", ".yara")
MAX_RULE_FILES = 2000
#: externals commonly used by public rule sets (signature-base, ...); declared so such rules compile
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}

_LOCK = threading.RLock()
_FILE_CACHE: dict[str, tuple[tuple[int, int], Optional[str]]] = {}
_RULES_CACHE: dict[str, Any] = {"key": None, "rules": None, "count": 0, "fallback": None}


# --------------------------------------------------------------------------
# rule loading
# --------------------------------------------------------------------------


def default_rule_dirs(extra: Iterable[str] = (), include_bundled: bool = True) -> list[Path]:
    dirs = list(paths.yara_rule_dirs())
    if not include_bundled:
        bundled = str(paths.resource("yara_rules")).lower()
        dirs = [d for d in dirs if str(d).lower() != bundled]
    for item in extra:
        if item:
            dirs.append(Path(os.path.expandvars(str(item))))
    return dirs


def rule_files(dirs: Iterable[Path]) -> list[Path]:
    """``*.yar`` / ``*.yara`` files below ``dirs`` (sorted, de-duplicated, capped)."""
    out: list[Path] = []
    seen: set[str] = set()
    for d in dirs:
        try:
            if not Path(d).is_dir():
                continue
            files = sorted(p for p in Path(d).rglob("*") if p.suffix.lower() in RULE_EXTENSIONS and p.is_file())
        except OSError:
            continue
        for p in files:
            key = os.path.normcase(str(p.resolve()))
            if key in seen:
                continue
            seen.add(key)
            out.append(p)
            if len(out) >= MAX_RULE_FILES:
                return out
    return out


def _stamp(path: Path) -> tuple[int, int]:
    st = path.stat()
    return st.st_mtime_ns, st.st_size


def check_rule_file(path: Path) -> Optional[str]:
    """Compile error of a single rule file (``None`` when it compiles); cached by (path, mtime)."""
    key = os.path.normcase(str(path))
    try:
        stamp = _stamp(path)
    except OSError as exc:
        return f"cannot read the file: {exc}"
    with _LOCK:
        cached = _FILE_CACHE.get(key)
        if cached is not None and cached[0] == stamp:
            return cached[1]
    error: Optional[str] = None
    try:
        yara.compile(filepath=str(path), externals=dict(EXTERNALS))
    except Exception as exc:  # yara.SyntaxError, yara.Error, OSError, ...
        error = str(exc) or type(exc).__name__
    with _LOCK:
        _FILE_CACHE[key] = (stamp, error)
    return error


def _namespaces(files: list[Path]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in files:
        base = "".join(c if c.isalnum() or c == "_" else "_" for c in p.stem) or "rules"
        name, n = base, 2
        while name in out:
            name, n = f"{base}_{n}", n + 1
        out[name] = str(p)
    return out


def load_rules(dirs: Optional[Iterable[Path]] = None) -> tuple[Any, list[dict[str, str]], list[dict[str, str]], int]:
    """Compile the rules below ``dirs``.

    Returns ``(rules, files, errors, rule_count)`` where ``rules`` is a compiled
    ``yara.Rules`` object (or a list of them when the combined compile failed),
    ``files`` the loaded ``[{namespace, path}]`` and ``errors`` ``[{file, error}]``.
    """
    if yara is None:
        return None, [], [{"file": "", "error": "yara-python is not installed"}], 0
    files = rule_files(dirs if dirs is not None else default_rule_dirs())
    good: list[Path] = []
    errors: list[dict[str, str]] = []
    for p in files:
        err = check_rule_file(p)
        if err:
            errors.append({"file": str(p), "error": err[:500]})
        else:
            good.append(p)
    if not good:
        return None, [], errors, 0
    namespaces = _namespaces(good)
    try:
        key = tuple((ns, path, _stamp(Path(path))) for ns, path in namespaces.items())
    except OSError:
        key = None
    with _LOCK:
        if key is not None and _RULES_CACHE["key"] == key:
            rules = _RULES_CACHE["rules"] if _RULES_CACHE["rules"] is not None else _RULES_CACHE["fallback"]
            return rules, _file_list(namespaces), errors, _RULES_CACHE["count"]
        rules: Any = None
        fallback: Optional[list] = None
        try:
            rules = yara.compile(filepaths=namespaces, externals=dict(EXTERNALS))
            count = sum(1 for _ in rules)
        except Exception as exc:  # e.g. clashing includes - fall back to one Rules object per file
            errors.append({"file": "", "error": f"combined compile failed, scanning file by file: {exc}"[:500]})
            fallback, count = [], 0
            for ns, path in namespaces.items():
                try:
                    compiled = yara.compile(filepaths={ns: path}, externals=dict(EXTERNALS))
                    fallback.append(compiled)
                    count += sum(1 for _ in compiled)
                except Exception as exc2:
                    errors.append({"file": path, "error": str(exc2)[:500]})
        _RULES_CACHE.update(key=key, rules=rules, fallback=fallback, count=count)
        return (rules if rules is not None else fallback), _file_list(namespaces), errors, count


def _file_list(namespaces: dict[str, str]) -> list[dict[str, str]]:
    return [{"namespace": ns, "path": path} for ns, path in namespaces.items()]


# --------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------


def _json_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def match_to_dict(match: Any, max_strings: int = 10, max_data: int = 64) -> dict[str, Any]:
    """``yara.Match`` -> report dict ``{rule, namespace, tags, meta, strings[{identifier, offset, data}]}``."""
    strings: list[dict[str, Any]] = []
    total = 0
    for item in getattr(match, "strings", []) or []:
        if isinstance(item, tuple):  # yara-python < 4.3: (offset, identifier, data)
            instances = [(item[0], item[2])]
            identifier = item[1]
        else:
            identifier = getattr(item, "identifier", "")
            instances = [(inst.offset, inst.matched_data) for inst in getattr(item, "instances", [])]
        for offset, data in instances:
            total += 1
            if len(strings) < max_strings:
                strings.append({"identifier": identifier, "offset": int(offset),
                                "data": printable_or_hex(bytes(data or b""), max_data)})
    meta = {str(k): _json_value(v) for k, v in (getattr(match, "meta", {}) or {}).items()}
    out = {"rule": match.rule, "namespace": getattr(match, "namespace", ""),
           "tags": [str(t) for t in getattr(match, "tags", []) or []], "meta": meta, "strings": strings}
    if total > len(strings):
        out["strings_total"] = total
    return out


def _externals_for(name: str = "", path: str = "", filetype: str = "") -> dict[str, str]:
    ext = os.path.splitext(name or path)[1].lower()
    return {"filename": name or os.path.basename(path), "filepath": path, "extension": ext,
            "filetype": filetype, "owner": ""}


def _match(rules: Any, timeout: int, externals: dict[str, str], *, filepath: str = "",
           data: Optional[bytes] = None) -> list:
    targets = rules if isinstance(rules, list) else [rules]
    matches: list = []
    for r in targets:
        if data is not None:
            matches.extend(r.match(data=data, timeout=int(timeout), externals=externals))
        else:
            matches.extend(r.match(filepath=filepath, timeout=int(timeout), externals=externals))
    return matches


def scan_file(path: str, timeout: int = 60, *, rule_dirs: Optional[Iterable[Path]] = None,
              max_strings: int = 10) -> list[dict]:
    """Scan ``path`` with the configured rule folders. Never raises (returns ``[]`` on errors)."""
    try:
        if yara is None or not path or not os.path.isfile(path):
            return []
        rules, _files, _errors, _count = load_rules(rule_dirs)
        if not rules:
            return []
        matches = _match(rules, timeout, _externals_for(path=str(path)), filepath=str(path))
        return [match_to_dict(m, max_strings) for m in matches]
    except Exception:
        return []


def scan_data(data: bytes, timeout: int = 60, *, rule_dirs: Optional[Iterable[Path]] = None,
              name: str = "", max_strings: int = 10) -> list[dict]:
    """Scan an in-memory buffer. Never raises (returns ``[]`` on errors)."""
    try:
        if yara is None or not data:
            return []
        rules, _files, _errors, _count = load_rules(rule_dirs)
        if not rules:
            return []
        matches = _match(rules, timeout, _externals_for(name=name), data=bytes(data))
        return [match_to_dict(m, max_strings) for m in matches]
    except Exception:
        return []


# --------------------------------------------------------------------------
# plugin
# --------------------------------------------------------------------------


def _severity(meta: dict[str, Any], default: int) -> int:
    for key in ("severity", "sev"):
        if key in meta:
            try:
                return max(1, min(10, int(float(meta[key]))))
            except (TypeError, ValueError):
                text = str(meta[key]).strip().lower()
                named = {"info": 2, "informational": 2, "low": 3, "medium": 5, "moderate": 5, "high": 8,
                         "critical": 10}
                if text in named:
                    return named[text]
    if "score" in meta:
        try:
            return max(1, min(10, round(float(meta["score"]) / 10)))
        except (TypeError, ValueError):
            pass
    return default


def _mitre(meta: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("mitre", "mitre_attack", "attack", "technique"):
        value = meta.get(key)
        if not value:
            continue
        for part in str(value).replace(";", ",").replace(" ", ",").split(","):
            part = part.strip().upper()
            if part.startswith("T") and part[1:5].isdigit() and part not in out:
                out.append(part)
    return out


class YaraScanAnalyzer(StaticAnalyzer):
    name = "yara_scan"
    title = "YARA scan"
    description = ("Scans the sample with the bundled YARA starter pack and the rules in the user rule folders "
                   "(yara_rules next to the executable and in %APPDATA%\\ADAPT).")
    order = 60
    version = "1.0"
    options = [
        PluginOption("timeout", "int", 60, "Scan timeout (s)", "YARA scan timeout in seconds.",
                     minimum=1, maximum=3600),
        PluginOption("extra_rule_dirs", "list", [], "Extra rule folders",
                     "Additional folders searched (recursively) for *.yar / *.yara files."),
        PluginOption("use_bundled_rules", "bool", True, "Use bundled rules",
                     "Include ADAPT's starter rule pack (resources/yara_rules)."),
        PluginOption("default_severity", "int", 6, "Default severity",
                     "Finding severity for rules without a 'severity' (or 'score') meta field.",
                     minimum=1, maximum=10),
        PluginOption("max_string_matches", "int", 10, "Max matched strings per rule",
                     "Matched string instances reported per rule.", minimum=0, maximum=1000),
        PluginOption("max_matches", "int", 200, "Max matching rules", "Cap of matching rules in the report.",
                     minimum=1, maximum=10000),
        PluginOption("findings", "bool", True, "Create findings", "Create one finding per matching rule."),
    ]

    def check_available(self, ctx=None) -> tuple[bool, str]:
        if yara is None:
            return False, "the 'yara-python' package is not installed"
        return True, ""

    def run(self, ctx) -> None:
        if yara is None:
            raise PluginUnavailable("the 'yara-python' package is not installed")
        started = time.time()
        dirs = default_rule_dirs(as_list(self.opt("extra_rule_dirs", [])),
                                 as_bool(self.opt("use_bundled_rules", True), True))
        rules, files, errors, count = load_rules(dirs)
        result: dict[str, Any] = {
            "rules_loaded": count,
            "rule_files": [f["path"] for f in files],
            "matches": [],
            "errors": errors,
            "rule_dirs": [str(d) for d in dirs if Path(d).is_dir()],
        }
        ctx.report.static["yara_scan"] = result
        for err in errors:
            self.log.warning("YARA rule file skipped: %s: %s", err.get("file") or "-", err.get("error"))
        if not rules:
            result["duration"] = round(time.time() - started, 3)
            self.log.info("YARA: no usable rules in %s", ", ".join(result["rule_dirs"]) or "(no rule folders)")
            return
        timeout = max(1, as_int(self.opt("timeout", 60), 60))
        max_strings = max(0, as_int(self.opt("max_string_matches", 10), 10))
        try:
            matches = _match(rules, timeout, _externals_for(name=ctx.sample.name, path=str(ctx.sample_path),
                                                            filetype=ctx.sample.category),
                             filepath=str(ctx.sample_path))
        except Exception as exc:
            timed_out = "timeout" in type(exc).__name__.lower() or "time" in str(exc).lower()
            result["timed_out"] = timed_out
            errors.append({"file": "", "error": f"scan failed: {exc}"[:500]})
            self.log.warning("YARA scan failed: %s", exc)
            matches = []
        max_matches = max(1, as_int(self.opt("max_matches", 200), 200))
        result["matches"] = [match_to_dict(m, max_strings) for m in matches[:max_matches]]
        if len(matches) > max_matches:
            result["matches_truncated"] = len(matches)
        result["duration"] = round(time.time() - started, 3)
        if as_bool(self.opt("findings", True), True):
            self._findings(ctx, result["matches"])
        self.log.info("YARA: %d rule(s) from %d file(s), %d match(es)", count, len(files), len(result["matches"]))

    def _findings(self, ctx, matches: list[dict[str, Any]]) -> None:
        default = max(1, min(10, as_int(self.opt("default_severity", 6), 6)))
        for m in matches:
            meta = m.get("meta") or {}
            evidence = [f"rule {m['namespace']}:{m['rule']}" if m.get("namespace") else f"rule {m['rule']}"]
            for s in m.get("strings", [])[:8]:
                evidence.append(f"{s['identifier']} @ 0x{s['offset']:x}: {s['data']}")
            desc = str(meta.get("description") or f"The YARA rule {m['rule']} matched the sample.")
            try:
                ctx.report.add_finding(Finding(
                    id=f"STATIC-yara-{m['rule']}", name=f"YARA rule match: {m['rule']}", description=desc,
                    severity=_severity(meta, default), category=str(meta.get("category") or "yara"),
                    mitre=_mitre(meta), evidence=evidence, source="yara_scan"))
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug("cannot add finding for %s: %s", m.get("rule"), exc)
