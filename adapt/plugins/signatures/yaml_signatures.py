"""YAML behaviour signatures (signature plugin ``yaml_signatures``).

Loads every ``*.yaml`` / ``*.yml`` file from :func:`adapt.core.paths.signature_dirs` in order
(bundled ``adapt/resources/signatures`` -> ``<ADAPT>\\signatures`` -> ``%APPDATA%\\ADAPT\\signatures``)
plus the ``extra_dirs`` option. A later signature with the same ``id`` replaces the earlier one;
``enabled: false`` removes it. Invalid signatures are logged, reported as analysis warnings and
skipped - never fatal. Parsed files are cached by modification time.

Format reference: ``docs/PLUGIN_DEVELOPMENT.md`` section 5 and the header of the bundled packs.
"""

from __future__ import annotations

import fnmatch
import logging
import threading
from pathlib import Path
from typing import Iterable, Optional

from adapt.core import paths
from adapt.core.models import Finding
from adapt.core.plugin import PluginOption, Signature
from adapt.plugins.signatures import _sigcommon as C
from adapt.plugins.signatures._yaml_engine import (CompiledSignature, FieldIndex, SignatureError,
                                                   compile_signature, evaluate_all)

try:  # PyYAML is a core dependency, but keep the import failure readable
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore

log = logging.getLogger("adapt.plugin.yaml_signatures")

SUFFIXES = (".yaml", ".yml")

#: resolved lower-case path -> (mtime_ns, size, signatures, errors)
_CACHE: dict[str, tuple[int, int, list[CompiledSignature], list[str]]] = {}
_CACHE_LOCK = threading.Lock()


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def _short(exc: Exception, limit: int = 300) -> str:
    return C.truncate(str(exc), limit)


def signature_files(dirs: Iterable) -> list[Path]:
    """YAML files of ``dirs`` (folders are scanned recursively, dot-files skipped), in load order."""
    files: list[Path] = []
    seen: set[str] = set()
    for entry in dirs:
        if not entry:
            continue
        d = Path(entry)
        found: list[Path] = []
        try:
            if d.is_file():
                if d.suffix.lower() in SUFFIXES:
                    found = [d]
            elif d.is_dir():
                cands = []
                for p in d.rglob("*"):
                    try:
                        rel = p.relative_to(d)
                    except ValueError:
                        continue
                    if any(part.startswith(".") for part in rel.parts):
                        continue
                    if p.suffix.lower() in SUFFIXES and p.is_file():
                        cands.append((str(rel).lower(), p))
                found = [p for _, p in sorted(cands)]
        except OSError as exc:
            log.warning("Cannot scan signature folder %s: %s", d, exc)
            continue
        for p in found:
            try:
                key = str(p.resolve()).lower()
            except OSError:
                key = str(p).lower()
            if key not in seen:
                seen.add(key)
                files.append(p)
    return files


def parse_file(path: Path) -> tuple[list[CompiledSignature], list[str]]:
    """Parse + validate one signature file -> ``(signatures, warning messages)``."""
    label = path.name
    if yaml is None:
        return [], [f"YAML signature file {label} could not be loaded: PyYAML is not available"]
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return [], [f"YAML signature file {label} could not be loaded: {_short(exc)}"]
    if data is None:
        return [], []
    if isinstance(data, dict) and "signatures" in data:
        entries = data.get("signatures") or []
    elif isinstance(data, list):
        entries = data
    elif isinstance(data, dict) and "id" in data:
        entries = [data]
    else:
        return [], [f"YAML signature file {label} could not be loaded: expected a 'signatures:' list"]
    if not isinstance(entries, list):
        return [], [f"YAML signature file {label} could not be loaded: 'signatures' must be a list"]
    sigs: list[CompiledSignature] = []
    errors: list[str] = []
    ids: set[str] = set()
    for i, entry in enumerate(entries):
        sid = entry.get("id") if isinstance(entry, dict) else None
        notes: list[str] = []
        try:
            sig = compile_signature(entry, str(path), label, notes)
        except SignatureError as exc:
            errors.append(f"YAML signature '{sid if sid not in (None, '') else '#' + str(i + 1)}' in {label} "
                          f"skipped: {exc}")
            continue
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(f"YAML signature '{sid or '#' + str(i + 1)}' in {label} skipped: {_short(exc)}")
            continue
        for note in notes:
            log.info("YAML signature %s in %s: %s", sig.id, label, note)
        if sig.id in ids:
            log.warning("Duplicate YAML signature id %s in %s - the later definition wins", sig.id, label)
        ids.add(sig.id)
        sigs.append(sig)
    return sigs, errors


def load_file(path: Path) -> tuple[list[CompiledSignature], list[str]]:
    """Cached :func:`parse_file` (re-parsed when mtime or size change)."""
    try:
        st = path.stat()
        key = str(path.resolve()).lower()
    except OSError as exc:
        return [], [f"YAML signature file {path.name} could not be loaded: {_short(exc)}"]
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2], cached[3]
    sigs, errors = parse_file(path)
    for msg in errors:
        log.warning(msg)
    log.debug("Loaded %d YAML signature(s) from %s", len(sigs), path)
    with _CACHE_LOCK:
        _CACHE[key] = (st.st_mtime_ns, st.st_size, sigs, errors)
    return sigs, errors


def load_signatures(dirs: Optional[Iterable] = None) -> tuple[list[CompiledSignature], list[str]]:
    """Merged signatures of ``dirs`` (default: ``paths.signature_dirs()``) and all warnings."""
    if dirs is None:
        dirs = paths.signature_dirs()
    merged: dict[str, CompiledSignature] = {}
    warnings: list[str] = []
    for path in signature_files(dirs):
        sigs, errors = load_file(path)
        warnings.extend(errors)
        for sig in sigs:
            if not sig.enabled:
                merged.pop(sig.id, None)
                continue
            if sig.id in merged and merged[sig.id].file != sig.file:
                log.debug("YAML signature %s from %s overrides %s", sig.id, sig.label, merged[sig.id].label)
            merged.pop(sig.id, None)  # re-insert: the overriding definition keeps the later position
            merged[sig.id] = sig
    return list(merged.values()), warnings


class YamlSignatures(Signature):
    name = "yaml_signatures"
    title = "YAML behaviour signatures"
    description = ("Evaluates the YAML signature packs (bundled ATT&CK-mapped packs, <ADAPT>\\signatures and "
                   "%APPDATA%\\ADAPT\\signatures) against the normalised report.")
    order = 50
    severity = 5
    options = [
        PluginOption("extra_dirs", "list", [], "Extra signature folders/files",
                     "Additional folders or .yaml files, loaded after the standard folders (later ids win)."),
        PluginOption("disabled_ids", "list", [], "Disabled signature ids",
                     "Signature ids to skip; wildcards allowed (e.g. ADAPT-DISC-*)."),
        PluginOption("min_severity", "int", 1, "Minimum severity", "Ignore signatures below this severity.",
                     minimum=1, maximum=10),
        PluginOption("max_evidence", "int", 10, "Evidence items per finding", minimum=1, maximum=100),
        PluginOption("max_values_per_field", "int", 100000, "Values tested per field",
                     "Cap for very large fields such as extracted strings.", minimum=100, maximum=10000000),
    ]

    def _int_opt(self, key: str, default: int, lo: int, hi: int) -> int:
        try:
            value = int(self.opt(key, default))
        except (TypeError, ValueError):
            value = default
        return max(lo, min(hi, value))

    def evaluate(self, ctx) -> list[Finding]:
        dirs: list = list(paths.signature_dirs())
        dirs += [Path(str(p)) for p in C.as_list(self.opt("extra_dirs", [])) if str(p).strip()]
        sigs, warnings = load_signatures(dirs)
        for msg in warnings:
            ctx.report.add_warning(msg)
        disabled = [str(p).strip().lower() for p in C.as_list(self.opt("disabled_ids", [])) if str(p).strip()]
        min_sev = self._int_opt("min_severity", 1, 1, 10)
        max_ev = self._int_opt("max_evidence", 10, 1, 100)
        active = [s for s in sigs if s.severity >= min_sev
                  and not any(fnmatch.fnmatchcase(s.id.lower(), pat) for pat in disabled)]
        try:
            whitelist = ctx.whitelist
        except Exception as exc:  # pragma: no cover - defensive
            self.log.warning("Whitelist unavailable: %s", exc)
            whitelist = None
        index = FieldIndex(ctx.report, ctx.shared, whitelist, C.harness_command(ctx.report, ctx),
                           self._int_opt("max_values_per_field", 100000, 100, 10000000))
        findings = []
        for sig, evidence in evaluate_all(active, index, max_ev, lambda: ctx.cancelled):
            findings.append(Finding(id=sig.id, name=sig.name, description=sig.description or sig.name,
                                    severity=sig.severity, category=sig.category, mitre=list(sig.mitre),
                                    evidence=evidence, source=f"yaml:{sig.label}"))
        self.log.info("%d of %d YAML signature(s) matched", len(findings), len(active))
        return findings
