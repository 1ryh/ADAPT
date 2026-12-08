"""Dropped file analysis (order 20).

For every file event with a preserved copy (``FileEvent.dropped_copy``) the *copy* is
analysed (the original path is never opened): hashes, size, file type
(``adapt.core.filetypes``), executable flag and - when the YARA plugin's
``scan_file`` helper is importable - YARA matches. ``executed`` is set when a process of
the sample's tree ran the file (image equals the path or the command line references it).

Result: ``report.dynamic["dropped_files"] = [{path, copy, size, md5, sha1, sha256, file_type,
category, is_executable, executed, attributed, yara[]}]`` (written when there are entries
or dynamic analysis ran).
"""

from __future__ import annotations

import re
from pathlib import Path

from adapt.core.filetypes import EXECUTABLE_CATEGORIES, SCRIPT_CATEGORIES, identify
from adapt.core.plugin import PluginOption, PostProcessor
from adapt.core.utils import env_path, hash_file

from adapt.plugins.post._common import basename, bool_opt, int_opt, norm_path, same_path, tree_pids

#: categories that can run code when opened / executed
RUNNABLE_CATEGORIES = (set(EXECUTABLE_CATEGORIES) | set(SCRIPT_CATEGORIES)
                       | {"pe_exe", "pe_dll", "pe_driver", "msi", "lnk", "jar", "chm", "script_hta"}) - {
    "pdf", "html", "url", "office_ole", "office_ooxml", "rtf", "onenote"}


class DroppedFiles(PostProcessor):
    name = "dropped_files"
    title = "Dropped files"
    description = ("Hashes, identifies and YARA-scans the preserved copies of files dropped by the sample and "
                   "marks the ones that were executed.")
    order = 20
    options = [
        PluginOption("yara_scan", "bool", True, "YARA scan",
                     "Scan dropped copies with the YARA rule set (when the YARA plugin is available)."),
        PluginOption("max_files", "int", 500, "Maximum files", "Maximum number of dropped files analysed.",
                     minimum=1, maximum=100000),
        PluginOption("max_yara_mb", "int", 50, "Maximum YARA size (MB)", "Skip YARA for copies larger than this.",
                     minimum=1, maximum=4096),
        PluginOption("include_noise", "bool", False, "Include noise", "Also list copies of files flagged as noise."),
    ]

    def run(self, ctx) -> None:
        report = ctx.report
        pids = tree_pids(ctx)
        procs = [p for p in report.processes if p.in_tree or p.pid in pids]
        max_files = int_opt(self, "max_files", 500, 1)
        max_yara = int_opt(self, "max_yara_mb", 50, 1) * 1024 * 1024
        include_noise = bool_opt(self, "include_noise", False)
        scanner = self._load_scanner() if bool_opt(self, "yara_scan", True) else None

        entries: list[dict] = []
        seen: set[str] = set()
        for ev in report.files:
            if ctx.cancelled:
                break
            if not ev.dropped_copy or (ev.noise and not include_noise):
                continue
            key = norm_path(ev.dropped_copy)
            if key in seen:
                continue
            seen.add(key)
            if len(entries) >= max_files:
                report.add_warning(f"dropped_files: only the first {max_files} dropped files were analysed")
                break
            try:
                entry = self._analyse(ctx, ev, procs)
            except Exception as exc:
                self.log.warning("Dropped file %s could not be analysed: %s", ev.dropped_copy, exc)
                continue
            copy = entry.pop("_copy_path", None)
            if scanner is not None and copy is not None and 0 < entry["size"] <= max_yara:
                try:
                    entry["yara"] = _rule_names(self._scan(scanner, copy, ctx))
                except Exception as exc:
                    self.log.warning("YARA scan of dropped files disabled: %s", exc)
                    scanner = None
            entries.append(entry)

        if entries or ctx.dynamic_ran:
            report.dynamic["dropped_files"] = entries
        if entries:
            self.log.info("Dropped files: %d analysed, %d executable, %d executed, %d with YARA matches",
                          len(entries), sum(e["is_executable"] for e in entries),
                          sum(e["executed"] for e in entries), sum(1 for e in entries if e["yara"]))

    # -------------------------------------------------------------- analysis
    def _resolve_copy(self, ctx, copy: str) -> Path | None:
        p = Path(copy)
        candidates = [p] if p.is_absolute() else [ctx.output_dir / p, ctx.artifacts_dir / p, p]
        for c in candidates:
            try:
                if c.is_file():
                    return c
            except OSError:
                continue
        return None

    def _analyse(self, ctx, ev, procs) -> dict:
        path = self._resolve_copy(ctx, ev.dropped_copy)
        category = ""
        if path is not None:
            if not (ev.md5 and ev.sha1 and ev.sha256):
                hashes = hash_file(path)
                ev.md5 = ev.md5 or hashes.get("md5", "")
                ev.sha1 = ev.sha1 or hashes.get("sha1", "")
                ev.sha256 = ev.sha256 or hashes.get("sha256", "")
            try:
                size = path.stat().st_size
                ev.size = ev.size or size
            except OSError:
                pass
            try:
                info = identify(path)
                category = info.category
                ev.file_type = ev.file_type or info.description
                if info.category in RUNNABLE_CATEGORIES:
                    ev.is_executable = True
            except Exception as exc:
                self.log.debug("file type of %s unknown: %s", path, exc)
        else:
            self.log.debug("dropped copy %s is missing", ev.dropped_copy)
        return {
            "path": ev.new_path or ev.path,
            "original_path": ev.path,
            "copy": str(path) if path is not None else ev.dropped_copy,
            "size": int(ev.size or 0),
            "md5": ev.md5, "sha1": ev.sha1, "sha256": ev.sha256,
            "file_type": ev.file_type,
            "category": category,
            "is_executable": bool(ev.is_executable),
            "executed": self._executed(ev, procs),
            "attributed": bool(ev.attributed),
            "yara": [],
            "_copy_path": path,
        }

    @staticmethod
    def _executed(ev, procs) -> bool:
        paths = [p for p in (ev.path, ev.new_path) if p]
        for path in paths:
            low = norm_path(path).lower()
            env_low = norm_path(env_path(path)).lower()
            name = basename(path).lower()
            name_rx = re.compile(r"(?:^|[\s\"'=,;])" + re.escape(name) + r"(?:$|[\s\"',;])") if name else None
            for proc in procs:
                if proc.image and same_path(proc.image, path):
                    return True
                cmd = norm_path(proc.command_line or "").lower()
                if not cmd:
                    continue
                if low and low in cmd or (env_low and env_low != low and env_low in cmd):
                    return True
                if name_rx is not None and name_rx.search(cmd):
                    return True  # started by relative name from its own folder
        return False

    # ------------------------------------------------------------------ yara
    def _load_scanner(self):
        try:
            from adapt.plugins.static.yara_scan import scan_file  # written by the static YARA plugin
        except Exception as exc:  # module missing, yara-python missing, half-written module, ...
            self.log.debug("YARA helper unavailable: %s", exc)
            return None
        return scan_file if callable(scan_file) else None

    @staticmethod
    def _scan(scanner, path: Path, ctx):
        """Call ``scan_file`` tolerating the likely signatures (path) / (path, ctx) / (ctx, path)."""
        try:
            return scanner(str(path))
        except TypeError as first:
            for args in ((str(path), ctx), (ctx, str(path))):
                try:
                    return scanner(*args)
                except TypeError:
                    continue
            raise first


def _rule_names(result) -> list[str]:
    """Normalise ``scan_file`` results (list of dicts / names / yara.Match objects / dict) to rule names."""
    if result is None:
        return []
    if isinstance(result, str):
        return [result]
    if isinstance(result, dict):
        for key in ("matches", "rules", "results"):
            if isinstance(result.get(key), (list, tuple)):
                return _rule_names(result[key])
        name = result.get("rule") or result.get("name") or result.get("id")
        return [str(name)] if name else []
    out: list[str] = []
    try:
        items = list(result)
    except TypeError:
        items = [result]
    for item in items:
        if isinstance(item, str):
            name = item
        elif isinstance(item, dict):
            name = item.get("rule") or item.get("name") or item.get("id")
        else:
            name = getattr(item, "rule", None) or getattr(item, "name", None)
        if name and str(name) not in out:
            out.append(str(name))
    return out
