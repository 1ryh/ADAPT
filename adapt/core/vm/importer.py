"""Import the guest's dynamic-analysis results into the host report - safely.

Everything in the VM's output folder is untrusted: the sample ran there with
administrator rights and could have rewritten ``report.json`` or planted links
in the artifacts folder. The importer therefore

* enforces size / count limits on the report and the copied files,
* copies only regular files (no symlinks, junctions or other reparse points) and
  neutralises anything that is not a known data format with ``.infected``,
* rebuilds every report object with strict type coercion (wrong types are
  replaced by defaults, broken items dropped),
* translates guest paths (``C:\\ADAPT_Out\\result\\...``) to the host analysis
  folder and clears every *artifact path field* that would point outside it,
  because host code opens those paths (see :data:`ARTIFACT_PATH_FIELDS`),
* never executes or loads anything from the output folder.

Static results, generated rules, the verdict and the score of the guest report
are ignored - the host computes them itself.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import math
import os
import re
import stat
import types
import typing
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from adapt.core.models import (IOC, Artifact, CommandEvent, Connection, DnsRecord, FileEvent, Finding, HttpRequest,
                               PluginStatus, ProcessInfo, RegistryEvent, TlsSession)
from adapt.core.vm.exchange import clean_text

log = logging.getLogger("adapt.vm.import")

#: Report fields that hold paths of files in the analysis folder which host code may open (HTML links, YARA
#: scans of memory dumps / dropped files, pcap parsing). After import each must point inside the host analysis
#: folder - otherwise it is cleared. ``[]`` marks a list. Plugins that store new artifact paths in the report
#: should add their field here (see docs/PLUGIN_DEVELOPMENT.md).
ARTIFACT_PATH_FIELDS: list[str] = [
    "artifacts[].path",
    "files[].dropped_copy",
    "network.pcap_path",
    "dynamic.network.pcap",
    "dynamic.memory.dumps[].path",
    "dynamic.screenshots.files[].path",
    "dynamic.dropped_files[].copy",
]

#: Copied artifacts keep these extensions; everything else gets ``.infected`` appended so it cannot be started
#: by a double click (dropped files already arrive as ``<name>_<sha8>.infected``).
SAFE_ARTIFACT_EXTENSIONS = frozenset({
    ".infected", ".bin", ".dmp", ".pcap", ".pcapng", ".etl", ".png", ".jpg", ".jpeg", ".bmp", ".gif", ".log",
    ".txt", ".json", ".jsonl", ".csv", ".xml", ".evtx", ".yaml", ".yml", ".dat",
})

MAX_REPORT_BYTES = 512 * 1024 * 1024
MAX_LIST_ITEMS = 200_000
MAX_STRING_CHARS = 4_000_000
MAX_DEPTH = 48
MAX_ERRORS = 500
MAX_WARNINGS = 500

_INT_MIN, _INT_MAX = -(2 ** 63), 2 ** 63 - 1
_INVALID_NAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_RESERVED_NAMES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}


class ImportError_(RuntimeError):
    """The guest report cannot be imported."""


# ======================================================================== coercion
_HINTS: dict[type, dict[str, Any]] = {}


def _hints(cls: type) -> dict[str, Any]:
    if cls not in _HINTS:
        _HINTS[cls] = typing.get_type_hints(cls)
    return _HINTS[cls]


def _to_str(value: Any) -> str:
    if isinstance(value, str):
        return value[:MAX_STRING_CHARS]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _to_int(value: Any) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            result = value
        elif isinstance(value, float):
            result = int(value) if math.isfinite(value) else 0
        elif isinstance(value, str) and len(value) < 40:
            text = value.strip()
            try:
                result = int(text, 0)
            except ValueError:
                number = float(text)
                result = int(number) if math.isfinite(number) else 0
        else:
            return 0
    except (TypeError, ValueError, OverflowError):
        return 0
    return max(_INT_MIN, min(_INT_MAX, result))


def _to_float(value: Any) -> float:
    try:
        if isinstance(value, bool):
            return float(value)
        if isinstance(value, (int, float)) or (isinstance(value, str) and len(value) < 60):
            number = float(value)
            return number if math.isfinite(number) else 0.0
    except (TypeError, ValueError, OverflowError):
        pass
    return 0.0


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def _coerce(tp: Any, value: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise ValueError("structure too deep")
    if tp is Any:
        return value
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is typing.Union or origin is types.UnionType:
        if value is None:
            return None
        non_none = [a for a in args if a is not type(None)]
        return _coerce(non_none[0], value, depth) if non_none else value
    if origin in (list, typing.List):
        inner = args[0] if args else Any
        if not isinstance(value, list):
            return []
        out = []
        for item in value[:MAX_LIST_ITEMS]:
            try:
                out.append(_coerce(inner, item, depth + 1))
            except (TypeError, ValueError):
                continue
        return out
    if origin in (dict, typing.Dict):
        inner = args[1] if len(args) > 1 else Any
        if not isinstance(value, dict):
            return {}
        result = {}
        for key, item in list(value.items())[:MAX_LIST_ITEMS]:
            try:
                result[_to_str(key)[:1000]] = _coerce(inner, item, depth + 1)
            except (TypeError, ValueError):
                continue
        return result
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return coerce_dataclass(tp, value, depth + 1)
    if tp is str:
        return _to_str(value)
    if tp is bool:
        return _to_bool(value)
    if tp is int:
        return _to_int(value)
    if tp is float:
        return _to_float(value)
    return value


def coerce_dataclass(cls: type, data: Any, depth: int = 0) -> Any:
    """Build ``cls`` from untrusted JSON data. Raises TypeError/ValueError when required fields are missing."""
    if not isinstance(data, dict):
        raise TypeError(f"{cls.__name__}: expected an object")
    hints = _hints(cls)
    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name in data:
            kwargs[f.name] = _coerce(hints.get(f.name, Any), data[f.name], depth)
    return cls(**kwargs)


def coerce_list(cls: type, items: Any, on_drop: Optional[Callable[[], None]] = None) -> list:
    out = []
    if not isinstance(items, list):
        return out
    for raw in items[:MAX_LIST_ITEMS]:
        try:
            out.append(coerce_dataclass(cls, raw))
        except (TypeError, ValueError):
            if on_drop is not None:
                on_drop()
    return out


# ======================================================================== paths
def _norm_rel(rel: str) -> str:
    return "/".join(p for p in re.split(r"[\\/]+", rel.strip()) if p and p != ".").lower()


def _inside(path: str, root: str) -> bool:
    try:
        p = os.path.normcase(os.path.abspath(path))
        r = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([p, r]) == r
    except (ValueError, TypeError):
        return False


def _clean_component(name: str) -> str:
    cleaned = _INVALID_NAME_CHARS.sub("_", clean_text(name)).rstrip(" .")[:150] or "_"
    if cleaned.split(".")[0].lower() in _RESERVED_NAMES:
        cleaned = "_" + cleaned
    return cleaned


def _is_reparse_or_link(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0) or 0
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)) or stat.S_ISLNK(st.st_mode)


def _parse_field(spec: str) -> list[tuple[str, bool]]:
    tokens = []
    for part in spec.split("."):
        is_list = part.endswith("[]")
        tokens.append((part[:-2] if is_list else part, is_list))
    return tokens


def apply_to_field(data: Any, spec: str, fn: Callable[[Any], Any]) -> None:
    """Apply ``fn`` to every value addressed by ``spec`` (e.g. ``dynamic.memory.dumps[].path``)."""
    _apply(data, _parse_field(spec), fn)


def _apply(node: Any, tokens: list[tuple[str, bool]], fn: Callable[[Any], Any]) -> None:
    if not tokens or not isinstance(node, dict):
        return
    (key, is_list), rest = tokens[0], tokens[1:]
    if key not in node:
        return
    if is_list:
        items = node[key]
        if not isinstance(items, list):
            node[key] = []
            return
        for item in items:
            if rest:
                if len(rest) == 1 and not rest[0][1]:
                    if isinstance(item, dict) and rest[0][0] in item:
                        item[rest[0][0]] = fn(item[rest[0][0]])
                else:
                    _apply(item, rest, fn)
        return
    if rest:
        _apply(node[key], rest, fn)
    else:
        node[key] = fn(node[key])


# ======================================================================== importer
class GuestImporter:
    """Copies the guest's artifacts and merges its ``report.json`` into ``ctx.report``."""

    def __init__(self, ctx, result_dir: Path, guest_result_prefix: str, *, max_import_mb: int = 1024,
                 max_files: int = 5000, known_dynamic: Optional[Iterable[str]] = None,
                 emit_status: Optional[Callable[[str, str, str], None]] = None):
        self.ctx = ctx
        self.result_dir = Path(result_dir)
        self.host_root = str(Path(ctx.output_dir).resolve())
        self.artifacts_root = str(Path(ctx.artifacts_dir).resolve())
        self.max_bytes = max(1, int(max_import_mb)) * 1024 * 1024
        self.max_files = max(1, int(max_files))
        self.known_dynamic = set(known_dynamic) if known_dynamic is not None else None
        self.emit_status = emit_status
        parts = [p for p in re.split(r"[\\/]+", guest_result_prefix.strip()) if p]
        if not parts:
            raise ValueError("empty guest prefix")
        self._prefix_re = re.compile(r"[\\/]".join(re.escape(p) for p in parts) + r"[\\/]", re.IGNORECASE)
        self.mapping: dict[str, str] = {}
        self.stats: dict[str, Any] = {"files_copied": 0, "bytes_copied": 0, "files_renamed": 0,
                                      "files_neutralised": 0, "skipped": [], "paths_cleared": 0,
                                      "items_dropped": 0}

    # ---------------------------------------------------------------- run
    def run(self, report_path: Path) -> dict:
        data = self._load(report_path)
        self._copy_artifacts()
        data = self._rewrite(data, 0)
        if not isinstance(data, dict):
            raise ImportError_("guest report is not a JSON object")
        self._validate_paths(data)
        self._merge(data)
        if len(self.stats["skipped"]) > 200:
            self.stats["skipped"] = self.stats["skipped"][:200] + [{"path": "...", "reason": "more skipped"}]
        return self.stats

    def _load(self, report_path: Path) -> dict:
        path = Path(report_path)
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise ImportError_(f"guest report missing: {exc}") from exc
        if _is_reparse_or_link(st) or not stat.S_ISREG(st.st_mode):
            raise ImportError_("guest report is not a regular file")
        if st.st_size > MAX_REPORT_BYTES:
            raise ImportError_(f"guest report too large ({st.st_size // (1024 * 1024)} MB)")
        try:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_REPORT_BYTES + 1)
            if len(raw) > MAX_REPORT_BYTES:
                raise ImportError_("guest report too large")
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError) as exc:
            raise ImportError_(f"guest report is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ImportError_("guest report is not a JSON object")
        return data

    # ------------------------------------------------------------ artifacts
    def _skip(self, path: str, reason: str) -> None:
        self.stats["skipped"].append({"path": clean_text(path[-300:]), "reason": clean_text(reason[:500])})

    def _copy_artifacts(self) -> None:
        src_root = self.result_dir / "artifacts"
        try:
            st = os.lstat(src_root)
        except OSError:
            return
        if _is_reparse_or_link(st) or not stat.S_ISDIR(st.st_mode):
            self._skip(str(src_root), "artifacts folder is a link")
            return
        stack: list[tuple[str, list[str]]] = [(str(src_root), [])]
        seen = 0
        while stack:
            current, rel_parts = stack.pop()
            try:
                entries = list(os.scandir(current))
            except OSError as exc:
                self._skip(current, f"cannot list: {exc}")
                continue
            for entry in entries:
                seen += 1
                if seen > self.max_files * 4:
                    self._skip(entry.path, "too many entries")
                    return
                try:
                    lst = os.lstat(entry.path)
                except OSError as exc:
                    self._skip(entry.path, f"cannot stat: {exc}")
                    continue
                if _is_reparse_or_link(lst):
                    self._skip(entry.path, "link / reparse point")
                    continue
                if stat.S_ISDIR(lst.st_mode):
                    if len(rel_parts) < 12:
                        stack.append((entry.path, rel_parts + [entry.name]))
                    else:
                        self._skip(entry.path, "folder nesting too deep")
                    continue
                if not stat.S_ISREG(lst.st_mode):
                    self._skip(entry.path, "not a regular file")
                    continue
                self._copy_file(entry.path, rel_parts + [entry.name], lst)

    def _copy_file(self, src: str, rel_parts: list[str], lst: os.stat_result) -> None:
        if self.stats["files_copied"] >= self.max_files:
            self._skip(src, "file count limit reached")
            return
        remaining = self.max_bytes - self.stats["bytes_copied"]
        if lst.st_size > remaining:
            self._skip(src, f"size limit reached ({lst.st_size} bytes)")
            return
        clean = [_clean_component(p) for p in rel_parts]
        dest = Path(self.artifacts_root).joinpath(*clean)
        if dest.suffix.lower() not in SAFE_ARTIFACT_EXTENSIONS:
            dest = dest.with_name(dest.name + ".infected")
            self.stats["files_neutralised"] += 1
        if dest.exists():
            stem, suffix = dest.name.split(".", 1) if "." in dest.name else (dest.name, "")
            for i in range(1, 1000):
                candidate = dest.with_name(f"{stem}_vm{i}" + (f".{suffix}" if suffix else ""))
                if not candidate.exists():
                    dest = candidate
                    break
            else:
                self._skip(src, "too many files with the same name")
                return
            self.stats["files_renamed"] += 1
        if not _inside(str(dest), self.artifacts_root):
            self._skip(src, "destination outside the analysis folder")
            return
        try:
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            fd = os.open(src, flags)
        except OSError as exc:  # e.g. removed by antivirus on the host
            self._skip(src, f"cannot open: {exc}")
            return
        copied = 0
        created = False   # only ever delete a file this import created - never one that was already there
        try:
            fst = os.fstat(fd)
            # the file must still be the one we checked (not swapped for a link after the check)
            if (fst.st_ino, fst.st_dev) != (lst.st_ino, lst.st_dev) or not stat.S_ISREG(fst.st_mode):
                self._skip(src, "file changed while importing")
                return
            dest.parent.mkdir(parents=True, exist_ok=True)
            with os.fdopen(fd, "rb", closefd=False) as fh, open(dest, "xb") as out:
                created = True
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > remaining:
                        raise OSError("size limit reached while copying")
                    out.write(chunk)
        except OSError as exc:
            if created:
                try:
                    dest.unlink()
                except OSError:
                    pass
            self._skip(src, f"copy failed: {exc}")
            return
        finally:
            os.close(fd)
        self.stats["files_copied"] += 1
        self.stats["bytes_copied"] += copied
        # report paths have their lone surrogates replaced (clean_text) before the lookup - the key must match
        self.mapping[_norm_rel(clean_text("/".join(["artifacts"] + rel_parts)))] = str(dest)

    # --------------------------------------------------------- path rewrite
    def _rewrite_str(self, value: str) -> str:
        if len(value) > MAX_STRING_CHARS:
            value = value[:MAX_STRING_CHARS]
        value = clean_text(value)
        if not self._prefix_re.search(value):
            return value
        match = self._prefix_re.match(value)
        if match:
            rel = value[match.end():]
            key = _norm_rel(rel)
            if key in self.mapping:
                return self.mapping[key]
            if ".." in re.split(r"[\\/]+", rel) or "\n" in rel:
                return value
            return self.host_root + os.sep + rel.replace("/", os.sep)
        host_prefix = self.host_root + os.sep
        return self._prefix_re.sub(lambda _m: host_prefix, value)

    def _rewrite(self, node: Any, depth: int) -> Any:
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, str):
            return self._rewrite_str(node)
        if isinstance(node, dict):
            return {clean_text((k if isinstance(k, str) else str(k))[:1000]): self._rewrite(v, depth + 1)
                    for k, v in list(node.items())[:MAX_LIST_ITEMS]}
        if isinstance(node, list):
            return [self._rewrite(v, depth + 1) for v in node[:MAX_LIST_ITEMS]]
        if isinstance(node, float) and not math.isfinite(node):
            return 0.0
        return node

    def _check_path(self, value: Any) -> Any:
        if value in (None, ""):
            return value if value == "" else ""
        if isinstance(value, str) and _inside(value, self.host_root) and os.path.isfile(value):
            return value
        self.stats["paths_cleared"] += 1
        return ""

    def _validate_paths(self, data: dict) -> None:
        for spec in ARTIFACT_PATH_FIELDS:
            apply_to_field(data, spec, self._check_path)
        if isinstance(data.get("artifacts"), list):
            kept = [a for a in data["artifacts"] if isinstance(a, dict) and a.get("path")]
            self.stats["items_dropped"] += len(data["artifacts"]) - len(kept)
            data["artifacts"] = kept

    # ---------------------------------------------------------------- merge
    def _drop(self) -> None:
        self.stats["items_dropped"] += 1

    def _merge(self, data: dict) -> None:
        rep = self.ctx.report
        typed = lambda cls, key, src=data: coerce_list(cls, src.get(key), self._drop)  # noqa: E731

        def merge(target: list, items: list, add: Callable[[Any], Any]) -> None:
            if not target:
                target.extend(items)
            else:
                for item in items:
                    add(item)

        merge(rep.processes, typed(ProcessInfo, "processes"), rep.add_process)
        for cmd in typed(CommandEvent, "commands"):
            rep.add_command(cmd)
        merge(rep.registry, typed(RegistryEvent, "registry"), rep.add_registry)
        merge(rep.files, typed(FileEvent, "files"), rep.add_file)

        net = data.get("network") if isinstance(data.get("network"), dict) else {}
        merge(rep.network.dns, typed(DnsRecord, "dns", net), rep.add_dns)
        merge(rep.network.http, typed(HttpRequest, "http", net), rep.add_http)
        merge(rep.network.tls, typed(TlsSession, "tls", net), rep.add_tls)
        merge(rep.network.connections, typed(Connection, "connections", net), rep.add_connection)
        if not rep.network.pcap_path:
            rep.network.pcap_path = _to_str(net.get("pcap_path"))[:2000]
        if not rep.network.capture_backend:
            rep.network.capture_backend = _to_str(net.get("capture_backend"))[:200]

        for ioc in typed(IOC, "iocs"):
            sources = ioc.sources or [""]
            merged = rep.add_ioc(ioc.type, ioc.value, sources[0], ioc.context, ioc.confidence, ioc.whitelisted)
            if merged is not None:
                for src in sources[1:]:
                    if src and src not in merged.sources:
                        merged.sources.append(src)
        for finding in typed(Finding, "findings"):
            rep.add_finding(finding)
        for artifact in typed(Artifact, "artifacts"):
            rep.add_artifact(artifact)
        timeline = data.get("timeline")
        if isinstance(timeline, list):
            rep.timeline.extend(t for t in timeline[:MAX_LIST_ITEMS] if isinstance(t, dict))

        dynamic = data.get("dynamic")
        if isinstance(dynamic, dict):
            for key, value in dynamic.items():
                if key != "vm":
                    rep.dynamic[key] = value

        statuses = data.get("plugin_status")
        if isinstance(statuses, dict):
            for name, raw in list(statuses.items())[:1000]:
                try:
                    st = coerce_dataclass(PluginStatus, raw)
                except (TypeError, ValueError):
                    continue
                if st.category != "dynamic" or (self.known_dynamic is not None and name not in self.known_dynamic):
                    continue
                st.name = name
                st.message = st.message[:2000]
                rep.plugin_status[name] = st
                if self.emit_status is not None:
                    self.emit_status(name, st.status, st.message)

        errors = data.get("errors")
        if isinstance(errors, list):
            for err in errors[:MAX_ERRORS]:
                if isinstance(err, dict):
                    rep.add_error(_to_str(err.get("plugin"))[:100] or "vm-guest", _to_str(err.get("message"))[:4000],
                                  _to_str(err.get("details"))[:20000])
        warnings = data.get("warnings")
        if isinstance(warnings, list):
            for text in warnings[:MAX_WARNINGS]:
                if isinstance(text, str) and text:
                    rep.add_warning("VM: " + text[:2000])

        self._restore_execution(dynamic if isinstance(dynamic, dict) else {})
        sample = data.get("sample") if isinstance(data.get("sample"), dict) else {}
        staged = _to_str(sample.get("staged_path"))
        if staged and len(staged) <= 1024:
            rep.sample.staged_path = staged

        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        guest_host = meta.get("host")
        if isinstance(guest_host, dict):
            from adapt.core.environment import EnvironmentInfo

            try:
                env = coerce_dataclass(EnvironmentInfo, guest_host)
                rep.meta.setdefault("analysis_host", rep.meta.get("host") or self.ctx.environment.to_dict())
                rep.meta["host"] = dataclasses.asdict(env)
            except (TypeError, ValueError):
                pass
        tools = meta.get("tools")
        if isinstance(tools, dict):
            self.stats["guest_tools"] = {(_to_str(k))[:50]: _to_str(v)[:500] for k, v in list(tools.items())[:100]}

    def _restore_execution(self, dynamic: dict) -> None:
        execution = dynamic.get("execution")
        if not isinstance(execution, dict) or execution.get("skipped"):
            return
        ex = self.ctx.execution
        hints = _hints(type(ex))
        for f in dataclasses.fields(ex):
            if f.name in execution:
                try:
                    setattr(ex, f.name, _coerce(hints.get(f.name, Any), execution[f.name]))
                except (TypeError, ValueError):
                    continue
