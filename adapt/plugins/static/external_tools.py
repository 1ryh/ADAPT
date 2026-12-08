"""Generic wrapper for command-line analysis tools described in ``tools.d``.

A *tool definition* (JSON, or YAML when PyYAML is available) describes how to run
a tool on a sample - no Python needed (docs/PLUGIN_DEVELOPMENT.md section 6)::

    {
      "name": "die",                       # id: report key and tools.<name> setting
      "title": "Detect It Easy",
      "executable": "diec.exe",            # file name (PATH) or path (relative = definition folder)
      "search": ["C:\\\\Tools\\\\die\\\\diec.exe", "%ProgramFiles%\\\\DIE\\\\diec.exe"],  # globs, env vars
      "args": ["-j", "{sample}"],
      "timeout": 120,
      "applies_to": ["pe_exe", "pe_dll"],  # categories, globs ("pe_*"), ".ext" or "all"; empty = all
      "output": "json",                    # json | text | lines
      "enabled": true
    }

Optional fields: ``description``, ``encoding`` (output code page, default utf-8)
and ``env`` (extra environment variables). A file may contain one definition, a
list of definitions or ``{"tools": [...]}``.

Placeholders in ``args`` / ``env``: ``{sample}`` (sample path), ``{out_dir}``
(per-tool artifact folder, also the working directory), ``{sha256}``, ``{md5}``,
``{sha1}``, ``{name}`` (sample file name), ``{category}`` and ``{tool}``.

Definitions are loaded from every folder of ``paths.tool_definition_dirs()``
(bundled ``resources/tools.d``, ``<ADAPT folder>/tools.d``,
``%APPDATA%/ADAPT/tools.d``) and then the ``extra_dirs`` option; a later
definition replaces an earlier one with the same name. The executable is found
via the ``tools.<name>`` setting, then the ``search`` patterns, then the PATH and
finally ADAPT's tool locator. Tools that are not installed are listed under
``missing`` - this is not an error.
"""

from __future__ import annotations

import codecs
import fnmatch
import glob
import json
import math
import os
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any, Iterable, Optional

from adapt.core import paths, utils
from adapt.core.plugin import PluginOption, PluginSkipped, StaticAnalyzer
from adapt.plugins.static._static_common import as_bool, as_int, as_list

try:  # optional: YAML definitions are reported as invalid without PyYAML
    import yaml  # type: ignore
except Exception:  # pragma: no cover - PyYAML is a core dependency
    yaml = None

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,47}$")
#: top-level keys of report.static["external_tools"] that are not tool names
RESERVED_NAMES = frozenset({"missing", "skipped", "invalid", "errors", "error", "reason", "tool_dirs",
                            "definitions", "summary"})
OUTPUT_FORMATS = ("json", "text", "lines")
DEFINITION_PATTERNS = ("*.json", "*.yaml", "*.yml")
PLACEHOLDER_RE = re.compile(r"\{(sample|out_dir|sha256|md5|sha1|name|category|tool)\}")
MAX_DEFINITION_BYTES = 1024 * 1024
MAX_RAW_CHARS = 64 * 1024 * 1024
MAX_LINE_CHARS = 4000
STDERR_TAIL = 2000
MAX_PRODUCED_FILES = 50


# --------------------------------------------------------------------------- definitions
def _err(text: Any) -> str:
    return " ".join(str(text).split())[:300]


def validate_definition(raw: Any) -> tuple[Optional[dict[str, Any]], str]:
    """Check and normalise one tool definition -> ``(definition, "")`` or ``(None, error)``."""
    if not isinstance(raw, dict):
        return None, "a definition must be an object"
    name = raw.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name.strip()):
        return None, (f"invalid or missing 'name' ({name!r}): letters, digits, '_', '-' and '.' "
                      "(max. 48 characters)")
    name = name.strip()
    if name.lower() in RESERVED_NAMES:
        return None, f"the name {name!r} is reserved"
    exe = raw.get("executable")
    if not isinstance(exe, str) or not exe.strip():
        return None, f"{name}: missing 'executable'"
    search = raw.get("search", [])
    if isinstance(search, str):
        search = [search]
    if not isinstance(search, list) or not all(isinstance(s, str) for s in search):
        return None, f"{name}: 'search' must be a list of path patterns"
    args = raw.get("args", ["{sample}"])
    if isinstance(args, str):
        try:
            args = shlex.split(args, posix=False)
        except ValueError as exc:
            return None, f"{name}: cannot split 'args': {_err(exc)}"
    if not isinstance(args, list) or not all(isinstance(a, (str, int, float)) and not isinstance(a, bool)
                                             for a in args):
        return None, f"{name}: 'args' must be a list of strings"
    timeout = raw.get("timeout")
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                                or not 1 <= timeout <= 86400):
        return None, f"{name}: 'timeout' must be a number of seconds between 1 and 86400"
    applies = raw.get("applies_to", [])
    if isinstance(applies, str):
        applies = [applies]
    if not isinstance(applies, list) or not all(isinstance(a, str) for a in applies):
        return None, f"{name}: 'applies_to' must be a list of file categories / patterns"
    output = str(raw.get("output") or "text").strip().lower()
    if output not in OUTPUT_FORMATS:
        return None, f"{name}: 'output' must be one of {', '.join(OUTPUT_FORMATS)}"
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        enabled = as_bool(enabled, None) if isinstance(enabled, (str, int)) else None  # type: ignore[arg-type]
        if enabled is None:
            return None, f"{name}: 'enabled' must be true or false"
    encoding = str(raw.get("encoding") or "utf-8").strip()
    try:
        codecs.lookup(encoding)
    except LookupError:
        return None, f"{name}: unknown 'encoding' {encoding!r}"
    env = raw.get("env") or {}
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, (str, int, float))
                                            for k, v in env.items()):
        return None, f"{name}: 'env' must map variable names to strings"
    for key in ("title", "description"):
        if raw.get(key) is not None and not isinstance(raw.get(key), str):
            return None, f"{name}: '{key}' must be a string"
    return {
        "name": name,
        "title": (raw.get("title") or name).strip() or name,
        "description": (raw.get("description") or "").strip(),
        "executable": exe.strip(),
        "search": [s.strip() for s in search if s.strip()],
        "args": [str(a) for a in args],
        "timeout": timeout,
        "applies_to": [a.strip().lower() for a in applies if a.strip()],
        "output": output,
        "enabled": bool(enabled),
        "encoding": encoding,
        "env": {k: str(v) for k, v in env.items()},
    }, ""


def _read_definition_file(path: Path) -> tuple[list[Any], str]:
    try:
        if path.stat().st_size > MAX_DEFINITION_BYTES:
            return [], "file too large"
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return [], f"cannot read the file: {_err(exc)}"
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(text)
        except ValueError as exc:
            return [], f"invalid JSON: {_err(exc)}"
    else:
        if yaml is None:
            return [], "PyYAML is not installed - YAML definitions are not supported"
        try:
            doc = yaml.safe_load(text)
        except Exception as exc:
            return [], f"invalid YAML: {_err(exc)}"
    if isinstance(doc, dict) and "name" not in doc and isinstance(doc.get("tools"), list):
        items = doc["tools"]
    elif isinstance(doc, dict):
        items = [doc]
    elif isinstance(doc, list):
        items = doc
    else:
        return [], 'expected an object, a list of objects or {"tools": [...]}'
    if not items:
        return [], "the file contains no definition"
    return items, ""


def load_definitions(dirs: Iterable[str | Path]) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Read every ``*.json`` / ``*.yaml`` / ``*.yml`` definition of ``dirs`` (in order).

    Returns ``({name: definition}, [{file, error}])``. A definition from a later folder (or a
    later file of the same folder) replaces an earlier one with the same name; the
    replaced file is kept in ``definition["overrides"]``.
    """
    defs: dict[str, dict[str, Any]] = {}
    invalid: list[dict[str, str]] = []
    for entry in dirs:
        folder = Path(entry)
        try:
            if not folder.is_dir():
                continue
            files = sorted({p for pattern in DEFINITION_PATTERNS for p in folder.glob(pattern) if p.is_file()},
                           key=lambda p: p.name.lower())
        except OSError as exc:
            invalid.append({"file": str(folder), "error": f"cannot list the folder: {_err(exc)}"})
            continue
        for path in files:
            items, error = _read_definition_file(path)
            if error:
                invalid.append({"file": str(path), "error": error})
                continue
            for index, raw in enumerate(items):
                defn, error = validate_definition(raw)
                if defn is None:
                    label = str(path) if len(items) == 1 else f"{path} [#{index + 1}]"
                    invalid.append({"file": label, "error": error})
                    continue
                defn["file"] = str(path)
                defn["dir"] = str(folder)
                previous = defs.get(defn["name"].lower())
                if previous is not None:
                    defn["overrides"] = previous["file"]
                defs[defn["name"].lower()] = defn
    return {d["name"]: d for d in defs.values()}, invalid


def applies_to_sample(defn: dict[str, Any], category: str, extension: str = "") -> bool:
    """``applies_to`` entries: exact category, glob (``pe_*``), family (``pe``/``script``/``office``),
    file extension (``.docm``) or ``all`` / ``*``. An empty list matches every sample."""
    patterns = defn.get("applies_to") or []
    if not patterns:
        return True
    category = (category or "").lower()
    extension = (extension or "").lower()
    for pattern in patterns:
        if pattern in ("*", "all", "any"):
            return True
        if pattern.startswith("."):
            if extension == pattern:
                return True
            continue
        if pattern == category or fnmatch.fnmatchcase(category, pattern):
            return True
        if "_" not in pattern and category.startswith(pattern + "_"):
            return True
    return False


# --------------------------------------------------------------------------- locating / running
def _version_key(path: str) -> tuple:
    nums = re.findall(r"\d+", path)
    return tuple(int(n) for n in nums[-4:]) if nums else (0,)


def locate_tool(defn: dict[str, Any], tools: Any = None) -> tuple[Optional[str], str, list[str]]:
    """Find the executable of a definition -> ``(path or None, located_by, notes)``.

    Order: ``tools.<name>`` setting, ``search`` patterns (newest version first), the
    ``executable`` (relative paths are resolved against the definition folder, bare
    names via the PATH) and finally ``ctx.tools.find(name)``.
    """
    notes: list[str] = []
    name = defn["name"]
    if tools is not None:
        try:
            configured = tools.configured(name)
        except Exception:
            configured = ""
        if configured:
            if os.path.isfile(configured):
                return os.path.abspath(configured), "config", notes
            notes.append(f"tools.{name} = {configured} is not a file - ignored")
    for pattern in defn.get("search") or []:
        expanded = os.path.expandvars(pattern)
        if "%" in expanded:  # unresolved environment variable
            continue
        try:
            matches = [m for m in glob.glob(expanded) if os.path.isfile(m)]
        except (OSError, ValueError):
            continue
        if matches:
            return os.path.abspath(sorted(set(matches), key=_version_key, reverse=True)[0]), "search", notes
    exe = os.path.expandvars(defn["executable"])
    if os.path.isabs(exe) or os.sep in exe or "/" in exe:
        candidate = exe if os.path.isabs(exe) else os.path.join(defn.get("dir") or ".", exe)
        if os.path.isfile(candidate):
            return os.path.abspath(candidate), "executable", notes
    else:
        found = shutil.which(exe)
        if found:
            return os.path.abspath(found), "path", notes
    if tools is not None:
        try:
            found = tools.find(name)
        except Exception:
            found = None
        if found and os.path.isfile(found):
            return os.path.abspath(found), "locator", notes
    return None, "", notes


def interpreter_prefix(exe: str, tools: Any = None) -> tuple[list[str], str]:
    """Command prefix for script tools (.py / .ps1 / .jar) -> ``(prefix, problem)``."""
    ext = os.path.splitext(exe)[1].lower()
    if ext in (".py", ".pyw"):
        if not getattr(sys, "frozen", False) and sys.executable:
            return [sys.executable], ""
        for cand in ("py", "python", "python3"):
            found = shutil.which(cand)
            if found:
                return [found], ""
        return [], "no Python interpreter found to run this .py tool"
    if ext == ".ps1":
        ps = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
        if not ps:
            return [], "PowerShell not found"
        # no execution policy override: the local policy decides whether the script may run
        return [ps, "-NoProfile", "-NonInteractive", "-File"], ""
    if ext == ".jar":
        java = None
        if tools is not None:
            try:
                java = tools.find("java")
            except Exception:
                java = None
        java = java or shutil.which("java")
        if not java:
            return [], "Java not found (needed for a .jar tool)"
        return [java, "-jar"], ""
    return [], ""


def substitute(value: str, mapping: dict[str, str]) -> str:
    """Replace the ``{placeholder}`` names of :data:`PLACEHOLDER_RE` (single pass)."""
    return PLACEHOLDER_RE.sub(lambda m: mapping.get(m.group(1), m.group(0)), value)


# --------------------------------------------------------------------------- output parsing
def _parse_json(text: str) -> tuple[Any, Optional[str]]:
    """Parse tool output as JSON (tolerates banner lines, trailing text and JSON lines)."""
    s = (text or "").strip().lstrip("\ufeff")
    if not s:
        return None, "no output"
    try:
        return json.loads(s), None
    except ValueError as exc:
        first_error = _err(exc)
    lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
    if len(lines) > 1:
        docs: list[Any] = []
        for ln in lines:
            try:
                docs.append(json.loads(ln))
            except ValueError:
                docs = []
                break
        if docs:
            return docs, None
    decoder = json.JSONDecoder()
    for start in sorted(i for i in (s.find("{"), s.find("[")) if i >= 0):
        try:
            return decoder.raw_decode(s, start)[0], None
        except ValueError:
            continue
    return None, f"invalid JSON: {first_error}"


def _shrink(node: Any, max_items: int, max_str: int, depth: int = 0) -> Any:
    if isinstance(node, str):
        return node if len(node) <= max_str else node[:max_str] + f"... [{len(node)} chars]"
    if isinstance(node, float) and (math.isnan(node) or math.isinf(node)):
        return str(node)
    if depth > 24:
        return _shrink(json.dumps(node, ensure_ascii=False, default=str), max_items, max_str, 0)
    if isinstance(node, list):
        items = [_shrink(v, max_items, max_str, depth + 1) for v in node[:max_items]]
        if len(node) > max_items:
            items.append(f"... {len(node) - max_items} more items")
        return items
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for index, (key, value) in enumerate(node.items()):
            if index >= max_items:
                out["..."] = f"{len(node) - max_items} more keys"
                break
            out[str(key)] = _shrink(value, max_items, max_str, depth + 1)
        return out
    return node


def cap_json(doc: Any, max_chars: int) -> tuple[Any, bool]:
    """``(doc, truncated)`` - lists / strings are shortened until the JSON fits in ``max_chars``.
    Returns ``(None, True)`` when even the smallest version is too big."""
    try:
        if len(json.dumps(doc, ensure_ascii=False)) <= max_chars:
            return _shrink(doc, 10 ** 9, 10 ** 9), False
    except (TypeError, ValueError):
        pass
    for max_items, max_str in ((1000, 8000), (200, 2000), (50, 500), (10, 200)):
        small = _shrink(doc, max_items, max_str)
        if len(json.dumps(small, ensure_ascii=False)) <= max_chars:
            return small, True
    return None, True


def parse_output(text: str, fmt: str, max_chars: int = 200000, max_lines: int = 5000) -> tuple[Any, dict[str, Any]]:
    """Tool stdout -> ``(output, extra)``; ``extra`` holds ``output_format`` (the format actually
    used: JSON that cannot be parsed falls back to text) and ``parse_error`` /
    ``output_truncated`` / ``line_count`` when relevant."""
    text = text or ""
    extra: dict[str, Any] = {}
    if fmt == "json":
        doc, error = _parse_json(text)
        if error is None:
            capped, truncated = cap_json(doc, max_chars)
            if capped is not None:
                extra["output_format"] = "json"
                if truncated:
                    extra["output_truncated"] = True
                return capped, extra
            extra["parse_error"] = "JSON output too large for the report - stored as text"
        elif text.strip():
            extra["parse_error"] = error
        fmt = "text"
    if fmt == "lines":
        lines: list[str] = []
        used = 0
        all_lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
        for ln in all_lines:
            ln = ln[:MAX_LINE_CHARS]
            if len(lines) >= max_lines or used + len(ln) > max_chars:
                extra["output_truncated"] = True
                break
            lines.append(ln)
            used += len(ln) + 1
        extra["output_format"] = "lines"
        if len(all_lines) != len(lines):
            extra["line_count"] = len(all_lines)
        return lines, extra
    # Windows tools print CRLF - normalise for the report (the raw artifact keeps the original).
    out = text.replace("\r\n", "\n").strip("\r\n")
    if len(out) > max_chars:
        out = out[:max_chars]
        extra["output_truncated"] = True
    extra["output_format"] = "text"
    return out, extra


# --------------------------------------------------------------------------- plugin
class ExternalToolsAnalyzer(StaticAnalyzer):
    name = "external_tools"
    title = "External tools (tools.d)"
    description = ("Runs the command-line tools described by the JSON/YAML definitions of the tools.d folders "
                   "(Detect It Easy, Sigcheck, ExifTool, TrID, Manalyze...) and stores their output. Tools that "
                   "are not installed are simply listed as missing.")
    order = 80
    version = "1.0"
    options = [
        PluginOption("extra_dirs", "list", [], "Extra definition folders",
                     "Additional folders with tool definitions (loaded last, so they override same-name tools)."),
        PluginOption("enabled_tools", "list", [], "Only these tools",
                     "Run only the listed tool names (empty = every enabled definition)."),
        PluginOption("disabled_tools", "list", [], "Disabled tools", "Tool names that are never run."),
        PluginOption("default_timeout", "int", 120, "Default timeout (s)",
                     "Timeout for definitions without a 'timeout' field.", minimum=5, maximum=7200),
        PluginOption("max_output_chars", "int", 200000, "Max output size",
                     "Cap (characters) of the output kept in the report per tool; the artifact has everything.",
                     minimum=1000, maximum=20000000),
        PluginOption("max_lines", "int", 5000, "Max output lines", "Cap of lines kept for 'lines' output.",
                     minimum=10, maximum=1000000),
    ]

    def applies_to(self, ctx) -> bool:
        return True

    def definition_dirs(self) -> list[Path]:
        dirs = [Path(d) for d in paths.tool_definition_dirs()]
        seen = {os.path.normcase(os.path.abspath(str(d))) for d in dirs}
        for extra in as_list(self.opt("extra_dirs", [])):
            path = Path(os.path.expandvars(extra))
            key = os.path.normcase(os.path.abspath(str(path)))
            if key not in seen:
                seen.add(key)
                dirs.append(path)
        return dirs

    def run(self, ctx) -> None:
        dirs = self.definition_dirs()
        defs, invalid = load_definitions(dirs)
        for bad in invalid:
            self.log.warning("Ignoring tool definition %s: %s", bad["file"], bad["error"])
        only = {n.lower() for n in as_list(self.opt("enabled_tools", []))}
        disabled = {n.lower() for n in as_list(self.opt("disabled_tools", []))}
        tools = getattr(ctx, "tools", None)
        result: dict[str, Any] = {}
        missing: list[str] = []
        skipped: list[dict[str, str]] = []
        executed = 0
        for name in sorted(defs, key=str.lower):
            defn = defs[name]
            reason = ""
            if ctx.cancelled:
                reason = "analysis cancelled"
            elif not defn["enabled"]:
                reason = "disabled in its definition"
            elif only and name.lower() not in only:
                reason = "not listed in the enabled_tools option"
            elif name.lower() in disabled:
                reason = "listed in the disabled_tools option"
            elif not applies_to_sample(defn, ctx.sample.category, ctx.sample.extension):
                reason = f"does not apply to {ctx.sample.category or 'this file type'}"
            if reason:
                skipped.append({"name": name, "reason": reason})
                continue
            exe, how, notes = locate_tool(defn, tools)
            for note in notes:
                self.log.warning("%s", note)
            if not exe:
                missing.append(name)
                continue
            try:
                result[name] = self.run_tool(ctx, defn, exe, how, notes)
            except Exception as exc:  # one broken tool must not stop the others
                self.log.warning("External tool %s failed: %s", name, exc)
                result[name] = {"title": defn["title"], "path": exe, "error": f"{type(exc).__name__}: {exc}",
                                "definition": defn["file"]}
            executed += 1
        result["missing"] = missing
        if skipped:
            result["skipped"] = skipped
        if invalid:
            result["invalid"] = invalid
        result["tool_dirs"] = [str(d) for d in dirs if d.is_dir()]
        ctx.report.static["external_tools"] = result
        if executed:
            self.log.info("External tools: %d run, %d missing", executed, len(missing))
            return
        if ctx.cancelled:
            raise PluginSkipped("analysis cancelled")
        if missing:
            raise PluginSkipped("no external tool installed (missing: " + ", ".join(missing) + ")")
        if not defs:
            raise PluginSkipped("no tool definitions found in the tools.d folders")
        raise PluginSkipped("no external tool applies to this sample")

    def run_tool(self, ctx, defn: dict[str, Any], exe: str, how: str = "", notes: Optional[list[str]] = None
                 ) -> dict[str, Any]:
        """Run one located tool on the sample and return its report entry."""
        name = defn["name"]
        sample = ctx.sample
        out_dir = ctx.artifact_dir("tools", name)
        mapping = {"sample": str(ctx.sample_path), "out_dir": str(out_dir), "sha256": sample.sha256 or "",
                   "md5": sample.md5 or "", "sha1": sample.sha1 or "", "name": sample.name or "",
                   "category": sample.category or "", "tool": name}
        args = [substitute(a, mapping) for a in defn["args"]]
        timeout = defn.get("timeout") or max(5, as_int(self.opt("default_timeout", 120), 120))
        entry: dict[str, Any] = {"title": defn["title"], "path": exe, "located_by": how, "args": args,
                                 "timeout": timeout}
        prefix, problem = interpreter_prefix(exe, getattr(ctx, "tools", None))
        if problem:
            entry.update(error=problem, definition=defn["file"])
            self._remove_if_empty(out_dir)
            return entry
        env = None
        if defn.get("env"):
            env = dict(os.environ)
            env.update({k: substitute(v, mapping) for k, v in defn["env"].items()})
        self.log.info("Running external tool %s (timeout %s s)", name, timeout)
        # stdin is an empty, closed pipe: tools that wait for a key press get EOF instead of hanging
        res = utils.run_command(prefix + [exe] + args, timeout=timeout, cwd=str(out_dir), env=env,
                                input_text="", encoding=defn.get("encoding") or "utf-8")
        stdout, stderr = res.stdout or "", res.stderr or ""
        entry.update(returncode=res.returncode, duration=round(res.duration, 2), timed_out=res.timed_out)
        try:
            raw_path = ctx.artifact_path("tools", f"{name}.txt")
            body = stdout if len(stdout) <= MAX_RAW_CHARS else stdout[:MAX_RAW_CHARS] + "\n[output truncated]\n"
            if stderr.strip():
                body += "\n--- stderr ---\n" + stderr[-1024 * 1024:]
            raw_path.write_text(body, encoding="utf-8", errors="replace")
            ctx.add_artifact("other", raw_path, f"{defn['title']} output ({name})")
            entry["artifact"] = str(raw_path)
        except OSError as exc:
            self.log.warning("cannot save the output of %s: %s", name, exc)
        max_chars = max(1000, as_int(self.opt("max_output_chars", 200000), 200000))
        max_lines = max(10, as_int(self.opt("max_lines", 5000), 5000))
        output, extra = parse_output(stdout, defn["output"], max_chars, max_lines)
        entry["output"] = output
        entry.update(extra)
        if stderr.strip():
            entry["stderr"] = stderr.strip()[-STDERR_TAIL:]
        if res.timed_out:
            entry["error"] = f"timed out after {timeout} s"
        elif res.returncode == -1 and not stdout and stderr:
            entry["error"] = _err(stderr)  # could not be started
        files = self._collect_files(ctx, out_dir, defn)
        if files:
            entry["files"] = files
        entry["definition"] = defn["file"]
        if notes:
            entry["notes"] = list(notes)
        return entry

    def _collect_files(self, ctx, out_dir: Path, defn: dict[str, Any]) -> list[str]:
        """Register files the tool wrote into its ``{out_dir}`` (removed again when empty)."""
        files: list[str] = []
        try:
            for path in sorted(p for p in out_dir.rglob("*") if p.is_file()):
                if len(files) >= MAX_PRODUCED_FILES:
                    break
                ctx.add_artifact("other", path, f"{defn['title']} output file")
                files.append(str(path))
        except OSError:
            pass
        if not files:
            self._remove_if_empty(out_dir)
        return files

    @staticmethod
    def _remove_if_empty(folder: Path) -> None:
        try:
            if folder.is_dir() and not any(folder.iterdir()):
                folder.rmdir()
        except OSError:
            pass
