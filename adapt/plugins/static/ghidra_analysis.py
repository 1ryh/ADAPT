"""Ghidra headless analysis.

Runs Ghidra's ``support\\analyzeHeadless.bat`` with the bundled post-script
``resources/ghidra_scripts/ADAPTExport.java`` on a copy of the sample inside a
private temporary folder (``%TEMP%\\adapt_ghidra_*``) and publishes

* ``report.static["ghidra"]`` - program information, functions (calls,
  suspicious APIs), suspicious API cross-references, referenced strings,
  decompiled functions and code byte patterns (see docs/PLUGIN_DEVELOPMENT.md
  section 4). Every byte pattern is verified with yara-python against the
  sample before it is reported (``verified: true``).
* ``artifacts/ghidra/`` - ``ghidra_export.json``, ``decompiled/*.c`` and the
  analyzeHeadless / script / console logs.

The launcher is started hidden with stdin closed (it can never wait for a JDK
prompt); timeout and cancellation are polled and the complete process tree
(cmd.exe -> java.exe -> decompile.exe) is always killed afterwards.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from adapt.core import paths, utils
from adapt.core.events import EV_PLUGIN_STATUS
from adapt.core.models import PluginStatus
from adapt.core.plugin import PluginOption, PluginSkipped, PluginUnavailable, StaticAnalyzer
from adapt.core.tools import ToolLocator
from adapt.plugins.static._ghidra_runner import (
    GhidraInstall,
    JavaInfo,
    RunResult,
    batch_safe_path,
    inspect_ghidra,
    launcher_safe_path,
    resolve_ghidra_home,
    run_headless,
    select_java,
)

try:  # optional - patterns are verified with a regex fallback when missing
    import yara
except ImportError:  # pragma: no cover
    yara = None  # type: ignore[assignment]

DEFAULT_CATEGORIES = ["pe_exe", "pe_dll", "pe_driver"]
SCRIPT_NAME = "ADAPTExport.java"
EXPORT_JSON = "adapt_ghidra.json"

_HEX_BODY_RE = re.compile(r"^(?:[0-9A-F]{2}|\?\?)(?: (?:[0-9A-F]{2}|\?\?))*$")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_MAXMEM_RE = re.compile(r"^\d+[MG]$")
_HEADER_RE = re.compile(r"^//\s*(Function|Address|Reason|Size):\s*(.*)$")


def _clean(value: Any) -> Any:
    """Replace lone UTF-16 surrogates (from \\u escapes) so the report can be written as UTF-8."""
    if isinstance(value, str):
        return _SURROGATE_RE.sub("\ufffd", value) if _SURROGATE_RE.search(value) else value
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {str(_clean(k)): _clean(v) for k, v in value.items()}
    return value


class GhidraAnalyzer(StaticAnalyzer):
    name = "ghidra"
    title = "Ghidra headless analysis"
    description = ("Ghidra headless analyzer: functions, suspicious API cross-references, referenced strings, "
                   "decompiled C code and verified code byte patterns for YARA rules")
    order = 50
    version = "1.0"
    options = [
        PluginOption("timeout", "int", 300, "Analysis timeout (s)",
                     "Ghidra auto-analysis timeout per file (-analysisTimeoutPerFile). The run is stopped "
                     "after timeout + grace seconds.", minimum=1, maximum=86400),
        PluginOption("grace_seconds", "int", 60, "Grace period (s)",
                     "Extra time after the analysis timeout for the export script before the whole Ghidra "
                     "process tree is killed.", minimum=0, maximum=3600),
        PluginOption("max_file_mb", "float", 25, "Max file size (MB)",
                     "Skip samples larger than this (0 = no limit).", minimum=0),
        PluginOption("categories", "list", list(DEFAULT_CATEGORIES), "File categories",
                     "Sample categories analysed with Ghidra (adapt.core.filetypes categories)."),
        PluginOption("max_functions", "int", 3000, "Max functions", "Functions listed in the report.",
                     minimum=0, maximum=1000000),
        PluginOption("max_decompile", "int", 25, "Max decompiled functions",
                     "Functions decompiled to C (suspicious API callers first, then entry points / largest).",
                     minimum=0, maximum=10000),
        PluginOption("decompile_timeout", "int", 30, "Decompiler timeout (s)", "Per-function decompiler timeout.",
                     minimum=1, maximum=3600),
        PluginOption("max_strings", "int", 2000, "Max strings", "Referenced strings listed in the report.",
                     minimum=0, maximum=1000000),
        PluginOption("max_byte_patterns", "int", 12, "Max byte patterns",
                     "Verified code byte patterns (YARA hex strings) reported.", minimum=0, maximum=1000),
        PluginOption("pattern_bytes", "int", 32, "Pattern length (bytes)", "Bytes per code pattern.",
                     minimum=16, maximum=256),
        PluginOption("max_pattern_matches", "int", 3, "Max matches per pattern",
                     "Drop byte patterns that match the sample more often than this (not distinctive). "
                     "0 = no limit.", minimum=0),
        PluginOption("keep_unverified", "bool", False, "Keep unverified patterns",
                     "Also report byte patterns that failed YARA verification (verified: false)."),
        PluginOption("max_cpu", "int", 2, "Max CPU cores", "Cores Ghidra may use (-max-cpu).",
                     minimum=1, maximum=256),
        PluginOption("max_memory", "str", "", "Max Java heap",
                     "Java heap for headless Ghidra, e.g. 4G (empty = Ghidra default, 2G)."),
        PluginOption("keep_project", "bool", False, "Keep Ghidra project",
                     "Keep the Ghidra project in artifacts/ghidra/project instead of deleting it."),
        PluginOption("work_dir", "dir", "", "Work folder",
                     "Base folder for temporary Ghidra projects (empty = %TEMP%). Must not contain spaces "
                     "or special characters."),
    ]

    # ================================================================ helpers
    def _int(self, key: str, default: int) -> int:
        try:
            return int(float(self.opt(key, default)))
        except (TypeError, ValueError):
            return default

    def _float(self, key: str, default: float) -> float:
        try:
            return float(self.opt(key, default))
        except (TypeError, ValueError):
            return default

    def _categories(self) -> set[str]:
        value = self.opt("categories", DEFAULT_CATEGORIES)
        if isinstance(value, str):
            value = value.split(",")
        if not isinstance(value, (list, tuple, set)):
            value = DEFAULT_CATEGORIES
        return {str(v).strip().lower() for v in value if str(v).strip()}

    def _set_status(self, ctx, status: str, message: str) -> None:
        st = ctx.report.plugin_status.get(self.name)
        if st is None:
            st = PluginStatus(name=self.name, category=self.category)
            ctx.report.plugin_status[self.name] = st
        st.status = status
        st.message = message
        try:
            ctx.bus.emit(EV_PLUGIN_STATUS, sample_index=ctx.sample_index, plugin=self.name,
                         category=self.category, status=status, message=message)
        except Exception:  # GUI listeners must never break the analysis
            pass

    def _locate(self, tools: Any) -> tuple[GhidraInstall, JavaInfo]:
        """Find and validate Ghidra + JDK or raise PluginUnavailable."""
        configured = str(self.config.get("tools.ghidra") or "").strip()
        if configured:
            # ToolLocator ignores an invalid setting (warning) and auto-detects; an explicit but wrong
            # tools.ghidra is reported as unavailable here so the user notices the mistake
            home = resolve_ghidra_home(configured)
            if home is None:
                raise PluginUnavailable(f"configured Ghidra folder (tools.ghidra = {configured}) does not contain "
                                        "support\\analyzeHeadless.bat")
        else:
            headless = tools.ghidra_headless() if tools is not None else None
            if not headless:
                raise PluginUnavailable("Ghidra not found - install Ghidra or set tools.ghidra to the Ghidra folder "
                                        "(the one containing support\\analyzeHeadless.bat)")
            home = Path(headless).parent.parent
        install = inspect_ghidra(home)
        if install is None:
            raise PluginUnavailable(f"{home} is not a usable Ghidra installation")
        java, notes = select_java(tools, install)
        if java is None:
            need = f"JDK {install.java_min}+" if install.java_min else "a JDK"
            detail = "; ".join(notes[:3])
            raise PluginUnavailable(f"no supported Java for {install.label} (needs {need})"
                                    + (f": {detail}" if detail else ""))
        return install, java

    # =========================================================== plugin API
    def applies_to(self, ctx) -> bool:
        return (ctx.sample.category or "").lower() in self._categories()

    def check_available(self, ctx=None) -> tuple[bool, str]:
        tools = ctx.tools if ctx is not None else ToolLocator(self.config)
        try:
            install, java = self._locate(tools)
        except PluginUnavailable as exc:
            return False, str(exc)
        if not paths.resource("ghidra_scripts", SCRIPT_NAME).is_file():
            return False, f"bundled Ghidra script {SCRIPT_NAME} is missing"
        return True, f"{install.label}, {java.label}"

    def run(self, ctx) -> None:
        sample_path = Path(ctx.sample_path)
        if not sample_path.is_file():
            raise PluginUnavailable(f"sample file not found: {sample_path}")
        size = sample_path.stat().st_size
        max_mb = self._float("max_file_mb", 25.0)
        if max_mb > 0 and size > max_mb * 1024 * 1024:
            message = (f"sample is {utils.human_size(size)}, larger than max_file_mb "
                       f"({max_mb:g} MB)")
            raise PluginSkipped(message)

        install, java = self._locate(ctx.tools)
        script_src = paths.resource("ghidra_scripts", SCRIPT_NAME)
        if not script_src.is_file():
            raise PluginUnavailable(f"bundled Ghidra script missing: {script_src}")
        headless = launcher_safe_path(install.headless)
        if not headless:
            raise PluginUnavailable(f"Ghidra path {install.headless} contains characters that analyzeHeadless.bat "
                                    "cannot handle (move Ghidra to a simple folder)")
        java_home = launcher_safe_path(java.home)

        work = self._make_work_dir()
        try:
            self._analyze(ctx, install, java, headless, java_home, script_src, work, sample_path)
        finally:
            self._remove_tree(work)

    # ============================================================ analysis
    def _make_work_dir(self) -> Path:
        base = str(self.opt("work_dir") or "").strip()
        base_dir: Optional[str] = None
        if base:
            base_path = Path(os.path.expandvars(base))
            try:
                base_path.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise PluginUnavailable(f"cannot create work_dir {base_path}: {exc}") from exc
            base_dir = batch_safe_path(base_path) or str(base_path)
        work = tempfile.mkdtemp(prefix="adapt_ghidra_", dir=base_dir)
        safe = batch_safe_path(work)
        if not safe:
            shutil.rmtree(work, ignore_errors=True)
            raise PluginUnavailable(
                f"temporary folder {work} contains spaces or special characters that Ghidra's analyzeHeadless.bat "
                "cannot handle and no short (8.3) name is available - set plugins.ghidra.work_dir to a simple "
                "path such as C:\\ADAPT_tmp")
        return Path(safe)

    def _script_dir(self, script_src: Path, work: Path) -> Path:
        """Folder passed as -scriptPath.

        A stable per-user folder is preferred because Ghidra caches the compiled script per
        script folder (``%APPDATA%\\ghidra\\<version>\\osgi\\compiled-bundles``); a per-run folder
        would leave a new cache entry behind on every run.
        """
        content = script_src.read_bytes()
        try:
            stable = paths.user_data_dir() / "ghidra_scripts"
            stable.mkdir(parents=True, exist_ok=True)
            safe = batch_safe_path(stable)
            if safe:
                target = Path(safe) / SCRIPT_NAME
                if not target.is_file() or target.read_bytes() != content:
                    tmp = Path(safe) / f".{SCRIPT_NAME}.{os.getpid()}.tmp"
                    tmp.write_bytes(content)
                    os.replace(tmp, target)
                return Path(safe)
        except OSError as exc:
            self.log.debug("Stable Ghidra script folder unusable (%s) - using a per-run copy", exc)
        fallback = work / "scripts"
        fallback.mkdir(parents=True, exist_ok=True)
        (fallback / SCRIPT_NAME).write_bytes(content)
        return fallback

    def _env(self, java_home: str, jtmp: Path) -> dict[str, str]:
        env = dict(os.environ)
        if java_home:
            env["JAVA_HOME"] = java_home
            env["PATH"] = str(Path(java_home) / "bin") + os.pathsep + env.get("PATH", "")
        maxmem = str(self.opt("max_memory") or "").strip().upper()
        if maxmem:
            if _MAXMEM_RE.match(maxmem):
                env["GHIDRA_HEADLESS_MAXMEM"] = maxmem
            else:
                self.log.warning("Ignoring invalid plugins.ghidra.max_memory %r (use e.g. 4G or 3072M)", maxmem)
        # keep Ghidra's temporary files inside the work folder (removed even after a kill) and skip the
        # JVM perf-data file in %TEMP%\hsperfdata_<user> (it would be left behind when the JVM is killed)
        existing = env.get("GHIDRA_HEADLESS_JAVA_OPTIONS", "").strip()
        env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = f"{existing} -XX:-UsePerfData -Djava.io.tmpdir={jtmp}".strip()
        return env

    def _analyze(self, ctx, install: GhidraInstall, java: JavaInfo, headless: str, java_home: str,
                 script_src: Path, work: Path, sample_path: Path) -> None:
        timeout = max(1, self._int("timeout", 300))
        grace = max(0, self._int("grace_seconds", 60))
        keep_project = bool(self.opt("keep_project", False))
        max_patterns = max(0, self._int("max_byte_patterns", 12))
        # ask for a few extra candidates: some may fail verification
        java_patterns = max_patterns + max(2, max_patterns // 2) if max_patterns else 0

        proj_dir, in_dir, out_dir, logs, jtmp = (work / "proj", work / "in", work / "out", work / "logs",
                                                 work / "jtmp")
        for folder in (proj_dir, in_dir, out_dir, logs, jtmp):
            folder.mkdir(parents=True, exist_ok=True)
        sample_copy = in_dir / utils.safe_filename(ctx.sample.name or sample_path.name)
        shutil.copyfile(sample_path, sample_copy)
        out_json = out_dir / EXPORT_JSON
        script_dir = self._script_dir(script_src, work)
        project_name = "ADAPT_" + ((ctx.sample.sha256 or "")[:12] or "sample")

        deadline_ms = int((time.time() + timeout + max(0, grace - 15)) * 1000)
        script_args = [
            str(out_json),
            f"max_functions:{max(0, self._int('max_functions', 3000))}",
            f"max_decompile:{max(0, self._int('max_decompile', 25))}",
            f"max_strings:{max(0, self._int('max_strings', 2000))}",
            f"max_byte_patterns:{java_patterns}",
            f"pattern_bytes:{min(256, max(16, self._int('pattern_bytes', 32)))}",
            f"decompile_timeout:{max(1, self._int('decompile_timeout', 30))}",
            f"deadline_ms:{deadline_ms}",
        ]
        args = [headless, str(proj_dir), project_name,
                "-import", str(sample_copy),
                "-scriptPath", str(script_dir),
                "-postScript", SCRIPT_NAME, *script_args,
                "-analysisTimeoutPerFile", str(timeout),
                "-max-cpu", str(max(1, self._int("max_cpu", 2))),
                "-log", str(logs / "headless.log"),
                "-scriptlog", str(logs / "script.log")]
        if not keep_project:
            args.append("-deleteProject")
        env = self._env(java_home, jtmp)

        self.log.info("Running %s (%s) on %s (timeout %d s + %d s grace)", install.label, java.label,
                      ctx.sample.name, timeout, grace)
        self.log.debug("analyzeHeadless command: %s", " ".join(args))
        next_note = [30.0]

        def tick(elapsed: float) -> None:
            if elapsed >= next_note[0]:
                next_note[0] += 30.0
                self.log.info("Ghidra still running (%d s elapsed)", int(elapsed))

        try:
            res = run_headless(args, cwd=str(work), env=env, console_log=logs / "console.log",
                               timeout=timeout + grace, cancelled=lambda: ctx.cancelled,
                               token=str(work).lower(), on_tick=tick)
        except OSError as exc:
            raise RuntimeError(f"could not start Ghidra's analyzeHeadless.bat: {exc}") from exc

        state = ("cancelled" if res.cancelled else "stopped after timeout" if res.timed_out
                 else "aborted" if res.aborted else f"exit code {res.returncode}")
        self.log.info("Ghidra headless run finished in %.1f s (%s)", res.duration, state)
        if res.aborted and res.killed:
            self.log.info("Terminated Ghidra processes: %s", ", ".join(res.killed))
        if res.survivors:
            message = "Ghidra: could not terminate " + ", ".join(res.survivors)
            self.log.warning(message)
            ctx.report.add_warning(message)

        art_dir = ctx.artifact_dir("ghidra")
        log_paths = self._collect_logs(ctx, logs, art_dir)
        if res.cancelled:
            self.log.info("Ghidra analysis cancelled")
            return

        export = self._load_export(out_json)
        if export is None:
            message = self._failure_message(res, timeout, grace, out_json)
            ctx.report.add_warning(f"Ghidra: {message}")
            raise RuntimeError(message)

        json_dst = art_dir / "ghidra_export.json"
        self._move(out_json, json_dst)
        ctx.add_artifact("ghidra", json_dst, "Ghidra export (functions, API xrefs, strings, byte patterns)")
        decompiled = self._collect_decompiled(ctx, export, out_dir / "decompiled", art_dir / "decompiled")
        project_path = ""
        if keep_project:
            project_path = self._keep_project(ctx, proj_dir, art_dir / "project")

        try:
            data_bytes = sample_path.read_bytes()
        except OSError:
            data_bytes = sample_copy.read_bytes()
        patterns, rejected = self._verify_patterns(export.get("byte_patterns") or [], data_bytes, max_patterns)

        result = self._build_result(export, decompiled, patterns, rejected, install, java, res, log_paths,
                                    json_dst, project_path)
        ctx.report.static[self.name] = _clean(result)

        warnings = self._partial_reasons(export, res, timeout, grace)
        if warnings:
            ctx.report.add_warning("Ghidra: partial results - " + "; ".join(warnings))
        summary = (f"{result['function_count']} functions, {len(decompiled)} decompiled, "
                   f"{len(patterns)} verified byte patterns ({res.duration:.0f} s)")
        st = ctx.report.plugin_status.get(self.name)
        if st is not None and st.status in ("pending", "running"):
            st.message = summary
        self.log.info("Ghidra analysis of %s finished in %.1f s: %s", ctx.sample.name, res.duration, summary)

    # ============================================================== results
    @staticmethod
    def _move(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            if dst.is_dir():
                shutil.rmtree(dst, ignore_errors=True)
            else:
                dst.unlink()
        shutil.move(str(src), str(dst))

    def _collect_logs(self, ctx, logs: Path, art_dir: Path) -> dict[str, str]:
        found: dict[str, str] = {}
        for key, src_name, dst_name, description in (
                ("log_path", "headless.log", "ghidra_headless.log", "Ghidra analyzeHeadless log"),
                ("script_log_path", "script.log", "ghidra_script.log", "Ghidra script log (ADAPTExport)"),
                ("console_log_path", "console.log", "ghidra_console.log", "Ghidra launcher console output")):
            src = logs / src_name
            try:
                if not src.is_file():
                    continue
                dst = art_dir / dst_name
                self._move(src, dst)
                ctx.add_artifact("log", dst, description)
                found[key] = str(dst)
            except OSError as exc:
                self.log.debug("Could not save %s: %s", src, exc)
        return found

    def _load_export(self, out_json: Path) -> Optional[dict]:
        if not out_json.is_file():
            return None
        try:
            data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            self.log.warning("Ghidra export %s is unreadable: %s", out_json, exc)
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def _failure_message(res: RunResult, timeout: int, grace: int, out_json: Path) -> str:
        last_error = res.error_lines[-1] if res.error_lines else ""
        if res.launcher_error:
            message = res.launcher_error
        elif res.timed_out:
            message = (f"Ghidra did not produce results within {timeout + grace} s (timeout {timeout} s + "
                       f"{grace} s grace) and was stopped - increase plugins.ghidra.timeout")
        elif res.returncode not in (0, None):
            message = f"analyzeHeadless failed with exit code {res.returncode}"
        else:
            message = f"Ghidra finished but the export script wrote no results ({out_json.name} missing)"
        if last_error and not res.timed_out:
            message += f": {last_error}"
        return message + " (see artifacts/ghidra/ghidra_console.log)"

    def _collect_decompiled(self, ctx, export: dict, src_dir: Path, dst_dir: Path) -> list[dict]:
        result: list[dict] = []
        moved: set[str] = set()
        entries = [e for e in (export.get("decompiled") or []) if isinstance(e, dict)]
        for entry in entries:
            name = Path(str(entry.get("path") or "")).name
            if not name or name.lower() in moved:
                continue
            item = self._move_decompiled(ctx, src_dir / name, dst_dir / name, entry)
            if item:
                moved.add(name.lower())
                result.append(item)
        # partial exports: functions decompiled after the last JSON update
        if src_dir.is_dir():
            for src in sorted(src_dir.glob("*.c")):
                if src.name.lower() in moved:
                    continue
                item = self._move_decompiled(ctx, src, dst_dir / src.name, self._read_header(src))
                if item:
                    moved.add(src.name.lower())
                    result.append(item)
        return result

    def _move_decompiled(self, ctx, src: Path, dst: Path, entry: dict) -> Optional[dict]:
        if not src.is_file():
            return None
        try:
            self._move(src, dst)
        except OSError as exc:
            self.log.debug("Could not move %s: %s", src, exc)
            return None
        function = str(entry.get("function") or dst.stem)
        address = str(entry.get("address") or "")
        ctx.add_artifact("ghidra", dst, f"Decompiled {function} @ {address}".strip(" @"))
        try:
            rel_path = dst.relative_to(ctx.output_dir).as_posix()
        except ValueError:
            rel_path = dst.name
        item = {"function": function, "address": address, "path": str(dst), "rel_path": rel_path}
        for key in ("reason", "size", "lines"):
            if key in entry:
                item[key] = entry[key]
        return item

    @staticmethod
    def _read_header(path: Path) -> dict:
        info: dict[str, Any] = {}
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for _ in range(8):
                    match = _HEADER_RE.match(fh.readline().strip())
                    if match:
                        info[match.group(1).lower()] = match.group(2).strip()
        except OSError:
            pass
        if "size" in info:
            size_match = re.match(r"(\d+)", str(info["size"]))
            info["size"] = int(size_match.group(1)) if size_match else 0
        return info

    def _keep_project(self, ctx, proj_dir: Path, dst: Path) -> str:
        try:
            if not proj_dir.is_dir() or not any(proj_dir.iterdir()):
                return ""
            self._move(proj_dir, dst)
            ctx.add_artifact("ghidra", dst, "Ghidra project (open with Ghidra: File > Open Project)")
            return str(dst)
        except OSError as exc:
            self.log.warning("Could not keep the Ghidra project: %s", exc)
            return ""

    # ======================================================== byte patterns
    @staticmethod
    def _match_offsets(pattern: str, data: bytes) -> tuple[list[int], str, str]:
        """Return (match offsets, error, method) for a YARA hex string body."""
        if yara is not None:
            source = "rule adapt_ghidra_verify { strings: $a = { %s } condition: $a }" % pattern
            try:
                rules = yara.compile(source=source)
                matches = rules.match(data=data, timeout=60)
            except Exception as exc:  # yara.SyntaxError / yara.Error / timeout
                return [], str(exc), "yara"
            offsets: list[int] = []
            for match in matches:
                for string in match.strings:
                    if isinstance(string, tuple):  # yara-python < 4.3
                        offsets.append(int(string[0]))
                    else:
                        offsets.extend(int(inst.offset) for inst in getattr(string, "instances", []))
            return sorted(set(offsets)), "", "yara"
        parts = pattern.split()
        regex = b"".join(b"." if p == "??" else re.escape(bytes([int(p, 16)])) for p in parts)
        offsets = []
        for match in re.finditer(b"(?=" + regex + b")", data, re.DOTALL):
            offsets.append(match.start())
            if len(offsets) > 1000:
                break
        return offsets, "", "regex"

    def _verify_patterns(self, raw: list, data: bytes, limit: int) -> tuple[list[dict], list[dict]]:
        keep_unverified = bool(self.opt("keep_unverified", False))
        max_matches = max(0, self._int("max_pattern_matches", 3))
        verified: list[dict] = []
        rejected: list[dict] = []
        seen: set[str] = set()
        for item in raw:
            if limit and len(verified) >= limit:
                break
            if not isinstance(item, dict):
                continue
            try:
                pattern = " ".join(str(item.get("pattern") or "").upper().split())
                if not pattern or pattern in seen:
                    continue
                seen.add(pattern)
                tokens = pattern.split()
                entry: dict[str, Any] = {
                    "function": str(item.get("function") or ""),
                    "address": str(item.get("address") or ""),
                    "pattern": pattern,
                    "length": len(tokens),
                    "reason": str(item.get("reason") or ""),
                }
                for key in ("function_address", "file_offset", "fixed_bytes", "wildcards"):
                    if key in item:
                        entry[key] = item[key]
                offsets: list[int] = []
                method = "yara" if yara is not None else "regex"
                problem = ""
                if not _HEX_BODY_RE.match(pattern) or tokens[0] == "??" or tokens[-1] == "??":
                    problem = "invalid YARA hex string"
                else:
                    offsets, error, method = self._match_offsets(pattern, data)
                    if error:
                        problem = f"YARA error: {error}"
                    elif not offsets:
                        problem = "does not match the sample"
                    elif max_matches and len(offsets) > max_matches:
                        problem = f"not distinctive ({len(offsets)} matches in the sample)"
                expected = item.get("file_offset")
                entry["verified"] = not problem
                entry["verified_with"] = method
                entry["matches_in_sample"] = len(offsets)
                if offsets:
                    entry["matched_at_offset"] = expected if expected in offsets else offsets[0]
                if problem:
                    rejected.append({"function": entry["function"], "address": entry["address"],
                                     "pattern": pattern, "problem": problem})
                    if not keep_unverified:
                        continue
                    entry["verify_error"] = problem
                verified.append(entry)
            except Exception as exc:  # one bad pattern must not lose the others
                self.log.debug("Byte pattern verification failed for %r: %s", item, exc)
        return verified, rejected

    # ============================================================== report
    def _build_result(self, export: dict, decompiled: list[dict], patterns: list[dict], rejected: list[dict],
                      install: GhidraInstall, java: JavaInfo, res: RunResult, log_paths: dict[str, str],
                      json_path: Path, project_path: str) -> dict:
        functions = [f for f in (export.get("functions") or []) if isinstance(f, dict)]
        function_count = export.get("function_count")
        if not isinstance(function_count, int):
            function_count = len(functions)
        result: dict[str, Any] = {
            "program": export.get("program") if isinstance(export.get("program"), dict) else {},
            "function_count": function_count,
            "functions": functions,
            "suspicious_api_xrefs": export.get("suspicious_api_xrefs") or {},
            "strings_with_xrefs": [s for s in (export.get("strings_with_xrefs") or []) if isinstance(s, dict)],
            "decompiled": decompiled,
            "byte_patterns": patterns,
            # ---- extras (beyond the data contract)
            "ghidra_version": str(export.get("ghidra_version") or install.version),
            "java_version": java.version,
            "analysis_seconds": round(res.duration, 1),
            "status": str(export.get("status") or "partial"),
            "phase": str(export.get("phase") or ""),
            "analysis_timed_out": bool(export.get("analysis_timed_out")),
            "deadline_reached": bool(export.get("deadline_reached")),
            "stopped_by_timeout": res.timed_out,
            "thunk_count": export.get("thunk_count", 0),
            "external_function_count": export.get("external_function_count", 0),
            "imported_symbol_count": export.get("imported_symbol_count", 0),
            "suspicious_api_categories": export.get("suspicious_api_categories") or {},
            "api_name_strings": export.get("api_name_strings") or [],
            "byte_pattern_stats": {
                "candidates": len(export.get("byte_patterns") or []),
                "verified": sum(1 for p in patterns if p.get("verified")),
                "rejected": rejected[:50],
            },
            "truncated": export.get("truncated") or {},
            "timings": export.get("timings") or {},
            "warnings": [str(w) for w in (export.get("warnings") or [])][:100],
            "json_path": str(json_path),
        }
        if export.get("decompile_failures"):
            result["decompile_failures"] = export.get("decompile_failures")[:50]
        result.update(log_paths)
        if project_path:
            result["project_path"] = project_path
        return result

    @staticmethod
    def _partial_reasons(export: dict, res: RunResult, timeout: int, grace: int) -> list[str]:
        reasons = []
        if export.get("analysis_timed_out"):
            reasons.append(f"auto-analysis hit the {timeout} s timeout")
        if export.get("deadline_reached"):
            reasons.append("export stopped at the time limit")
        if res.timed_out:
            reasons.append(f"Ghidra was stopped after {timeout + grace} s")
        if str(export.get("phase") or "") != "done" and not res.timed_out:
            reasons.append(f"export incomplete (phase {export.get('phase') or 'unknown'})")
        return reasons

    # ============================================================== cleanup
    def _remove_tree(self, path: Path) -> None:
        def _onexc(func, target, _exc):
            try:
                os.chmod(target, 0o700)
                func(target)
            except OSError:
                pass

        for attempt in range(10):
            if not path.exists():
                return
            try:
                shutil.rmtree(path, onexc=_onexc)
            except TypeError:  # Python < 3.12
                shutil.rmtree(path, ignore_errors=True)
            except OSError:
                pass
            if not path.exists():
                return
            time.sleep(0.5 + attempt * 0.25)
        self.log.warning("Could not delete the temporary Ghidra folder %s", path)
