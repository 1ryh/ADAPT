"""Tests for the Ghidra headless plugin (``adapt/plugins/static/ghidra_analysis.py``).

Plain unittest (pytest is not installed)::

    .\\.venv\\Scripts\\python.exe tests\\ghidra\\test_ghidra.py

Tests that need Ghidra + a JDK are skipped when they are not installed. All
temporary files live in ``%TEMP%\\adapt_ghidra_test_*`` and are removed again.
Only copies (``ADAPTTest_ghidra_<name>``) of benign Windows binaries
(whoami.exe, SysWOW64\\find.exe) are analysed.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.filetypes import identify  # noqa: E402
from adapt.core.models import AnalysisReport, PluginStatus, Sample  # noqa: E402
from adapt.core.plugin import PluginSkipped, PluginUnavailable  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import hash_file  # noqa: E402
from adapt.plugins.static import _ghidra_runner as runner  # noqa: E402
from adapt.plugins.static.ghidra_analysis import GhidraAnalyzer  # noqa: E402

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

try:
    import yara
except ImportError:  # pragma: no cover
    yara = None

SYSROOT = Path(os.environ.get("SystemRoot", r"C:\Windows"))
WHOAMI64 = SYSROOT / "System32" / "whoami.exe"
FIND32 = SYSROOT / "SysWOW64" / "find.exe"
TEMP = Path(tempfile.gettempdir())
HEX_RE = re.compile(r"^(?:[0-9A-F]{2}|\?\?)(?: (?:[0-9A-F]{2}|\?\?))*$")


def _probe_config() -> Config:
    # a user file that never exists -> bundled defaults only; configs are never saved
    return Config(user_file=TEMP / "adapt_ghidra_test_never_saved.yaml")


GHIDRA_OK, GHIDRA_REASON = GhidraAnalyzer(_probe_config()).check_available()


def ghidra_processes() -> set:
    """(pid, create_time) of running Ghidra-related java.exe / decompile.exe processes."""
    found = set()
    if psutil is None:
        return found
    for proc in psutil.process_iter(["name", "cmdline", "create_time"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in ("java.exe", "javaw.exe", "decompile.exe"):
                continue
            cmdline = " ".join(proc.info.get("cmdline") or []).lower()
            if name == "decompile.exe" or "ghidra" in cmdline or "launchsupport" in cmdline:
                found.add((proc.pid, proc.info.get("create_time")))
        except psutil.Error:
            continue
    return found


def plugin_temp_dirs() -> set:
    """Work folders created by the plugin itself in %TEMP% (not the test folders)."""
    return {p.name for p in TEMP.glob("adapt_ghidra_*")
            if p.is_dir() and not p.name.startswith(("adapt_ghidra_test_", "adapt_ghidra_out", "adapt_ghidra_cli"))}


class GhidraTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="adapt_ghidra_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def copy_sample(self, src: Path) -> Path:
        dst_dir = self.tmp / "samples"
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / f"ADAPTTest_ghidra_{src.name}"  # test artefact naming rule
        shutil.copyfile(src, dst)
        return dst

    def make_ctx(self, sample: Path, **overrides) -> AnalysisContext:
        cfg = Config(user_file=self.tmp / "never_saved_config.yaml")
        for key, value in overrides.items():
            cfg.set(key if key.startswith("tools.") else f"plugins.ghidra.{key}", value)
        hashes = hash_file(sample)
        with open(sample, "rb") as fh:
            head = fh.read(65536)
        ftype = identify(sample, head)
        info = Sample(path=str(sample), name=sample.name, size=sample.stat().st_size, md5=hashes.get("md5", ""),
                      sha1=hashes.get("sha1", ""), sha256=hashes.get("sha256", ""), file_type=ftype.description,
                      category=ftype.category, extension=sample.suffix.lower(), mime=ftype.mime)
        report = AnalysisReport(sample=info)
        report.plugin_status["ghidra"] = PluginStatus(name="ghidra", category="static", status="running")
        ctx = AnalysisContext(report=report, config=cfg, options=AnalysisOptions(dynamic=False),
                              output_dir=self.tmp / "out", environment=EnvironmentInfo(), tools=ToolLocator(cfg))
        ctx.shared["file_head"] = head
        ctx.shared["filetype"] = ftype
        return ctx


# ============================================================ no Ghidra needed
class RunnerHelperTests(unittest.TestCase):
    def test_java_major(self):
        self.assertEqual(runner.parse_java_major("26.0.2.1"), 26)
        self.assertEqual(runner.parse_java_major("1.8.0_402"), 8)
        self.assertEqual(runner.parse_java_major('"21.0.5"'), 21)
        self.assertEqual(runner.parse_java_major(""), 0)

    def test_batch_safe(self):
        self.assertTrue(runner.is_batch_safe(r"C:\Users\x\AppData\Local\Temp\adapt_ghidra_ab_c1"))
        for bad in (r"C:\Program Files\x", r"C:\a&b", r"C:\100%", r"C:\a!b", r"C:\a(1)", r"C:\a=b", "relative"):
            self.assertFalse(runner.is_batch_safe(bad), bad)
        self.assertEqual(runner.launcher_safe_path(r"C:\a(1)\x"), "")

    def test_read_properties(self):
        tmp = Path(tempfile.mkdtemp(prefix="adapt_ghidra_test_"))
        try:
            props = tmp / "p.properties"
            props.write_text("# comment\napplication.java.min=21\napplication.java.max=\n"
                             "JAVA_HOME_OVERRIDE=C:/Java/jdk\n", encoding="utf-8")
            data = runner.read_properties(props)
            self.assertEqual(data["application.java.min"], "21")
            self.assertEqual(data["application.java.max"], "")
            self.assertEqual(data["JAVA_HOME_OVERRIDE"], "C:/Java/jdk")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_pattern_verification(self):
        plugin = GhidraAnalyzer(_probe_config())
        data = b"\x00" * 64 + bytes(range(0x40, 0x60)) + b"\x90" * 64 + bytes([0x55, 0x8B, 0xEC] * 20)
        good = " ".join(f"{b:02X}" for b in range(0x40, 0x50)) + " ?? ?? " + \
            " ".join(f"{b:02X}" for b in range(0x52, 0x5E))
        raw = [
            {"function": "f1", "address": "0x1", "pattern": good, "length": 30, "reason": "test", "file_offset": 64},
            {"function": "f2", "address": "0x2", "pattern": "DE AD BE EF " * 4, "reason": "absent"},
            {"function": "f3", "address": "0x3", "pattern": "55 8B EC 55 8B EC", "reason": "repeated"},
            {"function": "f4", "address": "0x4", "pattern": "?? 8B EC", "reason": "invalid"},
        ]
        kept, rejected = plugin._verify_patterns(raw, data, 12)
        self.assertEqual([p["function"] for p in kept], ["f1"])
        self.assertTrue(kept[0]["verified"])
        self.assertEqual(kept[0]["matched_at_offset"], 64)
        self.assertEqual(kept[0]["length"], 30)
        self.assertEqual({r["function"] for r in rejected}, {"f2", "f3", "f4"})
        plugin.set_opt("keep_unverified", True)
        kept, _ = plugin._verify_patterns(raw, data, 12)
        self.assertEqual(len(kept), 4)
        self.assertEqual([p["verified"] for p in kept], [True, False, False, False])


class AvailabilityTests(GhidraTestBase):
    def test_unavailable_when_ghidra_missing(self):
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample, **{"tools.ghidra": r"C:\nonexistent"})
        plugin = GhidraAnalyzer(ctx.config)
        ok, reason = plugin.check_available(ctx)
        self.assertFalse(ok)
        self.assertIn("tools.ghidra", reason)
        ok, _ = plugin.check_available(None)
        self.assertFalse(ok)
        with self.assertRaises(PluginUnavailable):
            plugin.run(ctx)
        self.assertNotIn("ghidra", ctx.report.static)

    def test_applies_to_categories(self):
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample)
        plugin = GhidraAnalyzer(ctx.config)
        self.assertTrue(plugin.applies_to(ctx))
        ctx.report.sample.category = "script_ps1"
        self.assertFalse(plugin.applies_to(ctx))
        plugin.set_opt("categories", "pe_exe, script_ps1")
        self.assertTrue(plugin.applies_to(ctx))

    def test_size_limit_skip(self):
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample, max_file_mb=0.01)
        with self.assertRaises(PluginSkipped) as cm:
            GhidraAnalyzer(ctx.config).run(ctx)
        self.assertIn("max_file_mb", str(cm.exception))
        self.assertNotIn("ghidra", ctx.report.static)

    @unittest.skipUnless(GHIDRA_OK, GHIDRA_REASON)
    def test_available(self):
        self.assertIn("Ghidra", GHIDRA_REASON)
        self.assertIn("Java", GHIDRA_REASON)


# ================================================================ Ghidra runs
@unittest.skipUnless(GHIDRA_OK, f"Ghidra not available: {GHIDRA_REASON}")
class GhidraRunTests(GhidraTestBase):
    def assert_no_leftovers(self, java_before: set, dirs_before: set) -> None:
        leftover = set()
        for _ in range(10):
            leftover = ghidra_processes() - java_before
            if not leftover:
                break
            time.sleep(0.5)
        self.assertFalse(leftover, f"Ghidra processes left behind: {leftover}")
        self.assertFalse(plugin_temp_dirs() - dirs_before, "plugin work folder left in %TEMP%")

    def check_result(self, ctx: AnalysisContext, sample: Path, bits: int) -> dict:
        data = ctx.report.static.get("ghidra")
        self.assertIsInstance(data, dict)
        for key in ("program", "function_count", "functions", "suspicious_api_xrefs", "strings_with_xrefs",
                    "decompiled", "byte_patterns", "ghidra_version", "analysis_seconds"):
            self.assertIn(key, data)
        self.assertGreater(data["function_count"], 0)
        self.assertTrue(data["functions"])
        for fn in data["functions"][:50]:
            for key in ("name", "address", "size", "calls", "suspicious_apis"):
                self.assertIn(key, fn)
        program = data["program"]
        for key in ("name", "language", "compiler", "image_base", "format", "entry_points"):
            self.assertIn(key, program)
        self.assertEqual(program.get("bits"), bits)
        self.assertEqual(data["status"], "complete")

        art = ctx.artifacts_dir / "ghidra"
        self.assertTrue(data["decompiled"], "no decompiled functions")
        for item in data["decompiled"]:
            path = Path(item["path"])
            self.assertTrue(path.is_file(), path)
            self.assertEqual(path.suffix, ".c")
            self.assertEqual(path.parent, art / "decompiled")
            self.assertGreater(path.stat().st_size, 50)
            self.assertTrue((ctx.output_dir / item["rel_path"]).is_file())

        content = sample.read_bytes()
        self.assertTrue(data["byte_patterns"], "no byte patterns")
        self.assertLessEqual(len(data["byte_patterns"]), 12)
        for pat in data["byte_patterns"]:
            body = pat["pattern"]
            tokens = body.split()
            self.assertRegex(body, HEX_RE)
            self.assertNotEqual(tokens[0], "??")
            self.assertNotEqual(tokens[-1], "??")
            self.assertEqual(pat["length"], len(tokens))
            self.assertGreaterEqual(sum(1 for t in tokens if t != "??"), 12)
            self.assertLessEqual(tokens.count("??") / len(tokens), 0.4)
            self.assertTrue(pat["verified"])
            self.assertTrue(pat["reason"])
            if yara is not None:
                rules = yara.compile(source="rule t { strings: $a = { %s } condition: $a }" % body)
                self.assertTrue(rules.match(data=content), f"pattern does not match: {body}")

        self.assertTrue(Path(data["json_path"]).is_file())
        self.assertTrue(Path(data["log_path"]).is_file())
        kinds = {(a.kind, Path(a.path).name) for a in ctx.report.artifacts}
        self.assertIn(("ghidra", "ghidra_export.json"), kinds)
        self.assertIn(("log", "ghidra_headless.log"), kinds)
        return data

    def test_whoami_64bit(self):
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample)
        java_before, dirs_before = ghidra_processes(), plugin_temp_dirs()
        start = time.time()
        GhidraAnalyzer(ctx.config).run(ctx)
        elapsed = time.time() - start
        data = self.check_result(ctx, sample, 64)
        self.assertLess(elapsed, 120, f"whoami analysis took {elapsed:.0f} s")
        logging.getLogger("test").info("whoami.exe: %.1f s, %d functions, %d decompiled, %d patterns",
                                       elapsed, data["function_count"], len(data["decompiled"]),
                                       len(data["byte_patterns"]))
        self.assert_no_leftovers(java_before, dirs_before)

    def test_find_32bit_with_work_dir(self):
        sample = self.copy_sample(FIND32)
        work = self.tmp / "work"
        ctx = self.make_ctx(sample, work_dir=str(work), max_decompile=10)
        java_before = ghidra_processes()
        GhidraAnalyzer(ctx.config).run(ctx)
        data = self.check_result(ctx, sample, 32)
        self.assertLessEqual(len(data["decompiled"]), 10)
        self.assertEqual(list(work.iterdir()), [], "work folder not cleaned up")
        self.assert_no_leftovers(java_before, plugin_temp_dirs())

    def test_timeout_fails_cleanly(self):
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample, timeout=5, grace_seconds=0)
        java_before, dirs_before = ghidra_processes(), plugin_temp_dirs()
        start = time.time()
        with self.assertRaises(RuntimeError) as cm:
            GhidraAnalyzer(ctx.config).run(ctx)
        elapsed = time.time() - start
        self.assertIn("timeout", str(cm.exception))
        self.assertLess(elapsed, 30)
        self.assertNotIn("ghidra", ctx.report.static)
        self.assertTrue(any("Ghidra" in w for w in ctx.report.warnings))
        self.assert_no_leftovers(java_before, dirs_before)

    def test_analysis_timeout_gives_partial_results(self):
        # auto-analysis is interrupted after 1 s, the export script still runs -> partial results + warning
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample, timeout=1, grace_seconds=90, max_decompile=3)
        java_before, dirs_before = ghidra_processes(), plugin_temp_dirs()
        GhidraAnalyzer(ctx.config).run(ctx)
        data = ctx.report.static.get("ghidra")
        self.assertIsInstance(data, dict)
        self.assertTrue(data["analysis_timed_out"])
        self.assertFalse(data["stopped_by_timeout"])
        self.assertGreater(data["function_count"], 0)
        self.assertTrue(Path(data["json_path"]).is_file())
        self.assertTrue(any(w.startswith("Ghidra: partial results") for w in ctx.report.warnings),
                        ctx.report.warnings)
        for pat in data["byte_patterns"]:
            self.assertTrue(pat["verified"])
        self.assert_no_leftovers(java_before, dirs_before)

    def test_cancel_stops_run(self):
        sample = self.copy_sample(WHOAMI64)
        ctx = self.make_ctx(sample)
        java_before, dirs_before = ghidra_processes(), plugin_temp_dirs()
        timer = threading.Timer(8.0, ctx.cancel.cancel)
        timer.start()
        start = time.time()
        try:
            GhidraAnalyzer(ctx.config).run(ctx)
        finally:
            timer.cancel()
        elapsed = time.time() - start
        self.assertLess(elapsed, 30)
        self.assertNotIn("ghidra", ctx.report.static)
        self.assert_no_leftovers(java_before, dirs_before)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    unittest.main(verbosity=2)
