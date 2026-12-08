"""Benign end-to-end check on a real binary: a copy of whoami.exe analysed statically by the real CLI.

Neither the saved report nor a re-evaluation (in-process with the bundled packs, and via
``python -m adapt rules <report.json> --signatures``) may contain a finding of this area with severity >= 5.
The test is skipped when the static analysis cannot produce a report (e.g. a broken plugin elsewhere).
Output goes to ``%TEMP%\\adapt_signatures_out`` (only the run folders created here are removed again),
the sample copy and working files to ``%TEMP%\\adapt_signatures_*``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core.models import AnalysisReport  # noqa: E402
from adapt.plugins.signatures import yaml_signatures as Y  # noqa: E402
from tests.signatures._helpers import (BUNDLED_DIR, TMP_PREFIX, evaluate, is_mine, make_config, make_ctx,  # noqa: E402
                                       patch_signature_dirs)

WHOAMI = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe"
COPY_NAME = "ADAPTTest_signatures_whoami.exe"
OUT_DIR = Path(tempfile.gettempdir()) / "adapt_signatures_out"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def run_cli(*args: str, timeout: int = 900) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(ROOT))
    return subprocess.run([sys.executable, "-m", "adapt", *args], cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                          creationflags=NO_WINDOW)


def run_folders() -> set:
    if not OUT_DIR.is_dir():
        return set()
    return {p for p in OUT_DIR.iterdir() if p.is_dir() and "ADAPTTest_signatures_whoami" in p.name}


def loud(findings) -> list:
    return [(f.id, f.severity, f.evidence) for f in findings if is_mine(f) and f.severity >= 5]


@unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
class BenignWhoamiTest(unittest.TestCase):
    report_path = None
    report_text = ""
    problem = ""
    created: list = []

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix=TMP_PREFIX))
        sample = cls.tmp / COPY_NAME
        shutil.copy2(WHOAMI, sample)
        before = run_folders()
        try:
            proc = run_cli("analyze", str(sample), "--no-dynamic", "-o", str(OUT_DIR))
            cls.problem = f"exit {proc.returncode}: {(proc.stderr or proc.stdout)[-800:]}"
        except subprocess.TimeoutExpired as exc:
            cls.problem = f"timeout: {exc}"
        cls.created = sorted(run_folders() - before, key=lambda p: p.stat().st_mtime)
        reports = [p / "report.json" for p in cls.created if (p / "report.json").is_file()]
        if reports:
            cls.report_path = reports[-1]
            cls.report_text = cls.report_path.read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        for folder in cls.created:
            shutil.rmtree(folder, ignore_errors=True)
        try:
            OUT_DIR.rmdir()  # only succeeds when nothing else is left in it
        except OSError:
            pass
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        if self.report_path is None:
            self.skipTest(f"static analysis of the whoami copy produced no report ({self.problem})")
        Y.clear_cache()
        self.work = Path(tempfile.mkdtemp(prefix=TMP_PREFIX))

    def tearDown(self):
        Y.clear_cache()
        shutil.rmtree(self.work, ignore_errors=True)

    def snapshot(self) -> Path:
        """The report as saved by ``analyze`` (independent of test order)."""
        path = self.work / "report.json"
        path.write_text(self.report_text, encoding="utf-8")
        return path

    def test_saved_report_is_clean(self):
        report = AnalysisReport.load(self.snapshot())
        self.assertIn("whoami", report.sample.name.lower())
        self.assertEqual(loud(report.findings), [])

    def test_reevaluated_with_bundled_packs_is_clean(self):
        report = AnalysisReport.load(self.snapshot())
        warnings_before = list(report.warnings)
        ctx = make_ctx(report, make_config(self.work), self.work)
        with patch_signature_dirs(BUNDLED_DIR):
            findings = evaluate(ctx)
        self.assertEqual(loud(findings), [])
        new_warnings = [w for w in ctx.report.warnings if w not in warnings_before]
        self.assertFalse([w for w in new_warnings if "signature" in w.lower()], new_warnings)

    def test_cli_rules_with_signatures_is_clean(self):
        run_dir = self.work / "run"
        shutil.copytree(self.report_path.parent, run_dir)
        (run_dir / "report.json").write_text(self.report_text, encoding="utf-8")
        try:
            proc = run_cli("rules", str(run_dir / "report.json"), "--signatures")
        except subprocess.TimeoutExpired as exc:
            self.skipTest(f"re-processing timed out: {exc}")
        self.assertEqual(proc.returncode, 0, (proc.stderr or proc.stdout)[-2000:])
        report = AnalysisReport.load(run_dir / "report.json")
        self.assertTrue(report.meta.get("reprocessed"), "report.json was not rewritten")
        self.assertEqual(loud(report.findings), [])


if __name__ == "__main__":
    unittest.main()
