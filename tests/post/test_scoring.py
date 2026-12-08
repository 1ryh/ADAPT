"""Tests for the scoring post-processor (score formula, thresholds, verdicts, evidence)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _post_fixtures import cleanup, make_ctx, run_plugin  # noqa: E402

from adapt.core.models import CommandEvent, Finding, PluginStatus, ProcessInfo  # noqa: E402
from adapt.plugins.post.scoring import CLEAN_BLOCKING_TAGS, SEVERITY_POINTS, Scoring, compute_score  # noqa: E402


def findings(*severities: int) -> list[Finding]:
    return [Finding(id=f"ADAPTTest_post_{i}", name=f"ADAPTTest_post finding {i}", severity=s, category="test")
            for i, s in enumerate(severities)]


class ComputeScoreTest(unittest.TestCase):
    def test_points_table(self):
        self.assertEqual(SEVERITY_POINTS, {1: 1, 2: 2, 3: 4, 4: 6, 5: 10, 6: 15, 7: 22, 8: 30, 9: 45, 10: 60})

    def test_formula(self):
        self.assertEqual(compute_score([])[0], 0)
        self.assertEqual(compute_score(findings(8))[0], 30)
        self.assertEqual(compute_score(findings(8, 8, 8))[0], 77)
        self.assertEqual(compute_score(findings(6, 7))[0], 35)      # 22 + 15*0.85
        self.assertLess(compute_score(findings(*[3] * 20))[0], 30)  # many weak findings stay low
        self.assertEqual(compute_score(findings(10))[0], 70, "severity >= 9 lifts the score to the floor")
        self.assertEqual(compute_score(findings(9))[0], 70)
        self.assertEqual(compute_score(findings(10, 10, 10))[0], 100, "capped at 100")
        score, raw, breakdown = compute_score(findings(1, 99, -3))
        self.assertEqual([b["severity"] for b in breakdown], [10, 1, 0], "severity is clamped to 0..10")
        self.assertEqual((score, raw), (70, 60.85))

    def test_breakdown(self):
        score, raw, breakdown = compute_score(findings(3, 8, 5))
        self.assertEqual([b["severity"] for b in breakdown], [8, 5, 3])
        self.assertEqual([b["points"] for b in breakdown], [30.0, 8.5, round(4 * 0.85 ** 2, 2)])
        self.assertEqual(raw, round(30 + 8.5 + 4 * 0.85 ** 2, 2))
        self.assertEqual(score, round(raw))
        self.assertEqual(set(breakdown[0]), {"id", "name", "severity", "points", "base", "category"})


class VerdictTest(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()

    def tearDown(self):
        cleanup(self.ctx)

    def run_with(self, sev=(), static_ok=0, **options):
        r = self.ctx.report
        r.findings[:] = findings(*sev)
        r.plugin_status.clear()
        for i in range(static_ok):
            r.plugin_status[f"static_{i}"] = PluginStatus(name=f"static_{i}", category="static", status="ok")
        run_plugin(Scoring, self.ctx, **options)
        return r.score, r.verdict

    def test_empty_report_unknown(self):
        self.assertEqual(self.run_with(), (0, "unknown"))
        meta = self.ctx.report.meta
        self.assertEqual(meta["score_breakdown"], [])
        self.assertIn("not enough evidence", meta["verdict_reason"])
        self.assertFalse(meta["scoring"]["evidence"]["sufficient"])

    def test_malicious_and_suspicious(self):
        self.assertEqual(self.run_with([10]), (70, "malicious"))
        self.assertIn("severity 10", self.ctx.report.meta["verdict_reason"])
        self.assertEqual(self.run_with([8]), (30, "suspicious"))
        self.assertEqual(self.run_with([8, 8, 8]), (77, "malicious"))
        self.assertEqual(self.run_with([6, 7])[1], "suspicious")

    def test_clean_needs_evidence(self):
        score, verdict = self.run_with([3] * 20)
        self.assertLess(score, 30)
        self.assertEqual(verdict, "unknown", "static-only run without successful static plugins")
        self.assertEqual(self.run_with([3] * 20, static_ok=2)[1], "clean")
        self.assertEqual(self.run_with([5], static_ok=2), (10, "unknown"), "severity >= 5 blocks 'clean'")
        self.assertEqual(self.run_with([], static_ok=1, min_static_plugins=2)[1], "unknown")

    def test_static_status_must_be_ok_and_static(self):
        r = self.ctx.report
        r.plugin_status["a"] = PluginStatus(name="a", category="static", status="error")
        r.plugin_status["b"] = PluginStatus(name="b", category="post", status="ok")
        r.plugin_status["c"] = PluginStatus(name="c", category="static", status="ok")
        run_plugin(Scoring, self.ctx)
        self.assertEqual(r.verdict, "unknown")
        self.assertEqual(r.meta["scoring"]["evidence"]["static_plugins_ok"], ["c"])

    def test_dynamic_evidence(self):
        ex = self.ctx.execution
        ex.root_pid = 100
        self.assertEqual(self.run_with()[1], "unknown", "dynamic ran but observed nothing")
        self.ctx.report.processes.append(ProcessInfo(pid=100, name="ADAPTTest_post.exe", in_tree=True, is_root=True))
        self.assertEqual(self.run_with(), (0, "clean"))
        self.assertTrue(self.ctx.report.meta["scoring"]["evidence"]["dynamic_activity"])
        ex.exit_reason = "launch_failed"
        self.assertEqual(self.run_with()[1], "unknown")

    def test_reprocessed_execution_dict(self):
        r = self.ctx.report
        r.dynamic["execution"] = {"root_pid": 4321, "exit_reason": "timeout"}
        r.processes.append(ProcessInfo(pid=4321, name="ADAPTTest_post.exe", in_tree=True, is_root=True))
        self.assertEqual(self.run_with()[1], "clean")
        r.dynamic["execution"] = {"skipped": True, "reason": "--no-dynamic"}
        self.assertEqual(self.run_with()[1], "unknown")

    def test_custom_thresholds(self):
        self.assertEqual(self.run_with([8], threshold_malicious=50, threshold_suspicious=20)[1], "suspicious")
        self.assertEqual(self.run_with([7, 7, 7], threshold_malicious=50)[1], "malicious")
        self.assertEqual(self.run_with([8], threshold_malicious=25, threshold_suspicious=90)[1], "malicious")
        thresholds = self.ctx.report.meta["scoring"]["thresholds"]
        self.assertEqual(thresholds, {"malicious": 25, "suspicious": 25}, "suspicious threshold <= malicious")
        self.assertEqual(self.run_with([10], critical_floor=50), (60, "suspicious"))

    def test_meta(self):
        self.run_with([8, 2], static_ok=3)
        meta = self.ctx.report.meta
        self.assertEqual([b["id"] for b in meta["score_breakdown"]], ["ADAPTTest_post_0", "ADAPTTest_post_1"])
        self.assertEqual(meta["score_breakdown"][1]["points"], round(2 * 0.85, 2))
        scoring = meta["scoring"]
        for key in ("score", "raw", "max_severity", "findings", "thresholds", "decay", "critical_floor",
                    "severity_points", "evidence", "clean_blockers"):
            self.assertIn(key, scoring)
        self.assertEqual(scoring["max_severity"], 8)
        self.assertIsInstance(meta["verdict_reason"], str)

    def test_trivial_static_plugins_not_counted(self):
        r = self.ctx.report

        def with_static(names, **options):
            r.findings.clear()
            r.plugin_status.clear()
            for n in names:
                r.plugin_status[n] = PluginStatus(name=n, category="static", status="ok")
            run_plugin(Scoring, self.ctx, **options)
            return r.verdict

        self.assertEqual(with_static(["hashes", "fileinfo"]), "unknown", "hashes/fileinfo succeed for any file")
        ev = r.meta["scoring"]["evidence"]
        self.assertEqual((ev["static_plugins_ok"], ev["substantial_static_plugins"]), (["fileinfo", "hashes"], []))
        self.assertIn("2 trivial not counted", r.meta["verdict_reason"])
        self.assertEqual(with_static(["hashes", "fileinfo", "pe"]), "unknown")
        self.assertEqual(with_static(["hashes", "fileinfo", "pe", "strings"]), "clean")
        self.assertEqual(with_static(["hashes", "fileinfo", "pe"], min_static_plugins=1), "clean")
        self.assertEqual(with_static(["hashes", "fileinfo"], basic_static_plugins=[]), "clean")
        self.assertEqual(with_static(["hashes", "pe", "strings"], basic_static_plugins="HASHES, pe;strings"),
                         "unknown", "string list option, case-insensitive")

    def test_strict_clean_command_tags(self):
        r = self.ctx.report
        r.commands.append(CommandEvent(kind="powershell_decoded", command="ADAPTTest_post", decoded="x",
                                       tags=["Encoded", "hidden_window"]))
        self.assertEqual(self.run_with([3], static_ok=2), (4, "unknown"))
        self.assertIn("encoded (1)", r.meta["verdict_reason"])
        blockers = r.meta["scoring"]["clean_blockers"]
        self.assertEqual((blockers["enabled"], blockers["command_tags"]), (True, {"encoded": 1}))
        self.assertEqual(self.run_with([3], static_ok=2, strict_clean=False)[1], "clean")
        self.assertEqual(self.run_with([3], static_ok=2, clean_blocking_tags=["download"])[1], "clean")
        self.assertEqual(self.run_with([8], static_ok=2)[1], "suspicious", "blockers never lower a verdict")
        r.commands[0].tags = ["hidden_window", "execution_policy_bypass"]   # common in benign admin scripts
        self.assertEqual(self.run_with([], static_ok=2)[1], "clean")
        self.assertIn("amsi_bypass", CLEAN_BLOCKING_TAGS)

    def test_strict_clean_ignores_unrelated_processes(self):
        r = self.ctx.report
        self.ctx.execution.root_pid = 100
        r.processes.append(ProcessInfo(pid=100, name="ADAPTTest_post.exe", in_tree=True, is_root=True))
        r.commands.append(CommandEvent(kind="powershell_scriptblock", command="ADAPTTest_post", pid=999,
                                       tags=["download"]))
        self.assertEqual(self.run_with()[1], "clean", "pid 999 is outside the sample tree")
        r.commands[0].pid = 100
        self.assertEqual(self.run_with()[1], "unknown")
        self.assertEqual(r.meta["scoring"]["clean_blockers"]["command_tags"], {"download": 1})

    def test_strict_clean_dropped_yara(self):
        r = self.ctx.report
        r.dynamic["dropped_files"] = [{"path": "C:\\ADAPTTest_post\\a.exe", "yara": []},
                                      {"path": "C:\\ADAPTTest_post\\b.exe", "yara": ["ADAPTTest_rule"]}]
        self.assertEqual(self.run_with([], static_ok=2)[1], "unknown")
        self.assertIn("ADAPTTest_rule", r.meta["verdict_reason"])
        self.assertEqual(r.meta["scoring"]["clean_blockers"]["dropped_yara"],
                         [{"path": "C:\\ADAPTTest_post\\b.exe", "rules": ["ADAPTTest_rule"]}])
        r.dynamic["dropped_files"] = "not a list"   # malformed reloaded report
        self.assertEqual(self.run_with([], static_ok=2)[1], "clean")


if __name__ == "__main__":
    unittest.main()
