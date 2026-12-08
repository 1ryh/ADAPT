"""Tests for the ``external_tools`` plugin (tools.d definitions) with a fake tool written in Python."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

from tests.static.helpers import SYSTEM32, TempArea, make_ctx, run_plugin

from adapt.core import paths
from adapt.core.plugin import PluginSkipped
from adapt.plugins.static import external_tools as E

WHOAMI = SYSTEM32 / "whoami.exe"
TOOL = "./ADAPTTest_static_tool.py"
FAKE_TOOL = r'''
import json, os, sys, time
mode, rest = sys.argv[1], sys.argv[2:]
if mode == "json":
    print(json.dumps({"tool": "ADAPTTest", "args": rest, "cwd": os.getcwd(), "stdin": sys.stdin.read()}))
elif mode == "text":
    print("ADAPTTest text output")
    print("second line")
elif mode == "lines":
    for i in range(30):
        print("line %d" % i)
elif mode == "file":
    with open(os.path.join(rest[0], "ADAPTTest_static_result.txt"), "w") as fh:
        fh.write("result")
    print("wrote file")
elif mode == "fail":
    sys.stderr.write("ADAPTTest failure\n")
    sys.exit(3)
elif mode == "sleep":
    time.sleep(4)
elif mode == "env":
    print(os.environ.get("ADAPTTEST_VAR", ""))
'''


def tool_def(name, args, **extra):
    d = {"name": name, "title": f"ADAPT test {name}", "executable": TOOL, "args": args}
    d.update(extra)
    return d


DEFINITIONS = {
    "ADAPTTest_static_json.json": tool_def("adapttest_json", ["json", "{sample}", "{sha256}", "{out_dir}", "{name}",
                                                              "{tool}", "{unknown}"], output="json", timeout=60),
    "ADAPTTest_static_text.json": tool_def("adapttest_text", "text {sample}", output="text"),
    "ADAPTTest_static_lines.json": tool_def("adapttest_lines", ["lines"], output="lines"),
    "ADAPTTest_static_file.json": tool_def("adapttest_file", ["file", "{out_dir}"]),
    "ADAPTTest_static_fail.json": tool_def("adapttest_fail", ["fail"]),
    "ADAPTTest_static_env.json": tool_def("adapttest_env", ["env"], env={"ADAPTTEST_VAR": "{sha256}"}),
    "ADAPTTest_static_sleep.json": tool_def("adapttest_sleep", ["sleep"], timeout=1),
    "ADAPTTest_static_missing.json": {"name": "adapttest_missing", "executable": "ADAPTTest_static_nothing.exe"},
    "ADAPTTest_static_scriptonly.json": tool_def("adapttest_scriptonly", ["text"], applies_to=["script_*"]),
    "ADAPTTest_static_disabled.json": tool_def("adapttest_disabled", ["text"], enabled="false"),
    "ADAPTTest_static_reserved.json": {"name": "missing", "executable": "x.exe"},
    "ADAPTTest_static_multi.json": {"tools": [tool_def("adapttest_multi", ["text"]),
                                              tool_def("adapttest_badout", ["text"], output="xml")]},
}


@unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
class ExternalToolsRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("ext")
        cls.defs = cls.tmp.subdir("ADAPTTest_static_toolsd")
        (cls.defs / "ADAPTTest_static_tool.py").write_text(FAKE_TOOL, encoding="utf-8")
        for name, doc in DEFINITIONS.items():
            (cls.defs / name).write_text(json.dumps(doc, indent=1), encoding="utf-8")
        (cls.defs / "ADAPTTest_static_broken.json").write_text("{not json", encoding="utf-8")
        cls.sample = cls.tmp.copy(WHOAMI)
        cls.ctx = cls._run_all()
        cls.result = cls.ctx.report.static["external_tools"]

    @classmethod
    def _run_all(cls, **opts):
        overrides = {"plugins.external_tools.extra_dirs": [str(cls.defs)]}
        overrides.update({f"plugins.external_tools.{k}": v for k, v in opts.items()})
        ctx = make_ctx(cls.sample, cls.tmp.path, overrides)
        run_plugin(E.ExternalToolsAnalyzer, ctx)
        return ctx

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_json_tool(self):
        entry = self.result["adapttest_json"]
        for key in ("path", "args", "returncode", "duration", "output", "artifact"):
            self.assertIn(key, entry)
        self.assertEqual(entry["returncode"], 0)
        self.assertEqual(entry["located_by"], "executable")
        self.assertEqual(entry["output_format"], "json")
        out = entry["output"]
        sample = self.ctx.sample
        out_dir = str(self.ctx.output_dir / "artifacts" / "tools" / "adapttest_json")
        self.assertEqual(out["args"], [str(self.ctx.sample_path), sample.sha256, out_dir, sample.name,
                                       "adapttest_json", "{unknown}"])
        self.assertEqual(entry["args"], ["json"] + out["args"])
        self.assertEqual(os.path.normcase(out["cwd"]), os.path.normcase(out_dir))
        self.assertEqual(out["stdin"], "")
        self.assertTrue(entry["artifact"].endswith(os.path.join("tools", "adapttest_json.txt")))
        self.assertTrue(os.path.isfile(entry["artifact"]))
        self.assertIn(entry["artifact"], [a.path for a in self.ctx.report.artifacts])
        self.assertFalse(os.path.exists(out_dir))  # empty output folders are removed

    def test_text_and_lines(self):
        self.assertEqual(self.result["adapttest_text"]["output"], "ADAPTTest text output\nsecond line")
        self.assertEqual(self.result["adapttest_text"]["args"], ["text", str(self.ctx.sample_path)])
        lines = self.result["adapttest_lines"]
        self.assertEqual(lines["output"][0], "line 0")
        self.assertEqual(len(lines["output"]), 30)

    def test_files_env_failure_timeout(self):
        files = self.result["adapttest_file"]["files"]
        self.assertEqual([Path(f).name for f in files], ["ADAPTTest_static_result.txt"])
        self.assertEqual(self.result["adapttest_env"]["output"], self.ctx.sample.sha256)
        fail = self.result["adapttest_fail"]
        self.assertEqual(fail["returncode"], 3)
        self.assertIn("ADAPTTest failure", fail["stderr"])
        sleep = self.result["adapttest_sleep"]
        self.assertTrue(sleep["timed_out"])
        self.assertIn("timed out", sleep["error"])

    def test_missing_skipped_invalid(self):
        r = self.result
        self.assertIn("adapttest_missing", r["missing"])
        skipped = {s["name"]: s["reason"] for s in r["skipped"]}
        self.assertIn("does not apply", skipped["adapttest_scriptonly"])
        self.assertIn("disabled", skipped["adapttest_disabled"])
        invalid = {Path(i["file"].split(" [#")[0]).name: i["error"] for i in r["invalid"]}
        self.assertIn("invalid JSON", invalid["ADAPTTest_static_broken.json"])
        self.assertIn("reserved", invalid["ADAPTTest_static_reserved.json"])
        self.assertTrue(any(i["file"].endswith("[#2]") and "output" in i["error"] for i in r["invalid"]))
        self.assertIn("adapttest_multi", r)
        self.assertIn(str(self.defs), r["tool_dirs"])
        # bundled definitions are loaded too (tools not installed here end up in "missing")
        bundled = {"die", "sigcheck", "exiftool", "trid", "manalyze"}
        self.assertTrue(bundled <= set(r["missing"]) | set(r))
        json.dumps(r)

    def test_enabled_disabled_options(self):
        ctx = self._run_all(enabled_tools=["adapttest_text", "adapttest_lines"], disabled_tools=["adapttest_lines"])
        r = ctx.report.static["external_tools"]
        self.assertIn("adapttest_text", r)
        self.assertNotIn("adapttest_lines", r)
        reasons = {s["name"]: s["reason"] for s in r["skipped"]}
        self.assertIn("disabled_tools", reasons["adapttest_lines"])
        self.assertIn("enabled_tools", reasons["adapttest_json"])
        self.assertEqual(r["missing"], [])

    def test_output_caps(self):
        ctx = self._run_all(enabled_tools=["adapttest_lines"], max_lines=10)
        entry = ctx.report.static["external_tools"]["adapttest_lines"]
        self.assertEqual(len(entry["output"]), 10)
        self.assertTrue(entry["output_truncated"])
        self.assertEqual(entry["line_count"], 30)

    def test_all_missing_is_skipped(self):
        ctx = make_ctx(self.sample, self.tmp.path, {"plugins.external_tools.enabled_tools": ["adapttest_missing"],
                                                    "plugins.external_tools.extra_dirs": [str(self.defs)]})
        with self.assertRaises(PluginSkipped) as cm:
            run_plugin(E.ExternalToolsAnalyzer, ctx)
        self.assertIn("adapttest_missing", str(cm.exception))
        self.assertEqual(ctx.report.static["external_tools"]["missing"], ["adapttest_missing"])

    def test_config_override(self):
        script = str(self.defs / "ADAPTTest_static_tool.py")
        ctx = make_ctx(self.sample, self.tmp.path, {"plugins.external_tools.enabled_tools": ["adapttest_missing"],
                                                    "plugins.external_tools.extra_dirs": [str(self.defs)],
                                                    "tools.adapttest_missing": script})
        run_plugin(E.ExternalToolsAnalyzer, ctx)
        entry = ctx.report.static["external_tools"]["adapttest_missing"]
        self.assertEqual(entry["located_by"], "config")
        self.assertEqual(os.path.normcase(entry["path"]), os.path.normcase(script))

    def test_stale_config_is_noted(self):
        ctx = make_ctx(self.sample, self.tmp.path, {"plugins.external_tools.enabled_tools": ["adapttest_text"],
                                                    "plugins.external_tools.extra_dirs": [str(self.defs)],
                                                    "tools.adapttest_text": str(self.tmp.path / "nope.exe")})
        run_plugin(E.ExternalToolsAnalyzer, ctx)
        entry = ctx.report.static["external_tools"]["adapttest_text"]
        self.assertEqual(entry["located_by"], "executable")
        self.assertTrue(any("is not a file" in n for n in entry["notes"]))


class DefinitionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("ext_defs")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_validate(self):
        d, err = E.validate_definition({"name": "x1", "executable": "x.exe"})
        self.assertEqual(err, "")
        self.assertEqual((d["args"], d["output"], d["enabled"], d["applies_to"], d["timeout"]),
                         (["{sample}"], "text", True, [], None))
        bad = [None, [], {"name": "bad name!", "executable": "x"}, {"name": "skipped", "executable": "x"},
               {"name": "x"}, {"name": "x", "executable": "x", "args": [True]},
               {"name": "x", "executable": "x", "timeout": 0}, {"name": "x", "executable": "x", "output": "xml"},
               {"name": "x", "executable": "x", "enabled": "maybe"},
               {"name": "x", "executable": "x", "encoding": "no-such-codec"},
               {"name": "x", "executable": "x", "env": {"A": [1]}}, {"name": "x", "executable": "x", "title": 5}]
        for raw in bad:
            with self.subTest(raw=raw):
                d, err = E.validate_definition(raw)
                self.assertIsNone(d)
                self.assertTrue(err)

    def test_bundled_definitions(self):
        defs, invalid = E.load_definitions([paths.resource("tools.d")])
        self.assertEqual(invalid, [])
        self.assertEqual(set(defs), {"die", "sigcheck", "exiftool", "trid", "manalyze"})
        self.assertTrue(all(d["enabled"] for d in defs.values()))
        self.assertIn("-j", defs["die"]["args"])

    def test_override_order(self):
        a, b = self.tmp.subdir("ADAPTTest_static_a"), self.tmp.subdir("ADAPTTest_static_b")
        (a / "t.json").write_text(json.dumps({"name": "Same", "executable": "a.exe"}), encoding="utf-8")
        (b / "t.json").write_text(json.dumps({"name": "same", "executable": "b.exe"}), encoding="utf-8")
        defs, invalid = E.load_definitions([a, b, self.tmp.path / "ADAPTTest_static_nodir"])
        self.assertEqual(invalid, [])
        self.assertEqual(list(defs), ["same"])
        self.assertEqual(defs["same"]["executable"], "b.exe")
        self.assertEqual(defs["same"]["overrides"], str(a / "t.json"))

    @unittest.skipIf(E.yaml is None, "PyYAML not installed")
    def test_yaml(self):
        d = self.tmp.subdir("ADAPTTest_static_yaml")
        (d / "t.yaml").write_text("name: yamltool\nexecutable: y.exe\nargs: [-x, '{sample}']\noutput: lines\n",
                                  encoding="utf-8")
        (d / "bad.yml").write_text("name: [unclosed\n", encoding="utf-8")
        defs, invalid = E.load_definitions([d])
        self.assertEqual(defs["yamltool"]["args"], ["-x", "{sample}"])
        self.assertEqual(len(invalid), 1)

    def test_applies_to(self):
        cases = [(["pe_*"], "pe_dll", "", True), (["pe"], "pe_exe", "", True), ([".docm"], "office_ooxml", ".docm", True),
                 (["script_ps1"], "pe_exe", "", False), ([], "unknown", "", True), (["all"], "pdf", "", True),
                 (["office"], "office_ole", "", True), (["script"], "pe_exe", ".exe", False)]
        for patterns, category, ext, expected in cases:
            with self.subTest(patterns=patterns, category=category):
                self.assertEqual(E.applies_to_sample({"applies_to": patterns}, category, ext), expected)

    def test_substitute(self):
        mapping = {"sample": "C:\\s\\{sha256}.exe", "sha256": "abc"}
        self.assertEqual(E.substitute("{sample}|{sha256}|{unknown}", mapping), "C:\\s\\{sha256}.exe|abc|{unknown}")

    def test_parse_output(self):
        out, extra = E.parse_output('banner\n{"a": 1}\n', "json")
        self.assertEqual((out, extra["output_format"]), ({"a": 1}, "json"))
        out, extra = E.parse_output('{"a": 1}\n{"b": 2}\n', "json")
        self.assertEqual(out, [{"a": 1}, {"b": 2}])
        out, extra = E.parse_output("not json at all", "json")
        self.assertEqual((out, extra["output_format"]), ("not json at all", "text"))
        self.assertIn("parse_error", extra)
        out, extra = E.parse_output("x" * 5000, "text", max_chars=1000)
        self.assertEqual(len(out), 1000)
        self.assertTrue(extra["output_truncated"])
        doc, truncated = E.cap_json({"items": list(range(100000))}, 5000)
        self.assertTrue(truncated)
        self.assertLessEqual(len(json.dumps(doc)), 5000)
        self.assertEqual(E.cap_json({"a": [1, 2]}, 5000), ({"a": [1, 2]}, False))

    def test_interpreter_and_search(self):
        self.assertEqual(E.interpreter_prefix("C:\\x\\tool.py"), ([sys.executable], ""))
        self.assertEqual(E.interpreter_prefix("C:\\x\\tool.exe"), ([], ""))
        for version in ("1.2", "1.10"):
            folder = self.tmp.subdir(f"ADAPTTest_static_tool-{version}")
            (folder / "ADAPTTest_static_tool.exe").write_bytes(b"")  # never executed
        defn, _ = E.validate_definition({"name": "searchtool", "executable": "ADAPTTest_static_nothing.exe",
                                         "search": [str(self.tmp.path / "ADAPTTest_static_tool-*" /
                                                        "ADAPTTest_static_tool.exe"),
                                                    "%ADAPTTEST_UNSET_VARIABLE%\\x.exe"]})
        path, how, notes = E.locate_tool(defn)
        self.assertEqual(how, "search")
        self.assertIn("tool-1.10", path)
        defn, _ = E.validate_definition({"name": "nowhere", "executable": "ADAPTTest_static_nothing.exe"})
        self.assertEqual(E.locate_tool(defn), (None, "", []))


if __name__ == "__main__":
    unittest.main()
