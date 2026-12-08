"""Tests for the ``capa`` and ``floss`` plugins (fixture JSON + a fake tool; the real tools are optional)."""

from __future__ import annotations

import json
import sys
import unittest

from tests.static.helpers import FIXTURES, SYSTEM32, TempArea, make_ctx, run_plugin
from tests.static.script_samples import MARKER_DOMAIN, MARKER_URL

from adapt.core.plugin import PluginSkipped, PluginUnavailable
from adapt.plugins.static.capa import CapaAnalyzer, parse_capa_json
from adapt.plugins.static.floss import FlossAnalyzer, parse_floss_json, recovered_text

CAPA_FIXTURE = FIXTURES / "capa_v7_sample.json"
FLOSS_FIXTURE = FIXTURES / "floss_v3_sample.json"
WHOAMI = SYSTEM32 / "whoami.exe"

FAKE_TOOL = r'''
import json, os, sys
mode, args = sys.argv[1], sys.argv[2:]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ADAPTTest_static_args.json"), "w") as fh:
    json.dump(args, fh)
if mode == "--rc1":
    print("ERROR: unsupported file type (ADAPT test)")
    sys.exit(1)
if mode == "--rc0":
    print("no json here")
    sys.exit(0)
with open(mode, encoding="utf-8") as fh:
    sys.stdout.write("banner line before the document\n" + fh.read())
'''


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class CapaParseTest(unittest.TestCase):
    def test_fixture(self):
        r = parse_capa_json(load(CAPA_FIXTURE))
        self.assertTrue(r["version"].startswith("7."))
        self.assertEqual(r["attack"], ["T1027", "T1055.002"])
        names = [c["name"] for c in r["capabilities"]]
        self.assertEqual(r["capability_count"], 5)
        self.assertIn("encode data using XOR", names)
        self.assertNotIn("allocate memory", names)  # library rule
        self.assertFalse(any("subscope" in n for n in names))
        for cap in r["capabilities"]:
            self.assertEqual(set(cap) >= {"name", "namespace", "attack", "mbc"}, True)
        t1027 = next(a for a in r["attack_details"] if a["id"] == "T1027")
        self.assertEqual(sorted(t1027["capabilities"]), ["contain obfuscated stackstrings", "encode data using XOR"])
        self.assertIn("C0017", r["mbc"])
        self.assertTrue(r["limitations"])
        self.assertEqual((r["format"], r["arch"], r["os"]), ("pe", "amd64", "windows"))
        json.dumps(r)

    def test_old_style_attack_strings(self):
        doc = {"meta": {"version": "3.0.0"}, "rules": {"collect system info": {
            "meta": {"name": "collect system info", "namespace": "host-interaction/os/info",
                     "att&ck": ["Discovery::System Information Discovery [T1082]"],
                     "mbc": ["Discovery::System Information Discovery [E1082]"]},
            "matches": {"0x401000": {}}}}}
        r = parse_capa_json(doc)
        self.assertEqual(r["attack"], ["T1082"])
        self.assertEqual(r["attack_details"][0]["tactic"], "Discovery")
        self.assertEqual(r["attack_details"][0]["technique"], "System Information Discovery")
        self.assertEqual(r["mbc"], ["E1082"])
        self.assertEqual(r["capabilities"][0]["matches"], 1)

    def test_max_capabilities(self):
        r = parse_capa_json(load(CAPA_FIXTURE), max_capabilities=2)
        self.assertEqual(len(r["capabilities"]), 2)
        self.assertEqual(r["capabilities_truncated"], 5)

    def test_findings(self):
        tmp = TempArea("capa_findings")
        try:
            ctx = make_ctx(tmp.write("x.bin", b"\0" * 64), tmp.path)
            CapaAnalyzer.add_findings(ctx, parse_capa_json(load(CAPA_FIXTURE)))
            by_id = {f.id: f for f in ctx.report.findings}
            self.assertEqual(set(by_id), {"STATIC-capa-T1027", "STATIC-capa-T1055.002"})
            f = by_id["STATIC-capa-T1027"]
            self.assertEqual(f.severity, 5)
            self.assertEqual(f.mitre, ["T1027"])
            self.assertEqual(len(f.evidence), 2)
            self.assertEqual(f.category, "defense_evasion")
            self.assertEqual(f.source, "capa")
        finally:
            tmp.cleanup()


class FlossParseTest(unittest.TestCase):
    def test_fixture(self):
        r = parse_floss_json(load(FLOSS_FIXTURE))
        self.assertTrue(r["version"].startswith("3."))
        self.assertEqual(r["counts"]["decoded"], 2)
        self.assertEqual(r["counts"]["stack"], 3)
        self.assertEqual(r["counts"]["tight"], 1)
        self.assertNotIn("static_strings", r)
        decoded = [d["string"] for d in r["decoded_strings"]]
        self.assertIn(MARKER_URL, decoded)
        self.assertIn("Global\\ADAPTTest-mutex-42", [t["string"] for t in r["tight_strings"]])
        text = recovered_text(r)
        self.assertIn(MARKER_URL, text)
        json.dumps(r)

    def test_include_static_and_cap(self):
        r = parse_floss_json(load(FLOSS_FIXTURE), include_static=True)
        self.assertIn("static_strings", r)
        r = parse_floss_json(load(FLOSS_FIXTURE), max_strings=1)
        self.assertEqual(len(r["stack_strings"]), 1)
        self.assertEqual(r["truncated"]["stack"], 3)

    def test_v1_layout(self):
        doc = {"metadata": {"version": "1.7.0"}, "strings": {
            "decoded_strings": {"0x401000": [MARKER_URL, "abcdef"]}, "stack_strings": ["kernel32.dll"]}}
        r = parse_floss_json(doc)
        self.assertEqual(r["counts"]["decoded"], 2)
        self.assertEqual(r["counts"]["stack"], 1)
        self.assertEqual(r["counts"]["tight"], 0)

    def test_indicators(self):
        tmp = TempArea("floss_iocs")
        try:
            ctx = make_ctx(tmp.write("x.bin", b"\0" * 64), tmp.path)
            FlossAnalyzer.add_indicators(ctx, parse_floss_json(load(FLOSS_FIXTURE)))
            iocs = {(i.type, i.value): i for i in ctx.report.iocs}
            for key in (("url", MARKER_URL), ("domain", MARKER_DOMAIN)):
                self.assertIn(key, iocs)
                self.assertIn("static:floss", iocs[key].sources)
            self.assertTrue(any(t == "registry_key" and "ADAPTTest" in v for t, v in iocs))
        finally:
            tmp.cleanup()


@unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
class ToolRunTest(unittest.TestCase):
    """Runs the plugins against a fake ``capa`` / ``floss`` (a .cmd wrapper around a Python script)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("capa_floss")
        cls.sample = cls.tmp.copy(WHOAMI)
        script = cls.tmp.write("fake_tool.py", FAKE_TOOL)
        cls.args_file = cls.tmp.path / "ADAPTTest_static_args.json"

        def wrapper(name, mode):
            return cls.tmp.write(name, f'@"{sys.executable}" "{script}" "{mode}" %*\r\n')

        cls.fake_capa = wrapper("fake_capa.cmd", CAPA_FIXTURE)
        cls.fake_floss = wrapper("fake_floss.cmd", FLOSS_FIXTURE)
        cls.fake_rc1 = wrapper("fake_rc1.cmd", "--rc1")
        cls.fake_rc0 = wrapper("fake_rc0.cmd", "--rc0")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _ctx(self, tool, path, **opts):
        overrides = {f"tools.{tool}": str(path)}
        overrides.update({f"plugins.{tool}.{k}": v for k, v in opts.items()})
        return make_ctx(self.sample, self.tmp.path, overrides)

    def test_capa_run(self):
        ctx = self._ctx("capa", self.fake_capa)
        plugin = CapaAnalyzer(ctx.config)
        self.assertTrue(plugin.applies_to(ctx))
        self.assertEqual(plugin.check_available(ctx), (True, ""))
        plugin.run(ctx)
        r = ctx.report.static["capa"]
        for key in ("version", "capabilities", "attack"):
            self.assertIn(key, r)
        self.assertEqual(r["attack"], ["T1027", "T1055.002"])
        self.assertEqual(r["returncode"], 0)
        self.assertTrue(r["artifact"].endswith("capa.json"))
        self.assertIn("STATIC-capa-T1027", [f.id for f in ctx.report.findings])
        args = load(self.args_file)
        self.assertEqual(args[:2], ["-j", "-q"])
        self.assertEqual(args[-1], str(self.sample.resolve()))
        json.dumps(r)

    def test_capa_no_findings_option(self):
        ctx = self._ctx("capa", self.fake_capa, findings=False, save_json=False)
        run_plugin(CapaAnalyzer, ctx)
        self.assertEqual(ctx.report.findings, [])
        self.assertNotIn("artifact", ctx.report.static["capa"])

    def test_floss_run(self):
        ctx = self._ctx("floss", self.fake_floss)
        run_plugin(FlossAnalyzer, ctx)
        r = ctx.report.static["floss"]
        self.assertEqual(r["counts"]["decoded"], 2)
        self.assertTrue(r["artifact"].endswith("floss.json"))
        self.assertIn(("url", MARKER_URL), {(i.type, i.value) for i in ctx.report.iocs})
        args = load(self.args_file)
        self.assertEqual(args[:4], ["-j", "-q", "--no", "static"])

    def test_tool_errors(self):
        ctx = self._ctx("capa", self.fake_rc1)
        with self.assertRaises(PluginSkipped):
            run_plugin(CapaAnalyzer, ctx)
        self.assertIn("unsupported file type", ctx.report.static["capa"]["error"])
        ctx = self._ctx("floss", self.fake_rc0)
        with self.assertRaises(RuntimeError):
            run_plugin(FlossAnalyzer, ctx)
        self.assertIn("error", ctx.report.static["floss"])

    def test_unavailable(self):
        missing = self.tmp.path / "ADAPTTest_static_missing" / "capa.exe"
        for cls, tool in ((CapaAnalyzer, "capa"), (FlossAnalyzer, "floss")):
            with self.subTest(tool=tool):
                ctx = self._ctx(tool, missing)
                if ctx.tools.find(tool):
                    self.skipTest(f"{tool} is installed on this machine")
                plugin = cls(ctx.config)
                ok, reason = plugin.check_available(ctx)
                self.assertFalse(ok)
                self.assertIn(tool, reason.lower())
                with self.assertRaises(PluginUnavailable):
                    plugin.run(ctx)

    def test_applies_to(self):
        ctx = make_ctx(self.tmp.write("s.ps1", "Write-Output 'x'\n"), self.tmp.path)
        self.assertFalse(CapaAnalyzer(ctx.config).applies_to(ctx))
        self.assertFalse(FlossAnalyzer(ctx.config).applies_to(ctx))


if __name__ == "__main__":
    unittest.main()
