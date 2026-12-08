"""Tests for the ``script`` static plugin (generated benign obfuscated scripts, never executed)."""

from __future__ import annotations

import json
import unittest

from tests.static.helpers import SYSTEM32, TempArea, make_ctx, run_plugin
from tests.static.script_samples import MARKER_DOMAIN, MARKER_URL, SAMPLES

from adapt.plugins.static.script import ScriptAnalyzer

EXPECTED = {
    "ps1": ("powershell", ["base64_encodedcommand", "base64+gzip", "format_operator"],
            ["encoded_command", "compressed_payload", "format_operator"]),
    "vbs": ("vbscript", ["char_codes+string_concat+string_reversal"], ["char_code_encoding", "string_reversal"]),
    "js": ("jscript", ["char_codes", "eval_string", "string_reversal"], ["char_code_encoding", "dynamic_execution"]),
    "bat": ("batch", ["caret_removal+batch_variables", "base64_encodedcommand"],
            ["caret_obfuscation", "variable_substitution", "encoded_command"]),
    "hta": ("hta", ["char_codes+string_concat"], ["char_code_encoding"]),
}
BENIGN_PS1 = (
    "# ADAPT test script (benign)\r\n"
    "param([string]$Folder = $env:TEMP)\r\n"
    "$items = Get-ChildItem -Path $Folder -Filter '*.log' -ErrorAction SilentlyContinue\r\n"
    "foreach ($i in $items) {\r\n"
    "    Write-Output ($i.Name + ' ' + $i.Length)\r\n"
    "}\r\n"
)


class ScriptSamplesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("script")
        cls.paths = {key: cls.tmp.write(name, fn()) for key, (name, fn) in SAMPLES.items()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _run(self, key, overrides=None):
        ctx = make_ctx(self.paths[key], self.tmp.path, overrides)
        plugin = ScriptAnalyzer(ctx.config)
        self.assertTrue(plugin.applies_to(ctx))
        plugin.run(ctx)
        result = ctx.report.static["script"]
        json.dumps(result)
        return ctx, result

    def test_samples(self):
        for key, (language, methods, indicators) in EXPECTED.items():
            with self.subTest(sample=key):
                ctx, r = self._run(key)
                self.assertEqual(ctx.sample.category, f"script_{key}")
                for field in ("language", "line_count", "obfuscation_indicators", "decoded_layers",
                              "suspicious_tokens"):
                    self.assertIn(field, r)
                self.assertEqual(r["language"], language)
                text = SAMPLES[key][1]()
                self.assertEqual(r["line_count"], len(text.splitlines()))
                self.assertEqual([layer["method"] for layer in r["decoded_layers"]], methods)
                for ind in indicators:
                    self.assertIn(ind, r["obfuscation_indicators"])
                self.assertIn(MARKER_URL, r["decoded_layers"][-1]["content"])
                for layer in r["decoded_layers"]:
                    self.assertTrue(layer["content"])
                    self.assertIn("depth", layer)
                # IOCs from the decoded layers
                iocs = {(i.type, i.value): i for i in ctx.report.iocs}
                for ioc_key in (("url", MARKER_URL), ("domain", MARKER_DOMAIN)):
                    self.assertIn(ioc_key, iocs)
                    self.assertIn("static:script", iocs[ioc_key].sources)
                # one command event per decoded layer
                decoded_events = [c for c in ctx.report.commands if "decoded" in c.tags]
                self.assertEqual(len(decoded_events), len(methods))
                for c in ctx.report.commands:
                    self.assertEqual(c.kind, "script_static")
                    self.assertEqual(c.source, "script")
                    self.assertTrue(c.interpreter)

    def test_powershell_layers(self):
        _, r = self._run("ps1")
        layers = r["decoded_layers"]
        self.assertIn("FromBase64String", layers[0]["content"])
        self.assertIn("-f 'http://adapt','test.invalid/a.exe'", layers[1]["content"])
        self.assertIn("$u = 'http://adapttest.invalid/a.exe'", layers[2]["content"])
        self.assertIn("EncodedCommand", r["suspicious_tokens"])

    def test_batch_lines(self):
        ctx, _ = self._run("bat")
        lines = [c for c in ctx.report.commands if c.tags == ["batch_line"]]
        self.assertGreaterEqual(len(lines), 4)
        self.assertTrue(any(c.decoded == "echo " + MARKER_URL for c in lines))
        self.assertTrue(all(c.interpreter == "cmd.exe" for c in lines))
        ps = [c for c in ctx.report.commands if "base64_encodedcommand" in c.tags]
        self.assertEqual(ps[0].interpreter, "powershell.exe")
        ctx, _ = self._run("bat", {"plugins.script.max_batch_commands": 2})
        self.assertEqual(len([c for c in ctx.report.commands if c.tags == ["batch_line"]]), 2)

    def test_max_layers(self):
        _, r = self._run("ps1", {"plugins.script.max_layers": 1})
        self.assertEqual([layer["method"] for layer in r["decoded_layers"]], ["base64_encodedcommand"])
        self.assertTrue(r["layers_truncated"])

    def test_max_layer_chars(self):
        big = "Write-Output 'ADAPT test " + "x" * 3000 + "'\n" + MARKER_URL + "\n"
        enc = __import__("base64").b64encode(big.encode("utf-16-le")).decode()
        path = self.tmp.write("big.ps1", "powershell -NoProfile -EncodedCommand " + enc + "\n")
        ctx = make_ctx(path, self.tmp.path, {"plugins.script.max_layer_chars": 1000})
        run_plugin(ScriptAnalyzer, ctx)
        layer = ctx.report.static["script"]["decoded_layers"][0]
        self.assertEqual(len(layer["content"]), 1000)
        self.assertTrue(layer["truncated"])
        self.assertEqual(layer["length"], len(big))

    def test_no_iocs_option(self):
        ctx, _ = self._run("vbs", {"plugins.script.extract_iocs": False})
        self.assertEqual(ctx.report.iocs, [])

    def test_benign_script(self):
        ctx = make_ctx(self.tmp.write("benign.ps1", BENIGN_PS1), self.tmp.path)
        run_plugin(ScriptAnalyzer, ctx)
        r = ctx.report.static["script"]
        self.assertEqual(r["decoded_layers"], [])
        self.assertEqual(r["obfuscation_indicators"], [])
        self.assertEqual(ctx.report.iocs, [])

    def test_system_scripts_have_no_layers(self):
        for name in ("winrm.vbs", "slmgr.vbs", "Printing_Admin_Scripts\\en-US\\prnmngr.vbs"):
            src = SYSTEM32 / name
            if not src.is_file():
                continue
            with self.subTest(script=name):
                ctx = make_ctx(self.tmp.copy(src), self.tmp.path)
                run_plugin(ScriptAnalyzer, ctx)
                self.assertEqual(ctx.report.static["script"]["decoded_layers"], [])

    def test_applies_to(self):
        ctx = make_ctx(self.tmp.write("plain.txt", "Write-Output 'hello'\n"), self.tmp.path)
        self.assertFalse(ScriptAnalyzer(ctx.config).applies_to(ctx))
        ctx = make_ctx(ctx.sample_path, self.tmp.path, {"plugins.script.extra_categories": [ctx.sample.category]})
        self.assertTrue(ScriptAnalyzer(ctx.config).applies_to(ctx))
        exe = SYSTEM32 / "whoami.exe"
        if exe.is_file():
            ctx = make_ctx(self.tmp.copy(exe), self.tmp.path)
            self.assertFalse(ScriptAnalyzer(ctx.config).applies_to(ctx))


if __name__ == "__main__":
    unittest.main()
