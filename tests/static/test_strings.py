"""Tests for the ``strings`` static plugin (synthetic blob with benign indicator strings + a whoami copy)."""

from __future__ import annotations

import json
import os
import unittest

from tests.static.helpers import SYSTEM32, TempArea, make_ctx, run_plugin
from tests.static.string_samples import ASCII_STRINGS, B64_TEXT, MARKER_URL, WIDE_STRINGS, build_blob

from adapt.plugins.static._static_common import extract_all, key_like_domains
from adapt.plugins.static.pe import PEAnalyzer
from adapt.plugins.static.strings import StringsAnalyzer

WHOAMI = SYSTEM32 / "whoami.exe"
INTERESTING_KEYS = ("urls", "ips", "domains", "emails", "registry", "paths", "pdb", "user_agents", "commands",
                    "crypto_wallets", "suspicious_keywords", "base64_decoded")
EXCLUDED = ("This program cannot be run in DOS mode.", "GetProcAddress", "LoadLibraryA", "AAAAAAAAAAAAAAAA",
            "xxxxxxxxxxxxxxx")


class StringsBlobTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("strings")
        cls.data = build_blob()
        cls.sample = cls.tmp.write("blob.bin", cls.data)
        cls.ctx = make_ctx(cls.sample, cls.tmp.path)
        run_plugin(StringsAnalyzer, cls.ctx)
        cls.result = cls.ctx.report.static["strings"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_counts_and_shared(self):
        r = self.result
        self.assertEqual(r["total"], r["ascii"] + r["wide"])
        self.assertGreaterEqual(r["wide"], len(WIDE_STRINGS))
        shared = self.ctx.shared["strings"]
        self.assertEqual(len(shared), r["total"])
        values = {(s, enc) for _, s, enc in shared}
        for s in ASCII_STRINGS:
            self.assertIn((s, "ascii"), values)
        for s in WIDE_STRINGS:
            self.assertIn((s, "wide"), values)
        for off, s, enc in shared:
            raw = s.encode("ascii" if enc == "ascii" else "utf-16-le")
            self.assertEqual(self.data[off:off + len(raw)], raw)
        json.dumps(r)

    def test_interesting(self):
        i = self.result["interesting"]
        for key in INTERESTING_KEYS:
            self.assertIn(key, i)
        self.assertIn(MARKER_URL, i["urls"])
        self.assertIn("http://adapttest.invalid/b.txt", i["urls"])  # hidden in base64
        self.assertIn("adapttest.invalid", i["domains"])
        self.assertIn("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", i["registry"])
        self.assertIn("C:\\build\\ADAPTTest\\Release\\adapttest_payload.pdb", i["pdb"])
        self.assertTrue(any("ADAPTTest/1.0" in ua for ua in i["user_agents"]))
        self.assertTrue(any(c.startswith("cmd.exe /c whoami") for c in i["commands"]))
        self.assertIn("%APPDATA%\\ADAPTTest\\updater.exe", i["paths"])
        self.assertIn("Global\\ADAPTTest_Mutex_7f3a", i["named_objects"])
        self.assertIn("persistence", i["suspicious_keywords"])
        self.assertIn("VirtualAllocEx", i["api_strings"].get("injection", []))
        decoded = [b for b in i["base64_decoded"] if b["decoded"] == B64_TEXT]
        self.assertEqual(len(decoded), 1)
        self.assertTrue(decoded[0]["encoded"])

    def test_rule_candidates(self):
        cands = self.result["rule_candidates"]
        self.assertTrue(cands)
        self.assertLessEqual(len(cands), 60)
        scores = [c["score"] for c in cands]
        self.assertEqual(scores, sorted(scores, reverse=True))
        values = [c["value"] for c in cands]
        self.assertEqual(len(values), len(set(values)))
        for c in cands:
            self.assertEqual(set(("value", "encoding", "offset", "score", "reason")) - set(c), set())
            self.assertTrue(6 <= len(c["value"]) <= 128, c["value"])
            self.assertIn(c["encoding"], ("ascii", "wide"))
            self.assertTrue(c["reason"])
        for bad in EXCLUDED:
            self.assertNotIn(bad, values)
        self.assertEqual(values[0], MARKER_URL)
        for good in ("Global\\ADAPTTest_Mutex_7f3a", "User=%s Host=%s Id=%08X", "\\\\.\\pipe\\adapttest_pipe_42"):
            self.assertIn(good, values)
        pipe = next(c for c in cands if c["value"] == "\\\\.\\pipe\\adapttest_pipe_42")
        self.assertEqual(pipe["encoding"], "wide")

    def test_iocs(self):
        iocs = {(i.type, i.value): i for i in self.ctx.report.iocs}
        for key in (("url", MARKER_URL), ("domain", "adapttest.invalid"),
                    ("registry_key", "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                    ("pdb_path", "C:\\build\\ADAPTTest\\Release\\adapttest_payload.pdb"),
                    ("file_path", "%APPDATA%\\ADAPTTest\\updater.exe")):
            self.assertIn(key, iocs)
            self.assertIn("static:strings", iocs[key].sources)
            self.assertIn(iocs[key].confidence, ("low", "medium"))
        self.assertTrue(any(t == "user_agent" for t, _ in iocs))
        # paths that do not look like dropped executables are not file_path indicators
        self.assertNotIn(("file_path", "%TEMP%\\adapttest_out.txt"), iocs)

    def test_strings_artifact(self):
        arts = [a for a in self.ctx.report.artifacts if a.path.endswith("strings.txt")]
        self.assertEqual(len(arts), 1)
        self.assertTrue(os.path.isfile(arts[0].path))
        with open(arts[0].path, encoding="utf-8") as fh:
            self.assertIn(MARKER_URL, fh.read())

    def test_options(self):
        ctx = make_ctx(self.sample, self.tmp.path, {"plugins.strings.max_candidates": 3,
                                                    "plugins.strings.save_strings": False})
        run_plugin(StringsAnalyzer, ctx)
        self.assertEqual(len(ctx.report.static["strings"]["rule_candidates"]), 3)
        self.assertFalse(ctx.report.artifacts)
        ctx = make_ctx(self.sample, self.tmp.path, {"plugins.strings.max_candidates": 0,
                                                    "plugins.strings.min_length": 20})
        run_plugin(StringsAnalyzer, ctx)
        r = ctx.report.static["strings"]
        self.assertEqual(r["rule_candidates"], [])
        self.assertTrue(all(len(s) >= 20 for _, s, _ in ctx.shared["strings"]))

    def test_whitelisted_domain(self):
        blob = b"\x00" * 16 + b"http://www.microsoft.com/pkiops/certs/ADAPTTest.crt" + b"\x00" * 16
        ctx = make_ctx(self.tmp.write("wl.bin", blob), self.tmp.path)
        run_plugin(StringsAnalyzer, ctx)
        for ioc in ctx.report.iocs:
            if ioc.type in ("domain", "url") and "microsoft.com" in ioc.value:
                self.assertTrue(ioc.whitelisted, ioc.value)

    def test_key_like_domains(self):
        # INI/env style keys and property assignments are not network indicators
        text = "SIGN.MEDIA=%X %s\nconfig.app=1\nadapttest-key.com=1 see adapttest-key.com/x\nadapttest-host.com\n"
        self.assertEqual(key_like_domains(text, ["sign.media", "config.app", "adapttest-key.com",
                                                 "adapttest-host.com"]), {"sign.media", "config.app"})
        found = extract_all(text)
        self.assertNotIn("sign.media", found["domain"])
        self.assertIn("adapttest-host.com", found["domain"])
        self.assertIn("adapttest-key.com", found["domain"])


@unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
class StringsPETest(unittest.TestCase):
    def test_whoami(self):
        tmp = TempArea("strings_pe")
        try:
            ctx = make_ctx(tmp.copy(WHOAMI), tmp.path)
            run_plugin(PEAnalyzer, ctx)
            run_plugin(StringsAnalyzer, ctx)
            r = ctx.report.static["strings"]
            self.assertGreater(r["total"], 50)
            self.assertGreater(r["wide"], 0)
            imported = {f for funcs in ctx.shared["pe_imports"].values() for f in funcs}
            values = [c["value"] for c in r["rule_candidates"]]
            self.assertFalse(imported & set(values))
            self.assertNotIn("This program cannot be run in DOS mode.", values)
            json.dumps(r)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
