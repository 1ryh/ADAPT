"""Tests for the ``hashes`` and ``fileinfo`` static plugins (copies of Windows binaries only)."""

from __future__ import annotations

import hashlib
import json
import re
import unittest
import zlib

from tests.static.helpers import PREFIX, SYSTEM32, TempArea, make_ctx, run_plugin

from adapt.plugins.static.fileinfo import FileInfoAnalyzer, rtlo_display_name
from adapt.plugins.static.hashes import HashesAnalyzer

WHOAMI = SYSTEM32 / "whoami.exe"
OVERLAY = bytes(range(256)) * 32  # 8192 bytes, entropy 8.0


@unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
class HashesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("hashes")
        cls.sample = cls.tmp.copy(WHOAMI)
        cls.data = cls.sample.read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_hash_values(self):
        ctx = make_ctx(self.sample, self.tmp.path)
        run_plugin(HashesAnalyzer, ctx)
        h = ctx.report.static["hashes"]
        for key in ("md5", "sha1", "sha256", "sha512", "crc32", "ssdeep"):
            self.assertIn(key, h)
        self.assertEqual(h["md5"], hashlib.md5(self.data).hexdigest())
        self.assertEqual(h["sha1"], hashlib.sha1(self.data).hexdigest())
        self.assertEqual(h["sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(h["sha512"], hashlib.sha512(self.data).hexdigest())
        self.assertEqual(h["crc32"], f"{zlib.crc32(self.data) & 0xFFFFFFFF:08x}")
        if h["ssdeep"]:  # ppdeep is optional
            self.assertRegex(h["ssdeep"], r"^\d+:[^:]+:[^:]+$")
        self.assertEqual(ctx.report.iocs, [])
        json.dumps(h)

    def test_keeps_existing_keys_and_ssdeep_option(self):
        ctx = make_ctx(self.sample, self.tmp.path, {"plugins.hashes.ssdeep": False})
        ctx.report.static["hashes"] = {"imphash": "0" * 32}
        run_plugin(HashesAnalyzer, ctx)
        h = ctx.report.static["hashes"]
        self.assertEqual(h["imphash"], "0" * 32)
        self.assertEqual(h["ssdeep"], "")
        self.assertEqual(h["md5"], hashlib.md5(self.data).hexdigest())


@unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
class FileInfoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("fileinfo")
        cls.pe = cls.tmp.copy(WHOAMI)
        cls.overlay = cls.tmp.write("whoami_overlay.exe", WHOAMI.read_bytes() + OVERLAY)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _run(self, path, name=None):
        ctx = make_ctx(path, self.tmp.path)
        if name:  # simulate the submitted file name
            ctx.report.sample.name = name
        run_plugin(FileInfoAnalyzer, ctx)
        info = ctx.report.static["fileinfo"]
        json.dumps(info)
        return ctx, info

    def test_plain_pe(self):
        _, info = self._run(self.pe)
        for key in ("size", "entropy", "file_type", "category", "mime", "extension", "extension_mismatch",
                    "is_64bit", "is_dotnet", "magic_hex", "overlay"):
            self.assertIn(key, info)
        self.assertEqual(info["category"], "pe_exe")
        self.assertEqual(info["extension"], ".exe")
        self.assertTrue(info["is_64bit"])
        self.assertFalse(info["is_dotnet"])
        self.assertFalse(info["extension_mismatch"])
        self.assertTrue(info["magic_hex"].startswith("4d5a"))
        self.assertEqual(info["overlay"]["size"], 0)
        self.assertEqual(info["size"], self.pe.stat().st_size)
        self.assertTrue(0 < info["entropy"] <= 8)
        self.assertTrue(1 <= len(info["entropy_profile"]) <= 64)

    def test_overlay(self):
        _, info = self._run(self.overlay)
        ov = info["overlay"]
        self.assertEqual(ov["size"], len(OVERLAY))
        self.assertEqual(ov["offset"], WHOAMI.stat().st_size)
        self.assertGreater(ov["entropy"], 7.9)

    def test_rtlo_name(self):
        # Files named "...<RLO>fdp.exe" cannot even be opened on hosts whose AV blocks RLO executables,
        # so the name is simulated on a normal copy.
        ctx, info = self._run(self.pe, PREFIX + "invoice\u202efdp.exe")
        self.assertTrue(info["rtlo"])
        self.assertTrue(info["extension_mismatch"])
        self.assertTrue(info["display_name"].endswith(".pdf"))
        self.assertEqual(info["deceptive_extension"], ".pdf")
        ids = [f.id for f in ctx.report.findings]
        self.assertIn("STATIC-fileinfo-rtlo", ids)
        self.assertEqual(rtlo_display_name("a\u202efdp.exe"), "aexe.pdf")

    def test_double_extension(self):
        path = self.tmp.write("report.pdf.exe", WHOAMI.read_bytes())
        ctx, info = self._run(path)
        self.assertEqual(info["double_extension"], ".pdf.exe")
        self.assertTrue(info["extension_mismatch"])
        self.assertIn("STATIC-fileinfo-double_extension", [f.id for f in ctx.report.findings])

    def test_content_extension_mismatch(self):
        _, info = self._run(self.tmp.write("text_named.exe", "just some text\r\n" * 20))
        self.assertTrue(info["extension_mismatch"])
        self.assertTrue(any("non-PE" in r for r in info["extension_mismatch_reasons"]))
        _, info = self._run(self.tmp.copy(WHOAMI, PREFIX + "pe_named.txt"))
        self.assertTrue(info["extension_mismatch"])
        self.assertEqual(info["category"], "pe_exe")
        self.assertTrue(any(re.search(r"PE content", r) for r in info["extension_mismatch_reasons"]))

    def test_no_findings_for_normal_name(self):
        ctx, _ = self._run(self.pe)
        self.assertFalse([f for f in ctx.report.findings if f.id.startswith("STATIC-fileinfo-")])


if __name__ == "__main__":
    unittest.main()
