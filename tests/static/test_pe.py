"""Tests for the ``pe`` static plugin (copies of Windows / .NET Framework binaries only)."""

from __future__ import annotations

import json
import time
import unittest

import pefile

from tests.static.helpers import SYSTEM32, SYSWOW64, TempArea, find_dotnet_assembly, make_ctx, run_plugin

from adapt.plugins.static.pe import PEAnalyzer
from adapt.plugins.static.strings import StringsAnalyzer

WHOAMI = SYSTEM32 / "whoami.exe"
FIND32 = SYSWOW64 / "find.exe"
KERNEL32 = SYSTEM32 / "kernel32.dll"
CONTRACT_KEYS = ("machine", "is_64bit", "is_dll", "is_driver", "is_dotnet", "subsystem", "compile_timestamp",
                 "entry_point", "entry_section", "image_base", "checksum", "sections", "imports", "import_count",
                 "suspicious_imports", "exports", "dll_name", "resources", "version_info", "signature",
                 "rich_header", "tls_callbacks", "packers", "anomalies", "imphash", "pdb_path")
SECTION_KEYS = ("name", "virtual_address", "virtual_size", "raw_size", "entropy", "characteristics", "flags",
                "suspicious")


class PETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TempArea("pe")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _run(self, path, overrides=None):
        ctx = make_ctx(path, self.tmp.path, overrides)
        plugin = PEAnalyzer(ctx.config)
        self.assertTrue(plugin.applies_to(ctx))
        start = time.perf_counter()
        plugin.run(ctx)
        elapsed = time.perf_counter() - start
        info = ctx.report.static["pe"]
        json.dumps(info)
        return ctx, info, elapsed

    @unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
    def test_whoami_64bit(self):
        sample = self.tmp.copy(WHOAMI)
        ctx, info, _ = self._run(sample)
        for key in CONTRACT_KEYS:
            self.assertIn(key, info)
        self.assertEqual(info["machine"], "AMD64")
        self.assertTrue(info["is_64bit"])
        self.assertFalse(info["is_dll"])
        self.assertFalse(info["is_driver"])
        self.assertFalse(info["is_dotnet"])
        self.assertEqual(info["entry_section"], ".text")
        self.assertTrue(info["checksum"]["valid"])
        self.assertGreater(info["import_count"], 10)
        self.assertIn("kernel32.dll", [d.lower() for d in info["imports"]])
        for section in info["sections"]:
            for key in SECTION_KEYS:
                self.assertIn(key, section)
        self.assertFalse(info["packers"])
        self.assertFalse(info["signature"]["present"])  # catalog signed, no embedded signature
        self.assertTrue(info["version_info"])
        self.assertTrue(info["rich_header"])
        # imphash: same value as pefile, also written into the hashes block
        expected = pefile.PE(data=sample.read_bytes()).get_imphash()  # data=: no mmap lock on the copy
        self.assertRegex(info["imphash"], r"^[0-9a-f]{32}$")
        self.assertEqual(info["imphash"], expected)
        self.assertEqual(ctx.report.static["hashes"]["imphash"], expected)
        self.assertTrue(info["pdb_path"].lower().endswith("whoami.pdb"))
        pdb = [i for i in ctx.report.iocs if i.type == "pdb_path"]
        self.assertEqual(len(pdb), 1)
        self.assertIn("static:pe", pdb[0].sources)
        self.assertIsInstance(ctx.shared["pe"], pefile.PE)
        self.assertIsInstance(ctx.shared["pe_imports"], dict)

    @unittest.skipUnless(FIND32.is_file(), "SysWOW64\\find.exe not available")
    def test_find_32bit(self):
        _, info, _ = self._run(self.tmp.copy(FIND32, "ADAPTTest_static_find32.exe"))
        self.assertEqual(info["machine"], "I386")
        self.assertFalse(info["is_64bit"])
        self.assertFalse(info["is_dll"])
        self.assertGreater(info["import_count"], 0)

    def test_dotnet(self):
        src = find_dotnet_assembly()
        if src is None:
            self.skipTest(".NET Framework assembly not found")
        ctx, info, _ = self._run(self.tmp.copy(src))
        self.assertTrue(info["is_dotnet"])
        self.assertTrue(info["is_dll"])
        self.assertTrue(ctx.report.static["pe"]["imports"])  # mscoree.dll!_CorDllMain

    @unittest.skipUnless(WHOAMI.is_file(), "whoami.exe not available")
    def test_overlay_anomaly(self):
        sample = self.tmp.write("whoami_overlay.exe", WHOAMI.read_bytes() + bytes(range(256)) * 16)
        _, info, _ = self._run(sample)
        self.assertTrue(any(a.startswith("overlay:") for a in info["anomalies"]), info["anomalies"])

    @unittest.skipUnless(KERNEL32.is_file(), "kernel32.dll not available")
    def test_kernel32_exports_and_speed(self):
        ctx, info, pe_time = self._run(self.tmp.copy(KERNEL32))
        self.assertTrue(info["is_dll"])
        self.assertEqual(info["dll_name"].lower(), "kernel32.dll")
        self.assertGreater(len(info["exports"]), 500)
        self.assertIn("CreateFileW", ctx.shared["pe_exports"])
        self.assertLess(pe_time, 10)
        start = time.perf_counter()
        run_plugin(StringsAnalyzer, ctx)
        self.assertLess(time.perf_counter() - start, 10)
        self.assertGreater(ctx.report.static["strings"]["total"], 1000)

    @unittest.skipUnless(KERNEL32.is_file(), "kernel32.dll not available")
    def test_caps(self):
        _, info, _ = self._run(self.tmp.copy(KERNEL32, "ADAPTTest_static_k32caps.dll"),
                               {"plugins.pe.max_exports": 10})
        self.assertLessEqual(len(info["exports"]), 10)

    def test_not_applicable_to_text(self):
        ctx = make_ctx(self.tmp.write("note.txt", "hello world\r\n"), self.tmp.path)
        self.assertFalse(PEAnalyzer(ctx.config).applies_to(ctx))

    def test_truncated_pe(self):
        sample = self.tmp.write("truncated.exe", WHOAMI.read_bytes()[:1024] if WHOAMI.is_file() else b"MZ" + b"\0" * 62)
        ctx = make_ctx(sample, self.tmp.path)
        plugin = PEAnalyzer(ctx.config)
        if not plugin.applies_to(ctx):
            return
        try:
            plugin.run(ctx)
        except Exception as exc:  # a clean error message is fine, a crash inside pefile handling is not
            self.assertIsInstance(exc, (RuntimeError, ValueError, pefile.PEFormatError))
        else:
            json.dumps(ctx.report.static.get("pe", {}))


if __name__ == "__main__":
    unittest.main()
