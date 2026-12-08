"""Tests for the dropped_files post-processor (fake copies, mocked YARA helper)."""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _post_fixtures import cleanup, make_ctx, run_plugin  # noqa: E402

from adapt.core.models import FileEvent, ProcessInfo  # noqa: E402
from adapt.plugins.post.dropped_files import DroppedFiles, _rule_names  # noqa: E402

YARA_MODULE = "adapt.plugins.static.yara_scan"


def fake_pe_header() -> bytes:
    """512 bytes of a non-functional PE32 header (identification only - nothing runnable)."""
    head = bytearray(512)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x40)
    head[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HH", head, 0x44, 0x14C, 1)
    struct.pack_into("<H", head, 0x40 + 0x16, 0x0102)
    struct.pack_into("<H", head, 0x58, 0x10B)
    struct.pack_into("<H", head, 0x58 + 0x44, 3)
    return bytes(head)


def yara_module(func) -> types.ModuleType:
    mod = types.ModuleType(YARA_MODULE)
    mod.scan_file = func
    return mod


class DroppedFilesTest(unittest.TestCase):
    def setUp(self):
        self.ctx = ctx = make_ctx()
        ctx.execution.root_pid = 100
        drop_dir = ctx.artifacts_dir / "dropped"
        drop_dir.mkdir(parents=True, exist_ok=True)
        self.exe_copy = drop_dir / "0001_ADAPTTest_post_drop.exe.bin"
        self.exe_copy.write_bytes(fake_pe_header())
        self.ps_copy = drop_dir / "0002_ADAPTTest_post_drop.ps1"
        self.ps_copy.write_text("Write-Output 'ADAPTTest_post'\n", encoding="utf-8")
        self.txt_copy = drop_dir / "0003_ADAPTTest_post_note.txt"
        self.txt_copy.write_text("ADAPTTest_post note\n", encoding="utf-8")
        self.exe_path = os.path.expandvars(r"%TEMP%\ADAPTTest_post_drop.exe")
        self.ps_path = os.path.expandvars(r"%APPDATA%\ADAPTTest_post_drop.ps1")
        self.txt_path = os.path.expandvars(r"%TEMP%\ADAPTTest_post_note.txt")
        self.ev_exe = FileEvent("created", self.exe_path, pid=100, attributed=True, dropped_copy=str(self.exe_copy))
        # relative copy path (resolved against the output folder)
        self.ev_ps = FileEvent("created", self.ps_path, pid=100, dropped_copy="artifacts/dropped/" + self.ps_copy.name)
        self.ev_txt = FileEvent("created", self.txt_path, pid=100, dropped_copy=str(self.txt_copy))
        self.ev_noise = FileEvent("created", r"C:\Windows\Prefetch\ADAPTTEST_POST.EXE-1.pf", noise=True,
                                  dropped_copy=str(drop_dir / "0004_noise.pf"))
        self.ev_missing = FileEvent("modified", os.path.expandvars(r"%TEMP%\ADAPTTest_post_gone.dat"), pid=100,
                                    dropped_copy=str(drop_dir / "0005_missing.dat"))
        self.ev_plain = FileEvent("created", os.path.expandvars(r"%TEMP%\ADAPTTest_post_nocopy.txt"), pid=100)
        ctx.report.files += [self.ev_exe, self.ev_ps, self.ev_txt, self.ev_noise, self.ev_missing, self.ev_plain]
        ctx.report.processes += [
            ProcessInfo(pid=100, name="ADAPTTest_post.exe", image=ctx.sample_path, in_tree=True, is_root=True),
            ProcessInfo(pid=200, ppid=100, name="ADAPTTest_post_drop.exe", image=self.exe_path.upper(), in_tree=True),
            ProcessInfo(pid=300, ppid=100, name="powershell.exe", in_tree=True,
                        command_line=f'powershell.exe -ExecutionPolicy Bypass -File "{self.ps_path}"'),
            ProcessInfo(pid=999, name="notepad.exe", command_line=f"notepad.exe {self.txt_path}", in_tree=False),
        ]
        self.calls: list = []

    def tearDown(self):
        cleanup(self.ctx)

    def _scan_ok(self, path):
        self.calls.append(path)
        return [{"rule": "ADAPTTest_post_rule", "tags": []}] if path.endswith(".bin") else []

    def _entries(self):
        return {Path(e["copy"]).name: e for e in self.ctx.report.dynamic["dropped_files"]}

    def test_hashes_types_and_execution(self):
        with mock.patch.dict(sys.modules, {YARA_MODULE: yara_module(self._scan_ok)}):
            run_plugin(DroppedFiles, self.ctx)
        entries = self._entries()
        self.assertEqual(len(entries), 4, "noise and copy-less events are skipped, missing copies listed")
        exe = entries[self.exe_copy.name]
        data = fake_pe_header()
        self.assertEqual(exe["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(exe["md5"], hashlib.md5(data).hexdigest())
        self.assertEqual(exe["sha1"], hashlib.sha1(data).hexdigest())
        self.assertEqual(exe["size"], 512)
        self.assertEqual(exe["category"], "pe_exe")
        self.assertIn("PE32", exe["file_type"])
        self.assertTrue(exe["is_executable"])
        self.assertTrue(exe["executed"], "a tree process image equals the dropped path")
        self.assertTrue(exe["attributed"])
        self.assertEqual(exe["path"], self.exe_path)
        self.assertEqual(exe["yara"], ["ADAPTTest_post_rule"])
        self.assertEqual(self.ev_exe.sha256, exe["sha256"], "the FileEvent is enriched too")
        self.assertTrue(self.ev_exe.is_executable)

        ps = entries[self.ps_copy.name]
        self.assertEqual(ps["category"], "script_ps1")
        self.assertTrue(ps["is_executable"])
        self.assertTrue(ps["executed"], "a tree process command line references the path")
        self.assertEqual(ps["yara"], [])

        txt = entries[self.txt_copy.name]
        self.assertFalse(txt["is_executable"])
        self.assertFalse(txt["executed"], "processes outside the tree do not count")

        missing = entries["0005_missing.dat"]
        self.assertEqual(missing["sha256"], "")
        self.assertEqual(missing["size"], 0)
        self.assertEqual(len(self.calls), 3, "only existing copies are scanned")
        for path in self.calls:
            self.assertTrue(path.startswith(str(self.ctx.output_dir)), "the copy is scanned, never the original")
        for e in entries.values():
            self.assertEqual({"path", "copy", "size", "md5", "sha1", "sha256", "file_type", "is_executable",
                              "executed", "yara"} - set(e), set())

    def test_yara_unavailable(self):
        with mock.patch.dict(sys.modules, {YARA_MODULE: None}):
            run_plugin(DroppedFiles, self.ctx)
        self.assertTrue(all(e["yara"] == [] for e in self._entries().values()))
        self.assertEqual(len(self._entries()), 4)

    def test_yara_failure_disables_scanner(self):
        def broken(path):
            self.calls.append(path)
            raise RuntimeError("ADAPTTest_post broken rules")

        with mock.patch.dict(sys.modules, {YARA_MODULE: yara_module(broken)}):
            run_plugin(DroppedFiles, self.ctx)
        self.assertEqual(len(self.calls), 1, "scanner disabled after the first failure")
        self.assertEqual(len(self._entries()), 4)

    def test_yara_option_off_and_ctx_signature(self):
        def two_args(path, ctx):
            self.calls.append(path)
            return {"matches": [{"rule": "ADAPTTest_post_ctx"}]}

        with mock.patch.dict(sys.modules, {YARA_MODULE: yara_module(two_args)}):
            run_plugin(DroppedFiles, self.ctx, yara_scan=False)
            self.assertEqual(self.calls, [])
            run_plugin(DroppedFiles, self.ctx)
        self.assertEqual(self._entries()[self.txt_copy.name]["yara"], ["ADAPTTest_post_ctx"])

    def test_include_noise_and_max_files(self):
        with mock.patch.dict(sys.modules, {YARA_MODULE: None}):
            run_plugin(DroppedFiles, self.ctx, include_noise=True)
            self.assertEqual(len(self._entries()), 5)
            run_plugin(DroppedFiles, self.ctx, max_files=2)
            self.assertEqual(len(self._entries()), 2)
        self.assertTrue(any("dropped_files" in w for w in self.ctx.report.warnings))

    def test_rule_names(self):
        match = types.SimpleNamespace(rule="ADAPTTest_post_obj")
        self.assertEqual(_rule_names([match, "b", {"name": "c"}, "b"]), ["ADAPTTest_post_obj", "b", "c"])
        self.assertEqual(_rule_names(None), [])
        self.assertEqual(_rule_names({"rule": "x"}), ["x"])


class StaticOnlyTest(unittest.TestCase):
    def test_no_dynamic_no_key(self):
        ctx = make_ctx()
        try:
            run_plugin(DroppedFiles, ctx)
            self.assertNotIn("dropped_files", ctx.report.dynamic)
            ctx.execution.root_pid = 4
            run_plugin(DroppedFiles, ctx)
            self.assertEqual(ctx.report.dynamic["dropped_files"], [])
        finally:
            cleanup(ctx)


if __name__ == "__main__":
    unittest.main()
