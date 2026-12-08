"""Tests for importing the guest's results into the host report (adapt/core/vm/importer.py).

Everything in the VM's output folder is untrusted input, so these tests feed the importer broken, oversized and
unusual data and check that the host report stays consistent and that no file outside the analysis folder is
read, linked to or overwritten.

Covered:

* coercion helpers - strings, integers, floats, booleans, unions, lists, dicts, dataclasses, the nesting limit;
* ``apply_to_field`` - dotted field specifications with list markers;
* ``GuestImporter`` construction - empty prefix, limits, initial statistics;
* ``_load`` - missing file, folder instead of a file, size limit, invalid JSON / UTF-8, absurd nesting,
  JSON that is not an object;
* artifact copying - mapping, ``.infected`` for unknown extensions, name collisions (``_vm1``), running out of
  names (the existing file stays untouched), a destination that appears during the copy, a file that grows or
  is swapped during the copy, size / count / entry limits, links and junctions, deep folders, file names;
* path rewriting - copied artifacts, other paths below the guest result folder, ``..`` and line breaks, the
  prefix inside longer text, case and slash variations, truncation, non-finite numbers, the depth limit;
* ``_validate_paths`` - artifact path fields outside the analysis folder or naming missing files are cleared,
  artifacts without a path are dropped;
* merge - the complete simulated guest report, merging into existing results, wrong types, sections of the
  wrong type, ``dynamic.vm``, static / unknown plugin statuses, error / warning caps and the ``VM:`` prefix,
  the guest computer in ``meta.host`` (the host in ``meta.analysis_host``), guest tool paths, execution
  details, the staged sample path, the timeline;
* text that UTF-8 cannot encode (lone surrogates) in values, keys and file names, and non-finite or huge
  numbers - the merged report must always serialise.

Nothing here starts a VM; all files live in throw-away temp folders.

Run with::

    python -m unittest tests.core.test_vm_importer -v
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import typing
import unittest
from pathlib import Path
from typing import Optional
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt.core.models import DnsRecord, HttpRequest, ProcessInfo  # noqa: E402
from adapt.core.vm import importer as I  # noqa: E402
from adapt.core.vm.exchange import REPORT_FILE  # noqa: E402

PREFIX = F.GUEST_OUT + r"\result"
GUEST_ART = PREFIX + r"\artifacts"
KNOWN = set(F.DYNAMIC_PLUGINS)


def tearDownModule() -> None:
    F.cleanup()


def job_for(ctx) -> dict:
    """The parts of job.json that F.guest_report_dict needs."""
    s = ctx.report.sample
    keys = ("name", "size", "md5", "sha1", "sha256", "file_type", "category", "extension", "mime")
    return {"analysis_id": ctx.report.meta["analysis_id"], "sample": {k: getattr(s, k) for k in keys}}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = F.temp_dir("imp")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = F.make_config(self.tmp)
        self.ctx = F.make_ctx(self.tmp, self.cfg)
        self.result = self.tmp / "exchange" / "out" / "result"
        self.result.mkdir(parents=True)
        self.art = self.result / "artifacts"
        self.host_art = Path(self.ctx.artifacts_dir).resolve()
        self.statuses: list[tuple] = []
        self.imp: Optional[I.GuestImporter] = None

    def make(self, prefix: str = PREFIX, **kwargs) -> I.GuestImporter:
        kwargs.setdefault("known_dynamic", KNOWN)
        kwargs.setdefault("emit_status", lambda *args: self.statuses.append(args))
        return I.GuestImporter(self.ctx, self.result, prefix, **kwargs)

    def guest_file(self, rel: str, data: bytes = b"data") -> Path:
        path = self.art.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def write_report(self, data) -> Path:
        path = self.result / REPORT_FILE
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(json.dumps(data), encoding="utf-8")   # ensure_ascii: lone surrogates -> \udXXX escapes
        return path

    def run_import(self, data, **kwargs) -> dict:
        path = self.write_report(data)
        self.imp = self.make(**kwargs)
        return self.imp.run(path)

    @staticmethod
    def reasons(stats: dict) -> list[str]:
        return [entry["reason"] for entry in stats["skipped"]]

    def assert_serialisable(self) -> dict:
        data = self.ctx.report.to_dict()
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")  # UnicodeEncodeError / ValueError
        return data


# ======================================================================== coercion
class CoercionTests(unittest.TestCase):
    def test_strings(self):
        self.assertEqual(I._to_str("abc"), "abc")
        self.assertEqual((I._to_str(True), I._to_str(False)), ("true", "false"))
        self.assertEqual((I._to_str(5), I._to_str(2.5)), ("5", "2.5"))
        for value in (None, [], {}, object()):
            with self.subTest(value=value):
                self.assertEqual(I._to_str(value), "")
        with mock.patch.object(I, "MAX_STRING_CHARS", 4):
            self.assertEqual(I._to_str("abcdefgh"), "abcd")

    def test_integers(self):
        cases = [(True, 1), (False, 0), (7, 7), (7.9, 7), (-7.9, -7), ("42", 42), (" 42 ", 42), ("0x10", 16),
                 ("12.7", 12), ("1e3", 1000), ("nan", 0), ("inf", 0), (float("nan"), 0), (float("inf"), 0),
                 ("abc", 0), ("9" * 40, 0), (None, 0), ([1], 0), ({}, 0)]
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(I._to_int(value), expected)
        self.assertEqual(I._to_int(10 ** 30), 2 ** 63 - 1)
        self.assertEqual(I._to_int(-(10 ** 30)), -(2 ** 63))
        self.assertEqual(I._to_int(1e300), 2 ** 63 - 1)

    def test_floats(self):
        cases = [(True, 1.0), (3, 3.0), (2.5, 2.5), ("2.5", 2.5), ("nan", 0.0), ("-inf", 0.0), (float("nan"), 0.0),
                 (float("inf"), 0.0), (10 ** 400, 0.0), ("1" * 60, 0.0), ("x", 0.0), (None, 0.0), ([], 0.0)]
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(I._to_float(value), expected)

    def test_booleans(self):
        for value in (True, 1, 2.5, "1", "true", " YES ", "on"):
            with self.subTest(value=value):
                self.assertIs(I._to_bool(value), True)
        for value in (False, 0, 0.0, "0", "false", "no", "off", "", "maybe", None, [], {}):
            with self.subTest(value=value):
                self.assertIs(I._to_bool(value), False)

    def test_dataclass_fields_are_coerced(self):
        proc = I.coerce_dataclass(ProcessInfo, {"pid": "42", "ppid": 3.7, "name": 5, "in_tree": "false",
                                                "is_root": 1, "sources": "dynamic", "exit_code": "3",
                                                "unknown_field": "ignored"})
        self.assertEqual((proc.pid, proc.ppid, proc.name, proc.in_tree, proc.is_root, proc.sources, proc.exit_code),
                         (42, 3, "5", False, True, [], 3))
        self.assertIsNone(I.coerce_dataclass(ProcessInfo, {"pid": 1, "exit_code": None}).exit_code)
        proc = I.coerce_dataclass(ProcessInfo, {"pid": 1, "sources": [1, "a", None, ["x"]]})
        self.assertEqual(proc.sources, ["1", "a", "", ""])

    def test_missing_required_fields_and_wrong_types_raise(self):
        with self.assertRaises(TypeError):
            I.coerce_dataclass(ProcessInfo, {"name": "no pid"})
        for value in ("text", 5, None, ["pid", 1]):
            with self.subTest(value=value), self.assertRaises(TypeError):
                I.coerce_dataclass(ProcessInfo, value)

    def test_dict_fields(self):
        req = I.coerce_dataclass(HttpRequest, {"method": "GET", "host": "example.com", "uri": "/",
                                               "headers": {"X-Num": 5, "X-Bool": True, 7: "seven"}})
        self.assertEqual(req.headers, {"X-Num": "5", "X-Bool": "true", "7": "seven"})
        req = I.coerce_dataclass(HttpRequest, {"method": "GET", "host": "example.com", "uri": "/", "headers": ["a"]})
        self.assertEqual(req.headers, {})

    def test_lists_of_dataclasses_count_dropped_items(self):
        drops: list[int] = []
        items = I.coerce_list(DnsRecord, [{"query": "a.example"}, {"qtype": "A"}, "text", None,
                                          {"query": "b.example", "answers": "192.0.2.1"}], lambda: drops.append(1))
        self.assertEqual([r.query for r in items], ["a.example", "b.example"])
        self.assertEqual(items[1].answers, [])
        self.assertEqual(len(drops), 3)
        self.assertEqual(I.coerce_list(DnsRecord, {"query": "a.example"}, lambda: drops.append(1)), [])
        self.assertEqual(len(drops), 3)

    def test_list_length_is_capped(self):
        with mock.patch.object(I, "MAX_LIST_ITEMS", 3):
            self.assertEqual(I._coerce(list[int], [1, 2, 3, 4, 5]), [1, 2, 3])
            self.assertEqual(len(I.coerce_list(DnsRecord, [{"query": f"q{i}.example"} for i in range(10)])), 3)

    def test_nesting_deeper_than_the_limit_is_cut_off(self):
        tp, value = int, 1
        for _ in range(I.MAX_DEPTH + 10):
            tp, value = list[tp], [value]
        result = I._coerce(tp, value)          # must not raise
        depth = 0
        while isinstance(result, list) and result:
            result, depth = result[0], depth + 1
        self.assertEqual(result, [])
        self.assertLessEqual(depth, I.MAX_DEPTH + 1)

    def test_unions_and_any(self):
        self.assertIsNone(I._coerce(Optional[int], None))
        self.assertEqual(I._coerce(Optional[int], "5"), 5)
        self.assertEqual(I._coerce(int | None, "6"), 6)
        self.assertEqual(I._coerce(typing.Any, {"kept": [1]}), {"kept": [1]})


class ApplyToFieldTests(unittest.TestCase):
    def test_plain_and_list_fields(self):
        data = {"network": {"pcap_path": "a"},
                "artifacts": [{"path": "b"}, {"kind": "no path"}, "text", {"path": "c"}],
                "dynamic": {"memory": {"dumps": [{"path": "d"}, {"pid": 4}]}}}
        upper = lambda v: v.upper() if isinstance(v, str) else v  # noqa: E731
        for spec in ("network.pcap_path", "artifacts[].path", "dynamic.memory.dumps[].path"):
            I.apply_to_field(data, spec, upper)
        self.assertEqual(data, {"network": {"pcap_path": "A"},
                                "artifacts": [{"path": "B"}, {"kind": "no path"}, "text", {"path": "C"}],
                                "dynamic": {"memory": {"dumps": [{"path": "D"}, {"pid": 4}]}}})

    def test_missing_keys_and_wrong_node_types_are_left_alone(self):
        data = {"network": "text", "dynamic": {"memory": None}}
        calls: list = []
        for spec in ("network.pcap_path", "files[].dropped_copy", "dynamic.memory.dumps[].path"):
            I.apply_to_field(data, spec, lambda v: calls.append(v) or v)
        self.assertEqual(calls, [])
        self.assertEqual(data, {"network": "text", "dynamic": {"memory": None}})

    def test_a_list_field_that_is_not_a_list_is_emptied(self):
        data = {"artifacts": {"path": "C:\\x"}, "dynamic": {"dropped_files": "C:\\y"}}
        I.apply_to_field(data, "artifacts[].path", lambda v: v)
        I.apply_to_field(data, "dynamic.dropped_files[].copy", lambda v: v)
        self.assertEqual(data, {"artifacts": [], "dynamic": {"dropped_files": []}})

    def test_every_artifact_path_field_is_a_valid_spec(self):
        for spec in I.ARTIFACT_PATH_FIELDS:
            with self.subTest(spec=spec):
                tokens = I._parse_field(spec)
                self.assertTrue(tokens and all(name for name, _is_list in tokens))
                self.assertFalse(tokens[-1][1], "the last token must name a value, not a list")


# ======================================================================== importer
class ConstructionTests(_Base):
    def test_an_empty_prefix_is_rejected(self):
        for prefix in ("", "   ", "\\\\", "/"):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                self.make(prefix)

    def test_initial_statistics_and_limits(self):
        imp = self.make(max_import_mb=0, max_files=0)
        self.assertEqual(imp.stats, {"files_copied": 0, "bytes_copied": 0, "files_renamed": 0,
                                     "files_neutralised": 0, "skipped": [], "paths_cleared": 0, "items_dropped": 0})
        self.assertEqual((imp.max_bytes, imp.max_files), (1024 * 1024, 1))
        self.assertEqual(imp.host_root, str(Path(self.ctx.output_dir).resolve()))
        self.assertEqual(imp.artifacts_root, str(self.host_art))
        self.assertEqual(imp.mapping, {})

    def test_a_run_without_artifacts_reports_nothing_copied(self):
        stats = self.run_import({})
        self.assertEqual((stats["files_copied"], stats["skipped"]), (0, []))
        self.assertEqual(list(self.host_art.iterdir()), [])


class LoadTests(_Base):
    def load_error(self, data) -> str:
        with self.assertRaises(I.ImportError_) as caught:
            self.run_import(data)
        return str(caught.exception)

    def test_missing_report(self):
        with self.assertRaises(I.ImportError_) as caught:
            self.make().run(self.result / "missing.json")
        self.assertIn("missing", str(caught.exception))
        self.assertEqual(self.ctx.report.processes, [])

    def test_a_folder_instead_of_a_file(self):
        folder = self.result / "folder.json"
        folder.mkdir()
        with self.assertRaises(I.ImportError_) as caught:
            self.make().run(folder)
        self.assertIn("not a regular file", str(caught.exception))

    def test_size_limit(self):
        with mock.patch.object(I, "MAX_REPORT_BYTES", 16):
            self.assertIn("too large", self.load_error({"warnings": ["x" * 64]}))

    def test_invalid_json(self):
        for raw in (b"{ not json", b"", b"\xff\xfe{}", b'{"a": 1} trailing'):
            with self.subTest(raw=raw):
                self.assertIn("not valid JSON", self.load_error(raw))

    def test_absurd_nesting(self):
        raw = b'{"a":' * 100_000 + b"1" + b"}" * 100_000
        self.assertIn("not valid JSON", self.load_error(raw))

    def test_json_that_is_not_an_object(self):
        for data in ([1, 2], "text", 5, None):
            with self.subTest(data=data):
                self.assertIn("not a JSON object", self.load_error(data))

    def test_invalid_utf8_is_replaced(self):
        self.run_import(b'{"warnings": ["caf\xe9 \xff"]}')
        self.assertEqual(self.ctx.report.warnings, ["VM: caf\ufffd \ufffd"])

    def test_nothing_is_merged_when_loading_fails(self):
        F.write_guest_artifacts(self.result)
        self.load_error(b"[1]")
        self.assertEqual((self.ctx.report.processes, self.ctx.report.artifacts), ([], []))
        self.assertEqual(list(self.host_art.iterdir()), [])      # artifacts are copied only for a loadable report


class ArtifactCopyTests(_Base):
    def test_regular_files_are_copied_and_mapped(self):
        files = {"logs/guest.log": b"log line\r\n", "network/capture.pcapng": F.PCAP_BYTES,
                 "memory/proc_4242.dmp": b"MDMP" + b"\0" * 32}
        for rel, data in files.items():
            self.guest_file(rel, data)
        stats = self.run_import({})
        self.assertEqual((stats["files_copied"], stats["bytes_copied"], stats["files_neutralised"], stats["skipped"]),
                         (3, sum(len(d) for d in files.values()), 0, []))
        for rel, data in files.items():
            dest = self.host_art.joinpath(*rel.split("/"))
            self.assertEqual(dest.read_bytes(), data)
            self.assertEqual(self.imp.mapping["artifacts/" + rel.lower()], str(dest))

    def test_unknown_extensions_are_neutralised(self):
        for rel in ("dropped/tool.exe", "dropped/script.ps1", "dropped/noext", "dropped/notes.txt",
                    "dropped/copy_1a2b3c4d.infected"):
            self.guest_file(rel)
        stats = self.run_import({})
        names = sorted(p.name for p in (self.host_art / "dropped").iterdir())
        self.assertEqual(names, ["copy_1a2b3c4d.infected", "noext.infected", "notes.txt", "script.ps1.infected",
                                 "tool.exe.infected"])
        self.assertEqual(stats["files_neutralised"], 3)
        self.assertEqual(self.imp.mapping["artifacts/dropped/tool.exe"],
                         str(self.host_art / "dropped" / "tool.exe.infected"))

    def test_a_name_collision_gets_a_vm_suffix(self):
        (self.host_art / "logs").mkdir()
        (self.host_art / "dropped").mkdir()
        (self.host_art / "logs" / "guest.log").write_bytes(b"host copy")
        (self.host_art / "dropped" / "tool.exe.infected").write_bytes(b"host copy")
        self.guest_file("logs/guest.log", b"guest copy")
        self.guest_file("dropped/tool.exe", b"guest copy")
        stats = self.run_import({})
        self.assertEqual((self.host_art / "logs" / "guest.log").read_bytes(), b"host copy")
        self.assertEqual((self.host_art / "dropped" / "tool.exe.infected").read_bytes(), b"host copy")
        self.assertEqual((self.host_art / "logs" / "guest_vm1.log").read_bytes(), b"guest copy")
        self.assertEqual((self.host_art / "dropped" / "tool_vm1.exe.infected").read_bytes(), b"guest copy")
        self.assertEqual(stats["files_renamed"], 2)
        self.assertEqual(self.imp.mapping["artifacts/logs/guest.log"], str(self.host_art / "logs" / "guest_vm1.log"))

    def test_running_out_of_names_keeps_the_existing_file(self):
        # Regression: with guest.log and guest_vm1.log ... guest_vm999.log all present, the rename loop ended with
        # dest still naming the existing guest.log; open(dest, "xb") failed and the error handler deleted it.
        logs = self.host_art / "logs"
        logs.mkdir()
        (logs / "guest.log").write_bytes(b"host copy")
        for i in range(1, 1000):
            (logs / f"guest_vm{i}.log").write_bytes(b"")
        self.guest_file("logs/guest.log", b"guest copy")
        stats = self.run_import({})
        self.assertEqual((logs / "guest.log").read_bytes(), b"host copy")
        self.assertEqual((stats["files_copied"], stats["files_renamed"]), (0, 0))
        self.assertIn("too many files with the same name", self.reasons(stats))
        self.assertNotIn("artifacts/logs/guest.log", self.imp.mapping)
        self.assertEqual(len(list(logs.iterdir())), 1000)

    def test_a_destination_that_appears_during_the_copy_is_kept(self):
        # Regression: when open(dest, "xb") raised FileExistsError (the file was created by someone else after the
        # exists() check), the error handler deleted that other file.
        logs = self.host_art / "logs"
        logs.mkdir()
        (logs / "guest.log").write_bytes(b"other writer")
        self.guest_file("logs/guest.log", b"guest copy")
        path = self.write_report({})
        imp = self.make()
        with mock.patch.object(I.Path, "exists", lambda _self, *a, **k: False):
            stats = imp.run(path)
        self.assertEqual((logs / "guest.log").read_bytes(), b"other writer")
        self.assertEqual(stats["files_copied"], 0)
        self.assertTrue(any(r.startswith("copy failed") for r in self.reasons(stats)), stats["skipped"])

    def test_a_file_that_grows_during_the_copy_is_removed(self):
        src = self.guest_file("logs/big.log", b"x" * (2 * 1024 * 1024))
        real = os.lstat(src)
        smaller = os.stat_result((real.st_mode, real.st_ino, real.st_dev, real.st_nlink, real.st_uid, real.st_gid,
                                  10, real.st_atime, real.st_mtime, real.st_ctime))
        imp = self.make(max_import_mb=1)
        imp._copy_file(str(src), ["logs", "big.log"], smaller)
        self.assertFalse((self.host_art / "logs" / "big.log").exists())
        self.assertEqual((imp.stats["files_copied"], imp.stats["bytes_copied"]), (0, 0))
        self.assertEqual(self.reasons(imp.stats), ["copy failed: size limit reached while copying"])

    def test_a_file_swapped_after_the_check_is_skipped(self):
        src = self.guest_file("logs/guest.log", b"guest copy")
        other = self.guest_file("logs/other.log", b"other")
        imp = self.make()
        imp._copy_file(str(src), ["logs", "guest.log"], os.lstat(other))
        self.assertFalse((self.host_art / "logs" / "guest.log").exists())
        self.assertEqual(self.reasons(imp.stats), ["file changed while importing"])

    def test_a_file_that_cannot_be_opened_is_skipped(self):
        self.guest_file("logs/guest.log")
        path = self.write_report({})
        imp = self.make()
        with mock.patch.object(I.os, "open", side_effect=PermissionError(13, "in use")):
            stats = imp.run(path)
        self.assertEqual(stats["files_copied"], 0)
        self.assertEqual(len(stats["skipped"]), 1)
        self.assertTrue(stats["skipped"][0]["reason"].startswith("cannot open"))

    def test_size_limit(self):
        for name in ("a.bin", "b.bin", "c.bin"):
            self.guest_file("memory/" + name, b"\0" * (400 * 1024))
        stats = self.run_import({}, max_import_mb=1)
        self.assertEqual((stats["files_copied"], stats["bytes_copied"]), (2, 800 * 1024))
        self.assertEqual(sum(r.startswith("size limit reached") for r in self.reasons(stats)), 1)

    def test_file_count_limit(self):
        for i in range(6):
            self.guest_file(f"logs/f{i}.log")
        stats = self.run_import({}, max_files=2)
        self.assertEqual(stats["files_copied"], 2)
        self.assertEqual(self.reasons(stats), ["file count limit reached"] * 4)

    def test_entry_limit(self):
        for i in range(6):
            self.guest_file(f"logs/f{i}.log")
        stats = self.run_import({}, max_files=1)          # at most 4 entries are looked at
        self.assertEqual(stats["files_copied"], 1)
        self.assertEqual(self.reasons(stats), ["file count limit reached"] * 2 + ["too many entries"])

    def test_links_and_junctions_are_not_followed(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "host_file.txt").write_bytes(b"outside the exchange folder")
        self.art.mkdir()
        try:
            import _winapi
            _winapi.CreateJunction(str(outside), str(self.art / "junction"))
        except (ImportError, AttributeError, OSError) as exc:
            self.skipTest(f"cannot create a directory junction here: {exc}")
        try:
            os.symlink(outside / "host_file.txt", self.art / "link.txt")
            made_symlink = True
        except (OSError, NotImplementedError):      # needs admin rights or developer mode
            made_symlink = False
        self.guest_file("logs/guest.log")
        stats = self.run_import({})
        self.assertEqual(stats["files_copied"], 1)
        self.assertFalse((self.host_art / "junction").exists())
        self.assertFalse((self.host_art / "link.txt").exists())
        self.assertFalse((self.host_art / "link.txt.infected").exists())
        self.assertEqual(self.reasons(stats).count("link / reparse point"), 2 if made_symlink else 1)

    def test_an_artifacts_folder_that_is_a_junction_is_ignored(self):
        outside = self.tmp / "outside"
        (outside / "logs").mkdir(parents=True)
        (outside / "logs" / "host.log").write_bytes(b"outside the exchange folder")
        try:
            import _winapi
            _winapi.CreateJunction(str(outside), str(self.art))
        except (ImportError, AttributeError, OSError) as exc:
            self.skipTest(f"cannot create a directory junction here: {exc}")
        stats = self.run_import({})
        self.assertEqual(stats["files_copied"], 0)
        self.assertEqual(self.reasons(stats), ["artifacts folder is a link"])
        self.assertEqual(list(self.host_art.iterdir()), [])

    def test_folders_nested_too_deeply_are_skipped(self):
        rel: list[str] = []
        for level in range(1, 15):
            rel.append(f"d{level}")
            self.guest_file("/".join(rel + ["f.txt"]))
        stats = self.run_import({})
        self.assertEqual(stats["files_copied"], 12)
        self.assertEqual(self.reasons(stats), ["folder nesting too deep"])

    def test_file_names_are_made_safe(self):
        self.assertEqual(I._clean_component('a<b>c:"d|e?f*g'), "a_b_c__d_e_f_g")
        self.assertEqual(I._clean_component("tab\there"), "tab_here")
        for name in ("con", "CON.txt", "nul.log", "com1", "LPT9.dmp", "aux"):
            with self.subTest(name=name):
                self.assertEqual(I._clean_component(name), "_" + name)
        self.assertEqual(I._clean_component("console.txt"), "console.txt")
        self.assertEqual(I._clean_component("trailing. . "), "trailing")
        for name in ("", ".", "..", " "):
            with self.subTest(name=name):
                self.assertEqual(I._clean_component(name), "_")
        self.assertEqual(len(I._clean_component("n" * 400)), 150)
        self.assertEqual(I._clean_component("odd\ud800name.bin"), "odd\ufffdname.bin")

    def test_a_file_name_utf8_cannot_encode_is_copied_under_a_clean_name(self):
        try:
            self.guest_file("dropped/odd\ud800name.bin", b"guest copy")
        except (OSError, UnicodeError) as exc:
            self.skipTest(f"cannot create such a file name here: {exc}")
        stats = self.run_import({"artifacts": [{"kind": "dropped_file",
                                                "path": GUEST_ART + "\\dropped\\odd\ud800name.bin"}]})
        dest = self.host_art / "dropped" / "odd\ufffdname.bin"
        self.assertEqual(dest.read_bytes(), b"guest copy")
        self.assertEqual(stats["files_copied"], 1)
        self.assertEqual([a.path for a in self.ctx.report.artifacts], [str(dest)])
        self.assert_serialisable()


class PathRewriteTests(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.imp = self.make()
        self.root = self.imp.host_root
        self.copy = str(self.host_art / "logs" / "guest.log")
        self.imp.mapping["artifacts/logs/guest.log"] = self.copy

    def test_copied_artifacts_map_to_their_copy(self):
        for value in (GUEST_ART + r"\logs\guest.log", r"c:\adapt_out\RESULT\Artifacts\LOGS\Guest.LOG",
                      "C:/ADAPT_Out/result/artifacts/logs/guest.log", GUEST_ART + r"\\logs\.\guest.log"):
            with self.subTest(value=value):
                self.assertEqual(self.imp._rewrite_str(value), self.copy)

    def test_other_paths_below_the_result_folder_move_to_the_analysis_folder(self):
        self.assertEqual(self.imp._rewrite_str(PREFIX + r"\artifacts\memory\missing.dmp"),
                         self.root + os.sep + r"artifacts\memory\missing.dmp")
        self.assertEqual(self.imp._rewrite_str(PREFIX + "/logs/x.txt"), self.root + os.sep + r"logs\x.txt")

    def test_parent_references_and_line_breaks_are_left_unchanged(self):
        for value in (PREFIX + r"\artifacts\..\..\..\Windows\win.ini", PREFIX + "\\logs\\a\nb.txt"):
            with self.subTest(value=value):
                self.assertEqual(self.imp._rewrite_str(value), value)

    def test_the_prefix_inside_longer_text_is_replaced(self):
        value = r'cmd.exe /c type "C:\ADAPT_Out\result\logs\x.txt" & dir c:\adapt_out\result\artifacts'
        self.assertEqual(self.imp._rewrite_str(value),
                         f'cmd.exe /c type "{self.root}{os.sep}logs\\x.txt" & dir {self.root}{os.sep}artifacts')

    def test_unrelated_text_is_unchanged(self):
        for value in ("", "plain", r"C:\ADAPT_Outside\result\x", r"D:\ADAPT_Out\result\x", r"C:\ADAPT_Out\result",
                      r"C:\ADAPT_Out\results\x"):
            with self.subTest(value=value):
                self.assertEqual(self.imp._rewrite_str(value), value)

    def test_every_json_type(self):
        data = {"n": 5, "f": 1.5, "b": True, "none": None, "nan": float("nan"), "inf": float("-inf"),
                "list": [GUEST_ART + r"\logs\guest.log", 3], 7: "int key", "nested": {"k" * 2000: "long key"}}
        self.assertEqual(self.imp._rewrite(data, 0),
                         {"n": 5, "f": 1.5, "b": True, "none": None, "nan": 0.0, "inf": 0.0,
                          "list": [self.copy, 3], "7": "int key", "nested": {"k" * 1000: "long key"}})

    def test_limits(self):
        with mock.patch.object(I, "MAX_LIST_ITEMS", 3), mock.patch.object(I, "MAX_STRING_CHARS", 5):
            self.assertEqual(self.imp._rewrite([1, 2, 3, 4], 0), [1, 2, 3])
            self.assertEqual(self.imp._rewrite("abcdefgh", 0), "abcde")
            self.assertEqual(self.imp._rewrite({"a": 1, "b": 2, "c": 3, "d": 4}, 0), {"a": 1, "b": 2, "c": 3})
        deep: object = "leaf"
        for _ in range(I.MAX_DEPTH + 5):
            deep = [deep]
        out = self.imp._rewrite(deep, 0)
        depth = 0
        while isinstance(out, list):
            out, depth = out[0], depth + 1
        self.assertIsNone(out)
        self.assertEqual(depth, I.MAX_DEPTH + 1)

    def test_lone_surrogates_are_replaced_in_values_and_keys(self):
        out = self.imp._rewrite({"key\udc80": ["value\ud800", {"x": "\udfff"}], "pair": "\U0001F600"}, 0)
        self.assertEqual(out, {"key\ufffd": ["value\ufffd", {"x": "\ufffd"}], "pair": "\U0001F600"})


class ValidatePathsTests(_Base):
    def test_artifact_path_fields_must_name_files_in_the_analysis_folder(self):
        self.guest_file("memory/dump.dmp", b"MDMP")
        self.guest_file("screens/s1.png", b"\x89PNG")
        self.guest_file("dropped/copy.infected", b"data")
        outside = self.tmp / "outside.bin"
        outside.write_bytes(b"outside the analysis folder")
        stats = self.run_import({
            "artifacts": [
                {"kind": "memory_dump", "path": GUEST_ART + r"\memory\dump.dmp"},   # copied -> kept
                {"kind": "log", "path": str(outside)},                              # outside -> cleared, dropped
                {"kind": "log", "path": GUEST_ART + r"\memory\not_there.dmp"},     # no such file -> cleared, dropped
                {"kind": "note", "description": "no path"},                         # no path -> dropped
                "text",                                                             # not an object -> dropped
            ],
            "files": [{"action": "created", "path": r"C:\Users\Public\x.bin", "dropped_copy": str(outside)},
                      {"action": "created", "path": r"C:\Users\Public\y.bin",
                       "dropped_copy": GUEST_ART + r"\dropped\copy.infected"}],
            "network": {"pcap_path": PREFIX + r"\artifacts\..\..\in\job.json"},
            "dynamic": {"network": {"pcap": 5},
                        "memory": {"dumps": [{"path": GUEST_ART + r"\memory\dump.dmp"}, {"path": str(outside)}]},
                        "screenshots": {"files": [{"path": GUEST_ART + r"\screens\s1.png"}, {"path": ""}]},
                        "dropped_files": [{"copy": str(self.result / REPORT_FILE)}]},
        })
        rep = self.ctx.report
        dump = str(self.host_art / "memory" / "dump.dmp")
        self.assertEqual([a.path for a in rep.artifacts], [dump])
        self.assertEqual([f.dropped_copy for f in rep.files], ["", str(self.host_art / "dropped" / "copy.infected")])
        self.assertEqual(rep.network.pcap_path, "")
        self.assertEqual(rep.dynamic["network"], {"pcap": ""})
        self.assertEqual(rep.dynamic["memory"]["dumps"], [{"path": dump}, {"path": ""}])
        self.assertEqual(rep.dynamic["screenshots"]["files"],
                         [{"path": str(self.host_art / "screens" / "s1.png")}, {"path": ""}])
        self.assertEqual(rep.dynamic["dropped_files"], [{"copy": ""}])
        self.assertEqual((stats["paths_cleared"], stats["items_dropped"]), (7, 4))
        self.assertEqual(outside.read_bytes(), b"outside the analysis folder")


class MergeTests(_Base):
    def full_import(self, **kwargs) -> dict:
        F.write_guest_artifacts(self.result)
        return self.run_import(F.guest_report_dict(job_for(self.ctx)), **kwargs)

    def test_the_simulated_guest_report_is_merged(self):
        expected = F.guest_report_dict(job_for(self.ctx))
        stats = self.full_import()
        rep = self.ctx.report
        self.assertEqual([p.pid for p in rep.processes], [4242, 4343])
        self.assertEqual([c.command for c in rep.commands], [c["command"] for c in expected["commands"]])
        self.assertEqual([r.key for r in rep.registry], [r["key"] for r in expected["registry"]])
        self.assertEqual([d.query for d in rep.network.dns], [d["query"] for d in expected["network"]["dns"]])
        self.assertEqual([c.dst_port for c in rep.network.connections], [8443])
        self.assertEqual([f.id for f in rep.findings], [f["id"] for f in expected["findings"]])
        self.assertEqual([i.sources for i in rep.iocs], [["dynamic:dns"]])
        self.assertEqual((stats["files_copied"], stats["files_neutralised"]), (3, 1))
        self.assertEqual((stats["paths_cleared"], stats["items_dropped"]), (1, 4))
        self.assertEqual(len(rep.artifacts), 3)
        for art in rep.artifacts:
            self.assertTrue(I._inside(art.path, str(self.host_art)) and os.path.isfile(art.path), art.path)
        self.assertEqual(rep.network.pcap_path, str(self.host_art / "network" / "capture.pcapng"))
        self.assertEqual(rep.network.capture_backend, "pktmon")
        self.assertEqual(rep.dynamic["network"], {"pcap": rep.network.pcap_path})
        self.assertTrue(rep.files[0].dropped_copy.endswith(".infected"))
        self.assertTrue(os.path.isfile(rep.files[0].dropped_copy))
        self.assertNotIn("vm", rep.dynamic)
        self.assertEqual((self.ctx.execution.root_pid, self.ctx.execution.method), (4242, "direct"))
        self.assertEqual(rep.sample.staged_path, F.GUEST_STAGED)
        self.assertEqual(sorted(rep.plugin_status), ["network", "registry"])
        self.assertEqual(sorted(s[0] for s in self.statuses), ["network", "registry"])
        self.assertEqual([e["plugin"] for e in rep.errors], ["network"])
        self.assertEqual(rep.warnings, ["VM: Sysmon was not provided by the host"])
        self.assertEqual(rep.meta["host"]["hostname"], F.GUEST_ENV["hostname"])
        self.assertEqual(rep.meta["analysis_host"]["hostname"], F.HOST_NAME)
        self.assertEqual(stats["guest_tools"], {"sysmon": r"C:\Windows\Sysmon64.exe"})
        self.assert_serialisable()

    def test_existing_results_are_merged_not_duplicated(self):
        rep = self.ctx.report
        rep.add_process(ProcessInfo(pid=4242, name="sample.exe", image=F.GUEST_STAGED))
        expected = F.guest_report_dict(job_for(self.ctx))
        ioc = expected["iocs"][0]
        rep.add_ioc(ioc["type"], ioc["value"], "static:strings")
        F.write_guest_artifacts(self.result)
        self.run_import(expected)
        self.assertEqual([p.pid for p in rep.processes], [4242, 4343])
        self.assertTrue(rep.processes[0].command_line)            # filled in from the guest
        self.assertEqual(len(rep.iocs), 1)
        self.assertEqual(rep.iocs[0].sources, ["static:strings", "dynamic:dns"])
        self.assertEqual(rep.iocs[0].confidence, "high")

    def test_wrong_types_are_coerced_and_broken_items_dropped(self):
        stats = self.run_import({
            "processes": [{"pid": "77", "name": 5, "in_tree": "false", "sources": "x"}, {"name": "no pid"}, 3],
            "commands": [{"kind": "process", "command": 12345}, {"command": "no kind"}],
            "network": {"connections": [{"protocol": "tcp", "dst_ip": "192.0.2.1", "dst_port": "8080"}],
                        "dns": "not a list"},
            "findings": [{"id": "f1", "name": "Finding", "severity": "9", "mitre": "T1059"}],
        })
        rep = self.ctx.report
        self.assertEqual([(p.pid, p.name, p.in_tree, p.sources) for p in rep.processes], [(77, "5", False, [])])
        self.assertEqual([(c.kind, c.command) for c in rep.commands], [("process", "12345")])
        self.assertEqual([(c.dst_ip, c.dst_port) for c in rep.network.connections], [("192.0.2.1", 8080)])
        self.assertEqual(rep.network.dns, [])
        self.assertEqual([(f.severity, f.mitre) for f in rep.findings], [(9, [])])
        self.assertEqual(stats["items_dropped"], 3)

    def test_sections_of_the_wrong_type_are_ignored(self):
        stats = self.run_import({"processes": "x", "network": [1], "dynamic": "y", "plugin_status": ["network"],
                                 "errors": {"plugin": "x"}, "warnings": "text", "meta": 5, "timeline": {"a": 1},
                                 "sample": "s", "iocs": None, "artifacts": "C:\\x"})
        rep = self.ctx.report
        self.assertEqual((rep.processes, rep.network.connections, rep.dynamic, rep.plugin_status, rep.errors,
                          rep.warnings, rep.timeline, rep.iocs, rep.artifacts), ([], [], {}, {}, [], [], [], [], []))
        self.assertEqual(rep.meta["host"]["hostname"], F.HOST_NAME)
        self.assertNotIn("analysis_host", rep.meta)
        self.assertNotIn("guest_tools", stats)
        self.assertEqual(rep.sample.staged_path, "")

    def test_static_and_unknown_plugin_statuses_are_ignored(self):
        self.run_import({"plugin_status": {
            "network": {"name": "other", "category": "dynamic", "status": "ok", "message": "m" * 5000},
            "yara": {"name": "yara", "category": "static", "status": "ok"},
            "not_a_plugin": {"name": "not_a_plugin", "category": "dynamic", "status": "error"},
            "registry": "not an object",
            "memory": {"status": "ok"},                     # no name / category -> cannot be built -> ignored
        }})
        rep = self.ctx.report
        self.assertEqual(list(rep.plugin_status), ["network"])
        self.assertEqual((rep.plugin_status["network"].name, len(rep.plugin_status["network"].message)),
                         ("network", 2000))
        self.assertEqual(self.statuses, [("network", "ok", "m" * 2000)])

    def test_without_a_plugin_list_every_dynamic_status_is_imported(self):
        self.run_import({"plugin_status": {
            "custom_dyn": {"name": "custom_dyn", "category": "dynamic", "status": "ok"},
            "yara": {"name": "yara", "category": "static", "status": "ok"}}}, known_dynamic=None)
        self.assertEqual(list(self.ctx.report.plugin_status), ["custom_dyn"])

    def test_errors_and_warnings_are_capped_and_prefixed(self):
        errors = [{"plugin": "network", "message": f"error {i}"} for i in range(5)]
        warnings = [f"warning {i}" for i in range(5)]
        with mock.patch.object(I, "MAX_ERRORS", 3), mock.patch.object(I, "MAX_WARNINGS", 3):
            self.run_import({"errors": errors, "warnings": warnings})
        rep = self.ctx.report
        self.assertEqual([e["message"] for e in rep.errors], ["error 0", "error 1", "error 2"])
        self.assertEqual(rep.warnings, ["VM: warning 0", "VM: warning 1", "VM: warning 2"])

    def test_error_and_warning_fields_are_cleaned(self):
        self.run_import({"errors": [{"message": "x" * 9000, "details": ["not", "text"], "plugin": 5},
                                    {"message": "m"}, "text"],
                         "warnings": ["w" * 5000, "", 7, None]})
        rep = self.ctx.report
        self.assertEqual(rep.errors, [{"plugin": "5", "message": "x" * 4000, "details": ""},
                                      {"plugin": "vm-guest", "message": "m", "details": ""}])
        self.assertEqual(rep.warnings, ["VM: " + "w" * 2000])

    def test_the_guest_computer_becomes_meta_host(self):
        stats = self.run_import({"meta": {"host": {"hostname": 12, "is_vm": "yes", "vm_indicators": "x",
                                                   "unknown": 1},
                                          "tools": {"sysmon": 5, "x" * 80: "y" * 900}}})
        host = self.ctx.report.meta["host"]
        self.assertEqual((host["hostname"], host["is_vm"], host["vm_indicators"]), ("12", True, []))
        self.assertNotIn("unknown", host)
        self.assertEqual(self.ctx.report.meta["analysis_host"]["hostname"], F.HOST_NAME)
        self.assertEqual(stats["guest_tools"], {"sysmon": "5", "x" * 50: "y" * 500})

    def test_meta_of_the_wrong_type_is_ignored(self):
        stats = self.run_import({"meta": {"host": "SANDBOX", "tools": ["x"]}})
        self.assertEqual(self.ctx.report.meta["host"]["hostname"], F.HOST_NAME)
        self.assertNotIn("analysis_host", self.ctx.report.meta)
        self.assertNotIn("guest_tools", stats)

    def test_execution_details_are_restored(self):
        self.run_import({"dynamic": {"execution": {"root_pid": "4242", "argv": ["a", 5], "launch_time": "nan",
                                                   "method": "direct", "unknown": 1}}})
        ex = self.ctx.execution
        self.assertEqual((ex.root_pid, ex.argv, ex.launch_time, ex.method), (4242, ["a", "5"], 0.0, "direct"))

    def test_a_skipped_execution_is_not_restored(self):
        before = self.ctx.execution.to_dict()
        self.run_import({"dynamic": {"execution": {"skipped": True, "root_pid": 99}}})
        self.assertEqual(self.ctx.execution.to_dict(), before)
        self.assertEqual(self.ctx.report.dynamic["execution"], {"skipped": True, "root_pid": 99})

    def test_staged_path_length_limit(self):
        self.run_import({"sample": {"staged_path": "C:\\" + "a" * 2000}})
        self.assertEqual(self.ctx.report.sample.staged_path, "")
        self.run_import({"sample": {"staged_path": F.GUEST_STAGED}})
        self.assertEqual(self.ctx.report.sample.staged_path, F.GUEST_STAGED)

    def test_timeline_keeps_objects_only(self):
        self.run_import({"timeline": [{"t": 1}, "text", 5, {"t": 2}]})
        self.assertEqual(self.ctx.report.timeline, [{"t": 1}, {"t": 2}])


class TextAndNumberTests(_Base):
    def test_text_utf8_cannot_encode_is_replaced_everywhere(self):
        # Regression: a lone surrogate (a \ud800 escape in report.json) reached ctx.report unchanged and every
        # report writer then failed with UnicodeEncodeError.
        stats = self.run_import({
            "processes": [{"pid": 1, "name": "proc\ud800.exe", "command_line": "run \udfff"}],
            "files": [{"action": "created", "path": "C:\\Users\\Public\\f\udc00.txt"}],
            "dynamic": {"plugin\ud801": {"key\udc01": ["value\ud802"]}},
            "warnings": ["warn\ud803"],
            "iocs": [{"type": "file_path", "value": "C:\\x\ud804", "sources": ["dynamic:files"]}],
            "meta": {"tools": {"tool\ud805": "path\ud806"}},
        })
        rep = self.ctx.report
        self.assertEqual((rep.processes[0].name, rep.processes[0].command_line), ("proc\ufffd.exe", "run \ufffd"))
        self.assertEqual(rep.files[0].path, "C:\\Users\\Public\\f\ufffd.txt")
        self.assertEqual(rep.dynamic["plugin\ufffd"], {"key\ufffd": ["value\ufffd"]})
        self.assertEqual(rep.warnings, ["VM: warn\ufffd"])
        self.assertEqual(rep.iocs[0].value, "C:\\x\ufffd")
        self.assertEqual(stats["guest_tools"], {"tool\ufffd": "path\ufffd"})
        self.assert_serialisable()

    def test_surrogate_pairs_are_kept(self):
        self.run_import(b'{"warnings": ["smile \\ud83d\\ude00"]}')
        self.assertEqual(self.ctx.report.warnings, ["VM: smile \U0001F600"])

    def test_non_finite_numbers_become_zero(self):
        self.run_import(b'{"network": {"connections": [{"protocol": "tcp", "dst_ip": "192.0.2.1", "dst_port": NaN,'
                        b' "bytes_out": Infinity}]}, "dynamic": {"stats": {"ratio": -Infinity, "list": [NaN, 1.5]}},'
                        b' "processes": [{"pid": 1e400}]}')
        rep = self.ctx.report
        conn = rep.network.connections[0]
        self.assertEqual((conn.dst_port, conn.bytes_out), (0, 0))
        self.assertEqual(rep.dynamic["stats"], {"ratio": 0.0, "list": [0.0, 1.5]})
        self.assertEqual(rep.processes[0].pid, 0)
        self.assert_serialisable()

    def test_huge_integers_are_clamped(self):
        self.run_import({"processes": [{"pid": 10 ** 30, "ppid": -(10 ** 30)}]})
        proc = self.ctx.report.processes[0]
        self.assertEqual((proc.pid, proc.ppid), (2 ** 63 - 1, -(2 ** 63)))

    def test_skipped_entries_are_clean_text(self):
        imp = self.make()
        imp._skip("C:\\out\\odd\ud800name", "cannot stat: odd\udc00name " + "r" * 900)
        entry = imp.stats["skipped"][0]
        self.assertEqual(entry["path"], "C:\\out\\odd\ufffdname")
        self.assertTrue(entry["reason"].startswith("cannot stat: odd\ufffdname"))
        self.assertEqual(len(entry["reason"]), 500)


if __name__ == "__main__":
    unittest.main()
