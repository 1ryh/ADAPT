"""Tests for the host <-> guest exchange files of the disposable VM (adapt/core/vm/exchange.py).

Covered:

* protocol constants - job format/version, exchange file names, size limits, final states,
  host-only configuration keys and drop-in folders;
* ``write_json_atomic`` - writes ``<name>.tmp`` and ``os.replace``-s it over the target, retries while the
  target is locked (Windows sharing violation), gives up cleanly, overwrites, writes UTF-8 JSON, leaves no
  ``.tmp`` behind and never lets a concurrent reader see a partial file;
* ``read_json_limited`` - missing / locked / half-written files (None), size limits and JSON that is not an
  object (ExchangeError), BOM, invalid UTF-8, absurd nesting, directories;
* ``guest_config`` / ``guest_options`` - host-only settings removed, deep copies, a dynamic-only run that never
  starts another VM;
* ``build_job`` - exact structure, sample description, defaults, privacy (no host user name, host name, host
  paths or ``vm.*`` settings in job.json) and the round trip write -> read -> validate;
* ``validate_job`` - format, version, sample path traversal, section types, order of the checks;
* ``folder_size`` - recursive totals, missing folders, the file limit, unreadable folders and links.

Nothing here starts a VM; everything runs in throw-away temp folders.

Run with::

    python -m unittest tests.core.test_vm_exchange -v
"""

from __future__ import annotations

import copy
import datetime as _dt
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import fields
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

import adapt  # noqa: E402
from adapt.core.context import AnalysisOptions  # noqa: E402
from adapt.core.vm import exchange as X  # noqa: E402

#: distinctive host identity / markers used by the privacy tests
HOST_USER = "zz_hostuser_7731"
HOST_NAME = "ZZ-HOSTPC-4412"
VM_MARKER = "zz_vm_marker_8812"


# ----------------------------------------------------------------- helpers
def _tmp(test: unittest.TestCase) -> Path:
    folder = Path(tempfile.mkdtemp(prefix="adapt_vmx_"))
    test.addCleanup(shutil.rmtree, folder, True)
    return folder


def _strings(obj) -> list[str]:
    """Every key and string value anywhere in a JSON-like structure."""
    out: list[str] = []
    stack = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                out.append(str(key))
                stack.append(value)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
        elif isinstance(node, str):
            out.append(node)
        elif node is not None and not isinstance(node, (bool, int, float)):
            out.append(str(node))
    return out


def _valid_job(**overrides) -> dict:
    job = {"format": "adapt-vm-job", "version": 1, "run_id": "r1",
           "sample": {"name": "a.exe", "file": "sample/a.exe"},
           "options": {}, "config": {}, "file_type": {}, "sysmon": {}, "guest": {}}
    job.update(overrides)
    return job


def _remove_junction(link: Path) -> None:
    try:
        os.rmdir(link)          # removes only the reparse point, never the target's content
    except OSError:
        pass


# --------------------------------------------------------------- constants
class ProtocolConstantsTests(unittest.TestCase):
    def test_job_format_and_version(self):
        self.assertEqual(X.JOB_FORMAT, "adapt-vm-job")
        self.assertEqual(X.JOB_VERSION, 1)

    def test_exchange_file_and_folder_names(self):
        self.assertEqual((X.JOB_FILE, X.STATUS_FILE, X.DONE_FILE, X.CANCEL_FILE),
                         ("job.json", "status.json", "done.json", "cancel.flag"))
        self.assertEqual((X.SAMPLE_DIR, X.ADAPT_SUBDIR, X.TOOLS_SUBDIR, X.RESULT_DIR, X.REPORT_FILE),
                         ("sample", "adapt", "tools", "result", "report.json"))
        self.assertEqual((X.CONSOLE_LOG, X.BOOTSTRAP_LOG), ("guest_console.log", "bootstrap.log"))

    def test_host_only_config_keys(self):
        self.assertEqual(X.HOST_ONLY_CONFIG_KEYS,
                         ("tools", "general.output_dir", "general.extra_plugin_dirs", "dynamic.staging_dir", "vm"))

    def test_drop_in_folders(self):
        self.assertEqual(X.DROP_IN_FOLDERS, ("plugins", "signatures", "yara_rules", "tools.d"))

    def test_size_limits(self):
        self.assertEqual(X.MAX_JOB_BYTES, 8 * 1024 * 1024)
        self.assertEqual(X.MAX_STATUS_BYTES, 256 * 1024)
        self.assertEqual(X.MAX_DONE_BYTES, 1024 * 1024)
        self.assertLess(X.MAX_STATUS_BYTES, X.MAX_DONE_BYTES)
        self.assertLess(X.MAX_DONE_BYTES, X.MAX_JOB_BYTES)

    def test_final_states(self):
        self.assertEqual(X.FINAL_STATES, ("done", "error", "refused", "cancelled"))
        self.assertEqual((X.STATE_DONE, X.STATE_ERROR, X.STATE_REFUSED, X.STATE_CANCELLED), X.FINAL_STATES)
        self.assertNotIn(X.STATE_STARTING, X.FINAL_STATES)
        self.assertNotIn(X.STATE_RUNNING, X.FINAL_STATES)

    def test_exchange_error_is_a_value_error(self):
        self.assertTrue(issubclass(X.ExchangeError, ValueError))


# ------------------------------------------------------- write_json_atomic
class WriteJsonAtomicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.target = self.tmp / "status.json"
        self.tmp_file = self.tmp / "status.json.tmp"

    def _leftovers(self) -> list[str]:
        return sorted(p.name for p in self.tmp.iterdir() if p.name.endswith(".tmp"))

    def _load(self, path: Path = None):
        return json.loads((path or self.target).read_bytes().decode("utf-8"))

    def test_writes_valid_utf8_json_and_leaves_no_tmp_file(self):
        data = {"state": "running", "percent": 42.5, "plugins": {"network": {"status": "ok"}},
                "list": [1, 2, None, True, False]}
        X.write_json_atomic(self.target, data)
        self.assertEqual(self._load(), data)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["status.json"])

    def test_non_ascii_text_is_written_as_raw_utf8_without_bom(self):
        data = {"message": "Probe l\u00e4uft \u2013 \u4f8b \u2713", "user": "J\u00fcrgen"}
        X.write_json_atomic(self.target, data)
        raw = self.target.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertIn("Probe l\u00e4uft \u2013 \u4f8b \u2713".encode("utf-8"), raw)
        self.assertNotIn(b"\\u", raw)
        self.assertEqual(self._load(), data)

    def test_overwrites_an_existing_file(self):
        self.target.write_text('{"old": true, "padding": "' + "x" * 500 + '"}', encoding="utf-8")
        X.write_json_atomic(self.target, {"new": 1})
        self.assertEqual(self._load(), {"new": 1})
        self.assertEqual(self._leftovers(), [])

    def test_overwrites_a_stale_tmp_file_from_an_earlier_attempt(self):
        self.tmp_file.write_text("half written garbage", encoding="utf-8")
        X.write_json_atomic(self.target, {"fresh": True})
        self.assertEqual(self._load(), {"fresh": True})
        self.assertEqual(self._leftovers(), [])

    def test_replaces_the_target_with_name_dot_tmp_from_the_same_folder(self):
        real_replace = os.replace
        seen = []

        def spy(src, dst):
            seen.append((Path(src), Path(dst), Path(src).read_bytes()))
            return real_replace(src, dst)

        with mock.patch("adapt.core.vm.exchange.os.replace", side_effect=spy):
            X.write_json_atomic(self.target, {"a": 1, "b": "two"})
        self.assertEqual(len(seen), 1)
        src, dst, content = seen[0]
        self.assertEqual(src, self.tmp_file)
        self.assertEqual(dst, self.target)
        self.assertEqual(json.loads(content.decode("utf-8")), {"a": 1, "b": "two"})  # complete before the swap
        self.assertEqual(self._load(), {"a": 1, "b": "two"})

    def test_accepts_a_string_path(self):
        X.write_json_atomic(str(self.target), {"a": "b"})
        self.assertEqual(self._load(), {"a": "b"})
        self.assertEqual(self._leftovers(), [])

    def test_values_json_does_not_know_are_stringified(self):
        class Thing:
            def __str__(self):
                return "thing-42"

        X.write_json_atomic(self.target, {"path": Path("C:/x/y.txt"), "obj": Thing(), "when": _dt.date(2024, 1, 2)})
        self.assertEqual(self._load(), {"path": str(Path("C:/x/y.txt")), "obj": "thing-42", "when": "2024-01-02"})

    def test_retries_while_the_target_is_locked(self):
        real_replace = os.replace
        attempts = []

        def flaky(src, dst):
            attempts.append(dst)
            if len(attempts) <= 2:
                raise PermissionError(13, "The process cannot access the file", str(dst))
            return real_replace(src, dst)

        with mock.patch("adapt.core.vm.exchange.os.replace", side_effect=flaky), \
                mock.patch.object(X, "time") as fake_time:
            X.write_json_atomic(self.target, {"ok": True})
        self.assertEqual(len(attempts), 3)
        self.assertEqual(fake_time.sleep.call_count, 2)
        fake_time.sleep.assert_called_with(0.05)
        self.assertEqual(self._load(), {"ok": True})
        self.assertEqual(self._leftovers(), [])

    def test_gives_up_after_the_retries_and_keeps_the_old_file(self):
        self.target.write_text('{"old": 1}', encoding="utf-8")
        with mock.patch("adapt.core.vm.exchange.os.replace",
                        side_effect=PermissionError(13, "locked", str(self.target))) as replace, \
                mock.patch.object(X, "time") as fake_time:
            with self.assertRaises(PermissionError):
                X.write_json_atomic(self.target, {"new": 2}, retries=3)
        self.assertEqual(replace.call_count, 3)
        self.assertEqual(fake_time.sleep.call_count, 3)
        self.assertEqual(self._leftovers(), [])                 # the .tmp file is removed again
        self.assertEqual(self._load(), {"old": 1})               # readers still see the old, complete file

    def test_default_retry_budget_is_40_attempts(self):
        with mock.patch("adapt.core.vm.exchange.os.replace", side_effect=PermissionError("locked")) as replace, \
                mock.patch.object(X, "time") as fake_time:
            with self.assertRaises(PermissionError):
                X.write_json_atomic(self.target, {"a": 1})
        self.assertEqual(replace.call_count, 40)
        self.assertEqual(fake_time.sleep.call_count, 40)
        self.assertFalse(self.target.exists())
        self.assertEqual(self._leftovers(), [])

    def test_non_positive_retries_still_try_once(self):
        for retries in (0, -5):
            with self.subTest(retries=retries):
                target = self.tmp / f"r{abs(retries)}.json"
                with mock.patch("adapt.core.vm.exchange.os.replace", side_effect=PermissionError("locked")) as rep, \
                        mock.patch.object(X, "time") as fake_time:
                    with self.assertRaises(PermissionError):
                        X.write_json_atomic(target, {"a": 1}, retries=retries)
                self.assertEqual(rep.call_count, 1)
                self.assertEqual(fake_time.sleep.call_count, 1)
                self.assertFalse(target.exists())
                self.assertEqual(self._leftovers(), [])
        X.write_json_atomic(self.target, {"a": 1}, retries=0)
        self.assertEqual(self._load(), {"a": 1})

    def test_other_os_errors_are_not_retried(self):
        with mock.patch("adapt.core.vm.exchange.os.replace",
                        side_effect=OSError(28, "No space left on device")) as replace, \
                mock.patch.object(X, "time") as fake_time:
            with self.assertRaises(OSError) as cm:
                X.write_json_atomic(self.target, {"a": 1})
        self.assertNotIsInstance(cm.exception, PermissionError)
        self.assertEqual(cm.exception.errno, 28)
        self.assertEqual(replace.call_count, 1)
        fake_time.sleep.assert_not_called()
        self.assertFalse(self.target.exists())
        # note: on this path (unlike PermissionError) <name>.tmp stays behind; the temp folder cleanup removes it

    def test_unserialisable_data_fails_before_touching_the_disk(self):
        data: dict = {"a": 1}
        data["self"] = data
        self.target.write_text('{"old": 1}', encoding="utf-8")
        with self.assertRaises(ValueError):
            X.write_json_atomic(self.target, data)
        self.assertEqual(self._load(), {"old": 1})
        self.assertEqual(self._leftovers(), [])

    def test_missing_parent_folder_raises(self):
        with self.assertRaises(FileNotFoundError):
            X.write_json_atomic(self.tmp / "missing" / "status.json", {"a": 1})
        self.assertFalse((self.tmp / "missing").exists())

    def test_round_trip_with_read_json_limited(self):
        data = {"state": "running", "percent": 31, "message": "Sample running (pid 4242)", "plugins": {}}
        X.write_json_atomic(self.target, data)
        self.assertEqual(X.read_json_limited(self.target, X.MAX_STATUS_BYTES), data)

    def test_a_concurrent_reader_never_sees_a_partial_file(self):
        payloads = [{"seq": i, "blob": chr(65 + i % 26) * (2000 + 37 * i)} for i in range(40)]
        X.write_json_atomic(self.target, payloads[0])
        stop = threading.Event()
        seen: list[int] = []
        torn: list[bytes] = []

        def reader():
            while not stop.is_set():
                try:
                    raw = self.target.read_bytes()
                except OSError:                     # being replaced right now (sharing violation)
                    time.sleep(0.0005)
                    continue
                try:
                    seen.append(json.loads(raw.decode("utf-8"))["seq"])
                except ValueError:
                    torn.append(raw[:80])
                time.sleep(0.0005)

        thread = threading.Thread(target=reader, name="json-reader", daemon=True)
        thread.start()
        try:
            for payload in payloads[1:]:
                X.write_json_atomic(self.target, payload)
                time.sleep(0.001)
        finally:
            stop.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(torn, [])
        self.assertTrue(seen)
        self.assertLessEqual(set(seen), set(range(40)))
        self.assertEqual(self._load(), payloads[-1])
        self.assertEqual(self._leftovers(), [])


# ------------------------------------------------------- read_json_limited
class ReadJsonLimitedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.path = self.tmp / "done.json"

    def test_missing_file_returns_none(self):
        self.assertIsNone(X.read_json_limited(self.path, 1024))
        self.assertIsNone(X.read_json_limited(self.tmp / "missing" / "done.json", 1024))

    def test_reads_a_json_object(self):
        data = {"state": "done", "n": [1, 2], "nested": {"a": None}, "ok": True}
        self.path.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(X.read_json_limited(self.path, 1024), data)
        self.assertEqual(X.read_json_limited(str(self.path), 1024), data)

    def test_utf8_bom_is_ignored(self):
        payload = json.dumps({"state": "done", "msg": "gr\u00f6\u00dfe"}, ensure_ascii=False).encode("utf-8")
        self.path.write_bytes(b"\xef\xbb\xbf" + payload)
        self.assertEqual(X.read_json_limited(self.path, 1024), {"state": "done", "msg": "gr\u00f6\u00dfe"})

    def test_file_exactly_at_the_limit_is_accepted(self):
        raw = json.dumps({"pad": "x" * 100}).encode("utf-8")
        self.path.write_bytes(raw)
        self.assertEqual(X.read_json_limited(self.path, len(raw)), {"pad": "x" * 100})

    def test_file_larger_than_the_limit_raises(self):
        raw = json.dumps({"pad": "x" * 100}).encode("utf-8")
        self.path.write_bytes(raw)
        with self.assertRaises(X.ExchangeError) as cm:
            X.read_json_limited(self.path, len(raw) - 1)
        self.assertEqual(str(cm.exception), f"done.json is too large ({len(raw)} bytes, limit {len(raw) - 1})")

    def test_oversized_file_is_rejected_without_opening_it(self):
        self.path.write_bytes(b" " * 4096)
        with mock.patch("adapt.core.vm.exchange.open", create=True) as fake_open:
            with self.assertRaises(X.ExchangeError):
                X.read_json_limited(self.path, 100)
        fake_open.assert_not_called()

    def test_file_that_grew_after_the_size_check_raises(self):
        self.path.write_bytes(b"{}")
        grown = io.BytesIO(b'{"pad": "' + b"x" * 200 + b'"}')
        with mock.patch("adapt.core.vm.exchange.open", create=True, return_value=grown):
            with self.assertRaises(X.ExchangeError) as cm:
                X.read_json_limited(self.path, 100)
        self.assertEqual(str(cm.exception), "done.json is too large (limit 100 bytes)")

    def test_invalid_or_half_written_json_returns_none(self):
        for raw in (b"", b"   ", b"{", b'{"state": "runn', b"not json at all", b"\x00\x00\x00",
                    b"{'single': 'quotes'}", b'{"a": 1}{"b": 2}', b"NaN-ish {"):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                self.assertIsNone(X.read_json_limited(self.path, 1024))

    def test_invalid_utf8_is_replaced_instead_of_failing(self):
        self.path.write_bytes(b'{"msg": "bad \xff\xfe byte"}')
        self.assertEqual(X.read_json_limited(self.path, 1024), {"msg": "bad \ufffd\ufffd byte"})

    def test_absurdly_deep_nesting_returns_none(self):
        depth = 200000
        self.path.write_bytes(b"[" * depth + b"]" * depth)
        self.assertIsNone(X.read_json_limited(self.path, 2 * depth + 10))

    def test_json_that_is_not_an_object_raises(self):
        for raw in (b"[1, 2, 3]", b'"just a string"', b"3", b"null", b"true", b"[]", b"[{}]"):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                with self.assertRaises(X.ExchangeError) as cm:
                    X.read_json_limited(self.path, 1024)
                self.assertEqual(str(cm.exception), "done.json does not contain a JSON object")

    def test_message_names_the_file(self):
        other = self.tmp / "status.json"
        other.write_bytes(b"[1]")
        with self.assertRaises(X.ExchangeError) as cm:
            X.read_json_limited(other, 1024)
        self.assertEqual(str(cm.exception), "status.json does not contain a JSON object")

    def test_a_directory_returns_none(self):
        folder = self.tmp / "status.json"
        folder.mkdir()
        self.assertIsNone(X.read_json_limited(folder, 1024))

    def test_a_locked_file_returns_none(self):
        self.path.write_text("{}", encoding="utf-8")
        with mock.patch("adapt.core.vm.exchange.open", create=True,
                        side_effect=PermissionError(13, "sharing violation", str(self.path))):
            self.assertIsNone(X.read_json_limited(self.path, 1024))


# ------------------------------------------------- guest_config / options
class GuestConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.cfg = F.make_config(self.tmp,
                                 tools__sysmon=r"C:\Tools\Sysmon64.exe",
                                 general__extra_plugin_dirs=[r"C:\Users\someone\plugins"],
                                 dynamic__staging_dir=r"C:\Users\someone\staging",
                                 plugins__network__backend="pktmon")

    def test_host_only_keys_are_removed_and_everything_else_is_kept(self):
        expected = self.cfg.as_dict()
        del expected["tools"]
        del expected["vm"]
        del expected["general"]["output_dir"]
        del expected["general"]["extra_plugin_dirs"]
        del expected["dynamic"]["staging_dir"]
        result = X.guest_config(self.cfg)
        self.assertEqual(result, expected)
        self.assertNotIn("tools", result)
        self.assertNotIn("vm", result)
        self.assertNotIn("output_dir", result["general"])
        self.assertNotIn("extra_plugin_dirs", result["general"])
        self.assertNotIn("staging_dir", result["dynamic"])
        # the other general.* / dynamic.* settings survive
        self.assertEqual(result["general"]["log_level"], self.cfg.get("general.log_level"))
        self.assertEqual(result["dynamic"]["timeout"], self.cfg.get("dynamic.timeout"))
        self.assertEqual(result["plugins"]["network"]["backend"], "pktmon")

    def test_the_config_is_not_modified(self):
        before = self.cfg.as_dict()
        X.guest_config(self.cfg)
        self.assertEqual(self.cfg.as_dict(), before)
        self.assertEqual(self.cfg.get("vm.provider"), "fake_vm")
        self.assertEqual(self.cfg.get("general.output_dir"), str(self.tmp / "out"))
        self.assertEqual(self.cfg.get("tools.sysmon"), r"C:\Tools\Sysmon64.exe")

    def test_the_result_is_independent_of_the_config(self):
        result = X.guest_config(self.cfg)
        result["general"]["zz_new"] = 1
        result["plugins"]["network"]["backend"] = "changed"
        result["analysis"]["rule_types"].append("zz_rule")
        self.assertIsNone(self.cfg.get("general.zz_new"))
        self.assertEqual(self.cfg.get("plugins.network.backend"), "pktmon")
        self.assertNotIn("zz_rule", self.cfg.get("analysis.rule_types"))
        self.assertEqual(X.guest_config(self.cfg)["plugins"]["network"]["backend"], "pktmon")

    def test_makes_its_own_deep_copy(self):
        data = {"general": {"output_dir": r"C:\host\out", "language": "en"}, "vm": {"mode": "auto"},
                "plugins": {"x": {"list": [1, 2]}}}
        original = copy.deepcopy(data)
        stub = SimpleNamespace(as_dict=lambda: data)      # hands out its live data
        result = X.guest_config(stub)
        self.assertEqual(result, {"general": {"language": "en"}, "plugins": {"x": {"list": [1, 2]}}})
        result["plugins"]["x"]["list"].append(3)
        self.assertEqual(data, original)

    def test_tolerates_missing_or_odd_sections(self):
        cases = [
            ({}, {}),
            ({"general": "not a dict", "dynamic": None, "tools": []}, {"general": "not a dict", "dynamic": None}),
            ({"general": {"language": "en"}}, {"general": {"language": "en"}}),
            ({"vm": None, "tools": None, "other": 1}, {"other": 1}),
        ]
        for data, expected in cases:
            with self.subTest(data=data):
                stub = SimpleNamespace(as_dict=lambda d=data: copy.deepcopy(d))
                self.assertEqual(X.guest_config(stub), expected)


class GuestOptionsTests(unittest.TestCase):
    @staticmethod
    def _options() -> AnalysisOptions:
        return AnalysisOptions(static=True, dynamic=False, timeout=123, baseline_seconds=7, settle_seconds=4,
                               exit_grace_seconds=9, kill_after=False, arguments="--flag value",
                               execution_method="rundll32", dll_export="DllRegisterServer",
                               allow_physical_host=True, vm_mode="always", rule_types=["yara"],
                               output_dir=r"C:\Users\analyst\Desktop\reports", profile="quick")

    def test_forces_a_dynamic_only_run_that_never_starts_another_vm(self):
        data = X.guest_options(self._options())
        self.assertIs(data["static"], False)
        self.assertIs(data["dynamic"], True)
        self.assertEqual(data["vm_mode"], "never")
        self.assertEqual(data["output_dir"], "")
        self.assertIs(data["allow_physical_host"], False)

    def test_keeps_the_other_options(self):
        data = X.guest_options(self._options())
        self.assertEqual(data["timeout"], 123)
        self.assertEqual(data["baseline_seconds"], 7)
        self.assertEqual(data["settle_seconds"], 4)
        self.assertEqual(data["exit_grace_seconds"], 9)
        self.assertIs(data["kill_after"], False)
        self.assertEqual(data["arguments"], "--flag value")
        self.assertEqual(data["execution_method"], "rundll32")
        self.assertEqual(data["dll_export"], "DllRegisterServer")
        self.assertEqual(data["rule_types"], ["yara"])
        self.assertEqual(data["profile"], "quick")

    def test_the_original_options_are_unchanged(self):
        opts = self._options()
        before = copy.deepcopy(opts.to_dict())
        data = X.guest_options(opts)
        data["rule_types"].append("sigma")
        self.assertEqual(opts.to_dict(), before)
        self.assertTrue(opts.static)
        self.assertEqual(opts.vm_mode, "always")
        self.assertEqual(opts.output_dir, r"C:\Users\analyst\Desktop\reports")

    def test_contains_exactly_the_option_fields(self):
        self.assertEqual(set(X.guest_options(AnalysisOptions())), {f.name for f in fields(AnalysisOptions)})

    def test_is_json_serialisable(self):
        data = X.guest_options(self._options())
        self.assertEqual(json.loads(json.dumps(data)), data)


# --------------------------------------------------------------- build_job
class BuildJobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        self.home = rf"C:\Users\{HOST_USER}"
        self.reports = self.tmp / "zz_reports_9931"
        self.cfg = F.make_config(self.tmp,
                                 general__output_dir=str(self.reports),
                                 general__extra_plugin_dirs=[self.home + r"\adapt_plugins"],
                                 dynamic__staging_dir=self.home + r"\AppData\Local\Temp\ADAPT_Staging",
                                 tools__sysmon=self.home + r"\Tools\Sysmon64.exe",
                                 vm__zz_marker=VM_MARKER)
        self.options = F.make_options(static=True, vm_mode="always", timeout=33, arguments="-x",
                                      output_dir=self.home + r"\Desktop\zz_out_5531")
        self.env = F.host_env(hostname=HOST_NAME, username=HOST_USER)
        self.ctx = F.make_ctx(self.tmp, self.cfg, options=self.options, env=self.env)
        self.ctx.report.sample.staged_path = self.home + r"\AppData\Local\Temp\ADAPT_Staging\run\sample.exe"

    def test_job_has_exactly_the_documented_keys(self):
        job = X.build_job(self.ctx, "run123")
        self.assertEqual(set(job), {"format", "version", "tool_version", "run_id", "analysis_id", "created",
                                    "options", "sample", "file_type", "pe_exports", "config",
                                    "shutdown_when_done", "sysmon", "guest"})

    def test_header_fields(self):
        before = time.time()
        job = X.build_job(self.ctx, "run123")
        self.assertEqual(job["format"], "adapt-vm-job")
        self.assertEqual(job["version"], 1)
        self.assertEqual(job["tool_version"], adapt.__version__)
        self.assertEqual(job["run_id"], "run123")
        self.assertEqual(job["analysis_id"], self.ctx.report.meta["analysis_id"])
        created = _dt.datetime.fromisoformat(job["created"])
        self.assertIsNotNone(created.tzinfo)
        self.assertLess(abs(created.timestamp() - before), 300)

    def test_analysis_id_falls_back_to_the_run_id(self):
        del self.ctx.report.meta["analysis_id"]
        self.assertEqual(X.build_job(self.ctx, "run-a")["analysis_id"], "run-a")
        self.ctx.report.meta["analysis_id"] = ""
        self.assertEqual(X.build_job(self.ctx, "run-b")["analysis_id"], "run-b")
        self.ctx.report.meta["analysis_id"] = 12345
        self.assertEqual(X.build_job(self.ctx, "run-c")["analysis_id"], "12345")

    def test_sample_section(self):
        s = self.ctx.sample
        job = X.build_job(self.ctx, "run123")
        self.assertEqual(job["sample"], {
            "name": "sample.exe", "file": "sample/sample.exe", "size": s.size, "md5": s.md5, "sha1": s.sha1,
            "sha256": s.sha256, "file_type": s.file_type, "category": s.category, "extension": ".exe",
            "mime": s.mime,
        })
        self.assertEqual(s.size, (self.tmp / "sample.exe").stat().st_size)
        self.assertEqual(len(job["sample"]["sha256"]), 64)

    def test_options_and_config_are_the_guest_versions(self):
        job = X.build_job(self.ctx, "run123")
        self.assertEqual(job["options"], X.guest_options(self.options))
        self.assertEqual(job["config"], X.guest_config(self.cfg))
        self.assertEqual(job["options"]["timeout"], 33)
        self.assertEqual(job["options"]["arguments"], "-x")
        self.assertEqual(job["options"]["vm_mode"], "never")
        self.assertIs(job["options"]["static"], False)
        self.assertEqual(job["options"]["output_dir"], "")
        self.assertNotIn("vm", job["config"])
        self.assertNotIn("tools", job["config"])
        self.assertNotIn("output_dir", job["config"]["general"])
        self.assertNotIn("extra_plugin_dirs", job["config"]["general"])
        self.assertNotIn("staging_dir", job["config"]["dynamic"])

    def test_optional_sections_default_to_empty(self):
        job = X.build_job(self.ctx, "run123")
        self.assertEqual(job["file_type"], {})
        self.assertEqual(job["pe_exports"], [])
        self.assertEqual(job["sysmon"], {})
        self.assertEqual(job["guest"], {})
        self.assertIs(job["shutdown_when_done"], True)

    def test_optional_sections_are_copied(self):
        file_type = {"description": "PE32+ executable", "category": "pe"}
        sysmon = {"binary": "tools/Sysmon64.exe", "config": "tools/sysmon.xml"}
        guest = {"disable_defender": False}
        self.ctx.report.meta["file_type"] = file_type
        job = X.build_job(self.ctx, "run123", sysmon=sysmon, shutdown_when_done=0, guest=guest)
        self.assertEqual(job["file_type"], file_type)
        self.assertIsNot(job["file_type"], file_type)
        self.assertEqual(job["sysmon"], sysmon)
        self.assertIsNot(job["sysmon"], sysmon)
        self.assertEqual(job["guest"], guest)
        self.assertIsNot(job["guest"], guest)
        self.assertIs(job["shutdown_when_done"], False)

    def test_pe_exports_are_strings_and_capped_at_5000(self):
        self.ctx.shared["pe_exports"] = ["DllMain", 7, None] + [f"Export{i}" for i in range(6000)]
        job = X.build_job(self.ctx, "run123")
        self.assertEqual(len(job["pe_exports"]), 5000)
        self.assertEqual(job["pe_exports"][:4], ["DllMain", "7", "None", "Export0"])
        self.assertTrue(all(isinstance(e, str) for e in job["pe_exports"]))

    def _needles(self) -> set[str]:
        raw = [HOST_USER, HOST_NAME, VM_MARKER, "fake_vm", "zz_reports_9931", "zz_out_5531",
               str(self.tmp), str(self.tmp.resolve()), self.ctx.sample.path, self.ctx.sample.staged_path,
               str(self.ctx.output_dir), str(self.reports), str(self.cfg.get("vm.adapt_dir")),
               self.options.output_dir, self.home]
        needles: set[str] = set()
        for item in raw:
            if item:
                item = item.lower()
                needles.update({item, item.replace("\\", "/")})
        return needles

    def test_job_contains_no_host_identity_host_paths_or_vm_settings(self):
        job = X.build_job(self.ctx, "run123", sysmon={"config": "tools/sysmon.xml"},
                          guest={"disable_defender": False})
        strings = [s.lower() for s in _strings(job)]
        dumped = json.dumps(job).lower()
        for needle in sorted(self._needles()):
            with self.subTest(needle=needle):
                self.assertEqual([s for s in strings if needle in s], [], f"{needle!r} leaked into job.json")
                self.assertNotIn(json.dumps(needle)[1:-1], dumped)

    def test_plugin_path_options_do_not_leak_host_paths(self):
        # Regression: guest_config() used to strip only HOST_ONLY_CONFIG_KEYS, so plugin options holding host paths
        # (plugins.capa.rules_dir / signatures_dir, plugins.ghidra_analysis.work_dir, plugins.snort_rules.
        # snort_config, plugins.enhanced_logging.backup_path) were copied verbatim into job.json - and with them the
        # host user name, readable by the sample in C:\ADAPT_In\job.json.
        self.cfg.set("plugins.capa.rules_dir", self.home + r"\capa-rules")
        self.cfg.set("plugins.enhanced_logging.backup_path", self.home + r"\AppData\Roaming\ADAPT\backup.json")
        job = X.build_job(self.ctx, "run123")
        self.assertNotIn(HOST_USER.lower(), json.dumps(job).lower())
        # the options are removed, so the plugins use their defaults inside the VM
        self.assertNotIn("rules_dir", job["config"].get("plugins", {}).get("capa", {}))
        self.assertNotIn("backup_path", job["config"].get("plugins", {}).get("enhanced_logging", {}))

    def test_plugin_paths_that_exist_in_the_vm_are_kept(self):
        self.cfg.set("plugins.filesystem_monitor.watch_dirs",
                     ["%TEMP%", r"C:\ProgramData", r"C:/Users/Public/Documents", r"C:\Windows\Temp",
                      self.home + r"\Desktop", r"D:\Malware", r"C:\Tools\drop"])
        self.cfg.set("plugins.zz_plugin.hosts", r"C:\Windows\System32\drivers\etc\hosts")
        self.cfg.set("plugins.zz_plugin.backup", r"%APPDATA%\ADAPT\backup.json")
        self.cfg.set("plugins.zz_plugin.word", "Mutant")
        self.cfg.set("plugins.zz_plugin.tool", r"E:\Tools\thing.exe")
        plugins = X.build_job(self.ctx, "run123")["config"]["plugins"]
        self.assertEqual(plugins["filesystem_monitor"]["watch_dirs"],
                         ["%TEMP%", r"C:\ProgramData", r"C:/Users/Public/Documents", r"C:\Windows\Temp"])
        self.assertEqual(plugins["zz_plugin"], {"hosts": r"C:\Windows\System32\drivers\etc\hosts",
                                                "backup": r"%APPDATA%\ADAPT\backup.json", "word": "Mutant"})

    def test_a_list_that_loses_every_item_falls_back_to_the_default(self):
        self.cfg.set("plugins.filesystem_monitor.ignore_dirs", [self.home + r"\AppData", r"D:\scratch"])
        self.cfg.set("plugins.filesystem_monitor.ignore_patterns", [])
        plugins = X.build_job(self.ctx, "run123")["config"]["plugins"]
        self.assertNotIn("ignore_dirs", plugins["filesystem_monitor"])
        self.assertEqual(plugins["filesystem_monitor"]["ignore_patterns"], [])

    def test_host_user_paths_are_removed_outside_the_plugin_section_too(self):
        noise = list(self.cfg.get("whitelist.file_noise") or [])
        self.cfg.set("whitelist.file_noise", noise + [r"\\Users\\" + HOST_USER + r"\\Dropbox\\"])
        self.cfg.set("general.zz_note", rf"\\{HOST_NAME}\share\samples")
        config = X.build_job(self.ctx, "run123")["config"]
        self.assertEqual(config["whitelist"]["file_noise"], noise)
        self.assertNotIn("zz_note", config["general"])

    def test_the_bundled_defaults_reach_the_guest_unchanged(self):
        cfg = F.make_config(_tmp(self))
        expected = cfg.as_dict()
        for key in X.HOST_ONLY_CONFIG_KEYS:
            X._pop_dotted(expected, key)
        self.assertEqual(X.guest_config(cfg, [HOST_USER, HOST_NAME]), expected)

    def test_job_passes_validate_job_and_survives_plain_json(self):
        job = X.build_job(self.ctx, "run123")
        self.assertIs(X.validate_job(job), job)
        again = json.loads(json.dumps(job))
        self.assertEqual(again, job)
        self.assertIs(X.validate_job(again), again)

    def test_round_trip_through_the_exchange_folder(self):
        job = X.build_job(self.ctx, "run123", sysmon={"config": "tools/sysmon.xml"},
                          guest={"disable_defender": True})
        path = self.tmp / "in" / X.JOB_FILE
        path.parent.mkdir()
        X.write_json_atomic(path, job)
        loaded = X.read_json_limited(path, X.MAX_JOB_BYTES)
        self.assertEqual(loaded, job)
        self.assertEqual(X.validate_job(loaded), job)
        self.assertLess(path.stat().st_size, X.MAX_JOB_BYTES)

    def test_the_largest_export_list_still_fits_the_job_limit(self):
        # pefile caps export names at 512 bytes; build_job caps the list at 5000 entries
        self.ctx.shared["pe_exports"] = ["E" * 512 + str(i) for i in range(6000)]
        job = X.build_job(self.ctx, "run123")
        size = len(json.dumps(job, indent=2, ensure_ascii=False, default=str).encode("utf-8"))
        self.assertLess(size, X.MAX_JOB_BYTES)

    def test_build_job_does_not_modify_the_context(self):
        before_cfg = self.cfg.as_dict()
        before_opts = copy.deepcopy(self.options.to_dict())
        before_meta = copy.deepcopy(self.ctx.report.meta)
        X.build_job(self.ctx, "run123", sysmon={"a": 1}, guest={"b": 2})
        self.assertEqual(self.cfg.as_dict(), before_cfg)
        self.assertEqual(self.options.to_dict(), before_opts)
        self.assertEqual(self.ctx.report.meta, before_meta)


# ------------------------------------------------------------ validate_job
class ValidateJobTests(unittest.TestCase):
    def assertRejected(self, job, message: str) -> None:
        with self.assertRaises(X.ExchangeError) as cm:
            X.validate_job(job)
        self.assertEqual(str(cm.exception), message)

    def test_a_valid_job_is_returned_unchanged(self):
        job = _valid_job()
        before = copy.deepcopy(job)
        self.assertIs(X.validate_job(job), job)
        self.assertEqual(job, before)

    def test_optional_sections_may_be_missing(self):
        job = {"format": "adapt-vm-job", "version": 1, "sample": {"name": "a.exe", "file": "sample/a.exe"}}
        self.assertIs(X.validate_job(job), job)
        for key in ("options", "config", "file_type", "sysmon", "guest"):
            with self.subTest(key=key):
                job = _valid_job()
                del job[key]
                self.assertIs(X.validate_job(job), job)

    def test_not_a_job_file(self):
        cases = [None, [], "adapt-vm-job", 42, {}, {"version": 1, "sample": {"name": "a", "file": "sample/a"}},
                 _valid_job(format="adapt-vm-report"), _valid_job(format="ADAPT-VM-JOB"),
                 _valid_job(format=" adapt-vm-job"), _valid_job(format=None)]
        for job in cases:
            with self.subTest(job=job):
                self.assertRejected(job, "not an ADAPT VM job file")

    def test_unsupported_versions(self):
        cases = [(2, "unsupported job version 2 (expected 1)"),
                 (0, "unsupported job version 0 (expected 1)"),
                 (-1, "unsupported job version -1 (expected 1)"),
                 ("2", "unsupported job version '2' (expected 1)"),
                 ("abc", "unsupported job version 'abc' (expected 1)"),
                 (None, "unsupported job version None (expected 1)"),
                 ([1], "unsupported job version [1] (expected 1)")]
        for version, message in cases:
            with self.subTest(version=version):
                self.assertRejected(_valid_job(version=version), message)
        job = _valid_job()
        del job["version"]
        self.assertRejected(job, "unsupported job version None (expected 1)")

    def test_a_numeric_string_version_is_accepted(self):
        job = _valid_job(version="1")
        self.assertIs(X.validate_job(job), job)

    def test_a_job_without_a_sample(self):
        cases = [None, "sample/a.exe", [], {}, {"name": "a.exe"}, {"file": "sample/a.exe"},
                 {"name": "", "file": "sample/a.exe"}, {"name": "a.exe", "file": ""},
                 {"name": None, "file": "sample/a.exe"}, {"name": "a.exe", "file": None}]
        for sample in cases:
            with self.subTest(sample=sample):
                self.assertRejected(_valid_job(sample=sample), "job.json does not describe a sample")
        job = _valid_job()
        del job["sample"]
        self.assertRejected(job, "job.json does not describe a sample")

    def test_invalid_sample_paths(self):
        paths = ["/sample/a.exe", "\\sample\\a.exe", "C:/Windows/x.exe", "C:\\Windows\\x.exe", "c:a.exe",
                 "sample/a.exe:stream", "sample/a.exe::$DATA", "sample/a:b", "sample/../job.json",
                 "..\\outside.exe", "sample\\..\\..\\x.exe", "..", "../", "sample/..", "sample/../../x.exe",
                 "\\\\server\\share\\x.exe", "//server/share/x.exe", "\\\\?\\C:\\x.exe"]
        for path in paths:
            with self.subTest(path=path):
                self.assertRejected(_valid_job(sample={"name": "x.exe", "file": path}),
                                    "job.json: invalid sample path")

    def test_valid_sample_paths(self):
        for path in ("sample/a.exe", "sample\\a.exe", "sample/sub dir/a b.exe", "a.exe", "sample/a..b.exe",
                     "sample/.hidden", "sample/..a.exe"):
            with self.subTest(path=path):
                job = _valid_job(sample={"name": "a.exe", "file": path})
                self.assertIs(X.validate_job(job), job)

    def test_sections_must_be_objects(self):
        for key in ("options", "config", "file_type", "sysmon", "guest"):
            for value in ([], ["a"], "x", "", None, 1, 0, True):
                with self.subTest(key=key, value=value):
                    self.assertRejected(_valid_job(**{key: value}), f"job.json: '{key}' must be an object")

    def test_checks_run_in_order(self):
        self.assertRejected(_valid_job(format="nope", version=9, sample=None), "not an ADAPT VM job file")
        self.assertRejected(_valid_job(version=9, sample=None), "unsupported job version 9 (expected 1)")
        self.assertRejected(_valid_job(sample=None, options=[]), "job.json does not describe a sample")
        self.assertRejected(_valid_job(sample={"name": "a", "file": "../a"}, options=[]),
                            "job.json: invalid sample path")
        self.assertRejected(_valid_job(options=[], guest=[]), "job.json: 'options' must be an object")


# ------------------------------------------------------------- folder_size
class FolderSizeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)

    def _file(self, rel: str, size: int) -> Path:
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * size)
        return path

    def test_sums_regular_files_recursively(self):
        self._file("a.bin", 5)
        self._file("sub/b.bin", 7)
        self._file("sub/deeper/c.bin", 11)
        (self.tmp / "empty").mkdir()
        self.assertEqual(X.folder_size(self.tmp), 23)
        self.assertEqual(X.folder_size(str(self.tmp)), 23)
        self.assertEqual(X.folder_size(self.tmp / "sub"), 18)

    def test_empty_folder_is_zero(self):
        self.assertEqual(X.folder_size(self.tmp), 0)

    def test_missing_folder_is_zero(self):
        self.assertEqual(X.folder_size(self.tmp / "missing"), 0)

    def test_a_file_path_is_zero(self):
        self.assertEqual(X.folder_size(self._file("f.bin", 99)), 0)

    def test_file_limit_stops_counting(self):
        for i, size in enumerate((1, 2, 4, 8, 16)):
            self._file(f"f{i}.bin", size)
        self.assertEqual(X.folder_size(self.tmp, limit_files=5), 31)
        partial = X.folder_size(self.tmp, limit_files=3)
        self.assertEqual(bin(partial).count("1"), 3)          # exactly three of the files were counted
        self.assertLess(partial, 31)
        self.assertEqual(X.folder_size(self.tmp, limit_files=0), 0)

    def test_folders_count_towards_the_file_limit(self):
        self._file("d/x.bin", 10)
        self.assertEqual(X.folder_size(self.tmp, limit_files=1), 0)
        self.assertEqual(X.folder_size(self.tmp, limit_files=2), 10)

    def test_unreadable_folders_are_skipped(self):
        self._file("a.bin", 5)
        self._file("locked/b.bin", 7)
        self._file("open/c.bin", 11)
        real_scandir = os.scandir

        def scandir(path):
            if Path(path).name == "locked":
                raise PermissionError(13, "Access is denied", str(path))
            return real_scandir(path)

        with mock.patch("adapt.core.vm.exchange.os.scandir", side_effect=scandir):
            self.assertEqual(X.folder_size(self.tmp), 16)

    def test_symbolic_links_are_not_followed(self):
        outside = _tmp(self)
        (outside / "big.bin").write_bytes(b"x" * 1000)
        self._file("small.bin", 10)
        try:
            os.symlink(outside / "big.bin", self.tmp / "link.bin")
            os.symlink(outside, self.tmp / "dirlink", target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symbolic links here: {exc}")
        self.assertEqual(X.folder_size(self.tmp), 10)

    @unittest.skipUnless(os.name == "nt", "directory junctions exist on Windows only")
    def test_directory_junctions_are_not_followed(self):
        # Regression: folder_size() only checked entry.is_symlink(). A directory junction (mount-point reparse
        # point, creatable without admin rights) has is_symlink() False and is_dir(follow_symlinks=False) True, so
        # it was descended into and the files of the junction target were counted (1010 instead of 10). The runner
        # measures the guest-writable output folder with this function.
        import _winapi

        outside = _tmp(self)
        (outside / "big.bin").write_bytes(b"x" * 1000)
        self._file("small.bin", 10)
        link = self.tmp / "junction"
        try:
            _winapi.CreateJunction(str(outside), str(link))
        except (OSError, AttributeError) as exc:
            self.skipTest(f"cannot create a directory junction here: {exc}")
        self.addCleanup(_remove_junction, link)       # runs before the temp folders are removed
        if not (link / "big.bin").is_file():
            self.skipTest("the junction does not resolve")
        self.assertEqual(X.folder_size(self.tmp), 10)


# ------------------------------------------------------- unencodable text
class UnencodableTextTests(unittest.TestCase):
    """Regression: a lone UTF-16 surrogate (from a ``\\ud800`` JSON escape or a file name with an unpaired
    surrogate) cannot be encoded as UTF-8. write_json_atomic() raised UnicodeEncodeError on such a string and
    read_json_limited() passed it on, so a single odd string stopped the status, done and report files from
    being written. Writers now keep the file valid JSON (``\\udXXX`` escape) and readers replace the
    character with U+FFFD."""

    ODD = "name\ud800part"

    def setUp(self):
        self.tmp = _tmp(self)
        self.path = self.tmp / "status.json"

    def _leftovers(self) -> list[str]:
        return sorted(p.name for p in self.tmp.iterdir() if p.name.endswith(".tmp"))

    # clean_text / clean_strings
    def test_clean_text_replaces_each_lone_surrogate(self):
        self.assertEqual(X.clean_text(self.ODD), "name\ufffdpart")
        self.assertEqual(X.clean_text("\ud800"), "\ufffd")
        self.assertEqual(X.clean_text("\udc80x\udfff"), "\ufffdx\ufffd")
        self.assertEqual(X.clean_text("a\udbff\udfffb"), "a\ufffd\ufffdb")   # two separate code points here

    def test_clean_text_returns_valid_text_unchanged(self):
        for text in ("", "plain", "gr\u00f6\u00dfe \u4f8b \u2713", "\U0001F600 emoji", "\ufffd already replaced",
                     "\ud7ff\ue000 just outside the surrogate range"):
            with self.subTest(text=text):
                self.assertIs(X.clean_text(text), text)

    def test_clean_strings_cleans_keys_values_lists_and_nesting(self):
        data = {"k\ud800": ["v\udfff", {"inner\udc00": "x\ud800y"}, 3], "n": 1, "f": 1.5, "b": True, "z": None,
                7: "seven\ud801"}
        expected = {"k\ufffd": ["v\ufffd", {"inner\ufffd": "x\ufffdy"}, 3], "n": 1, "f": 1.5, "b": True, "z": None,
                    7: "seven\ufffd"}
        self.assertEqual(X.clean_strings(data), expected)
        self.assertIn("k\ud800", data)                                     # the input is not changed
        self.assertEqual(X.clean_strings("top\udc01"), "top\ufffd")
        for value in (None, 0, 2.5, False):
            self.assertIs(X.clean_strings(value), value)

    # write_json_atomic
    def test_write_keeps_the_file_valid_utf8_json(self):
        data = {"name": self.ODD, "k\udc80": ["x\udfff"], "ok": "gr\u00f6\u00dfe"}
        X.write_json_atomic(self.path, data)
        text = self.path.read_bytes().decode("utf-8")                    # strict decoding must work
        self.assertIn("\\ud800", text)
        self.assertIn("\\udc80", text)
        self.assertIn("gr\u00f6\u00dfe", text)                            # other text stays raw UTF-8
        self.assertEqual(json.loads(text), data)                           # exact round trip
        self.assertEqual(self._leftovers(), [])

    def test_escape_after_a_backslash_stays_valid(self):
        data = {"path": "C:\\dir\\\ud800.txt", "trail": "x\\\\\udfff"}
        X.write_json_atomic(self.path, data)
        self.assertEqual(json.loads(self.path.read_bytes().decode("utf-8")), data)

    # read_json_limited
    def test_read_replaces_lone_surrogate_escapes_in_keys_and_values(self):
        self.path.write_bytes(b'{"name": "a\\ud800b", "k\\udfff": ["\\udc00"], "nested": {"x": "\\ud800"}}')
        self.assertEqual(X.read_json_limited(self.path, 1024),
                         {"name": "a\ufffdb", "k\ufffd": ["\ufffd"], "nested": {"x": "\ufffd"}})

    def test_read_keeps_valid_surrogate_pair_escapes(self):
        self.path.write_bytes(b'{"emoji": "\\ud83d\\ude00", "reversed": "\\ude00\\ud83d"}')
        self.assertEqual(X.read_json_limited(self.path, 1024),
                         {"emoji": "\U0001F600", "reversed": "\ufffd\ufffd"})

    def test_read_of_raw_encoded_surrogate_bytes_gives_clean_text(self):
        self.path.write_bytes(b'{"name": "a\xed\xa0\x80b"}')               # surrogate encoded as UTF-8 bytes
        value = X.read_json_limited(self.path, 1024)["name"]
        self.assertTrue(value.startswith("a") and value.endswith("b"), value)
        self.assertIn("\ufffd", value)
        value.encode("utf-8")                                              # strict encoding must work

    def test_write_then_read_gives_text_that_encodes(self):
        X.write_json_atomic(self.path, {"name": self.ODD, "list": [self.ODD]})
        data = X.read_json_limited(self.path, 1024)
        self.assertEqual(data, {"name": "name\ufffdpart", "list": ["name\ufffdpart"]})
        json.dumps(data, ensure_ascii=False).encode("utf-8")


if __name__ == "__main__":
    unittest.main()
